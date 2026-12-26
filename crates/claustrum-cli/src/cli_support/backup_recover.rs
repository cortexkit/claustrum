//! Restore a vault from Engram before recovering its local master-key custody.

use crate::{recovery_cli::RecoveryRefusal, CliError, ParsedOptions};

pub(crate) fn cmd_recover(
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    crate::tokio_block_on(flow::run(globals, options))
}

pub(crate) mod flow {
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::{
        ffi::OsString,
        fs,
        io::{self, ErrorKind},
        path::{Component, Path, PathBuf},
        time::Duration,
    };

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::{
        recovery::{derive_engram_key, RecoveryKey},
        secret::Secret,
        MODULE_ID,
    };
    use ring::rand::{SecureRandom, SystemRandom};
    use serde::{de::DeserializeOwned, Deserialize, Serialize};
    use serde_json::{json, Value};
    use subc_os::create_private_directory_exclusive as create_private_dir;
    #[cfg(test)]
    use tokio::net::TcpStream;

    use super::{CliError, ParsedOptions, RecoveryRefusal};
    use crate::{
        cli_support::{
            backup_account_file::{read_account_file, BackupAccount},
            make_room::{self, Place, Room},
        },
        discover_subc_connection_file,
        engram_catalog::ENGRAM_CATALOG_JSON,
        recovery_cli, resolve_data_dir,
        route_client::{self, BoxedRouteStream, ManagementCallError, ManagementRoute},
        verify_refusal_sentence, ApprovalRefusal,
    };

    const ENGRAM_MODULE_ID: &str = "engram";
    const BACKUP_READ_MAX_WAIT: Duration = Duration::from_secs(60);
    const BACKUP_APPROVAL_MAX_WAIT: Duration = Duration::from_secs(600);
    const BACKUP_LIST_PAGE_LIMIT: usize = 100;
    const BACKUP_MAX_LIST_PAGES: usize = 20;
    const BACKUP_MAX_BROWSES: usize = 5;
    const STORE_ENTRY: &str = "claustrum/store";
    const RECOVERY_ENTRY: &str = "claustrum/recovery";
    /// Said with every refusal that this conflict can cause.
    const CANT_FINISH_YET: &str =
        "Recovery from Backup and Restore can't finish yet: this command needs a stopped \
         vault, and Backup and Restore needs a running one. A vault folder that you have, \
         from a disk backup or another computer, opens with ck auth recover --data-dir <folder>.";
    const OPTIONAL_ENTRIES: [&str; 2] = ["claustrum/signed-payloads", "claustrum/signed-envelopes"];

    pub(crate) struct PreparedBackup {
        pub(crate) data_dir: PathBuf,
        pub(crate) key_path: Option<PathBuf>,
        pub(crate) key: RecoveryKey,
        pub(crate) route: ManagementRoute<BoxedRouteStream>,
        pub(crate) candidate: Candidate,
        pub(crate) room: Room,
    }

    pub(crate) async fn run(
        globals: &ParsedOptions,
        options: &ParsedOptions,
    ) -> Result<(), CliError> {
        let prepared = prepare(globals, options).await?;
        let target = create_restore_target(&prepared.data_dir, random_target_suffix()?)?;
        recover_selected(prepared, &target).await
    }

    async fn recover_selected(prepared: PreparedBackup, target: &Path) -> Result<(), CliError> {
        let PreparedBackup {
            data_dir,
            key_path,
            key,
            mut route,
            candidate,
            room,
        } = prepared;

        let publication = async {
            ensure_private_dir(target).map_err(|error| {
                restore_failed(format!(
                    "could not ensure private restore target permissions: {error}"
                ))
            })?;
            restore_entries(&mut route, &candidate, target).await?;
            let assembled = assemble(target, &candidate.entries)?;
            let mut stream = route
                .into_stream()
                .ok_or_else(|| engram_unavailable("could not read the CortexKit module catalog"))?;
            check_catalog(&mut stream).await?;
            let store = assembled.vault.join(&assembled.store);
            make_room::check_key_file_is_for(&store, &data_dir, key_path.as_deref())?;
            room.make(&data_dir)?;
            assembled.publish(&data_dir)
        }
        .await;
        publication.map_err(|error| error.with_hint(cleanup_hint(target)))?;

        let recovered = recovery_cli::recover_with_held_key(&data_dir, key_path.as_deref(), key);
        let removed = fs::remove_dir_all(target).map_err(|error| {
            restore_failed(format!(
                "could not remove the private restore target {}: {error}",
                quote_path(target)
            ))
        });
        recovered.and(removed).map_err(|error| {
            let path = quote_path(&data_dir);
            error.with_hint(format!(
                "the vault was published at {path}; run ck auth recover --data-dir {path}"
            ))
        })?;
        eprintln!("next: ck module start claustrum");
        Ok(())
    }

    pub(crate) async fn prepare(
        globals: &ParsedOptions,
        options: &ParsedOptions,
    ) -> Result<PreparedBackup, CliError> {
        let computer = options.optional("--computer");
        if computer.as_deref().is_some_and(|id| !is_computer_id(id)) {
            return Err(CliError::Usage(
                "--computer must be exactly 32 lowercase hex characters".into(),
            ));
        }
        recovery_cli::guard_input_flags(options)?;
        let account_file = options.required("--account-file")?;

        let data_dir = std::path::absolute(resolve_data_dir(globals)?.0)
            .map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
        let key_path = globals.optional("--key-path").map(PathBuf::from);
        if let Some(path) = key_path.as_deref() {
            recovery_cli::check_key_path(&data_dir, path)?;
        }
        let place = Place {
            data_dir: &data_dir,
            key_path: key_path.as_deref(),
            globals,
            options,
        };
        let room = check_destination(&place)?;

        let account = read_account_file(Path::new(&account_file)).map_err(|code| {
            code.with_detail(
                "use the private file written by ck account human-token --output <file>",
            )
        })?;
        let stream = connect_checked(globals).await?;
        let key = recovery_cli::read_recovery_key(options)?;
        let mut route = ManagementRoute::open(stream, ENGRAM_MODULE_ID)
            .await
            .map_err(recovery_call_failure)?;
        recover_engram(&mut route, account, &key).await?;
        let candidate = choose_backup(&mut route, computer.as_deref()).await?;

        Ok(PreparedBackup {
            data_dir,
            key_path,
            key,
            route,
            candidate,
            room,
        })
    }

    fn is_computer_id(id: &str) -> bool {
        id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Look at the place for the recovered vault before asking for anything or downloading.
    fn check_destination(place: &Place) -> Result<Room, CliError> {
        let data_dir = place.data_dir;
        let Some(parent) = data_dir.parent().filter(|_| data_dir.file_name().is_some()) else {
            return Err(RecoveryRefusal::BackupVaultExists
                .with_detail("use a destination with a parent and a file name"));
        };
        match fs::symlink_metadata(data_dir) {
            Ok(metadata) if metadata.is_dir() && data_dir.join("store.db").is_file() => {
                return place.look_at_vault();
            }
            Ok(_) => return Err(destination_exists(data_dir)),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(_) => {
                return Err(RecoveryRefusal::BackupRestoreFailed.with_detail(format!(
                    "could not inspect the destination {}",
                    quote_path(data_dir)
                )));
            }
        }
        #[cfg(unix)]
        let created = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent);
        #[cfg(windows)]
        let created = subc_os::windows_acl::create_missing_private_dirs(parent);
        created.map_err(|_| {
            RecoveryRefusal::BackupRestoreFailed.with_detail(format!(
                "could not create the destination's parent {}",
                quote_path(parent)
            ))
        })?;
        place.look_at_key()
    }

    fn destination_exists(data_dir: &Path) -> CliError {
        RecoveryRefusal::BackupVaultExists.with_detail(format!(
            "the destination {} already exists; move it aside and rerun",
            quote_path(data_dir)
        ))
    }

    #[cfg(unix)]
    fn quote_path(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    #[cfg(windows)]
    fn quote_path(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "''"))
    }

    fn cleanup_hint(target: &Path) -> String {
        let path = quote_path(target);
        #[cfg(unix)]
        let command = format!("rm -rf -- {path}");
        #[cfg(windows)]
        let command = format!("Remove-Item -LiteralPath {path} -Recurse -Force");
        format!("left {path}; remove with: {command}")
    }
    async fn connect_checked(globals: &ParsedOptions) -> Result<BoxedRouteStream, CliError> {
        fn unreachable_daemon() -> CliError {
            engram_unavailable("the CortexKit daemon isn't reachable")
        }
        let connection_file = globals
            .optional("--subc")
            .map(PathBuf::from)
            .or_else(discover_subc_connection_file)
            .ok_or_else(unreachable_daemon)?;
        let mut stream = route_client::connect_local_or_tcp(&connection_file)
            .await
            .map_err(|_| unreachable_daemon())?;
        check_catalog(&mut stream).await?;
        Ok(stream)
    }

    async fn check_catalog(
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    ) -> Result<(), CliError> {
        fn catalog_unavailable(_: String) -> CliError {
            engram_unavailable("could not read the CortexKit module catalog")
        }
        // A restarting or starting vault still holds the single-writer lease,
        // so recover must not proceed: it counts as running.
        if !matches!(
            route_client::catalog_module_presence(stream, MODULE_ID)
                .await
                .map_err(catalog_unavailable)?,
            route_client::ModulePresence::Absent
        ) {
            return Err(CliError::DaemonRunning {
                route_path_exists: false,
            }
            .with_hint(CANT_FINISH_YET.into()));
        }
        match route_client::catalog_module_presence(stream, ENGRAM_MODULE_ID)
            .await
            .map_err(catalog_unavailable)?
        {
            route_client::ModulePresence::Present => Ok(()),
            // The drain holds no route yet, but it is coming back: retry
            // instead of reporting Engram as down.
            route_client::ModulePresence::Restarting => Err(engram_unavailable(
                "Backup and Restore is restarting; try again in a few seconds",
            )),
            route_client::ModulePresence::Absent => {
                Err(engram_unavailable("Backup and Restore isn't running"))
            }
        }
    }

    fn engram_unavailable(detail: &'static str) -> CliError {
        RecoveryRefusal::BackupEngramUnavailable
            .with_detail(detail)
            .with_hint(CANT_FINISH_YET.into())
    }

    async fn recover_engram(
        route: &mut ManagementRoute<BoxedRouteStream>,
        account: BackupAccount,
        key: &RecoveryKey,
    ) -> Result<(), CliError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Params<'a> {
            account_id: &'a str,
            account_jwt: &'a Secret<String>,
            derived_key: &'a Secret<String>,
        }

        let derived = derive_engram_key(key);
        let encoded = Secret::new(URL_SAFE_NO_PAD.encode(derived.expose()));
        let result = route
            .call(
                "engram.recover",
                Params {
                    account_id: &account.account_id,
                    account_jwt: &account.jwt,
                    derived_key: &encoded,
                },
                BACKUP_APPROVAL_MAX_WAIT,
            )
            .await;
        let reply = result.map_err(|error| match error {
            ManagementCallError::Refused { code, .. }
                if code.contains(account.jwt.expose()) || code.contains(encoded.expose()) =>
            {
                RecoveryRefusal::BackupRestoreFailed
                    .with_detail("Backup and Restore refused the recovery request")
            }
            other => recovery_call_failure(other),
        })?;
        if reply["result"]["complete"].as_bool() != Some(true) {
            return Err(RecoveryRefusal::BackupRestoreFailed
                .with_detail("Backup and Restore did not confirm recovery is complete"));
        }
        Ok(())
    }

    fn recovery_call_failure(error: ManagementCallError) -> CliError {
        match error {
            ManagementCallError::Unavailable => {
                engram_unavailable("could not send the request to Backup and Restore")
            }
            ManagementCallError::Indeterminate => RecoveryRefusal::BackupOutcomeUnknown
                .with_detail(
                    "Backup and Restore may have completed the request; rerun the same command",
                ),
            ManagementCallError::Refused { code, reason } => match code.as_str() {
                "recovery_key_wrong" | "recovery_input_mismatch" => {
                    RecoveryRefusal::RecoveryInputInvalid.into()
                }
                code if code.starts_with("account_jwt") => {
                    RecoveryRefusal::BackupAccountFileInvalid.with_detail(
                        "mint a fresh 15-minute token with ck account human-token --output <file>",
                    )
                }
                _ => approval_detail(&code, reason.as_deref())
                    .map(|detail| RecoveryRefusal::BackupDeclined.with_detail(detail))
                    .unwrap_or_else(|| backup_refused(&code)),
            },
        }
    }

    fn approval_detail(code: &str, reason: Option<&str>) -> Option<String> {
        approval_sentence(code, reason).map(|sentence| format!("Not recovered. {sentence}"))
    }

    /// How a request ended that somebody had to confirm, or `None` for any other refusal.
    /// A module asks the CortexKit service itself and passes that answer on (`operator_*`); a
    /// refusal of the vault that a module talks to has the `approval_*` codes.
    pub(crate) fn approval_sentence(code: &str, reason: Option<&str>) -> Option<String> {
        let (declined, reason) = match code {
            "operator_declined" => (matches!(reason, None | Some("person" | "backoff")), reason),
            "operator_presence_unavailable" | "operator_confirm_failed" => (false, reason),
            code => {
                let message = match code {
                    "approval_declined" => "approval_declined/permanent",
                    "approval_stale" => "approval_stale/transient",
                    "approval_unavailable" => "approval_unavailable/transient",
                    message => message,
                };
                match CliError::route_approval_refusal(message)? {
                    CliError::Approval(ApprovalRefusal::Declined) => (true, None),
                    CliError::Approval(
                        ApprovalRefusal::Stale | ApprovalRefusal::Unavailable(_),
                    ) => (false, reason),
                    _ => return None,
                }
            }
        };
        Some(if declined {
            "You declined Verify it's you.".into()
        } else if let Some(sentence) = reason.and_then(verify_refusal_sentence) {
            sentence
        } else {
            "Verifying it's you didn't complete.".into()
        })
    }

    fn backup_refused(code: &str) -> CliError {
        // Fallback error messages are not protocol codes and may contain operator input.
        if code == "restored_database_damaged" {
            return RecoveryRefusal::BackupRestoreFailed.with_detail(
                "the vault in this computer's newest backup is damaged. Nothing was changed",
            );
        }
        let detail = if is_protocol_code(code) {
            format!("Backup and Restore refused the request: {code}")
        } else {
            "Backup and Restore refused the request".into()
        };
        RecoveryRefusal::BackupRestoreFailed
            .with_detail(detail)
            .with_hint(CANT_FINISH_YET.into())
    }

    fn is_protocol_code(code: &str) -> bool {
        !code.is_empty()
            && code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'/'))
    }

    #[derive(Deserialize)]
    struct BackupReply<T> {
        result: T,
    }

    async fn read_backup<T: DeserializeOwned>(
        route: &mut ManagementRoute<BoxedRouteStream>,
        method: &str,
        params: Value,
    ) -> Result<T, CliError> {
        let reply = route
            .call(method, params, BACKUP_READ_MAX_WAIT)
            .await
            .map_err(|error| match error {
                ManagementCallError::Refused { code, .. } => backup_refused(&code),
                ManagementCallError::Unavailable | ManagementCallError::Indeterminate => {
                    engram_unavailable("could not read a backup reply from Backup and Restore")
                }
            })?;
        let decoded: BackupReply<T> = serde_json::from_value(reply).map_err(|_| {
            engram_unavailable("Backup and Restore returned a malformed backup reply")
        })?;
        Ok(decoded.result)
    }

    #[derive(Deserialize)]
    struct Items<T> {
        items: Vec<T>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Computer {
        computer: String,
        name: Option<String>,
        this_computer: bool,
        restore_points: u64,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PointPage {
        items: Vec<Point>,
        next_cursor: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Point {
        generation: u64,
        captured_at: i64,
        state: String,
    }

    #[derive(Deserialize)]
    struct Entry {
        entry: String,
    }

    pub(crate) struct Candidate {
        pub(crate) computer: String,
        pub(crate) generation: u64,
        pub(crate) entries: Vec<&'static str>,
        name: Option<String>,
        captured_at: i64,
    }

    impl Candidate {
        fn operator_line(&self) -> String {
            let name = match self.name.as_deref() {
                Some(name) if !name.is_empty() => Value::String(name.into()).to_string(),
                _ => "-".into(),
            };
            format!(
                "{} {name} generation={} captured={}",
                self.computer, self.generation, self.captured_at
            )
        }
    }

    async fn choose_backup(
        route: &mut ManagementRoute<BoxedRouteStream>,
        selected: Option<&str>,
    ) -> Result<Candidate, CliError> {
        let computers: Items<Computer> = read_backup(route, "backup.computers", json!({})).await?;
        let mut candidates = Vec::new();
        for computer in computers.items {
            if !is_computer_id(&computer.computer) {
                return Err(engram_unavailable(
                    "Backup and Restore returned an invalid computer id",
                ));
            }
            if computer.this_computer
                || computer.restore_points == 0
                || selected.is_some_and(|id| id != computer.computer)
            {
                continue;
            }
            if let Some(candidate) = candidate_for(route, computer).await? {
                if selected.is_some() {
                    return Ok(candidate);
                }
                candidates.push(candidate);
            }
        }
        match candidates.len() {
            0 => Err(RecoveryRefusal::BackupVaultNotFound.with_detail(
                "no restorable backup contains both the vault store and its recovery files",
            )),
            1 => Ok(candidates.remove(0)),
            _ => {
                candidates.sort_unstable_by(|a, b| a.computer.cmp(&b.computer));
                let mut detail = String::from("use --computer to select a backup computer");
                for candidate in candidates {
                    detail.push('\n');
                    detail.push_str(&candidate.operator_line());
                }
                Err(RecoveryRefusal::BackupComputerAmbiguous.with_detail(detail))
            }
        }
    }

    async fn candidate_for(
        route: &mut ManagementRoute<BoxedRouteStream>,
        computer: Computer,
    ) -> Result<Option<Candidate>, CliError> {
        let mut points = list_points(route, &computer.computer).await?;
        points.sort_unstable_by_key(|point| std::cmp::Reverse(point.generation));
        for point in points.into_iter().take(BACKUP_MAX_BROWSES) {
            let browse: Items<Entry> = read_backup(
                route,
                "backup.browse",
                json!({
                    "computer": computer.computer, "generation": point.generation,
                }),
            )
            .await?;
            let has = |entry| browse.items.iter().any(|item| item.entry == entry);
            if has(STORE_ENTRY) && has(RECOVERY_ENTRY) {
                let mut entries = vec![STORE_ENTRY, RECOVERY_ENTRY];
                entries.extend(OPTIONAL_ENTRIES.into_iter().filter(|entry| has(*entry)));
                return Ok(Some(Candidate {
                    computer: computer.computer,
                    generation: point.generation,
                    entries,
                    name: computer.name,
                    captured_at: point.captured_at,
                }));
            }
        }
        Ok(None)
    }

    async fn list_points(
        route: &mut ManagementRoute<BoxedRouteStream>,
        computer: &str,
    ) -> Result<Vec<Point>, CliError> {
        let mut points = Vec::new();
        let mut cursor = None::<String>;
        for _ in 0..BACKUP_MAX_LIST_PAGES {
            let mut params = json!({ "computer": computer, "limit": BACKUP_LIST_PAGE_LIMIT });
            if let Some(cursor) = cursor.take() {
                params["cursor"] = cursor.into();
            }
            let page: PointPage = read_backup(route, "backup.list", params).await?;
            if page.items.len() > BACKUP_LIST_PAGE_LIMIT {
                return Err(engram_unavailable(
                    "Backup and Restore returned more restore points than requested",
                ));
            }
            points.extend(
                page.items
                    .into_iter()
                    .filter(|point| matches!(point.state.as_str(), "kept" | "restorable_until")),
            );
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(points);
            }
        }
        Err(RecoveryRefusal::BackupRestoreFailed.with_detail("backup_list_too_long"))
    }

    fn restore_failed(detail: impl Into<std::borrow::Cow<'static, str>>) -> CliError {
        RecoveryRefusal::BackupRestoreFailed.with_detail(detail)
    }

    fn random_target_suffix() -> Result<[u8; 8], CliError> {
        let mut bytes = [0; 8];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| restore_failed("could not generate a private restore target name"))?;
        Ok(bytes)
    }

    fn create_restore_target(data_dir: &Path, suffix: [u8; 8]) -> Result<PathBuf, CliError> {
        let destination_name = data_dir
            .file_name()
            .ok_or_else(|| restore_failed("the vault destination has no file name"))?;
        let mut name = OsString::from(destination_name);
        name.push(".restore-");
        name.push(format!("{:016x}", u64::from_be_bytes(suffix)));
        let target = data_dir.with_file_name(name);
        create_private_dir(&target).map_err(|error| {
            restore_failed(format!(
                "could not create private restore target {}: {error}",
                quote_path(&target)
            ))
        })?;
        Ok(target)
    }

    #[cfg(unix)]
    fn ensure_private_dir(path: &Path) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() {
            return Err(ErrorKind::NotADirectory.into());
        }
        // A restrictive umask can strip owner bits even from an owner-only mkdir.
        if metadata.permissions().mode() & 0o7777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn ensure_private_dir(path: &Path) -> io::Result<()> {
        subc_os::windows_acl::verify_private_dir(path)
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DryRun {
        dry_run: bool,
        plan: Vec<PlanItem>,
    }

    #[derive(Deserialize)]
    struct PlanItem {
        entry: String,
        path: String,
    }

    #[derive(Deserialize)]
    struct RestoreResult {
        #[serde(rename = "origin")]
        _origin: serde_json::Map<String, Value>,
        #[serde(default)]
        warnings: Vec<RestoreWarning>,
    }

    #[derive(Deserialize)]
    struct RestoreWarning {
        code: String,
    }

    async fn restore_entries(
        route: &mut ManagementRoute<BoxedRouteStream>,
        candidate: &Candidate,
        target: &Path,
    ) -> Result<(), CliError> {
        let target_root = target
            .to_str()
            .ok_or_else(|| restore_failed("the private restore target path is not UTF-8"))?;
        let params = json!({
            "device": candidate.computer,
            "generation": candidate.generation,
            "paths": candidate.entries,
            "privateTarget": true,
            "targetRoot": target_root,
        });
        let mut preview_params = params.clone();
        preview_params["dryRun"] = true.into();
        let preview: DryRun = read_backup(route, "restore.run", preview_params).await?;
        if !preview.dry_run
            || preview.plan.iter().any(|item| {
                !candidate.entries.contains(&item.entry.as_str())
                    || Path::new(&item.path).components().any(|part| {
                        matches!(
                            part,
                            Component::RootDir | Component::Prefix(_) | Component::ParentDir
                        )
                    })
            })
        {
            return Err(restore_failed(
                "Backup and Restore returned an unsafe dry-run restore plan",
            ));
        }

        // While the approved restore may ask for the account password here, polkit's
        // terminal agent owns this terminal. Drop the guard as soon as the reply
        // arrives so it stops its agent and restores echo before anything is printed.
        let confirm = subc_client_rs::terminal_confirm::enable();
        let result = route
            .call("restore.run", params, BACKUP_APPROVAL_MAX_WAIT)
            .await;
        drop(confirm);
        let reply = result.map_err(recovery_call_failure)?;
        let reply: BackupReply<RestoreResult> = serde_json::from_value(reply)
            .map_err(|_| recovery_call_failure(ManagementCallError::Indeterminate))?;
        for warning in reply.result.warnings {
            if warning.code != "restore_from_another_machine" {
                if is_protocol_code(&warning.code) {
                    eprintln!("Warning from Backup and Restore: {}", warning.code);
                } else {
                    eprintln!("Warning from Backup and Restore (no valid code)");
                }
            }
        }
        Ok(())
    }

    #[derive(Deserialize)]
    struct RestoreCatalog {
        entries: Vec<CatalogEntry>,
    }

    #[derive(Deserialize)]
    struct CatalogEntry {
        entry_id: String,
        class: String,
        mechanism: String,
        path: PathBuf,
    }

    struct AssembledVault {
        vault: PathBuf,
        store: PathBuf,
        filetrees: Vec<PathBuf>,
    }

    fn assemble(target: &Path, requested: &[&str]) -> Result<AssembledVault, CliError> {
        let catalog: RestoreCatalog = serde_json::from_str(ENGRAM_CATALOG_JSON)
            .map_err(|_| restore_failed("could not read the vault's backup descriptor"))?;
        assemble_entries(target, requested, catalog).map_err(|error| {
            restore_failed(format!("could not assemble the restored vault: {error}"))
        })
    }

    fn assemble_entries(
        target: &Path,
        requested: &[&str],
        catalog: RestoreCatalog,
    ) -> io::Result<AssembledVault> {
        let vault = target.join("vault");
        create_private_dir(&vault)?;
        ensure_private_dir(&vault)?;
        let mut store = None;
        let mut filetrees = Vec::new();
        for entry in catalog
            .entries
            .into_iter()
            .filter(|entry| entry.class == "portable")
        {
            let source = target.join(entry.entry_id.replace('/', "_"));
            let destination = vault.join(&entry.path);
            match entry.mechanism.as_str() {
                "whole-db" => {
                    let database = source.join("db");
                    if !fs::symlink_metadata(&source).is_ok_and(|metadata| metadata.is_dir())
                        || !fs::symlink_metadata(&database).is_ok_and(|metadata| metadata.is_file())
                    {
                        return Err(io::Error::other("the restored store.db is missing"));
                    }
                    // Hard links share the database's ACL; protect it before it can
                    // appear at the final destination.
                    #[cfg(windows)]
                    {
                        cortexkit_lease::protect_file(&database)?;
                        cortexkit_lease::verify_private(&database).map_err(io::Error::other)?;
                    }
                    fs::hard_link(database, destination)?;
                    store = Some(entry.path);
                }
                "filetree" => {
                    if requested.contains(&entry.entry_id.as_str()) {
                        match fs::symlink_metadata(&source) {
                            Ok(metadata) if metadata.is_dir() => {
                                fs::rename(source, &destination)?;
                            }
                            Err(error) if error.kind() == ErrorKind::NotFound => {
                                create_private_dir(&destination)?;
                            }
                            Err(error) => return Err(error),
                            Ok(_) => return Err(ErrorKind::NotADirectory.into()),
                        }
                    } else {
                        create_private_dir(&destination)?;
                    }
                    ensure_private_dir(&destination)?;
                    if entry.entry_id == RECOVERY_ENTRY
                        && fs::read_dir(&destination)?.next().transpose()?.is_none()
                    {
                        return Err(io::Error::other("the restored recovery/ is empty"));
                    }
                    filetrees.push(entry.path);
                }
                _ => {
                    return Err(io::Error::other(
                        "the vault's backup descriptor is unsupported",
                    ))
                }
            }
        }
        let store = store.ok_or_else(|| io::Error::other("the restored store.db is missing"))?;
        Ok(AssembledVault {
            vault,
            store,
            filetrees,
        })
    }

    impl AssembledVault {
        fn publish(&self, data_dir: &Path) -> Result<(), CliError> {
            create_private_dir(data_dir).map_err(|error| publication_error(data_dir, error))?;
            let place_filetrees = || -> io::Result<()> {
                ensure_private_dir(data_dir)?;
                for path in &self.filetrees {
                    fs::rename(self.vault.join(path), data_dir.join(path))?;
                }
                Ok(())
            };
            place_filetrees().map_err(|error| partial_publication(data_dir, error))?;
            self.link_store(data_dir)?;

            let sync_directories = || -> io::Result<()> {
                let parent = data_dir.parent().ok_or(ErrorKind::InvalidInput)?;
                cortexkit_lease::sync_dir(data_dir)?;
                cortexkit_lease::sync_dir(parent)
            };
            sync_directories().map_err(|error| partial_publication(data_dir, error))
        }

        fn link_store(&self, data_dir: &Path) -> Result<(), CliError> {
            // The store is the last entry so neither a partial restore nor a racing
            // writer's store is presented as a successfully published vault.
            fs::hard_link(self.vault.join(&self.store), data_dir.join(&self.store))
                .map_err(|error| publication_error(data_dir, error))
        }
    }

    fn publication_error(data_dir: &Path, error: io::Error) -> CliError {
        if error.kind() == ErrorKind::AlreadyExists {
            destination_exists(data_dir)
        } else {
            partial_publication(data_dir, error)
        }
    }

    fn partial_publication(data_dir: &Path, error: io::Error) -> CliError {
        restore_failed(format!(
            "could not publish the vault at {}: {error}; move any partial directory aside and rerun",
            quote_path(data_dir)
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::route_client::tests::{
            assert_closed_without_frame, loopback_streams, opened_management_route, read_request,
            reply,
        };
        use credentials_core::test_support::TestTempDir;
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        use std::process::ExitCode;
        use subc_protocol::FrameType;

        const FIRST: &str = "00000000000000000000000000000001";
        const SECOND: &str = "22222222222222222222222222222222";
        const BACKUP_SAMPLES: &str = include_str!(
            "../../../credentials-module/tests/fixtures/engram-recover-vault-key-v1/engram-backup-app-v5/replies.json"
        );
        const RECOVERY_SAMPLES: &str = include_str!(
            "../../../credentials-module/tests/fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/samples.json"
        );
        const RESTORE_SAMPLES: &str = include_str!(
            "../../../credentials-module/tests/fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/restore-run.json"
        );

        fn sample(samples: &str, name: &str) -> Value {
            let samples: Value = serde_json::from_str(samples).unwrap();
            let reply = &samples["samples"][name]["reply"];
            assert!(reply.is_object());
            reply.clone()
        }

        const CATALOG_RUNNING: &str = include_str!(
            "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.running.reply.json"
        );
        const CATALOG_ACCEPTING: &str = include_str!(
            "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.accepting.reply.json"
        );
        const CATALOG_WARMING: &str = include_str!(
            "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.warming.reply.json"
        );
        const CATALOG_REPLACED: &str = include_str!(
            "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.replaced.reply.json"
        );

        /// A vendored `catalog-state-v1` reply with its invented module id
        /// pointed at `module_id`, so the checks under test see the states the
        /// daemon recorded during a real restart drain.
        fn vendored_catalog(sample: &str, module_id: &str) -> Value {
            let mut catalog: Value = serde_json::from_str(sample).unwrap();
            catalog["modules"][0]["module_id"] = json!(module_id);
            catalog
        }

        #[tokio::test]
        async fn backup_catalog_restarting_vault_and_engram_refuse_with_try_again() {
            // A restarting vault counts as running for the "vault must be
            // stopped" check: running again, restarting (accepting drain and
            // after cutoff) and starting all refuse with the stopped-vault
            // exit instead of proceeding.
            for catalog in [
                vendored_catalog(CATALOG_REPLACED, "claustrum"),
                vendored_catalog(CATALOG_ACCEPTING, "claustrum"),
                vendored_catalog(CATALOG_WARMING, "claustrum"),
                json!({"modules":[{"module_id":"claustrum","state":"starting"}]}),
            ] {
                let (mut client, mut server) = loopback_streams().await;
                let (result, ()) = tokio::join!(check_catalog(&mut client), async {
                    let request = read_request(&mut server, 0, 0).await;
                    reply(
                        &mut server,
                        &request,
                        FrameType::Response,
                        &serde_json::to_vec(&catalog).unwrap(),
                    )
                    .await;
                });
                refusal(result, 3, "can only run offline");
            }

            // A restarting or starting Engram gets the try-again refusal, not
            // "isn't running". The vault check reads first and finds nothing,
            // so each case serves its catalog twice.
            for catalog in [
                vendored_catalog(CATALOG_ACCEPTING, "engram"),
                vendored_catalog(CATALOG_WARMING, "engram"),
                json!({"modules":[{"module_id":"engram","state":"starting"}]}),
            ] {
                let (mut client, mut server) = loopback_streams().await;
                let (result, ()) = tokio::join!(check_catalog(&mut client), async {
                    for _ in 0..2 {
                        let request = read_request(&mut server, 0, 0).await;
                        reply(
                            &mut server,
                            &request,
                            FrameType::Response,
                            &serde_json::to_vec(&catalog).unwrap(),
                        )
                        .await;
                    }
                });
                refusal(result, 33, "is restarting; try again");
            }

            // A running Engram with the vault stopped still proceeds, and a
            // stopped or absent Engram still reports "isn't running".
            let (mut client, mut server) = loopback_streams().await;
            let running = vendored_catalog(CATALOG_REPLACED, "engram");
            let (result, ()) = tokio::join!(check_catalog(&mut client), async {
                for _ in 0..2 {
                    let request = read_request(&mut server, 0, 0).await;
                    reply(
                        &mut server,
                        &request,
                        FrameType::Response,
                        &serde_json::to_vec(&running).unwrap(),
                    )
                    .await;
                }
            });
            result.unwrap();
            for catalog in [
                json!({"modules":[{"module_id":"engram","state":"stopped"}]}),
                json!({"modules":[]}),
            ] {
                let (mut client, mut server) = loopback_streams().await;
                let (result, ()) = tokio::join!(check_catalog(&mut client), async {
                    for _ in 0..2 {
                        let request = read_request(&mut server, 0, 0).await;
                        reply(
                            &mut server,
                            &request,
                            FrameType::Response,
                            &serde_json::to_vec(&catalog).unwrap(),
                        )
                        .await;
                    }
                });
                refusal(result, 33, "isn't running");
            }
        }

        fn refusal<T>(result: Result<T, CliError>, exit: u8, detail: &str) -> String {
            let error = result.err().expect("expected a refusal");
            let message = error.to_string();
            assert_eq!(error.exit_code(), ExitCode::from(exit), "{message}");
            assert!(message.contains(detail), "{message}");
            message
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn backup_connect_checked_prefers_local_and_falls_back_only_on_no_endpoint() {
            use crate::route_client::tests::{
                assert_tcp_not_dialed, serve_catalog_requests, test_connection_info, SocketTestDir,
            };
            use subc_transport::connection_file::{self, LocalEndpoint};

            let globals_for = |conn_file: &Path| {
                crate::parse_invocation(vec![
                    "recover".into(),
                    "--subc".into(),
                    conn_file.to_str().unwrap().into(),
                ])
                .unwrap()
                .globals
            };

            // 1. Local endpoint published and listening: connect_checked uses it.
            let dir = SocketTestDir::new("bc-local");
            let sock_path = dir.path().join("l.sock");
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let unix = tokio::net::UnixListener::bind(&sock_path).unwrap();
            let info = test_connection_info(tcp.local_addr().unwrap().port());
            let conn_file = dir.path().join("conn.json");
            connection_file::write_atomic_with_local_endpoint(
                &conn_file,
                &info,
                Some(&LocalEndpoint::Unix {
                    path: sock_path.clone(),
                }),
            )
            .unwrap();
            let unix_info = info.clone();
            let unix_server = tokio::spawn(async move {
                let (mut stream, _) = unix.accept().await.unwrap();
                serve_catalog_requests(&mut stream, &unix_info, 2).await;
            });
            let globals = globals_for(&conn_file);
            let stream = connect_checked(&globals).await.unwrap();
            drop(stream);
            unix_server.await.unwrap();
            assert_tcp_not_dialed(&tcp);

            // 2. No local_endpoint in the file: connect_checked falls back to TCP.
            let dir2 = SocketTestDir::new("bc-no-local");
            let tcp2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let info2 = test_connection_info(tcp2.local_addr().unwrap().port());
            let conn_file2 = dir2.path().join("conn.json");
            connection_file::write_atomic(&conn_file2, &info2).unwrap();
            let tcp_info2 = info2.clone();
            let tcp_server2 = tokio::spawn(async move {
                let (mut stream, _) = tcp2.accept().await.unwrap();
                serve_catalog_requests(&mut stream, &tcp_info2, 2).await;
            });
            let globals2 = globals_for(&conn_file2);
            let stream2 = connect_checked(&globals2).await.unwrap();
            drop(stream2);
            tcp_server2.await.unwrap();

            // 3. Local endpoint present but refusing connections: no TCP fallback.
            let dir3 = SocketTestDir::new("bc-refused");
            let sock_path3 = dir3.path().join("closed.sock");
            let closed_unix = tokio::net::UnixListener::bind(&sock_path3).unwrap();
            drop(closed_unix);
            let tcp3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let info3 = test_connection_info(tcp3.local_addr().unwrap().port());
            let conn_file3 = dir3.path().join("conn.json");
            connection_file::write_atomic_with_local_endpoint(
                &conn_file3,
                &info3,
                Some(&LocalEndpoint::Unix { path: sock_path3 }),
            )
            .unwrap();
            let globals3 = globals_for(&conn_file3);
            refusal(
                connect_checked(&globals3).await,
                33,
                "the CortexKit daemon isn't reachable",
            );
            assert_tcp_not_dialed(&tcp3);
        }

        fn run_cli(args: &[&str]) -> Result<(), CliError> {
            crate::run_args(args.iter().map(|arg| (*arg).into()).collect(), "test")
        }

        #[test]
        fn backup_preflight_checks_flags_key_path_destination_and_account_before_input() {
            let scratch = TestTempDir::new("backup-recover-preflight");
            let data_dir = scratch.path().join("vaults/new");
            let key_path = data_dir.join("operator-key");
            // A key file, so that the test never looks at the key store of the computer.
            let free_key_path = scratch.path().join("free-key");
            let data_dir_arg = data_dir.to_str().unwrap();
            let mut args = vec![
                "recover",
                "--from-backup",
                "--data-dir",
                data_dir_arg,
                "--account-file",
                "missing",
                "--recovery-file",
                "not-read",
            ];
            for id in [
                "2222222222222222222222222222222",
                "A2222222222222222222222222222222",
                "2222222222222222222222222222222g",
            ] {
                let mut invalid = args.clone();
                invalid.extend(["--computer", id]);
                refusal(run_cli(&invalid), 1, "32 lowercase hex");
                assert!(!data_dir.parent().unwrap().exists());
            }
            args.extend(["--key-path", key_path.to_str().unwrap()]);
            assert!(matches!(run_cli(&args), Err(CliError::MasterKey(_))));
            assert!(!data_dir.parent().unwrap().exists());

            args.pop();
            args.push(free_key_path.to_str().unwrap());
            fs::create_dir_all(&data_dir).unwrap();
            refusal(run_cli(&args), 32, "move it aside");
            assert!(data_dir.read_dir().unwrap().next().is_none());
            fs::remove_dir(&data_dir).unwrap();
            refusal(run_cli(&args), 34, "backup_account_file_invalid");
            assert!(!data_dir.exists());
            refusal(
                run_cli(&["recover", "--computer", SECOND]),
                1,
                "requires --from-backup",
            );
            refusal(
                run_cli(&["recover", "--from-backup", "--passkey-secret-stdin"]),
                1,
                "requires --recovery-file",
            );
        }

        #[test]
        fn backup_destination_refuses_existing_names_and_makes_only_private_parents() {
            let scratch = TestTempDir::new("backup-recover-destination");
            let key_path = scratch.path().join("free-key");
            let globals = ParsedOptions::default();
            let options = ParsedOptions::default();
            let check_destination = |data_dir: &Path| {
                check_destination(&Place {
                    data_dir,
                    key_path: Some(&key_path),
                    globals: &globals,
                    options: &options,
                })
            };
            refusal(
                check_destination(Path::new("/")),
                32,
                "parent and a file name",
            );
            refusal(
                check_destination(&scratch.path().join("missing/..")),
                32,
                "parent and a file name",
            );
            assert!(!scratch.path().join("missing").exists());

            let vault = scratch.path().join("one/two/o'vault");
            assert_eq!(check_destination(&vault).unwrap(), Room::Free);
            assert!(!vault.exists());
            for parent in ["one", "one/two"] {
                assert_private_dir(&scratch.path().join(parent));
            }
            #[cfg(unix)]
            {
                symlink(scratch.path().join("missing"), &vault).unwrap();
                refusal(check_destination(&vault), 32, "move it aside");
                assert!(fs::symlink_metadata(&vault).unwrap().is_symlink());
                fs::remove_file(&vault).unwrap();
            }
            fs::write(&vault, []).unwrap();
            refusal(check_destination(&vault), 32, "move it aside");
            fs::remove_file(&vault).unwrap();
            create_private_dir(&vault).unwrap();
            refusal(check_destination(&vault), 32, "move it aside");
            fs::write(vault.join("store.db"), b"not a database").unwrap();
            let message = refusal(check_destination(&vault), 32, "that holds something");
            assert!(!message.contains("To recover that vault itself"));
            fs::create_dir(vault.join("recovery")).unwrap();
            fs::write(vault.join("recovery/wrap"), []).unwrap();
            refusal(
                check_destination(&vault),
                32,
                &format!("ck auth recover --data-dir {}", quote_path(&vault)),
            );
            #[cfg(unix)]
            assert!(quote_path(&vault).ends_with("o'\\''vault'"));
            #[cfg(windows)]
            assert!(quote_path(&vault).ends_with("o''vault'"));
            fs::write(&key_path, []).unwrap();
            refusal(check_destination(&vault), 20, "is there already");
        }

        #[tokio::test]
        async fn backup_catalog_errors_and_stopped_modules_are_distinct_from_claustrum_running() {
            for (frames, exit, detail) in [
                (
                    vec![(
                        FrameType::Error,
                        json!({"modules":[{"module_id":"engram"}]}),
                    )],
                    33,
                    "catalog",
                ),
                (
                    vec![(FrameType::Response, json!({"modules":{}}))],
                    33,
                    "catalog",
                ),
                (
                    vec![
                        (
                            FrameType::Response,
                            json!({"modules":[{"module_id":"engram","state":"stopped"}]})
                        );
                        2
                    ],
                    33,
                    "Backup and Restore isn't running",
                ),
                (
                    vec![(
                        FrameType::Response,
                        json!({"modules":[{"module_id":"claustrum","state":"running"}]}),
                    )],
                    3,
                    "ck module stop claustrum",
                ),
            ] {
                let (mut client, mut server) = loopback_streams().await;
                let (result, ()) = tokio::join!(check_catalog(&mut client), async {
                    for (ty, body) in frames {
                        let request = read_request(&mut server, 0, 0).await;
                        assert_eq!(
                            serde_json::from_slice::<Value>(&request.body).unwrap(),
                            json!({"op":"catalog.list"})
                        );
                        reply(
                            &mut server,
                            &request,
                            ty,
                            &serde_json::to_vec(&body).unwrap(),
                        )
                        .await;
                    }
                });
                refusal(result, exit, detail);
            }
            let tmp = TestTempDir::new("backup-recover-catalog");
            let globals = crate::parse_invocation(vec![
                "recover".into(),
                "--subc".into(),
                tmp.path().join("missing").to_str().unwrap().into(),
            ])
            .unwrap()
            .globals;
            refusal(
                connect_checked(&globals).await,
                33,
                "the CortexKit daemon isn't reachable",
            );
        }

        #[tokio::test]
        async fn backup_engram_recover_sends_only_the_sample_fields_and_checks_completion() {
            let success = sample(RECOVERY_SAMPLES, "success");
            let wrong_key = sample(RECOVERY_SAMPLES, "recovery_key_wrong");
            let wrong_kind = sample(RECOVERY_SAMPLES, "recovery_input_mismatch");
            let jwt_required = sample(RECOVERY_SAMPLES, "account_jwt_required");
            for (frame, expected) in [
                (Some((FrameType::Response, success)), None),
                (
                    Some((FrameType::Response, json!({"result":{"complete":false}}))),
                    Some((39, "did not confirm")),
                ),
                (
                    Some((FrameType::Error, wrong_key)),
                    Some((13, "recovery_input_invalid")),
                ),
                (
                    Some((FrameType::Error, wrong_kind)),
                    Some((13, "recovery_input_invalid")),
                ),
                (
                    Some((FrameType::Error, jwt_required)),
                    Some((34, "fresh 15-minute token")),
                ),
                (
                    Some((FrameType::Error, json!({"code":"account_jwt_expired"}))),
                    Some((34, "fresh 15-minute token")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"message":"approval_declined/permanent"}),
                    )),
                    Some((35, "You declined Verify it's you")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"message":"approval_unavailable/transient: reason=provider_error"}),
                    )),
                    Some((35, "Verifying it's you didn't complete")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"message":"approval_stale/transient"}),
                    )),
                    Some((35, "Verifying it's you didn't complete")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"code":"approval_declined/permanent"}),
                    )),
                    Some((35, "You declined Verify it's you")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"code":"operator_declined","message":"operator confirmation was refused",
                            "detail":{"daemonCode":"operator_declined","reason":"person"}}),
                    )),
                    Some((35, "You declined Verify it's you")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"code":"operator_declined","message":"operator confirmation was refused",
                            "detail":{"daemonCode":"operator_declined","reason":"route_closed"}}),
                    )),
                    Some((35, "Verifying it's you didn't complete")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"code":"operator_presence_unavailable","message":"operator confirmation was refused",
                            "detail":{"daemonCode":"operator_presence_unavailable","reason":"operator_prompt_setup_required"}}),
                    )),
                    Some((35, "Not recovered. Verify it's you isn't set up on this computer; run `ck setup operator-prompt`.")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"code":"operator_presence_unavailable","message":"operator confirmation was refused",
                            "detail":{"daemonCode":"unsupported"}}),
                    )),
                    Some((35, "Verifying it's you didn't complete")),
                ),
                (
                    Some((
                        FrameType::Error,
                        json!({"code":"operator_confirm_failed","message":"operator confirmation was refused",
                            "detail":{"daemonCode":"operator_summary_invalid"}}),
                    )),
                    Some((35, "Verifying it's you didn't complete")),
                ),
                (
                    Some((FrameType::Error, json!({"code":"recover:refused/explicit"}))),
                    Some((39, "recover:refused/explicit")),
                ),
                (
                    Some((
                        FrameType::Error,
                        sample(RECOVERY_SAMPLES, "wrapper_missing"),
                    )),
                    Some((39, "wrapper_missing")),
                ),
                (None, Some((36, "rerun the same command"))),
            ] {
                let (mut route, mut server) = opened_management_route().await;
                let key = RecoveryKey::new([7; 32]);
                let peer_key = &key;
                let jwt = Secret::new("test.jwt.signature".into());
                let account = BackupAccount {
                    account_id: FIRST.into(),
                    jwt: jwt.clone(),
                };
                let (result, ()) =
                    tokio::join!(recover_engram(&mut route, account, &key), async move {
                        let request = read_request(&mut server, 7, 3).await;
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        assert_eq!(body["method"], "engram.recover");
                        assert_eq!(body["params"].as_object().unwrap().len(), 3);
                        assert_eq!(body["params"]["accountId"], FIRST);
                        assert!(body["params"]["accountJwt"].as_str() == Some(jwt.expose()));
                        let encoded = body["params"]["derivedKey"].as_str().unwrap();
                        let decoded = Secret::new(URL_SAFE_NO_PAD.decode(encoded).unwrap());
                        assert!(
                            decoded.expose().as_slice() == derive_engram_key(peer_key).expose()
                        );
                        if let Some((ty, body)) = frame {
                            reply(
                                &mut server,
                                &request,
                                ty,
                                &serde_json::to_vec(&body).unwrap(),
                            )
                            .await;
                        }
                    });
                if let Some((exit, text)) = expected {
                    refusal(result, exit, text);
                } else {
                    result.unwrap();
                }
            }
        }

        async fn respond(
            server: &mut TcpStream,
            method: &str,
            params: Value,
            ty: FrameType,
            response: Value,
        ) {
            let request = read_request(server, 7, 3).await;
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body, json!({"method":method,"params":params}));
            reply(
                server,
                &request,
                ty,
                &serde_json::to_vec(&response).unwrap(),
            )
            .await;
        }

        fn assert_private_dir(path: &Path) {
            #[cfg(unix)]
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o7777,
                0o700
            );
            #[cfg(windows)]
            subc_os::windows_acl::test_support::assert_owner_only(path, true, true);
        }

        fn restore_params(target: &Path, name: &str) -> Value {
            let samples: Value = serde_json::from_str(RESTORE_SAMPLES).unwrap();
            let mut params = samples["samples"][name]["request"]["params"].clone();
            params["device"] = FIRST.into();
            params["generation"] = 17.into();
            params["paths"] = json!([
                "claustrum/store",
                "claustrum/recovery",
                "claustrum/signed-envelopes"
            ]);
            params["targetRoot"] = json!(target);
            params
        }

        fn restore_preview() -> Value {
            let mut preview = sample(RESTORE_SAMPLES, "dry-run");
            let plan = &mut preview["result"]["plan"];
            plan[0]["path"] = "db".into();
            plan[1]["entry"] = "claustrum/recovery".into();
            plan[1]["path"] = "test.wrap".into();
            preview
        }

        async fn selected_restore(scratch: &TestTempDir) -> (PreparedBackup, PathBuf, TcpStream) {
            let data_dir = scratch.path().join("vault's data");
            let target = create_restore_target(&data_dir, [0x23; 8]).unwrap();
            let (route, server) = opened_management_route().await;
            let prepared = PreparedBackup {
                data_dir,
                key_path: None,
                key: RecoveryKey::new([7; 32]),
                room: Room::Free,
                candidate: Candidate {
                    computer: FIRST.into(),
                    generation: 17,
                    entries: vec![STORE_ENTRY, RECOVERY_ENTRY, "claustrum/signed-envelopes"],
                    name: None,
                    captured_at: 0,
                },
                route,
            };
            (prepared, target, server)
        }

        #[test]
        fn backup_restore_target_is_a_private_sibling_and_collision_does_not_claim_it() {
            let scratch = TestTempDir::new("backup-restore-target");
            let data_dir = scratch.path().join("vault's data/");
            let suffix = [0, 0, 0, 0, 1, 0xab, 0xcd, 0xef];
            let target = create_restore_target(&data_dir, suffix).unwrap();
            assert_eq!(
                target,
                scratch.path().join("vault's data.restore-0000000001abcdef")
            );
            assert_private_dir(&target);
            fs::write(target.join("keep"), b"already here").unwrap();

            let message = refusal(
                create_restore_target(&data_dir, suffix),
                39,
                &quote_path(&target),
            );
            assert!(!message.contains("remove with:"));
            assert_eq!(fs::read(target.join("keep")).unwrap(), b"already here");
            assert!(!data_dir.exists());
        }

        #[tokio::test]
        async fn backup_restore_rejects_unrequested_entries_and_unsafe_paths_before_real_run() {
            for (field, invalid) in [
                ("entry", "claustrum/logs"),
                ("path", "/absolute"),
                ("path", "sub/../test.wrap"),
            ] {
                let scratch = TestTempDir::new("backup-restore-plan");
                let (prepared, target, mut server) = selected_restore(&scratch).await;
                let data_dir = prepared.data_dir.clone();
                let mut preview = restore_preview();
                preview["result"]["plan"][1][field] = invalid.into();
                let (result, ()) = tokio::join!(recover_selected(prepared, &target), async {
                    respond(
                        &mut server,
                        "restore.run",
                        restore_params(&target, "dry-run"),
                        FrameType::Response,
                        preview,
                    )
                    .await;
                    assert_closed_without_frame(&mut server).await;
                });
                let error = refusal(result, 39, "unsafe dry-run restore plan");
                assert!(error.ends_with(&cleanup_hint(&target)));
                assert!(target.read_dir().unwrap().next().is_none());
                assert!(!data_dir.exists());
            }
        }

        fn materialize_store_and_recovery(target: &Path) {
            create_private_dir(&target.join("claustrum_store")).unwrap();
            fs::write(target.join("claustrum_store/db"), b"not a SQLite store").unwrap();
            create_private_dir(&target.join("claustrum_recovery")).unwrap();
            fs::write(target.join("claustrum_recovery/test.wrap"), b"wrap fixture").unwrap();
        }

        #[test]
        fn backup_restore_assembly_refuses_missing_store_or_empty_recovery() {
            for (file, detail) in [
                ("claustrum_store/db", "store.db is missing"),
                ("claustrum_recovery/test.wrap", "recovery/ is empty"),
            ] {
                let scratch = TestTempDir::new("backup-restore-assembly");
                materialize_store_and_recovery(scratch.path());
                fs::remove_file(scratch.path().join(file)).unwrap();
                refusal(
                    assemble(scratch.path(), &[STORE_ENTRY, RECOVERY_ENTRY]),
                    39,
                    detail,
                );
            }
        }

        #[test]
        fn backup_restore_store_link_leaves_a_concurrently_created_store_untouched() {
            let scratch = TestTempDir::new("backup-restore-link");
            let data_dir = scratch.path().join("vault's data");
            let target = create_restore_target(&data_dir, [0; 8]).unwrap();
            materialize_store_and_recovery(&target);
            let assembled = assemble(&target, &[STORE_ENTRY, RECOVERY_ENTRY]).unwrap();
            assert_private_dir(&target.join("vault"));
            create_private_dir(&data_dir).unwrap();
            let destination = data_dir.join("store.db");
            fs::write(&destination, b"new writer's store").unwrap();

            refusal(assembled.link_store(&data_dir), 32, "backup_vault_exists");
            assert_eq!(fs::read(destination).unwrap(), b"new writer's store");
            assert_eq!(
                fs::read(target.join("vault/store.db")).unwrap(),
                b"not a SQLite store"
            );
        }

        async fn restore_files(server: &mut TcpStream, target: &Path) {
            respond(
                server,
                "restore.run",
                restore_params(target, "dry-run"),
                FrameType::Response,
                restore_preview(),
            )
            .await;
            let request = read_request(server, 7, 3).await;
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(
                body,
                json!({"method":"restore.run", "params":restore_params(target, "success")})
            );
            assert_private_dir(target);
            assert!(target.read_dir().unwrap().next().is_none());
            materialize_store_and_recovery(target);
            create_private_dir(&target.join("claustrum_signed-envelopes")).unwrap();
            fs::write(
                target.join("claustrum_signed-envelopes/manifest"),
                b"envelope fixture",
            )
            .unwrap();
            let mut success = sample(RESTORE_SAMPLES, "success");
            success["result"]["warnings"]
                .as_array_mut()
                .unwrap()
                .push(json!({"code":"cleanup_pending"}));
            reply(
                server,
                &request,
                FrameType::Response,
                &serde_json::to_vec(&success).unwrap(),
            )
            .await;
        }

        async fn reply_catalog(server: &mut TcpStream, ty: FrameType, body: Value) {
            let request = read_request(server, 0, 0).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&request.body).unwrap(),
                json!({"op":"catalog.list"})
            );
            reply(server, &request, ty, &serde_json::to_vec(&body).unwrap()).await;
        }

        #[tokio::test]
        async fn backup_restore_keeps_target_if_catalog_refuses_or_destination_appears() {
            for (ty, catalog, collision, exit, detail) in [
                (
                    FrameType::Response,
                    json!({"modules":[{"module_id":"claustrum","state":"running"}]}),
                    false,
                    3,
                    "ck module stop claustrum",
                ),
                (
                    FrameType::Response,
                    json!({"modules":{}}),
                    false,
                    33,
                    "backup_engram_unavailable",
                ),
                (
                    FrameType::Error,
                    json!({"modules":[]}),
                    false,
                    33,
                    "backup_engram_unavailable",
                ),
                (
                    FrameType::Response,
                    json!({"modules":[{"module_id":"engram"}]}),
                    true,
                    32,
                    "backup_vault_exists",
                ),
            ] {
                let scratch = TestTempDir::new("backup-restore-prepublish");
                let (prepared, target, mut server) = selected_restore(&scratch).await;
                let data_dir = prepared.data_dir.clone();
                let (result, ()) = tokio::join!(recover_selected(prepared, &target), async {
                    restore_files(&mut server, &target).await;
                    let request = read_request(&mut server, 0, 0).await;
                    assert_eq!(
                        serde_json::from_slice::<Value>(&request.body).unwrap(),
                        json!({"op":"catalog.list"})
                    );
                    assert!(target.join("vault/store.db").is_file());
                    assert!(!data_dir.exists());
                    if collision {
                        fs::create_dir(&data_dir).unwrap();
                        fs::write(data_dir.join("keep"), b"racing writer").unwrap();
                    }
                    reply(
                        &mut server,
                        &request,
                        ty,
                        &serde_json::to_vec(&catalog).unwrap(),
                    )
                    .await;
                    if collision {
                        reply_catalog(&mut server, ty, catalog).await;
                    }
                    assert_closed_without_frame(&mut server).await;
                });
                let error = refusal(result, exit, detail);
                assert!(error.ends_with(&cleanup_hint(&target)));
                assert!(target.join("vault/store.db").is_file());
                if collision {
                    assert_eq!(fs::read(data_dir.join("keep")).unwrap(), b"racing writer");
                    assert_eq!(data_dir.read_dir().unwrap().count(), 1);
                } else {
                    assert!(!data_dir.exists());
                }
            }
        }

        #[tokio::test]
        async fn backup_restore_removes_target_and_names_published_vault_if_recover_fails() {
            let scratch = TestTempDir::new("backup-restore-postpublish");
            let (prepared, target, mut server) = selected_restore(&scratch).await;
            let data_dir = prepared.data_dir.clone();
            let (result, ()) = tokio::join!(recover_selected(prepared, &target), async {
                restore_files(&mut server, &target).await;
                for _ in 0..2 {
                    reply_catalog(
                        &mut server,
                        FrameType::Response,
                        json!({"modules":[{"module_id":"engram"}]}),
                    )
                    .await;
                }
                assert_closed_without_frame(&mut server).await;
            });
            let path = quote_path(&data_dir);
            let error = refusal(result, 18, "recovery_store_unreadable");
            assert!(error.ends_with(&format!(
                "the vault was published at {path}; run ck auth recover --data-dir {path}"
            )));
            assert!(!target.exists());
            assert_eq!(
                fs::read(data_dir.join("store.db")).unwrap(),
                b"not a SQLite store"
            );
            assert!(data_dir.join("recovery/test.wrap").is_file());
            assert!(data_dir.join("signed-envelopes/manifest").is_file());
            assert!(data_dir
                .join("signed-payloads")
                .read_dir()
                .unwrap()
                .next()
                .is_none());
            for folder in ["", "recovery", "signed-envelopes", "signed-payloads"] {
                assert_private_dir(&data_dir.join(folder));
            }
        }

        fn point(generation: u64, state: &str) -> Value {
            let mut point = sample(BACKUP_SAMPLES, "restore-points")["result"]["items"][0].clone();
            point["generation"] = generation.into();
            point["state"] = state.into();
            point
        }

        fn computers() -> Value {
            sample(BACKUP_SAMPLES, "computers-with-names")
        }

        fn browse_with_vault() -> Value {
            browse_entries(&[
                "claustrum/recovery",
                "claustrum/signed-envelopes",
                "claustrum/logs",
                "claustrum/store",
            ])
        }

        fn browse_entries(entries: &[&str]) -> Value {
            let mut response = sample(BACKUP_SAMPLES, "browse-entries");
            let items = response["result"]["items"].as_array_mut().unwrap();
            let sample = items.pop().unwrap();
            for &entry in entries {
                let mut item = sample.clone();
                item["entry"] = entry.into();
                items.push(item);
            }
            response
        }

        async fn select_from_one_computer(
            points: &[(u64, &[&str])],
        ) -> Result<Candidate, CliError> {
            let (mut route, mut server) = opened_management_route().await;
            let (result, ()) = tokio::join!(
                async move { choose_backup(&mut route, None).await },
                async {
                    let mut computer = sample(BACKUP_SAMPLES, "computers");
                    computer["result"]["items"][0]["thisComputer"] = false.into();
                    computer["result"]["items"][0]["restorePoints"] = points.len().into();
                    respond(
                        &mut server,
                        "backup.computers",
                        json!({}),
                        FrameType::Response,
                        computer,
                    )
                    .await;

                    let listed: Vec<_> = points
                        .iter()
                        .map(|(generation, _)| {
                            let mut item = point(*generation, "kept");
                            item["thisComputer"] = false.into();
                            item
                        })
                        .collect();
                    respond(
                        &mut server,
                        "backup.list",
                        json!({"computer":FIRST,"limit":100}),
                        FrameType::Response,
                        json!({"result":{"items":listed}}),
                    )
                    .await;

                    for &(generation, entries) in points.iter().rev() {
                        let request = tokio::time::timeout(
                            route_client::RPC_TIMEOUT,
                            subc_transport::read_frame(&mut server),
                        )
                        .await
                        .expect("expected a browse request or route closure")
                        .unwrap();
                        let Some(request) = request else { return };
                        assert_eq!(request.header.ty, FrameType::Request);
                        assert_eq!((request.header.channel, request.header.epoch), (7, 3));
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        assert_eq!(
                            body,
                            json!({"method":"backup.browse","params":{"computer":FIRST,"generation":generation}})
                        );
                        reply(
                            &mut server,
                            &request,
                            FrameType::Response,
                            &serde_json::to_vec(&browse_entries(entries)).unwrap(),
                        )
                        .await;
                    }
                    // Closing the route confirms that the last browse did not trigger a restore request.
                    assert_closed_without_frame(&mut server).await;
                }
            );
            result
        }

        #[tokio::test]
        async fn backup_selection_requires_both_entries_skips_newest_store_only_point() {
            let candidate = select_from_one_computer(&[
                (3, &["claustrum/store", "claustrum/recovery"]),
                (5, &["claustrum/store"]),
            ])
            .await
            .unwrap();
            assert_eq!(candidate.generation, 3);
            assert_eq!(candidate.entries, ["claustrum/store", "claustrum/recovery"]);
        }

        #[tokio::test]
        async fn backup_selection_requires_both_entries_rejects_all_store_only_points() {
            refusal(
                select_from_one_computer(&[(3, &["claustrum/store"]), (5, &["claustrum/store"])])
                    .await,
                38,
                "backup_vault_not_found",
            );
        }

        #[tokio::test]
        async fn backup_selection_requires_both_entries_rejects_all_recovery_only_points() {
            refusal(
                select_from_one_computer(&[
                    (3, &["claustrum/recovery"]),
                    (5, &["claustrum/recovery"]),
                ])
                .await,
                38,
                "backup_vault_not_found",
            );
        }

        #[tokio::test]
        async fn backup_list_requests_100_and_refuses_101_items() {
            let point = point(7, "kept");
            for count in [100, 101] {
                let (mut route, mut server) = opened_management_route().await;
                let (result, ()) = tokio::join!(
                    list_points(&mut route, FIRST),
                    respond(
                        &mut server,
                        "backup.list",
                        json!({"computer":FIRST,"limit":100}),
                        FrameType::Response,
                        json!({"result":{"items":vec![point.clone(); count]}}),
                    )
                );
                if count == 100 {
                    assert_eq!(result.unwrap().len(), 100);
                } else {
                    refusal(result, 33, "more restore points than requested");
                }
            }
        }

        #[tokio::test]
        async fn backup_list_accepts_20_pages_and_refuses_21() {
            for has_more in [false, true] {
                let (mut route, mut server) = opened_management_route().await;
                let (result, ()) =
                    tokio::join!(async move { list_points(&mut route, FIRST).await }, async {
                        for page in 1..=20 {
                            let mut params = json!({"computer":FIRST,"limit":100});
                            if page > 1 {
                                params["cursor"] = format!("page-{page}").into();
                            }
                            let mut result = json!({"items":[]});
                            if page < 20 || has_more {
                                result["nextCursor"] = format!("page-{}", page + 1).into();
                            }
                            respond(
                                &mut server,
                                "backup.list",
                                params,
                                FrameType::Response,
                                json!({"result":result}),
                            )
                            .await;
                        }
                        assert_closed_without_frame(&mut server).await;
                    });
                if has_more {
                    refusal(result, 39, "backup_list_too_long");
                } else {
                    assert!(result.unwrap().is_empty());
                }
            }
        }

        #[tokio::test]
        async fn backup_selection_browses_the_fifth_point_but_not_the_sixth() {
            for fifth_restorable in [true, false] {
                let (mut route, mut server) = opened_management_route().await;
                let (result, ()) = tokio::join!(
                    async move { choose_backup(&mut route, Some(SECOND)).await },
                    async {
                        let mut computers = computers();
                        computers["result"]["items"][1]["restorePoints"] = 8.into();
                        respond(
                            &mut server,
                            "backup.computers",
                            json!({}),
                            FrameType::Response,
                            computers,
                        )
                        .await;
                        respond(&mut server, "backup.list", json!({"computer":SECOND,"limit":100}),
                        FrameType::Response, json!({"result":{"items":[point(1,"kept"),point(2,"restorable_until"),point(3,"kept"),point(4,"removing"),point(5,"kept")],"nextCursor":"opaque"}})).await;
                        respond(&mut server, "backup.list", json!({"computer":SECOND,"limit":100,"cursor":"opaque"}),
                        FrameType::Response, json!({"result":{"items":[point(6,"kept"),point(7,"kept"),point(8,"removing")]}})).await;
                        for generation in [7, 6, 5, 3, 2] {
                            let response = if fifth_restorable && generation == 2 {
                                browse_with_vault()
                            } else {
                                sample(BACKUP_SAMPLES, "browse-entries")
                            };
                            respond(
                                &mut server,
                                "backup.browse",
                                json!({"computer":SECOND,"generation":generation}),
                                FrameType::Response,
                                response,
                            )
                            .await;
                        }
                        assert_closed_without_frame(&mut server).await;
                    }
                );
                if fifth_restorable {
                    let candidate = result.unwrap();
                    assert_eq!(candidate.generation, 2);
                    assert_eq!(
                        candidate.entries,
                        [
                            "claustrum/store",
                            "claustrum/recovery",
                            "claustrum/signed-envelopes"
                        ]
                    );
                } else {
                    refusal(result, 38, "backup_vault_not_found");
                }
            }
        }

        #[tokio::test]
        async fn backup_selection_prints_ambiguous_computers_in_id_order_with_escaped_names() {
            let (mut route, mut server) = opened_management_route().await;
            let (result, ()) = tokio::join!(choose_backup(&mut route, None), async {
                let mut computers = computers();
                let items = computers["result"]["items"].as_array_mut().unwrap();
                items[0]["thisComputer"] = false.into();
                items[0]["name"] = "\"Other\" Mac\n".into();
                items[1]["restorePoints"] = 1.into();
                items[1]["name"] = "".into();
                items.swap(0, 1);
                respond(
                    &mut server,
                    "backup.computers",
                    json!({}),
                    FrameType::Response,
                    computers,
                )
                .await;
                for id in [SECOND, FIRST] {
                    respond(
                        &mut server,
                        "backup.list",
                        json!({"computer":id,"limit":100}),
                        FrameType::Response,
                        json!({"result":{"items":[point(2,"kept")]}}),
                    )
                    .await;
                    respond(
                        &mut server,
                        "backup.browse",
                        json!({"computer":id,"generation":2}),
                        FrameType::Response,
                        browse_with_vault(),
                    )
                    .await;
                }
            });
            let text = refusal(result, 37, "backup_computer_ambiguous");
            let lines: Vec<&str> = text.lines().skip(2).collect();
            assert_eq!(
                lines,
                [
                    r#"00000000000000000000000000000001 "\"Other\" Mac\n" generation=2 captured=1800000000000"#,
                    "22222222222222222222222222222222 - generation=2 captured=1800000000000",
                ]
            );
        }

        #[tokio::test]
        async fn backup_read_failure_distinguishes_refusal_from_a_missing_or_malformed_reply() {
            for (response, exit, detail) in [
                (
                    Some((
                        FrameType::Error,
                        sample(BACKUP_SAMPLES, "browse-missing-path"),
                    )),
                    39,
                    "browse_path_not_found",
                ),
                (
                    Some((FrameType::Response, json!({"result":{"items":{}}}))),
                    33,
                    "malformed backup reply",
                ),
                (None, 33, "could not read a backup reply"),
            ] {
                let (mut route, mut server) = opened_management_route().await;
                let (result, ()) = tokio::join!(
                    read_backup::<Items<Entry>>(
                        &mut route,
                        "backup.browse",
                        json!({"computer":FIRST,"generation":1})
                    ),
                    async move {
                        if let Some((ty, body)) = response {
                            respond(
                                &mut server,
                                "backup.browse",
                                json!({"computer":FIRST,"generation":1}),
                                ty,
                                body,
                            )
                            .await;
                        } else {
                            read_request(&mut server, 7, 3).await;
                        }
                    }
                );
                refusal(result, exit, detail);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn backup_rpc_deadlines_accept_before_and_timeout_after() {
            for (timeout, bound_ms) in [
                (BACKUP_READ_MAX_WAIT, 60_000),
                (BACKUP_APPROVAL_MAX_WAIT, 600_000),
            ] {
                for (delay, accepted) in [(bound_ms - 1, true), (bound_ms + 1, false)] {
                    let (mut client, mut server) = tokio::io::duplex(512);
                    let (result, ()) = tokio::join!(
                        route_client::read_route_response_with_timeout(
                            &mut client,
                            7,
                            3,
                            5,
                            timeout
                        ),
                        async {
                            tokio::time::sleep(Duration::from_millis(delay)).await;
                            let frame = subc_protocol::Frame::build(
                                FrameType::Response,
                                subc_protocol::Flags::new(
                                    false,
                                    subc_protocol::Priority::Interactive,
                                    false,
                                ),
                                7,
                                3,
                                5,
                                b"{}".to_vec(),
                            )
                            .unwrap();
                            subc_transport::write_frame(&mut server, &frame)
                                .await
                                .unwrap();
                        },
                    );
                    assert_eq!(result.is_ok(), accepted);
                    if !accepted {
                        assert_eq!(result.unwrap_err(), "response timed out");
                    }
                }
            }
        }
    }
}
