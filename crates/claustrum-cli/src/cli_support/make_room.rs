//! Making room for a recovered vault, or for a new one in the place of an empty vault: a
//! vault or a key that is where the other one belongs moves aside, and nothing of it is lost.
//!
//! A vault that never held anything moves by itself. Anything else moves only if the
//! person says so, with `--set-aside` or at the question. The look comes before anything
//! is downloaded; the move comes last, when the recovered vault is ready to take the place.

use crate::{
    cli_support::backup_recover::flow::CANT_FINISH_YET, descriptor_for,
    recovery_cli::RecoveryRefusal, resolver, status_cli::format_ts_ms, store_path_in, CliError,
    ParsedOptions,
};
use cortexkit_store::{acquire_store_lease, StoreLease};
use credentials_core::{
    resolver::{KeySlot, KeySource, RecoveryCustodyError},
    store::vault_never_held_anything,
    usable::{open_store_read_only, read_db_key_id_read_only},
};
use resolver::{aside_folder, shell_quoted, Custody, CustodyOperation};
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const QUESTION: &str = "Move this vault aside and recover the backup here?";

/// What has to move before the recovered vault can be put in its place.
#[derive(Debug, PartialEq)]
pub(crate) enum Room {
    Free,
    Vault {
        empty: bool,
    },
    /// Only a key, whose vault somebody moved away.
    Key,
}

pub(crate) struct Place<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) key_path: Option<&'a Path>,
    pub(crate) globals: &'a ParsedOptions,
    pub(crate) options: &'a ParsedOptions,
}

impl Place<'_> {
    /// Look at the vault that is where the backup's vault belongs.
    pub(crate) fn look_at_vault(&self) -> Result<Room, CliError> {
        let custody = self.legacy_custody()?;
        let _lease = stopped_vault(self.data_dir)?;
        // A key file that is there belongs to this vault or to another one, and it stays.
        if let Some(path) = self.key_path.filter(|path| path.symlink_metadata().is_ok()) {
            return Err(key_file_in_use(path));
        }
        // This vault's own key moves with it. A store that is shut is found out now.
        self.look_at_key_store()?;
        custody
            .recheck(self.data_dir)
            .map_err(CliError::MasterKey)?;
        if vault_never_held_anything(self.data_dir) {
            return Ok(Room::Vault { empty: true });
        }
        let ways = self.ways(self.vault_refusal());
        if self.allowed(&ways, RecoveryRefusal::BackupVaultExists)? {
            return Ok(Room::Vault { empty: false });
        }
        Err(RecoveryRefusal::BackupVaultExists.with_detail(ways))
    }

    /// Look at the key store when no vault is there. A key in it belongs to a vault that
    /// was moved away by hand.
    pub(crate) fn look_at_key(&self) -> Result<Room, CliError> {
        let custody = self.legacy_custody()?;
        if self.key_path.is_some() {
            // It may hold the backup's own key. `check_key_file_is_for` finds that out.
            return Ok(Room::Free);
        }
        custody
            .finish_setting_aside()
            .map_err(CliError::MasterKey)?;
        let occupied = self.look_at_key_store()?;
        custody
            .recheck(self.data_dir)
            .map_err(CliError::MasterKey)?;
        if !occupied {
            return Ok(Room::Free);
        }
        if self.options.has_flag("--set-aside") {
            return Ok(Room::Key);
        }
        Err(RecoveryRefusal::KeyStoreOccupied.with_detail(self.ways(left_key(self.data_dir))))
    }

    fn legacy_custody(&self) -> Result<Custody, CliError> {
        let custody = crate::custody_for(self.data_dir);
        custody
            .require_legacy(
                self.key_path.is_some() || crate::non_empty_env("CK_MASTER_KEY_PATH").is_some(),
                CustodyOperation::Recovery,
            )
            .map_err(CliError::MasterKey)?;
        Ok(custody)
    }

    /// Whether a key is stored for this folder. An error if the recovered key couldn't be.
    fn look_at_key_store(&self) -> Result<bool, CliError> {
        crate::guard_custody(
            self.data_dir,
            self.key_path,
            resolver::CustodyOperation::Recovery,
        )
        .map_err(CliError::MasterKey)?;
        if self.key_path.is_some() {
            return Ok(false);
        }
        match resolver::look_at_recovery_custody(self.data_dir, None) {
            Ok(()) => Ok(false),
            Err(RecoveryCustodyError::Occupied) => Ok(true),
            // The person can give a password, which is asked for when the key is stored.
            Err(RecoveryCustodyError::Unavailable) if asks_for_password() => Ok(false),
            Err(RecoveryCustodyError::Unavailable) => Err(key_store_unavailable(None)),
            Err(error @ RecoveryCustodyError::CustodyChanged) => {
                Err(crate::recovery_cli::scoped_custody_error(error))
            }
        }
    }

    fn vault_refusal(&self) -> String {
        let dir = shell_quoted(self.data_dir);
        let mut text = format!("There is a vault in {dir} that holds something. ");
        // Somebody may have put the backup there by hand and only wants its key back.
        if has_files(&self.data_dir.join("recovery")) {
            text += &format!(
                "To recover that vault itself, run:\n  ck auth recover --data-dir {dir}\n"
            );
        }
        text
    }

    /// Both ways out, each as a command to paste. Only `--from-backup` asks for them.
    fn ways(&self, found: String) -> String {
        let new = free_name(self.data_dir, "-recovered");
        let aside = aside_folder(self.data_dir, &today());
        format!(
            "{found}Nothing was changed. Once a recovery from Backup and Restore can finish, there \
             are two ways to get your backup.\n\
             Leave everything here as it is and recover into a new folder:\n  {}\n\
             Or move what is here to {}{}, and recover here:\n  {}",
            self.command(Some(&new), false),
            shell_quoted(&aside),
            if has_password(self.data_dir) {
                " (it opens again once it has its old name back)"
            } else {
                ", where it still opens"
            },
            self.command(None, true),
        )
    }

    /// The command as the person gave it, with another folder or with `--set-aside`.
    fn command(&self, data_dir: Option<&Path>, set_aside: bool) -> String {
        let mut command = String::from("ck auth recover");
        let from_backup = self.options.has_flag("--from-backup");
        if from_backup {
            command += " --from-backup";
        }
        let given = self.globals.values.iter().chain(&self.options.values);
        for (flag, value) in given.filter(|(flag, _)| *flag != "--data-dir") {
            command += &format!(" {flag} {}", shell_quoted(Path::new(value)));
        }
        let data_dir = data_dir
            .map(Path::to_owned)
            .or_else(|| self.globals.optional("--data-dir").map(PathBuf::from));
        if let Some(data_dir) = data_dir {
            command += &format!(" --data-dir {}", shell_quoted(&data_dir));
        }
        if self.options.has_flag("--passkey-secret-stdin") {
            command += " --passkey-secret-stdin";
        }
        if set_aside {
            command += " --set-aside";
        }
        command
    }

    fn allowed(&self, refusal: &str, code: RecoveryRefusal) -> Result<bool, CliError> {
        if self.options.has_flag("--set-aside") {
            return Ok(true);
        }
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return Ok(false);
        }
        eprintln!("refused: {}\n{refusal}\n{CANT_FINISH_YET}\n", code.name());
        let aside = shell_quoted(&aside_folder(self.data_dir, &today()));
        eprint!("{QUESTION} Your current vault stays in {aside}. [y/N] ");
        let read = |error: io::Error| CliError::Io(error.to_string());
        io::stderr().flush().map_err(read)?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer).map_err(read)?;
        if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Ok(true);
        }
        // The refusal stands on the screen already.
        Err(CliError::Reported(ExitCode::from(code as u8)))
    }
}

impl Room {
    /// Move aside what stands in the place, and say where it is now.
    pub(crate) fn make(self, data_dir: &Path) -> Result<(), CliError> {
        let custody = crate::custody_for(data_dir);
        custody
            .require_legacy(
                crate::non_empty_env("CK_MASTER_KEY_PATH").is_some(),
                CustodyOperation::Recovery,
            )
            .map_err(CliError::MasterKey)?;
        let date = today();
        match self {
            Room::Free => {}
            Room::Vault { empty } => {
                let lease = stopped_vault(data_dir)?;
                // Something may have come into it since the first look.
                if empty && !vault_never_held_anything(data_dir) {
                    return Err(RecoveryRefusal::BackupVaultExists.with_detail(format!(
                        "the vault in {} is no longer empty; nothing was changed, run the command again",
                        shell_quoted(data_dir)
                    )));
                }
                if empty {
                    return set_empty_vault_aside(&custody, lease);
                }
                let password = has_password(data_dir);
                let aside = custody
                    .set_vault_aside(&date, lease, false)
                    .map_err(CliError::MasterKey)?;
                let key = shell_quoted(&key_folder(&aside));
                let aside = shell_quoted(&aside);
                if password {
                    eprintln!(
                        "The vault that was here is now in {aside}, and its key in {key}. It \
                         doesn't open there. To open it with its password, give both folders \
                         their old names back: {} and {}.",
                        shell_quoted(data_dir),
                        shell_quoted(&key_folder(data_dir))
                    );
                } else {
                    eprintln!(
                        "The vault that was here is now in {aside}. To look into it, run ck auth list --data-dir {aside}"
                    );
                }
            }
            Room::Key => {
                let aside = custody.set_key_aside(&date).map_err(CliError::MasterKey)?;
                eprintln!(
                    "The key that was kept here now belongs to {}. Put the files of the vault you moved into that folder, and it opens there.",
                    shell_quoted(&aside)
                );
            }
        }
        Ok(())
    }
}

fn set_empty_vault_aside(custody: &Custody, lease: StoreLease) -> Result<(), CliError> {
    let aside = custody
        .set_vault_aside(&today(), lease, true)
        .map_err(CliError::MasterKey)?;
    let aside = shell_quoted(&aside);
    eprintln!("The empty vault that was here is now in {aside}.");
    Ok(())
}

/// A vault that never held anything, in whose place `bootstrap` makes a new one.
pub(crate) struct EmptyVault {
    pub(crate) data_dir: PathBuf,
    custody: Custody,
}

impl EmptyVault {
    /// Look at the vault that is there, or `None` if there is none. `key_paths` are the key
    /// files that the person named for the new vault.
    pub(crate) fn find(data_dir: &Path, key_paths: &[PathBuf]) -> Result<Option<Self>, CliError> {
        let data_dir =
            std::path::absolute(data_dir).map_err(|error| CliError::Io(error.to_string()))?;
        let custody = crate::custody_for(&data_dir);
        crate::guard_scoped_move(&custody, true)?;
        custody
            .require_legacy(!key_paths.is_empty(), CustodyOperation::Normal)
            .map_err(CliError::MasterKey)?;
        let store = store_path_in(&data_dir).symlink_metadata();
        if store.is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
            // An earlier run may have stopped after the move and before it removed the key.
            custody
                .finish_setting_aside()
                .map_err(CliError::MasterKey)?;
            return Ok(None);
        }
        let _lease = stopped_vault(&data_dir)?;
        if !vault_never_held_anything(&data_dir) {
            return Err(CliError::VaultNotEmpty);
        }
        // It may belong to this vault or to another one.
        for path in key_paths {
            if path.symlink_metadata().is_ok() {
                return Err(key_file_in_use(path));
            }
        }
        Ok(Some(Self { data_dir, custody }))
    }

    /// A folder that isn't there yet, to ask where a new vault would keep its key. Asking
    /// for the vault's own folder would answer where the old vault keeps its key.
    pub(crate) fn unused_folder(&self) -> PathBuf {
        aside_folder(&self.data_dir, &today())
    }

    /// Move the vault with its key aside, and say where it is now. Everything else that
    /// can refuse comes before this.
    pub(crate) fn set_aside(&self) -> Result<(), CliError> {
        self.custody
            .recheck(&self.data_dir)
            .map_err(CliError::MasterKey)?;
        let lease = stopped_vault(&self.data_dir)?;
        // Something may have come into it since the first look.
        if !vault_never_held_anything(&self.data_dir) {
            return Err(CliError::VaultNotEmpty);
        }
        set_empty_vault_aside(&self.custody, lease)?;
        // A key that could not be removed would be taken for the new vault's.
        self.custody
            .finish_setting_aside()
            .map_err(CliError::MasterKey)
    }
}

/// Refuse a key file with a key other than the one the downloaded store is sealed under,
/// while nothing on this computer has changed yet.
pub(crate) fn check_key_file_is_for(
    store: &Path,
    data_dir: &Path,
    key_path: Option<&Path>,
) -> Result<(), CliError> {
    let Some(path) = key_path else {
        return Ok(());
    };
    crate::guard_custody(data_dir, Some(path), resolver::CustodyOperation::Recovery)
        .map_err(CliError::MasterKey)?;
    let sealed_under = open_store_read_only(store)
        .ok()
        .and_then(|conn| read_db_key_id_read_only(&conn));
    let backend = KeySource::OperatorPath { path: path.into() }.backend();
    for slot in [KeySlot::Current, KeySlot::Next] {
        let key = backend
            .load_slot(data_dir, slot)
            .map_err(|_| key_store_unavailable(Some(path)))?;
        if key.is_some_and(|key| Some(key.key_id()) != sealed_under) {
            return Err(key_file_in_use(path));
        }
    }
    Ok(())
}

/// The key store refused a recovery whose vault is already in its folder.
pub(crate) fn occupied(place: &Place) -> CliError {
    match place.key_path {
        Some(path) => key_file_in_use(path),
        None => {
            let new = free_name(place.data_dir, "-recovered");
            let rename = if cfg!(windows) {
                "Move-Item -LiteralPath"
            } else {
                "mv"
            };
            RecoveryRefusal::KeyStoreOccupied.with_detail(format!(
                "{}Nothing was changed. There are two ways to recover this vault.\n\
                 Give its folder another name and recover it there:\n  {rename} {} {}\n  {}\n\
                 Or keep the other vault's key for later and recover here:\n  {}",
                left_key(place.data_dir),
                shell_quoted(place.data_dir),
                shell_quoted(&new),
                place.command(Some(&new), false),
                place.command(None, true),
            ))
        }
    }
}

fn left_key(data_dir: &Path) -> String {
    format!(
        "This computer still keeps the key of another vault that was in {}. If you moved \
         that vault away, its key stayed here. ",
        shell_quoted(data_dir)
    )
}

fn key_file_in_use(path: &Path) -> CliError {
    RecoveryRefusal::KeyStoreOccupied.with_detail(format!(
        "the key file {} is there already and is another vault's; name a file that doesn't exist yet",
        shell_quoted(path)
    ))
}

/// Whether a recovery without another place for the key goes on and asks for a password.
fn asks_for_password() -> bool {
    cfg!(target_os = "linux") && io::stdin().is_terminal()
}

pub(crate) fn key_store_unavailable(key_path: Option<&Path>) -> CliError {
    let detail = match key_path {
        Some(path) => format!(
            "the key can't be stored in {}; check the folder and its permissions",
            shell_quoted(path)
        ),
        None if cfg!(target_os = "linux") => {
            "this computer has no open keyring and can't encrypt the vault's key itself, so the \
             vault needs a password; run this command in a terminal, where it asks for one"
                .into()
        }
        None if cfg!(target_os = "macos") => {
            "the login keychain is locked, as it is over SSH; open it with \
             `security unlock-keychain ~/Library/Keychains/login.keychain-db` and run the \
             command again"
                .into()
        }
        None => "sign in to Windows as the owner of this vault and run the command again".into(),
    };
    RecoveryRefusal::KeyStoreUnavailable.with_detail(detail)
}

/// Hold the lease of the vault that is there. A running vault must not lose its folder.
fn stopped_vault(data_dir: &Path) -> Result<StoreLease, CliError> {
    acquire_store_lease(&descriptor_for(data_dir)).map_err(|error| CliError::opening(error, false))
}

/// Whether the vault's key is behind a password. Its sealed file names the vault's folder, so
/// it doesn't open under another folder name. A vault that came back from a backup has no
/// record of where its key is, so the key itself is looked for.
fn has_password(data_dir: &Path) -> bool {
    matches!(
        crate::guard_custody(data_dir, None, resolver::CustodyOperation::Normal)
            .and_then(|()| resolver::key_source_with_overrides(data_dir, None, None)),
        Ok(KeySource::Password)
    )
}

/// The folder beside a vault's that holds its encrypted key.
fn key_folder(data_dir: &Path) -> PathBuf {
    let mut name = data_dir.file_name().unwrap_or_default().to_os_string();
    name.push("-key");
    data_dir.with_file_name(name)
}

fn has_files(folder: &Path) -> bool {
    std::fs::read_dir(folder).is_ok_and(|mut entries| entries.next().is_some())
}

fn free_name(data_dir: &Path, suffix: &str) -> PathBuf {
    let name = data_dir.file_name().unwrap_or_default();
    (1..)
        .map(|n| {
            let mut new = name.to_os_string();
            new.push(suffix);
            if n > 1 {
                new.push(format!("-{n}"));
            }
            data_dir.with_file_name(new)
        })
        .find(|new| new.symlink_metadata().is_err())
        .expect("the names don't run out")
}

fn today() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut date = format_ts_ms(now.as_millis() as i64);
    date.truncate(10);
    date
}
