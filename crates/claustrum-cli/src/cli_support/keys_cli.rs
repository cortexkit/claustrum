//! Vault bootstrap, signing, key minting, rotation, and approval commands.

use crate::cli_support::report::{reportln, requiredln};

use super::{
    cli_support::make_room::EmptyVault, commit_admin, descriptor_for, has_flag, key_cli,
    non_empty_env, open_admin_store, open_sqlite, parse_credential_id, recovery_cli, required,
    resolve_store_key, resolver, resolver_config, store_op, store_path, AdminAuditOp, AdminOpBody,
    AuthMethod, CliError, Ed25519KeyPair, EncryptedStore, GlobalArgs, KeySource, MasterKey,
    MasterKeyError, ParsedOptions, ResolverConfig, StoreMode, StoreOpError, SystemRandom,
    VaultRecord, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
};
use base64::Engine;
use credentials_core::signing::PublicKey;
use std::path::{Path, PathBuf};

pub(super) const REPLACE_EMPTY_FLAG: &str = "--replace-empty";

/// Nothing asks for anything while this way works, so nobody would expect it to end. With
/// systemd 256 and 257 and a TPM, the key also depends on the state of Secure Boot.
const SYSTEM_KEY_CAN_BE_LOST: &str = "\
The system encrypted this key for this computer and your account. A new installation can't open
it, and an update of the computer's firmware or of Secure Boot can end it, too. Then only a
recovery key brings the vault back. Make one now: ck auth recovery-key create";

/// The vault that `--replace-empty` replaces, if the flag is given and a vault is there.
pub(super) fn vault_to_replace(
    data_dir: &Path,
    options: &ParsedOptions,
    key_paths: &[PathBuf],
) -> Result<Option<EmptyVault>, CliError> {
    if !options.has_flag(REPLACE_EMPTY_FLAG) {
        return Ok(None);
    }
    EmptyVault::find(data_dir, key_paths)
}

pub(super) fn bootstrap_custody(
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(PathBuf, resolver::Custody), CliError> {
    let (data_dir, explicit) = crate::requested_data_dir(globals);
    let custody = crate::custody_for(&data_dir);
    crate::guard_scoped_move(&custody, options.has_flag(REPLACE_EMPTY_FLAG))?;
    crate::check_roaming_data_dir(globals, &data_dir, explicit)?;
    Ok((data_dir, custody))
}

/// The key files that `--key-path` and `CK_MASTER_KEY_PATH` name.
pub(super) fn named_key_files(globals: &ParsedOptions) -> Vec<PathBuf> {
    let flag = globals.optional("--key-path").map(PathBuf::from);
    let env = non_empty_env("CK_MASTER_KEY_PATH").map(PathBuf::from);
    flag.into_iter().chain(env).collect()
}

pub(super) fn cmd_bootstrap(
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    let (data_dir, custody) = bootstrap_custody(globals, options)?;
    let key_path = globals.optional("--key-path").map(PathBuf::from);
    if custody.scope().is_some() {
        return cmd_scoped_bootstrap(&custody, key_path.as_deref(), options, None);
    }
    custody
        .require_legacy(
            key_path.is_some() || non_empty_env("CK_MASTER_KEY_PATH").is_some(),
            resolver::CustodyOperation::Normal,
        )
        .map_err(CliError::MasterKey)?;
    let empty = vault_to_replace(&data_dir, options, &named_key_files(globals))?;
    // Before the store is opened, which makes the vault's folder: if only a password is
    // left, nothing may be written.
    let trial_custody = empty
        .as_ref()
        .map(|vault| crate::custody_for(&vault.unused_folder()));
    let choice = trial_custody
        .as_ref()
        .unwrap_or(&custody)
        .choose_legacy(key_path.as_deref())
        .map_err(CliError::MasterKey)?;
    if options.has_flag("--check") {
        return key_cli::print_choice(&choice, options.has_flag("--json"));
    }
    let source = choice.source.ok_or(CliError::PasswordNeeded)?;
    if let Some(empty) = empty {
        if let KeySource::OperatorPath { path } = &source {
            recovery_cli::check_key_path(&empty.data_dir, path)?;
            custody
                .try_legacy_key_file(path)
                .map_err(CliError::MasterKey)?;
        }
        empty.set_aside()?;
    }
    let config = ResolverConfig { data_dir, source };
    // Bootstrap must also take the lease (the daemon must be stopped) and must not
    // clobber an existing key.
    // No admin op bootstraps a vault: there is no daemon to ask yet.
    let _store = open_sqlite(&descriptor_for(&config.data_dir))
        .map_err(|error| CliError::opening(error, false))?;
    // IDEMPOTENT ON PURPOSE: an already-provisioned vault is bootstrap's POSTCONDITION,
    // not a failure. Returning an error for a state that satisfies the goal is what made
    // this dangerous -- `CliError::MasterKey(_)` maps every one of MasterKeyError's 13
    // variants to exit 4, so "a key already exists" and "the keychain is locked and I
    // cannot tell" are indistinguishable to a caller reading the code.
    //
    // A LOCKED LOGIN KEYCHAIN ("User interaction is not allowed", common over SSH) also
    // exits 4, so a caller reading 4 as "already provisioned" would move on and enable
    // the module with NO KEY. Both readings of 4 are defensible; the conflation is the
    // defect.
    //
    // So the installer can now always run bootstrap: success means a key exists, and a
    // non-zero exit means one does not. The key_id is printed either way, which is what
    // lets an operator tell a fresh provision from a pre-existing vault -- the honest
    // difference between the two cases, rather than an exit code carrying it.
    match custody.bootstrap_legacy(&config) {
        Ok(key) => {
            println!(
                "provisioned a new master key (key_id {})",
                key.key_id().to_hex()
            );
            if config.source == KeySource::SystemCredential {
                println!("{SYSTEM_KEY_CAN_BE_LOST}");
            }
            Ok(())
        }
        Err(MasterKeyError::KeyAlreadyProvisioned(_)) => {
            // Read the existing key back so the line names WHICH key is in place. If that
            // read fails we still exit 0: `KeyAlreadyProvisioned` already proved a key
            // exists, which is the whole postcondition, and downgrading to a failure here
            // would reintroduce the conflation this arm exists to remove.
            match custody.resolve(&config, None) {
                Ok(key) => println!(
                    "already provisioned (key_id {}); nothing to do",
                    key.key_id().to_hex()
                ),
                Err(e) => {
                    custody
                        .recheck(&config.data_dir)
                        .map_err(CliError::MasterKey)?;
                    println!(
                        "already provisioned; nothing to do (the key is present but could not \
                         be read back to name it: {e})"
                    );
                }
            }
            Ok(())
        }
        Err(other) => Err(CliError::MasterKey(other)),
    }
}

pub(super) fn cmd_scoped_bootstrap(
    custody: &resolver::Custody,
    key_path: Option<&Path>,
    options: &ParsedOptions,
    password: Option<&dyn Fn() -> Result<resolver::VaultPassword, CliError>>,
) -> Result<(), CliError> {
    let explicit_password = password.is_some();
    let choice = custody
        .choose_scoped_setup(key_path, explicit_password)
        .map_err(CliError::MasterKey)?;
    if options.has_flag("--check") {
        return key_cli::print_choice(&choice, options.has_flag("--json"));
    }
    if !choice.existing && choice.source == Some(KeySource::Password) && password.is_none() {
        return Err(CliError::PasswordNeeded);
    }

    let lease = custody
        .acquire_setup_lease()
        .map_err(|error| CliError::opening(error, false))?;
    let plan = custody
        .plan_scoped_setup(key_path, explicit_password, &lease)
        .map_err(CliError::MasterKey)?;
    let password = if plan.needs_password() {
        Some(password.ok_or(CliError::PasswordNeeded)?()?)
    } else {
        None
    };
    match plan
        .finish(password.as_ref())
        .map_err(CliError::MasterKey)?
    {
        resolver::SetupOutcome::Provisioned {
            source: KeySource::Password,
            key,
        } => {
            super::password_cli::print_provisioned(&key);
        }
        resolver::SetupOutcome::Provisioned { source, key } => {
            println!(
                "provisioned a new master key (key_id {})",
                key.key_id().to_hex()
            );
            if source == KeySource::SystemCredential {
                println!("{SYSTEM_KEY_CAN_BE_LOST}");
            }
        }
        resolver::SetupOutcome::Kept {
            source,
            key_id: Some(key_id),
        } => {
            println!(
                "already provisioned (key_id {}); kept the existing key in {}",
                key_id.to_hex(),
                source.name()
            );
            if explicit_password {
                println!("No new password was set.");
            }
        }
        resolver::SetupOutcome::Kept {
            source,
            key_id: None,
        } => {
            println!(
                "already provisioned; kept the existing key in {}\n{}",
                source.name(),
                resolver::LOCKED_SENTENCE
            );
            if explicit_password {
                println!("No new password was set.");
            }
            if let Some(scope) = custody.scope() {
                println!("If you forgot the password and this vault has never been keyed, move sealed-key-{scope}.json out of claustrum-key and run `ck auth bootstrap` again.");
            }
        }
    }
    Ok(())
}

/// Generate and store an Ed25519 signing key without creating a second copy outside
/// the vault. The public half is derived before the record is committed so it can be
/// printed only after the admin write succeeds; no private material reaches output.
pub(super) fn cmd_mint_signing_key(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    let parsed = parse_credential_id(&id);
    if !matches!(parsed.method, Some(AuthMethod::Signing)) {
        return Err(CliError::Usage(
            "mint-signing-key requires an id beginning with signing:".to_string(),
        ));
    }

    // `ring` generates PKCS#8 in memory. The only copy after this function returns is
    // the encrypted record; neither the key bytes nor this PEM are sent to disk or a
    // process boundary before the vault seals them.
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| CliError::Io("generating Ed25519 key failed".to_string()))?;
    let private_pem = pem_wrap_private_key(pkcs8.as_ref());
    let public = credentials_core::signing::public_key_ed25519(&private_pem)
        .map_err(|_| CliError::Io("generated Ed25519 key was unusable".to_string()))?;
    let mut record = VaultRecord::new_static(
        AuthMethod::Signing.credential_kind(),
        "operator",
        private_pem.into_bytes(),
        None,
    );
    record.operator_sign = has_flag(args, "--operator-sign");
    record.audit_each_signature = record.operator_sign || has_flag(args, "--audit-each-signature");

    let replace = has_flag(args, "--replace");
    let (audit_op, mode, success) = if replace {
        (
            AdminAuditOp::Overwrite,
            StoreMode::ReplaceUnconditional,
            "replaced",
        )
    } else {
        (AdminAuditOp::Put, StoreMode::Create, "created")
    };
    commit_admin(global, store_op(&id, record, audit_op, mode))?;

    // Public material is the intentional output of this ceremony. The private PEM
    // stays inside the sealed record and is never interpolated into a success message.
    println!("{success} {id}");
    print_signing_public_key(&public);
    Ok(())
}

fn print_signing_public_key(public: &PublicKey) {
    println!("public_key_hex {}", public.public_key_hex);
    println!("key_id {}", public.key_id);
}

pub(super) fn cmd_public_key(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    let result = commit_admin(
        global,
        AdminOpBody::SigningPublicKey {
            v: ADMIN_OP_SCHEMA_V2,
            id,
        },
    )?;
    let invalid = || CliError::Io("invalid signing public key reply".into());
    let public: PublicKey = serde_json::from_value(result).map_err(|_| invalid())?;
    let is_hex = |s: &str, len| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !is_hex(&public.public_key_hex, 64) || !is_hex(&public.key_id, 16) {
        return Err(invalid());
    }
    requiredln!(
        "public_key_hex {}\nkey_id {}",
        public.public_key_hex,
        public.key_id
    )
}

pub(super) fn read_signing_public_key_offline(
    global: &GlobalArgs,
    id: &str,
) -> Result<serde_json::Value, CliError> {
    let path = store_path(global);
    if !path
        .try_exists()
        .map_err(|error| CliError::Io(error.to_string()))?
    {
        return Err(CliError::Store(StoreOpError::SigningKeyNotFound));
    }
    let key = resolve_store_key(global)?;
    let conn = credentials_core::usable::open_store_read_only(&path)
        .map_err(|error| CliError::Io(error.to_string()))?;
    let public =
        EncryptedStore::signing_public_key_read_only(&conn, &key, id).map_err(CliError::Store)?;
    Ok(serde_json::json!(public))
}

pub(super) fn guard_policy_root_args(args: &[String]) -> Result<(), CliError> {
    match args {
        [verb] if verb == "show" => Ok(()),
        _ => Err(CliError::Usage("ck auth policy-root show".into())),
    }
}

pub(super) fn cmd_policy_root(global: &GlobalArgs, _: &[String]) -> Result<(), CliError> {
    let op = AdminOpBody::PolicyRootShow {
        v: ADMIN_OP_SCHEMA_V1,
    };
    let result = commit_admin(global, op)?;
    let fields = ["credential_id", "key_id", "public_key_hex", "fingerprint"];
    let values = fields.map(|field| result[field].as_str());
    let [Some(credential_id), Some(key_id), Some(public_key_hex), Some(fingerprint)] = values
    else {
        return Err(CliError::Io("invalid policy-root reply".into()));
    };
    reportln!("credential_id {credential_id}\nkey_id {key_id}\npublic_key_hex {public_key_hex}\nfingerprint {fingerprint}")
}

pub(super) fn policy_root_help(verb: &str) -> &'static str {
    match verb {
        "policy-root show" => "ck auth policy-root show\n\nShow the configured root's credential id, key id, public key and fingerprint.",
        _ => "ck auth policy-root <show>\n\nShow the public identity of an existing policy signing root.",
    }
}

pub(super) fn cmd_sign(
    global: &GlobalArgs,
    args: &[String],
    include_audit_seq: bool,
) -> Result<(), CliError> {
    use std::io::Read;

    let id = required(args, "--id")?;
    let path = required(args, "--payload-file")?;
    let input: Box<dyn Read> = if path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(&path).map_err(|e| CliError::Io(e.to_string()))?)
    };
    let mut payload = Vec::new();
    input
        .take(credentials_core::admin_ops::MAX_OPERATOR_SIGN_PAYLOAD as u64 + 1)
        .read_to_end(&mut payload)
        .map_err(|e| CliError::Io(e.to_string()))?;
    if payload.len() > credentials_core::admin_ops::MAX_OPERATOR_SIGN_PAYLOAD {
        return Err(CliError::Io(
            "payload exceeds the 64 KiB signing cap".into(),
        ));
    }
    let result = commit_admin(
        global,
        AdminOpBody::OperatorSign {
            v: ADMIN_OP_SCHEMA_V1,
            id,
            payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
        },
    )?;
    // Published ck-account binaries reject any extra fields in the default reply.
    let result = if include_audit_seq {
        result
    } else {
        serde_json::json!({
            "key_id": result["key_id"],
            "public_key_hex": result["public_key_hex"],
            "signature_hex": result["signature_hex"],
        })
    };
    requiredln!("{}", serde_json::to_string(&result).expect("JSON result"))
}

/// Generate a KEM key and publish its public half for enrollment.
pub(super) fn cmd_mint_kem_key(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    if !matches!(parse_credential_id(&id).method, Some(AuthMethod::Kem)) {
        return Err(CliError::Usage("mint-kem-key requires a kem: id".into()));
    }
    // A sender key for phone alerts gets its root here, in the same record.
    let record =
        credentials_core::push_key::new_kem_record(&id, "operator").map_err(CliError::Io)?;
    let (public, key_id) = std::str::from_utf8(record.payload.expose())
        .map_err(|error| error.to_string())
        .and_then(credentials_core::kem::public_half)
        .map_err(CliError::Io)?;
    let mode = if has_flag(args, "--replace") {
        StoreMode::ReplaceUnconditional
    } else {
        StoreMode::Create
    };
    let audit_op = if has_flag(args, "--replace") {
        AdminAuditOp::Overwrite
    } else {
        AdminAuditOp::Put
    };
    commit_admin(global, store_op(&id, record, audit_op, mode))?;
    println!(
        "{} {id}",
        if has_flag(args, "--replace") {
            "replaced"
        } else {
            "created"
        }
    );
    println!(
        "public_key_hex {}",
        public
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    println!("key_id {key_id}");
    Ok(())
}

pub(crate) fn pem_wrap_private_key(pkcs8: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(pkcs8);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 output is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----");
    pem
}

pub(super) fn cmd_rotate_master_key(global: &GlobalArgs) -> Result<(), CliError> {
    // Rotation heals recovery itself before deciding whether it may change either key slot.
    let mut store = open_admin_store(global, false, None)?;
    let new_key = MasterKey::generate().map_err(|_| CliError::Io("csprng".to_string()))?;
    let new_key_id = new_key.key_id();
    let outcome = store.rotate_master_key_with_custody(
        &resolver_config(global),
        Some(&global.custody),
        new_key,
        |error| eprintln!("{error}"),
        || {
            #[cfg(all(windows, debug_assertions, feature = "windows-runtime-test-seam"))]
            credentials_core::test_support::windows_runtime_pause("rotation-staged")?;
            Ok(())
        },
    )?;
    println!("rotated master key to key_id {}", new_key_id.to_hex());
    if outcome.wrap_cleanup_failed {
        eprintln!("warning: could not remove all obsolete wraps from recovery/");
    }
    let report = outcome.rotation;
    if !report.newly_quarantined.is_empty() {
        eprintln!(
            "warning: {} record(s) could not be re-wrapped and were quarantined as corrupt \
             (re-import or re-login these): {}",
            report.newly_quarantined.len(),
            report.newly_quarantined.join(", ")
        );
    }
    if !report.already_corrupt.is_empty() {
        eprintln!(
            "warning: {} record(s) were already corrupt before rotation: {}",
            report.already_corrupt.len(),
            report.already_corrupt.join(", ")
        );
    }
    Ok(())
}

/// Record that a named approver approved an artifact's EXACT BYTES, before a signing
/// window is opened for it.
///
/// THE HASH IS COMPUTED HERE, FROM THE FILE, and is never taken as an argument. An
/// operator-supplied hash would let the approval name bytes nobody read: the entry would
/// look identical while binding a different artifact, which is the one failure this
/// record exists to make impossible.
///
/// Prints the chain sequence so the approval can be cited by the party who publishes the
/// signature. They meet at the hash: the chain proves who approved bytes H before the
/// key was reachable, the signature proves the key signed bytes H.
pub(super) fn cmd_approve(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    let path = required(args, "--file")?;
    let approver = required(args, "--approver")?;

    let bytes =
        std::fs::read(&path).map_err(|e| CliError::Io(format!("read artifact {path}: {e}")))?;
    if bytes.is_empty() {
        return Err(CliError::Usage(format!(
            "artifact {path} is empty: approving zero bytes would bind a hash no \
             meaningful artifact can have"
        )));
    }
    // `ring` is already a dependency of this binary (Ed25519 key minting), so the hash
    // costs no new crate. Lowercase hex, which is what every consumer of this value
    // compares against.
    let artifact_sha256 = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    commit_admin(
        global,
        AdminOpBody::Approval {
            v: ADMIN_OP_SCHEMA_V1,
            credential_id: id.clone(),
            artifact_sha256: artifact_sha256.clone(),
            approver: approver.clone(),
        },
    )?;
    println!("approved {artifact_sha256}");
    println!("  artifact  {path} ({} bytes)", bytes.len());
    println!("  key       {id}");
    println!("  approver  {approver}");
    println!(
        "\nRecorded BEFORE the signing window. Verify this hash matches what the \
         publisher\n signs; if they differ, the approval and the signature bind \
         different artifacts."
    );
    Ok(())
}
