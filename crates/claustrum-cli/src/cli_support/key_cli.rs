//! Where the vault keeps its master key: what `bootstrap --check` found, and `key status`.

use crate::cli_support::report::{reportln, requiredln};

use super::{
    resolve_data_dir, resolver, store_path_in, CliError, FlagSpec, KeySource, ParsedOptions,
};
use credentials_core::store::vault_never_held_anything;
use resolver::KeyChoice;
use serde_json::json;
use std::path::Path;

/// The way that is left when nothing on this computer keeps the key safe by itself.
const PASSWORD: &str = "password";

pub(super) fn flag_spec(subcommand: &str) -> FlagSpec {
    match subcommand {
        "status" => (&[], &["--json"]),
        "password" => (&[], &[super::password_cli::STDIN_FLAG]),
        _ => (&[], &[]),
    }
}

pub(super) fn guard_args(args: &[String]) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some("status" | "password") => Ok(()),
        _ => Err(CliError::Usage(
            "a key subcommand is required; see `ck auth key --help`".into(),
        )),
    }
}

pub(super) fn cmd_key(
    globals: &ParsedOptions,
    args: &[String],
    options: &ParsedOptions,
) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some("status") => cmd_status(globals, options.has_flag("--json")),
        _ => unreachable!("key arguments were validated by the parser"),
    }
}

pub(super) fn help_text(verb: &str) -> &'static str {
    match verb {
        "key status" => {
            "ck auth key status [--json]\n\n\
            \x20 --json  print the answer as JSON\n\n\
            NOTES\n\
            Shows where the vault keeps its master key, and whether it can be read now.\n\
            Changes nothing and works while the vault runs.\n\
            never_used is true only for a vault that never held anything of yours. Such\n\
            a vault can start again with ck auth bootstrap --replace-empty.\n\
            has_recovery_key says whether a recovery key opens this vault. It is left out if\n\
            that can't be told.\n\n\
            keychain            macOS: your login keychain\n\
            credential-manager  Windows: Credential Manager\n\
            secret-service      Linux: the keyring of your desktop\n\
            system-credential   Linux: a file that systemd encrypted for this computer\n\
            \x20                   and your account, in the folder <vault folder>-key\n\
            password            Linux: encrypted with your password\n\
            file                a key file you named with --key-path"
        }
        "key password" => super::password_cli::KEY_PASSWORD_HELP,
        _ => {
            "ck auth key <subcommand>\n\n\
            SUBCOMMANDS\n\
            \x20 password  set or change the password that protects the key (Linux)\n\
            \x20 status    show where the vault keeps its key, and whether it is open"
        }
    }
}

/// Where the key is, to follow "The vault's key is".
fn place(source: &KeySource) -> String {
    match source {
        KeySource::Keychain => "in your login keychain".into(),
        KeySource::CredentialManager => "in Windows Credential Manager".into(),
        KeySource::SecretService => "in this computer's keyring".into(),
        KeySource::SystemCredential => {
            "in a file that the system encrypted for this computer and your account".into()
        }
        KeySource::Password => "in a file that is locked with your password".into(),
        KeySource::OperatorPath { path } => format!("in the key file {}", path.display()),
    }
}

pub(super) fn print_choice(choice: &KeyChoice, json: bool) -> Result<(), CliError> {
    if json {
        requiredln!("{}", choice_json(choice))
    } else {
        reportln!("{}", choice_text(choice))
    }
}

fn choice_json(choice: &KeyChoice) -> String {
    let mut answer = json!({
        "key_source": choice.source.as_ref().map_or(PASSWORD, KeySource::name),
        "existing": choice.existing,
    });
    if let Some(why) = choice.why() {
        answer["why"] = why.into();
    }
    answer.to_string()
}

fn choice_text(choice: &KeyChoice) -> String {
    let mut text = match &choice.source {
        Some(source) if choice.existing => format!("The vault's key is {}.", place(source)),
        Some(source) => format!("The vault's key would be {}.", place(source)),
        None => "The vault needs a password: this computer can't keep its key safe by itself."
            .to_owned(),
    };
    if let Some(why) = choice.why() {
        text += "\n";
        text += &why;
    }
    text
}

/// Whether a vault is there and never held anything. This only reads and takes no lease, so
/// a running vault may store something right after it. That does no harm:
/// `bootstrap --replace-empty` looks again under the lease before it moves the vault.
fn never_used(data_dir: &Path) -> bool {
    store_path_in(data_dir).is_file() && vault_never_held_anything(data_dir)
}

fn cmd_status(globals: &ParsedOptions, json: bool) -> Result<(), CliError> {
    let (data_dir, _) = resolve_data_dir(globals)?;
    let key_path = globals.optional("--key-path").map(std::path::PathBuf::from);
    let custody = crate::custody_for(&data_dir);
    let status = custody
        .key_status(key_path.as_deref())
        .map_err(CliError::MasterKey)?;
    if json {
        let mut answer = json!({
            "key_source": status.as_ref().map(|(source, _)| source.name()),
            "open": status.as_ref().is_some_and(|(_, open)| open.is_ok()),
            "never_used": never_used(&data_dir),
        });
        if let Some(has_one) = resolver::vault_has_recovery_key(&data_dir) {
            answer["has_recovery_key"] = has_one.into();
        }
        return requiredln!("{answer}");
    }
    match status {
        None if custody.state() == &resolver::CustodyState::Pending => {
            reportln!("No way to keep this vault's key has been chosen yet. Finish setup with `ck auth bootstrap`.")
        }
        None => reportln!("This vault has no key yet. Make one with `ck auth bootstrap`."),
        Some((source, Ok(()))) => {
            reportln!("The vault's key is {}.\nIt is open now.", place(&source))
        }
        Some((source, Err(error))) => reportln!(
            "The vault's key is {}.\nIt can't be read now: {error}",
            place(&source)
        ),
    }
}
