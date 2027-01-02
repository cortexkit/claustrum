//! The commands around a vault whose key is behind a password: `bootstrap
//! --password-stdin`, `unlock` and `key password`.

use std::{
    io::{self, IsTerminal, Read},
    path::Path,
};

use cortexkit_store::acquire_store_lease;
use credentials_core::{
    resolver::{MoveOutcome, PasswordStore, VaultPassword, LOCKED_SENTENCE, MIN_PASSWORD_CHARS},
    secret::Secret,
    KeyId, MasterKey,
};

use super::{
    descriptor, descriptor_for, keys_cli, open_sqlite, resolver, resolver_config, store_path,
    CliError, GlobalArgs, KeySource, MasterKeyError, ParsedOptions, StoreError,
};
use std::path::PathBuf;

/// The longest line that `--password-stdin` accepts, without its line ending.
pub(super) const MAX_PASSWORD_LINE_BYTES: usize = 4096;

pub(super) const STDIN_FLAG: &str = "--password-stdin";

pub(super) const UNLOCK_HELP: &str = "ck auth unlock [--password-stdin [--json]]\n\
    \n\
    \x20 --password-stdin  read the password as one line from a pipe\n\
    \x20 --json            answer with one JSON line, for a program that asked the\n\
    \x20                   person. {\"v\":1,\"result\":\"opened\"} or \"already_open\", or\n\
    \x20                   \"refused\" with code and message. The codes: wrong_password,\n\
    \x20                   no_password (the vault keeps its key another way), and\n\
    \x20                   unavailable for any other fault\n\
    \n\
    NOTES\n\
    Open a vault whose key is behind a password. It then stays open until this\n\
    computer restarts, also after an update of the vault. A server needs lingering\n\
    for that (loginctl enable-linger); without it, the password is asked again\n\
    after your last session ends.\n\
    A running vault notices it within a second. Works while the vault runs.\n\
    Exit 0 when the vault is open, also if it was open before. Exit 52 when the\n\
    password is wrong. Only on Linux.";

pub(super) const KEY_PASSWORD_HELP: &str = "ck auth key password [--password-stdin]\n\
    \n\
    \x20 --password-stdin  read from a pipe: the current password on the first line\n\
    \x20                   if the vault has one, then the new password\n\
    \n\
    NOTES\n\
    Set or change the vault's password. A vault that keeps its key another way\n\
    moves to a password: the key is sealed, checked, and then deleted from its\n\
    old place. Stop the vault first for a move (ck module stop claustrum).\n\
    A vault that Keep both set up can change its password if it already uses\n\
    one, but this command cannot move its key from another source.\n\
    Changing a password works while the vault runs, and leaves it open.\n\
    Exit 51: the new password has fewer than 12 characters. Exit 52: the current\n\
    password is wrong. In both cases nothing was changed. Only on Linux.";

/// Passwords for the vault's key exist only where the system doesn't already keep it.
fn require_linux(platform: &str) -> Result<(), CliError> {
    if platform == "linux" {
        return Ok(());
    }
    Err(CliError::Io(
        "this system keeps the vault's key itself, so the vault needs no password".into(),
    ))
}

/// Where the passwords of one command come from.
enum Input {
    Pipe(io::Stdin),
    Terminal,
}

impl Input {
    fn from(options: &ParsedOptions) -> Result<Self, CliError> {
        let stdin = io::stdin();
        match (options.has_flag(STDIN_FLAG), stdin.is_terminal()) {
            (true, false) => Ok(Self::Pipe(stdin)),
            (true, true) => Err(CliError::Usage(
                "--password-stdin reads from a pipe; leave it out to type the password here".into(),
            )),
            (false, true) => Ok(Self::Terminal),
            (false, false) => Err(CliError::Usage(
                "enter the password at a terminal, or pass it through a pipe with --password-stdin"
                    .into(),
            )),
        }
    }

    fn existing(&mut self, prompt: &str) -> Result<VaultPassword, CliError> {
        self.line(prompt)
            .map(|password| VaultPassword::entered(&password))
    }

    fn new_password(&mut self) -> Result<VaultPassword, CliError> {
        if matches!(self, Self::Terminal) {
            return prompt_new_password();
        }
        VaultPassword::new(&self.line("")?).map_err(CliError::MasterKey)
    }

    fn line(&mut self, prompt: &str) -> Result<Secret<String>, CliError> {
        match self {
            Self::Pipe(stdin) => read_line(unbuffered(stdin)?),
            Self::Terminal => super::recovery_cli::hidden_line(prompt),
        }
    }
}

/// A new password from input that was read already. Nothing may follow its line.
pub(super) fn new_password_line(mut input: &[u8]) -> Result<VaultPassword, CliError> {
    let line = read_line(&mut input)?;
    if !input.is_empty() {
        return Err(CliError::Usage(
            "there is more than one password line".into(),
        ));
    }
    VaultPassword::new(&line).map_err(CliError::MasterKey)
}

/// Ask for a new password twice at the terminal.
pub(super) fn prompt_new_password() -> Result<VaultPassword, CliError> {
    eprintln!(
        "Choose a password for your vault, with at least {MIN_PASSWORD_CHARS} characters.\n\
         After each restart of this computer, enter it with `ck auth unlock`.\n\
         If you forget it, only your recovery key helps."
    );
    let password = super::recovery_cli::hidden_line("New vault password (hidden)")?;
    let checked = VaultPassword::new(&password).map_err(CliError::MasterKey)?;
    if super::recovery_cli::hidden_line("Again (hidden)")?.expose() != password.expose() {
        return Err(CliError::Io(
            "the two passwords are different; nothing was changed".into(),
        ));
    }
    Ok(checked)
}

/// A second handle to stdin without its buffer: the buffer would keep a copy of the
/// password, and could take a following line with it.
fn unbuffered(stdin: &io::Stdin) -> Result<std::fs::File, CliError> {
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(stdin).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(stdin).try_clone_to_owned();
    handle
        .map(std::fs::File::from)
        .map_err(|error| CliError::Io(format!("cannot read the password: {error}")))
}

/// Read one line and nothing after it. The end of the input also ends a line, so a
/// password written without a line ending works, but an input without any byte doesn't.
fn read_line(mut input: impl Read) -> Result<Secret<String>, CliError> {
    // Two bytes for the line ending. A fixed buffer never moves, and leaves no copy.
    let mut line = Secret::new([0u8; MAX_PASSWORD_LINE_BYTES + 2]).into_inner();
    let mut len = 0;
    let mut ended = false;
    while !ended && len < line.len() {
        match input.read(&mut line[len..len + 1]) {
            Ok(0) if len == 0 => {
                return Err(CliError::Usage("a password line is missing".into()));
            }
            Ok(0) => ended = true,
            Ok(_) => {
                ended = line[len] == b'\n';
                len += 1;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(CliError::Io(format!("cannot read the password: {error}"))),
        }
    }
    let text = crate::line_end::cut_bytes(&line[..len]);
    if text.len() > MAX_PASSWORD_LINE_BYTES {
        return Err(CliError::Usage("the password line is too long".into()));
    }
    let text = std::str::from_utf8(text)
        .map_err(|_| CliError::Usage("the password is not UTF-8 text".into()))?;
    Ok(Secret::new(text.to_owned()))
}

/// The key that the vault's records are sealed under, or `None` before its first start.
/// It reads the store without a lease, so it works beside a running vault.
fn sealed_under(global: &GlobalArgs) -> Result<Option<KeyId>, CliError> {
    let path = store_path(global);
    if !path.exists() {
        return Ok(None);
    }
    let conn = credentials_core::usable::open_store_read_only(&path)
        .map_err(|error| CliError::Io(error.to_string()))?;
    Ok(credentials_core::usable::read_db_key_id_read_only(&conn))
}

/// How a vault came to be open.
enum Opened {
    Now,
    Before,
}

pub(super) fn cmd_unlock(global: &GlobalArgs, options: &ParsedOptions) -> Result<(), CliError> {
    if options.has_flag("--json") {
        return unlock_json(global, options);
    }
    match unlock(global, options)? {
        Opened::Now => {
            println!("The vault is open until this computer restarts.");
            println!("Your Fonsos can work again in a moment. It can take up to three minutes.");
        }
        Opened::Before => println!("The vault is already open."),
    }
    Ok(())
}

/// Unlock for a program that asked the person for the password, with the exit status of the
/// plain command.
fn unlock_json(global: &GlobalArgs, options: &ParsedOptions) -> Result<(), CliError> {
    if !options.has_flag(STDIN_FLAG) {
        return Err(CliError::Usage(
            "--json needs --password-stdin, because nobody is asked here; see \
             `ck auth unlock --help`"
                .into(),
        ));
    }
    let error = match unlock(global, options) {
        Ok(opened) => {
            let result = match opened {
                Opened::Now => "opened",
                Opened::Before => "already_open",
            };
            super::report::requiredln!("{}", serde_json::json!({"v": 1, "result": result}))?;
            return Ok(());
        }
        Err(error) => error,
    };
    let code = match &error {
        CliError::MasterKey(MasterKeyError::WrongPassword(_)) => "wrong_password",
        _ if !cfg!(target_os = "linux") || global.key_source != KeySource::Password => {
            "no_password"
        }
        _ => "unavailable",
    };
    super::report::requiredln!(
        "{}",
        serde_json::json!({
            "v": 1, "result": "refused", "code": code, "message": error.to_string()
        })
    )?;
    Err(CliError::Reported(error.exit_code()))
}

fn unlock(global: &GlobalArgs, options: &ParsedOptions) -> Result<Opened, CliError> {
    require_linux(std::env::consts::OS)?;
    if global.key_source != KeySource::Password {
        return Err(CliError::Io(format!(
            "this vault has no password; its key is kept in {}",
            place(&global.key_source)
        )));
    }
    let store = global
        .custody
        .password_store()
        .map_err(CliError::MasterKey)?;
    let dir = &global.data_dir;
    let expected = sealed_under(global)?;
    if store.is_locked(dir).map_err(CliError::MasterKey)? {
        let password = Input::from(options)?.existing("Vault password (hidden)")?;
        store
            .unlock(dir, &password, expected)
            .map_err(CliError::MasterKey)?;
        return Ok(Opened::Now);
    }
    // Open means that the key is really there: a damaged file is an error here.
    let config = resolver_config(global);
    global
        .custody
        .resolve_read_only(&config, expected)
        .map_err(CliError::MasterKey)?;
    Ok(Opened::Before)
}

/// First run with a password. Like the plain first run it needs the store lease, and an
/// existing key is a success that changes nothing.
pub(super) fn cmd_bootstrap(
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    let (data_dir, custody) = keys_cli::bootstrap_custody(globals, options)?;
    let key_paths = keys_cli::named_key_files(globals);
    let key_path = globals.optional("--key-path").map(PathBuf::from);
    if custody.scope().is_some() {
        custody
            .validate_scoped_setup(key_path.as_deref())
            .map_err(CliError::MasterKey)?;
        require_linux(std::env::consts::OS)?;
        return keys_cli::cmd_scoped_bootstrap(
            &custody,
            key_path.as_deref(),
            options,
            Some(&|| Input::from(options)?.new_password()),
        );
    }
    require_linux(std::env::consts::OS)?;
    if let Some(empty) = keys_cli::vault_to_replace(&data_dir, options, &key_paths)? {
        if !key_paths.is_empty() {
            return Err(key_file_or_password());
        }
        let password = Input::from(options)?.new_password()?;
        let store = PasswordStore::system();
        let new = store
            .try_new_password(&empty.data_dir, &password)
            .map_err(CliError::MasterKey)?;
        empty.set_aside()?;
        let _store = open_sqlite(&descriptor_for(&empty.data_dir)).map_err(lease_error)?;
        let custody = crate::custody_for(&empty.data_dir);
        custody
            .require_legacy(false, resolver::CustodyOperation::Normal)
            .map_err(CliError::MasterKey)?;
        let store = custody.password_store().map_err(CliError::MasterKey)?;
        let key = store
            .bootstrap_tried(&empty.data_dir, &new)
            .map_err(CliError::MasterKey)?;
        print_provisioned(&key);
        return Ok(());
    }
    custody
        .require_legacy(!key_paths.is_empty(), resolver::CustodyOperation::Normal)
        .map_err(CliError::MasterKey)?;
    let source = custody
        .select_source(key_path.as_deref())
        .map_err(CliError::MasterKey)?;
    if let resolver::CustodyState::Selected(other) = custody.state() {
        if *other != KeySource::Password {
            return Err(CliError::Io(format!(
                "this vault already keeps its key in {}; to put it behind a password, run \
             `ck auth key password`",
                place(other)
            )));
        }
    }
    if matches!(source, KeySource::OperatorPath { .. }) {
        return Err(key_file_or_password());
    }
    // Read and check the password first, so a short one leaves nothing behind.
    let password = Input::from(options)?.new_password()?;
    let _store = open_sqlite(&descriptor_for(&data_dir)).map_err(lease_error)?;
    let store = custody.password_store().map_err(CliError::MasterKey)?;
    match store.bootstrap(&data_dir, &password) {
        Ok(key) => print_provisioned(&key),
        Err(MasterKeyError::KeyAlreadyProvisioned(_)) => {
            // A first setup that stopped early has its key but no record yet.
            let config = resolver::ResolverConfig {
                data_dir,
                source: KeySource::Password,
            };
            match custody.resolve(&config, None) {
                Ok(key) => println!(
                    "already provisioned (key_id {}); nothing to do",
                    key.key_id().to_hex()
                ),
                Err(MasterKeyError::PasswordNeeded) => {
                    println!("already provisioned; nothing to do\n{LOCKED_SENTENCE}")
                }
                Err(error) => return Err(CliError::MasterKey(error)),
            }
        }
        Err(error) => return Err(CliError::MasterKey(error)),
    }
    Ok(())
}

fn key_file_or_password() -> CliError {
    CliError::Usage(
        "choose either a key file (--key-path or CK_MASTER_KEY_PATH) or --password-stdin".into(),
    )
}

pub(super) fn print_provisioned(key: &MasterKey) {
    println!(
        "provisioned a new master key (key_id {})\n\
         After each restart of this computer, open the vault with `ck auth unlock`.",
        key.key_id().to_hex()
    );
}

pub(super) fn cmd_key_password(
    global: &GlobalArgs,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    require_linux(std::env::consts::OS)?;
    let dir = &global.data_dir;
    if global.key_source == KeySource::Password {
        let store = global
            .custody
            .password_store()
            .map_err(CliError::MasterKey)?;
        let mut input = Input::from(options)?;
        let old = input.existing("Current vault password (hidden)")?;
        let new = input.new_password()?;
        // The running vault doesn't use the file after its start, and other commands wait
        // for the lock on the key folder, so this needs no store lease.
        store
            .change_password(dir, &old, &new)
            .map_err(CliError::MasterKey)?;
        println!("The vault's password is changed.");
        return Ok(());
    }
    global
        .custody
        .require_legacy(false, resolver::CustodyOperation::Normal)
        .map_err(CliError::MasterKey)?;
    let store = global
        .custody
        .password_store()
        .map_err(CliError::MasterKey)?;
    require_vault(global)?;
    // A rotation of the master key must not run during the move.
    let _lease =
        acquire_store_lease(&descriptor(global)).map_err(|error| match lease_error(error) {
            CliError::DaemonRunning { .. } => CliError::KeyPasswordWhileRunning,
            other => other,
        })?;
    let password = Input::from(options)?.new_password()?;
    let MoveOutcome { old_key_left } = store
        .move_from(&resolver_config(global), sealed_under(global)?, &password)
        .map_err(CliError::MasterKey)?;
    println!(
        "The vault's key is behind your password now.\n\
         After each restart of this computer, open the vault with `ck auth unlock`."
    );
    let old = place(&global.key_source);
    if let Some(reason) = old_key_left {
        eprintln!(
            "warning: the old key could not be deleted from {old} ({reason}). The vault doesn't \
             use it any more. Delete it yourself."
        );
    }
    if matches!(global.key_source, KeySource::OperatorPath { .. }) {
        eprintln!("If you set CK_MASTER_KEY_PATH anywhere, remove it.");
    }
    Ok(())
}

fn require_vault(global: &GlobalArgs) -> Result<(), CliError> {
    if store_path(global).is_file() {
        Ok(())
    } else {
        Err(CliError::MasterKey(MasterKeyError::NotBootstrapped))
    }
}

fn lease_error(error: StoreError) -> CliError {
    CliError::opening(error, false)
}

/// The place of a key in words that a person knows.
fn place(source: &KeySource) -> String {
    match source {
        KeySource::Keychain => "the macOS keychain".into(),
        KeySource::CredentialManager => "Windows Credential Manager".into(),
        KeySource::SecretService => "the desktop's keyring".into(),
        KeySource::SystemCredential => "a file that the system encrypts".into(),
        KeySource::Password => "a file behind a password".into(),
        KeySource::OperatorPath { path } => format!("the file {}", path.display()),
    }
}

/// Custody for a recovery when this computer has no key store of its own. Without `given` it
/// asks for a new password at the terminal, before the recovery changes anything.
pub(super) fn recovery_custody(
    data_dir: &Path,
    given: Option<VaultPassword>,
) -> Result<resolver::RecoveryCustody, CliError> {
    crate::guard_custody(data_dir, None, resolver::CustodyOperation::Recovery)
        .map_err(CliError::MasterKey)?;
    let password = given.map_or_else(prompt_new_password, Ok)?;
    resolver::RecoveryCustody::with_new_password(data_dir, &password).map_err(CliError::MasterKey)
}

pub(super) fn set_recovery_password(
    custody: &mut resolver::RecoveryCustody,
    given: Option<VaultPassword>,
) -> Result<(), CliError> {
    custody
        .set_new_password(&given.map_or_else(prompt_new_password, Ok)?)
        .map_err(CliError::MasterKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piped_password_is_one_line_with_any_line_ending() {
        let mut input: &[u8] = b"first password\nsecond password\r\nlast password";
        for expected in ["first password", "second password", "last password"] {
            assert_eq!(read_line(&mut input).unwrap().expose(), expected);
        }
        let error = read_line(&mut input).unwrap_err();
        assert!(error.to_string().contains("missing"), "{error}");
        // An empty line is a password of no characters, not a missing one.
        assert_eq!(read_line(&b"\n"[..]).unwrap().expose(), "");
        let error = read_line(&b"\xff\n"[..]).unwrap_err();
        assert!(!error.to_string().contains('\u{fffd}'), "{error}");
    }

    #[test]
    fn a_piped_password_line_accepts_4096_bytes_and_refuses_4097() {
        for ending in ["", "\n", "\r\n"] {
            for (len, accepted) in [(4096, true), (4097, false)] {
                let input = format!("{}{ending}", "a".repeat(len));
                assert_eq!(read_line(input.as_bytes()).is_ok(), accepted, "{len}");
            }
        }
    }

    #[test]
    fn other_systems_say_that_they_keep_the_key_themselves() {
        assert!(require_linux("linux").is_ok());
        for platform in ["macos", "windows"] {
            let error = require_linux(platform).unwrap_err();
            assert_eq!(error.exit_code(), std::process::ExitCode::from(1));
            assert!(error.to_string().contains("keeps the vault's key itself"));
        }
    }
}
