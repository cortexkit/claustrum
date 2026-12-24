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
    KeyId,
};

use super::{
    descriptor, open_sqlite, resolver, resolver_config, store_path, CliError, GlobalArgs,
    KeySource, MasterKeyError, ParsedOptions, StoreError,
};

/// The longest line that `--password-stdin` accepts, without its line ending.
const MAX_PASSWORD_LINE_BYTES: usize = 4096;

pub(super) const STDIN_FLAG: &str = "--password-stdin";

pub(super) const UNLOCK_HELP: &str = "ck auth unlock [--password-stdin]\n\
    \n\
    \x20 --password-stdin  read the password as one line from a pipe\n\
    \n\
    NOTES\n\
    Open a vault whose key is behind a password. It then stays open until this\n\
    computer restarts, also after an update of the vault. A server needs lingering\n\
    for that (loginctl enable-linger); without it, the password is asked again\n\
    after your last session ends.\n\
    A running vault notices it within a second. Works while the vault runs.\n\
    Exit 0 when the vault is open, also if it was open before. Exit 52 when the\n\
    password is wrong. Only on Linux.";

pub(super) const BOOTSTRAP_HELP: &str = "ck auth bootstrap [--password-stdin]\n\
    \n\
    \x20 --password-stdin  put the key behind a password, read as one line from a pipe\n\
    \n\
    NOTES\n\
    Initialize a new vault: provision the master key and seal the audit key (ALWAYS\n\
    offline). An existing vault is left unchanged (idempotent).\n\
    With --password-stdin, the vault is locked after each restart of the computer\n\
    until you run ck auth unlock. The password needs at least 12 characters (exit 51\n\
    if it is shorter). Nobody can recover it for you: make a recovery key as well,\n\
    with ck auth recovery-key create. Only on Linux.";

pub(super) fn key_help(path: &str) -> &'static str {
    match path {
        "key password" => {
            "ck auth key password [--password-stdin]\n\
            \n\
            \x20 --password-stdin  read from a pipe: the current password on the first line\n\
            \x20                   if the vault has one, then the new password\n\
            \n\
            NOTES\n\
            Set or change the vault's password. A vault that keeps its key another way\n\
            moves to a password: the key is sealed, checked, and then deleted from its\n\
            old place. Stop the vault first for a move (ck module stop claustrum).\n\
            Changing a password works while the vault runs, and leaves it open.\n\
            Exit 51: the new password has fewer than 12 characters. Exit 52: the current\n\
            password is wrong. In both cases nothing was changed. Only on Linux."
        }
        _ => {
            "ck auth key <password>\n\
            \n\
            Manage how the vault's own key is kept.\n\
            \n\
            \x20 password  set or change the password that protects the key"
        }
    }
}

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
    let text = match &line[..len] {
        [text @ .., b'\r', b'\n'] | [text @ .., b'\n'] => text,
        text => text,
    };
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

pub(super) fn cmd_unlock(global: &GlobalArgs, options: &ParsedOptions) -> Result<(), CliError> {
    require_linux(std::env::consts::OS)?;
    if global.key_source != KeySource::Password {
        return Err(CliError::Io(format!(
            "this vault has no password; its key is kept in {}",
            place(&global.key_source)
        )));
    }
    let store = PasswordStore::system();
    let dir = &global.data_dir;
    let expected = sealed_under(global)?;
    if store.is_locked(dir).map_err(CliError::MasterKey)? {
        let password = Input::from(options)?.existing("Vault password (hidden)")?;
        store
            .unlock(dir, &password, expected)
            .map_err(CliError::MasterKey)?;
        println!("The vault is open until this computer restarts.");
        return Ok(());
    }
    // Open means that the key is really there: a damaged file is an error here.
    let config = resolver_config(global);
    match expected {
        Some(id) => resolver::resolve_for_db_read_only(&config, id),
        None => resolver::resolve_read_only(&config),
    }
    .map_err(CliError::MasterKey)?;
    println!("The vault is already open.");
    Ok(())
}

/// First run with a password. Like the plain first run it needs the store lease, and an
/// existing key is a success that changes nothing.
pub(super) fn cmd_bootstrap(global: &GlobalArgs, options: &ParsedOptions) -> Result<(), CliError> {
    require_linux(std::env::consts::OS)?;
    let recorded = resolver::read_key_source(&global.data_dir).map_err(CliError::MasterKey)?;
    if let Some(other) = recorded
        .as_ref()
        .filter(|source| **source != KeySource::Password)
    {
        return Err(CliError::Io(format!(
            "this vault already keeps its key in {}; to put it behind a password, run \
             `ck auth key password`",
            place(other)
        )));
    }
    if recorded.is_none() && matches!(global.key_source, KeySource::OperatorPath { .. }) {
        return Err(CliError::Usage(
            "choose either a key file (--key-path or CK_MASTER_KEY_PATH) or --password-stdin"
                .into(),
        ));
    }
    // Read and check the password first, so a short one leaves nothing behind.
    let password = Input::from(options)?.new_password()?;
    let _store = open_sqlite(&descriptor(global)).map_err(lease_error)?;
    match PasswordStore::system().bootstrap(&global.data_dir, &password) {
        Ok(key) => println!(
            "provisioned a new master key (key_id {})\n\
             After each restart of this computer, open the vault with `ck auth unlock`.",
            key.key_id().to_hex()
        ),
        Err(MasterKeyError::KeyAlreadyProvisioned(_)) => {
            // A first setup that stopped early has its key but no record yet.
            let config = resolver::ResolverConfig {
                data_dir: global.data_dir.clone(),
                source: KeySource::Password,
            };
            match resolver::resolve(&config, None) {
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

pub(super) fn cmd_key(
    global: &GlobalArgs,
    args: &[String],
    options: &ParsedOptions,
) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some("password") => cmd_key_password(global, options),
        _ => Err(CliError::Usage(key_help("key").into())),
    }
}

fn cmd_key_password(global: &GlobalArgs, options: &ParsedOptions) -> Result<(), CliError> {
    require_linux(std::env::consts::OS)?;
    let store = PasswordStore::system();
    let dir = &global.data_dir;
    if global.key_source == KeySource::Password {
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
    require_vault(global)?;
    // A rotation of the master key must not run during the move.
    let _lease = acquire_store_lease(&descriptor(global)).map_err(lease_error)?;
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
        eprintln!("If you set --key-path or CK_MASTER_KEY_PATH anywhere, remove it.");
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
    match error {
        StoreError::Lease(_) => CliError::DaemonRunning {
            route_path_exists: false,
        },
        other => CliError::StoreOpen(other),
    }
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

/// Custody for a recovery when this computer has no key store of its own. It asks for a new
/// password at the terminal, before the recovery changes anything.
pub(super) fn recovery_custody(data_dir: &Path) -> Result<resolver::RecoveryCustody, CliError> {
    let password = prompt_new_password()?;
    resolver::RecoveryCustody::with_new_password(data_dir, &password).map_err(CliError::MasterKey)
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
