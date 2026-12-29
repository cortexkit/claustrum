//! The key encrypted by the system: `systemd-creds --user`, for this computer and this
//! account, with the computer's security chip (TPM) if it has one.
//!
//! The key passes through pipes only. It never stands in the arguments or the environment
//! of the child, where other programs of the account could read it. The encrypted text
//! goes into the key folder beside the vault, one file for each slot.

use super::{
    super::{key_folder::KeyFolder, MadeFor},
    *,
};
use std::{
    io::{Read, Write},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// By absolute path: a name looked up on `PATH` could hand the key to any program that a
/// caller's environment puts first.
const SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";
const CALL_LIMIT: Duration = Duration::from_secs(10);
/// Far above what systemd writes for one key, with or without a TPM.
const MAX_CREDENTIAL_BYTES: u64 = 64 * 1024;
const BACKEND: &str = "system-credential";

pub struct SystemCredential {
    program: PathBuf,
    limit: Duration,
    names: SlotNames,
}

impl Default for SystemCredential {
    fn default() -> Self {
        // Lets a test of the whole `ck-auth` program put a stand-in in place. A release
        // build has neither this code nor the variable's name in it.
        #[cfg(all(debug_assertions, feature = "test-support"))]
        if let Some(program) = std::env::var_os("CK_TEST_SYSTEMD_CREDS") {
            return Self::with_program(program, CALL_LIMIT);
        }
        Self {
            program: SYSTEMD_CREDS.into(),
            limit: CALL_LIMIT,
            names: SlotNames::default(),
        }
    }
}

fn refused(reason: impl ToString) -> MasterKeyError {
    unavailable(BACKEND, reason)
}

/// `<service>.<account>` as in the other stores, except that systemd refuses a colon in
/// the name of a credential, and the service has one.
fn credential_name(names: &SlotNames, dir: &Path, slot: KeySlot) -> Result<String, MasterKeyError> {
    let service = names.service(dir)?.replace(':', "-");
    Ok(format!("{service}.{}", KeychainCli::account_for(slot)))
}

fn file_name(names: &SlotNames, slot: KeySlot) -> String {
    names.file(&KeychainCli::account_for(slot), ".cred")
}

/// Whether the key file was made for the folder that the vault is in now.
pub(in crate::resolver) fn made_for(dir: &Path, names: &SlotNames) -> MadeFor {
    let folder = KeyFolder::for_vault(dir);
    folder.map_or(MadeFor::Unknown, |folder| {
        folder.made_for(&file_name(names, KeySlot::Current))
    })
}

impl SystemCredential {
    pub(in crate::resolver) fn install_recovered(
        &self,
        dir: &Path,
        key: &MasterKey,
    ) -> Result<(), super::super::RecoveryCustodyError> {
        use super::super::{
            recovery_custody::{recovery_slot, RecoverySlot},
            KeySource,
            RecoveryCustodyError::{CustodyChanged, Unavailable},
        };

        let convert = |error| match error {
            MasterKeyError::KeySourceInvalid(_) => CustodyChanged,
            _ => Unavailable,
        };
        let current = KeySlot::Current;
        let name = credential_name(&self.names, dir, current).map_err(convert)?;
        let file = file_name(&self.names, current);
        let folder = KeyFolder::for_vault(dir).map_err(convert)?;
        let sealed = self.encrypt(&name, key).map_err(convert)?;
        let opened = self.decrypt(&name, sealed.to_vec()).map_err(convert)?;
        if !bool::from(opened.as_bytes().ct_eq(key.as_bytes())) {
            return Err(Unavailable);
        }
        let read =
            |slot| recovery_slot(&KeySource::SystemCredential, key, self.load_slot(dir, slot));
        let current = read(current)?;
        if read(KeySlot::Next)? == RecoverySlot::Unavailable {
            return Err(Unavailable);
        }
        match current {
            RecoverySlot::Matching => return Ok(()),
            RecoverySlot::Unavailable => return Err(Unavailable),
            RecoverySlot::Unopenable => {
                self.names.check(dir).map_err(convert)?;
                let bytes = folder
                    .read(&file, MAX_CREDENTIAL_BYTES)
                    .map_err(convert)?
                    .ok_or(Unavailable)?;
                folder
                    .copy_from_checked(&folder, &file, &format!("{file}.unopened"), &bytes, || {
                        self.names.check(dir)
                    })
                    .map_err(convert)?;
            }
            RecoverySlot::Empty => {}
        }
        folder
            .replace_checked(&file, &sealed, || self.names.check(dir))
            .map_err(convert)
    }

    pub(in crate::resolver) fn named(names: SlotNames) -> Self {
        Self {
            names,
            ..Self::default()
        }
    }

    /// Run another program in place of systemd's.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_program(program: impl Into<PathBuf>, limit: Duration) -> Self {
        Self {
            program: program.into(),
            limit,
            names: SlotNames::default(),
        }
    }

    fn encrypt(&self, name: &str, key: &MasterKey) -> Result<Zeroizing<Vec<u8>>, MasterKeyError> {
        // The name stands inside the encrypted text as well, so that opening another
        // slot's or another vault's file can't pass for opening this one.
        let encoded = super::super::encode_hex_key(key);
        let mut plain = Zeroizing::new(Vec::with_capacity(name.len() + encoded.len() + 2));
        plain.extend_from_slice(name.as_bytes());
        plain.push(b'\n');
        plain.extend_from_slice(encoded.as_bytes());
        plain.push(b'\n');
        let sealed = self.run("encrypt", name, plain)?;
        let text = |b: &u8| b.is_ascii_alphanumeric() || b"+/=\r\n".contains(b);
        if sealed.is_empty() || !sealed.iter().all(text) {
            return Err(refused(
                "systemd-creds answered with something that isn't a credential",
            ));
        }
        Ok(sealed)
    }

    fn decrypt(&self, name: &str, sealed: Vec<u8>) -> Result<MasterKey, MasterKeyError> {
        let plain = self.run("decrypt", name, Zeroizing::new(sealed))?;
        let key = plain
            .strip_prefix(name.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"\n"))
            .ok_or_else(|| refused("systemd-creds answered with a different credential"))?;
        decode_secret(key)
    }

    fn run(
        &self,
        verb: &str,
        name: &str,
        input: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, MasterKeyError> {
        let mut child = Command::new(&self.program)
            .args([verb, "--user", &format!("--name={name}"), "-", "-"])
            // systemd-creds asks the system's own service and needs nothing from the
            // caller, whose variables could change what it does.
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // With a process group of its own it can't read from the person's terminal:
            // a question stops it, and the limit below ends it.
            .process_group(0)
            .spawn()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => refused("this system has no systemd-creds"),
                _ => refused(format!("systemd-creds could not be started: {e}")),
            })?;
        let deadline = Deadline {
            started: Instant::now(),
            limit: self.limit,
        };
        let mut stdin = child.stdin.take().expect("stdin was piped");
        std::thread::spawn(move || {
            // A child that stops reading shows in its exit status or in the limit.
            let _ = stdin.write_all(&input);
        });
        let output = collect(child.stdout.take().expect("stdout was piped"));
        let errors = collect(child.stderr.take().expect("stderr was piped"));

        let result = (|| {
            let output = receive(&output, &deadline)?;
            let errors = receive(&errors, &deadline)?;
            Some((output, errors, wait(&mut child, &deadline)?))
        })();
        let Some((output, errors, status)) = result else {
            end(&mut child);
            return Err(refused(format!(
                "systemd-creds did not answer within {} seconds",
                self.limit.as_secs()
            )));
        };
        if !status.success() {
            return Err(refused(match told(&errors) {
                Some(line) => format!("systemd-creds refused to {verb}: {line}"),
                None => format!("systemd-creds refused to {verb} ({status})"),
            }));
        }
        if output.len() as u64 > MAX_CREDENTIAL_BYTES {
            return Err(refused("systemd-creds answered with too much"));
        }
        Ok(output)
    }
}

type Collected = mpsc::Receiver<Zeroizing<Vec<u8>>>;

fn collect(pipe: impl Read + Send + 'static) -> Collected {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        // Reserve the most that is read: growing would leave copies of the key behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CREDENTIAL_BYTES as usize + 1));
        let mut pipe = pipe.take(MAX_CREDENTIAL_BYTES + 1);
        if pipe.read_to_end(&mut bytes).is_ok() {
            let _ = send.send(bytes);
        }
    });
    receive
}

struct Deadline {
    started: Instant,
    limit: Duration,
}

impl Deadline {
    /// The time that is left, or `None` once the limit is reached.
    fn left(&self, now: Instant) -> Option<Duration> {
        self.limit
            .checked_sub(now.saturating_duration_since(self.started))
            .filter(|left| !left.is_zero())
    }
}

fn receive(from: &Collected, deadline: &Deadline) -> Option<Zeroizing<Vec<u8>>> {
    from.recv_timeout(deadline.left(Instant::now())?).ok()
}

/// Its output has ended, so the child is about to exit.
fn wait(child: &mut Child, deadline: &Deadline) -> Option<std::process::ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if deadline.left(Instant::now()).is_some() => {
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => return None,
        }
    }
}

/// End the child with everything it started, and collect it.
fn end(child: &mut Child) {
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// The last line the child wrote to stderr, for a person to read. A line that could carry
/// key material is left out.
fn told(errors: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(errors);
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    let mut run = 0;
    let looks_like_a_key = line.chars().any(|c| {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        run >= 32
    });
    (!looks_like_a_key).then(|| {
        line.trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect()
    })
}

impl MasterKeyStore for SystemCredential {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        let name = credential_name(&self.names, dir, slot)?;
        let Some(sealed) =
            KeyFolder::for_vault(dir)?.read(&file_name(&self.names, slot), MAX_CREDENTIAL_BYTES)?
        else {
            return Ok(None);
        };
        self.decrypt(&name, sealed).map(Some)
    }

    fn store_slot(&self, dir: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        let name = credential_name(&self.names, dir, slot)?;
        let file = file_name(&self.names, slot);
        let folder = KeyFolder::for_vault(dir)?;
        let sealed = self.encrypt(&name, key)?;
        // Open it again before it replaces the slot's file: a rotation overwrites the
        // only other copy of this key next.
        let opened = self.decrypt(&name, sealed.to_vec())?;
        if !bool::from(opened.as_bytes().ct_eq(key.as_bytes())) {
            return Err(refused("systemd-creds did not give back the same key"));
        }
        // A file that doesn't open here although the system does its work comes from
        // another computer or account. Keep it under another name.
        match self.load_slot(dir, slot) {
            Err(error) if self.names.scope().is_some() => return Err(error),
            Err(MasterKeyError::NativeStoreUnavailable { .. }) => {
                self.names.check(dir)?;
                folder.keep_as(&file, &format!("{file}.unopened"))?;
            }
            _ => {}
        }
        self.names.check(dir)?;
        folder.replace_checked(&file, &sealed, || self.names.check(dir))
    }

    fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        self.names.check(dir)?;
        KeyFolder::for_vault(dir)?.remove(&file_name(&self.names, slot))
    }
}

#[cfg(test)]
#[path = "system_credential_tests.rs"]
mod tests;
