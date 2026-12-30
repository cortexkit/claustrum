use super::{
    valid_program_path, ProgramFileIdentity, ProgramReadError, ProgramReadSource, ProgramReading,
    ProgramRefusal,
};
use rustix::fs::{open, Mode, OFlags};
use secret_rules::program_place::{
    program_place, Platform, ProgramFacts, HEAD_BYTES, RULE_VERSION,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_PROGRAM_FILE_BYTES: u64 = 1 << 30;
const PROGRAM_READ_TIME_LIMIT: Duration = Duration::from_secs(10);
const MAX_PROGRAM_READS: usize = 4;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum ReadKey {
    List,
    Place(String),
    Check(String),
}

#[derive(Default)]
struct ReadSlots(Mutex<HashSet<ReadKey>>);

struct ReadSlot {
    slots: Arc<ReadSlots>,
    key: ReadKey,
}

impl Drop for ReadSlot {
    fn drop(&mut self) {
        self.slots.0.lock().unwrap().remove(&self.key);
    }
}

impl ReadSlots {
    fn try_take(self: &Arc<Self>, key: ReadKey) -> Option<ReadSlot> {
        let mut active = self.0.lock().unwrap();
        if active.len() >= MAX_PROGRAM_READS || active.contains(&key) {
            return None;
        }
        active.insert(key.clone());
        Some(ReadSlot {
            slots: Arc::clone(self),
            key,
        })
    }
}

async fn run_worker(
    slots: &Arc<ReadSlots>,
    key: ReadKey,
    work: impl FnOnce(Instant) -> Result<ProgramReading, ProgramReadError> + Send + 'static,
) -> Result<ProgramReading, ProgramReadError> {
    let slot = slots.try_take(key).ok_or(ProgramReadError::Busy)?;
    let deadline = Instant::now() + PROGRAM_READ_TIME_LIMIT;
    let wait = tokio::time::sleep(PROGRAM_READ_TIME_LIMIT);
    let worker = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work(deadline)
    });
    // Dropping a join handle does not stop a filesystem syscall. It keeps its slot
    // until the worker returns, even if the request times out or is cancelled.
    tokio::select! {
        biased;
        _ = wait => Ok(ProgramReading::refused(ProgramRefusal::Unreadable)),
        result = worker => result.unwrap_or_else(|_| Ok(ProgramReading::refused(ProgramRefusal::Unreadable))),
    }
}

fn read_lane(path: &str, source: ProgramReadSource<'_>) -> (&'static Arc<ReadSlots>, ReadKey) {
    static FOREGROUND: OnceLock<Arc<ReadSlots>> = OnceLock::new();
    static LIST: OnceLock<Arc<ReadSlots>> = OnceLock::new();
    match source {
        // All lists share one key, even past the deadline if the syscall
        // hasn't returned. Foreground operations never need that slot.
        ProgramReadSource::List => (LIST.get_or_init(Arc::default), ReadKey::List),
        ProgramReadSource::Place(id) => (
            FOREGROUND.get_or_init(Arc::default),
            ReadKey::Place(id.to_owned()),
        ),
        ProgramReadSource::Check => (
            FOREGROUND.get_or_init(Arc::default),
            ReadKey::Check(path.to_owned()),
        ),
    }
}

pub(super) async fn read_program_path(
    path: &str,
    source: ProgramReadSource<'_>,
    cached: Option<&ProgramReading>,
) -> Result<ProgramReading, ProgramReadError> {
    let (slots, key) = read_lane(path, source);
    let path = path.to_owned();
    let cached = cached.cloned();
    run_worker(slots, key, move |deadline| {
        observe(&path, cached.as_ref(), || Instant::now() >= deadline)
    })
    .await
}

fn platform() -> Platform {
    #[cfg(target_os = "linux")]
    {
        Platform::Linux
    }
    #[cfg(target_os = "macos")]
    {
        Platform::MacOs
    }
}

fn identity(meta: &Metadata) -> ProgramFileIdentity {
    ProgramFileIdentity {
        device: meta.dev(),
        inode: meta.ino(),
        size: meta.size(),
        ctime: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    }
}

fn check_size(size: u64) -> Result<(), ProgramRefusal> {
    if size > MAX_PROGRAM_FILE_BYTES {
        return Err(ProgramRefusal::TooLarge);
    }
    Ok(())
}

fn raises_rights(opened: &File, meta: &Metadata) -> io::Result<bool> {
    if meta.mode() & 0o6000 != 0 {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0u8; 1];
        match rustix::fs::fgetxattr(opened, "security.capability", &mut buf[..]) {
            Ok(_) | Err(rustix::io::Errno::RANGE) => Ok(true),
            Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = opened;
        Ok(false)
    }
}

enum InspectError {
    Refusal(ProgramRefusal),
    Changed,
}

impl From<ProgramRefusal> for InspectError {
    fn from(reason: ProgramRefusal) -> Self {
        Self::Refusal(reason)
    }
}

impl From<io::Error> for InspectError {
    fn from(_: io::Error) -> Self {
        Self::Refusal(ProgramRefusal::Unreadable)
    }
}

fn before_deadline(expired: &impl Fn() -> bool) -> Result<(), InspectError> {
    if expired() {
        return Err(ProgramRefusal::Unreadable.into());
    }
    Ok(())
}

fn observe(
    chosen: &str,
    cached: Option<&ProgramReading>,
    expired: impl Fn() -> bool,
) -> Result<ProgramReading, ProgramReadError> {
    let mut reading = ProgramReading::refused(ProgramRefusal::Unreadable);
    match inspect(chosen, cached, &expired, &mut reading) {
        Ok(()) => Ok(reading),
        Err(InspectError::Refusal(reason)) => {
            reading.refusal = Some(reason);
            Ok(reading)
        }
        Err(InspectError::Changed) => Err(ProgramReadError::ChangedDuringRead),
    }
}

fn inspect(
    chosen: &str,
    cached: Option<&ProgramReading>,
    expired: &impl Fn() -> bool,
    reading: &mut ProgramReading,
) -> Result<(), InspectError> {
    before_deadline(expired)?;
    let resolved = fs::canonicalize(chosen).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => ProgramRefusal::Missing,
        _ => ProgramRefusal::Unreadable,
    })?;
    let file = resolved
        .to_str()
        .filter(|path| valid_program_path(path))
        .ok_or(ProgramRefusal::PathUnsafe)?;
    reading.file = Some(file.to_owned());

    before_deadline(expired)?;
    let fd = open(
        &resolved,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| match err {
        rustix::io::Errno::NOENT | rustix::io::Errno::LOOP => InspectError::Changed,
        _ => ProgramRefusal::Unreadable.into(),
    })?;
    let mut opened = File::from(fd);
    before_deadline(expired)?;
    let meta = opened.metadata()?;
    let found = identity(&meta);
    reading.identity = Some(found);
    let regular = meta.is_file();

    let mut head = Vec::new();
    let mut hash = None;
    let mut raises = false;
    let reuse = cached.filter(|cached| {
        cached.rule_version == RULE_VERSION
            && cached.file.as_deref() == Some(file)
            && cached.identity == Some(found)
            && cached.sha256.is_some()
    });
    if regular {
        check_size(found.size)?;
        if reuse.is_none() {
            before_deadline(expired)?;
            raises = raises_rights(&opened, &meta)?;
            hash = Some(read_content(&mut opened, found.size, &mut head, expired)?);
        }
    }

    // The fd supplies every file fact; check that it stayed unchanged and still
    // names the same resolved file before returning those facts to the caller.
    before_deadline(expired)?;
    if fs::canonicalize(chosen).ok().as_ref() != Some(&resolved) {
        return Err(InspectError::Changed);
    }
    before_deadline(expired)?;
    let named = fs::metadata(&resolved).map_err(|_| InspectError::Changed)?;
    before_deadline(expired)?;
    if identity(&opened.metadata()?) != found || identity(&named) != found {
        return Err(InspectError::Changed);
    }
    before_deadline(expired)?;
    if let Some(cached) = reuse.filter(|_| regular) {
        reading.sha256.clone_from(&cached.sha256);
        reading.refusal = cached.refusal;
    } else {
        reading.sha256 = hash;
        reading.refusal = program_place(&ProgramFacts {
            platform: platform(),
            chosen,
            resolved: file,
            regular_file: regular,
            executable: meta.mode() & 0o111 != 0,
            raises_rights: raises,
            head: &head,
        })
        .err()
        .map(ProgramRefusal::Rule);
    }
    Ok(())
}

fn read_content(
    opened: &mut File,
    mut remaining: u64,
    head: &mut Vec<u8>,
    expired: &impl Fn() -> bool,
) -> Result<String, InspectError> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    // The post-read metadata check catches growth without probing beyond the
    // original size (including when the file is exactly at the byte limit).
    while remaining != 0 {
        before_deadline(expired)?;
        let limit = remaining.min(buffer.len() as u64) as usize;
        let count = match opened.read(&mut buffer[..limit]) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        before_deadline(expired)?;
        if count == 0 {
            return Err(InspectError::Changed);
        }
        remaining -= count as u64;
        head.extend_from_slice(&buffer[..count.min(HEAD_BYTES - head.len())]);
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests;
