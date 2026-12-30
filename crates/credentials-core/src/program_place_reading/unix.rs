use super::{
    valid_program_path, ProgramFileIdentity, ProgramReadError, ProgramReadSource, ProgramReading,
    ProgramRefusal, RequestPaths, RequestReadError, RequestReadings,
};
use rustix::fs::{open, Mode, OFlags};
use secret_rules::program_place::{
    program_place, Platform, ProgramFacts, HEAD_BYTES, RULE_VERSION,
};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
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
    Request,
}

#[derive(Default)]
struct ReadSlots(Mutex<Vec<ReadKey>>);

struct ReadSlot {
    slots: Arc<ReadSlots>,
    key: ReadKey,
}

impl Drop for ReadSlot {
    fn drop(&mut self) {
        let mut active = self.slots.0.lock().unwrap();
        let index = active.iter().position(|key| key == &self.key).unwrap();
        active.swap_remove(index);
    }
}

impl ReadSlots {
    fn try_take(self: &Arc<Self>, key: ReadKey) -> Option<ReadSlot> {
        let mut active = self.0.lock().unwrap();
        if active.len() >= MAX_PROGRAM_READS || (key != ReadKey::Request && active.contains(&key)) {
            return None;
        }
        active.push(key.clone());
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
    run_bounded_worker(slots, key, work, || {
        Ok(ProgramReading::refused(ProgramRefusal::Unreadable))
    })
    .await
    .unwrap_or(Err(ProgramReadError::Busy))
}

async fn run_bounded_worker<T: Send + 'static>(
    slots: &Arc<ReadSlots>,
    key: ReadKey,
    work: impl FnOnce(Instant) -> T + Send + 'static,
    unreadable: impl FnOnce() -> T,
) -> Option<T> {
    let slot = slots.try_take(key)?;
    let deadline = Instant::now() + PROGRAM_READ_TIME_LIMIT;
    let wait = tokio::time::sleep(PROGRAM_READ_TIME_LIMIT);
    let worker = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work(deadline)
    });
    // Dropping a join handle does not stop a filesystem syscall. It keeps its slot
    // until the worker returns, even if the request times out or is cancelled.
    Some(tokio::select! {
        biased;
        _ = wait => unreadable(),
        result = worker => result.unwrap_or_else(|_| unreadable()),
    })
}

static FOREGROUND: OnceLock<Arc<ReadSlots>> = OnceLock::new();

fn read_lane(path: &str, source: ProgramReadSource<'_>) -> (&'static Arc<ReadSlots>, ReadKey) {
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

pub(super) async fn read_request_paths(paths: RequestPaths) -> RequestReadings {
    let unreadable = || RequestReadings {
        written: Err(RequestReadError::Refused(ProgramRefusal::Unreadable)),
        places: Vec::new(),
    };
    run_bounded_worker(
        FOREGROUND.get_or_init(Arc::default),
        ReadKey::Request,
        move |deadline| observe_request(&paths, || Instant::now() >= deadline),
        unreadable,
    )
    .await
    .unwrap_or_else(unreadable)
}

fn observe_request(paths: &RequestPaths, expired: impl Fn() -> bool) -> RequestReadings {
    let mut places = vec![None; paths.places.len()];
    let written = inspect_request(paths, &expired, &mut places);
    RequestReadings { written, places }
}

fn inspect_request(
    paths: &RequestPaths,
    expired: &impl Fn() -> bool,
    places: &mut [Option<ProgramReading>],
) -> Result<ProgramReading, RequestReadError> {
    use RequestReadError as E;
    let program = Path::new(&paths.program);
    let written = match resolve(&paths.written, expired).map_err(request_error)? {
        Ok(file) if file.as_os_str() != program.as_os_str() => return Err(E::Stale),
        Ok(file) => file,
        Err(error) => {
            let reason = resolution_refusal(&error);
            let listed = paths
                .places
                .iter()
                .any(|(chosen, confirmed)| *chosen == paths.written || *confirmed == paths.program);
            for ((chosen, _), reading) in paths.places.iter().zip(places) {
                if chosen == &paths.written {
                    *reading = Some(ProgramReading::refused(reason));
                }
            }
            // A dangling link is an entry the caller can see, but not a usable file.
            let reason = if error.kind() == io::ErrorKind::NotADirectory {
                ProgramRefusal::Missing
            } else if reason == ProgramRefusal::Missing
                && fs::symlink_metadata(&paths.written).is_ok()
            {
                ProgramRefusal::Unreadable
            } else {
                reason
            };
            return Err(if listed {
                E::Refused(reason)
            } else {
                E::NotListed
            });
        }
    };

    let mut names = vec![Observation::new(&paths.written, paths.cached.as_ref())];
    let mut candidates = Vec::new();
    for (i, (chosen, _)) in paths.places.iter().enumerate() {
        let resolved = if chosen == &paths.written {
            Ok(written.clone())
        } else {
            resolve(chosen, expired).map_err(request_error)?
        };
        match resolved {
            Ok(file) if file == written => {
                candidates.push(i);
                names.push(Observation::new(chosen, paths.cached.as_ref()));
            }
            Ok(_) => (),
            Err(error) => places[i] = Some(ProgramReading::refused(resolution_refusal(&error))),
        }
    }
    if candidates.is_empty() {
        return Err(E::NotListed);
    }

    if let Err(error) = inspect_resolved(&written, expired, &mut names) {
        match error {
            InspectError::Changed => return Err(E::Stale),
            InspectError::Refusal(reason) => {
                for name in &mut names {
                    name.reading.refusal = Some(reason);
                }
            }
        }
    }
    let mut names = names.into_iter();
    let written = names.next().expect("written is always inspected").reading;
    for (index, observation) in candidates.into_iter().zip(names) {
        places[index] = Some(observation.reading);
    }
    match written.refusal {
        Some(reason) => Err(E::Refused(reason)),
        None => Ok(written),
    }
}

fn request_error(error: InspectError) -> RequestReadError {
    match error {
        InspectError::Refusal(reason) => RequestReadError::Refused(reason),
        InspectError::Changed => RequestReadError::Stale,
    }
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
    let mut observation = Observation::new(chosen, cached);
    let result = resolve(chosen, &expired).and_then(|resolved| {
        let resolved = resolved.map_err(|error| resolution_refusal(&error))?;
        inspect_resolved(&resolved, &expired, std::slice::from_mut(&mut observation))
    });
    let mut reading = observation.reading;
    match result {
        Ok(()) => Ok(reading),
        Err(InspectError::Refusal(reason)) => {
            reading.refusal = Some(reason);
            Ok(reading)
        }
        Err(InspectError::Changed) => Err(ProgramReadError::ChangedDuringRead),
    }
}

fn resolve(chosen: &str, expired: &impl Fn() -> bool) -> Result<io::Result<PathBuf>, InspectError> {
    before_deadline(expired)?;
    Ok(fs::canonicalize(chosen))
}

fn resolution_refusal(error: &io::Error) -> ProgramRefusal {
    match error.kind() {
        io::ErrorKind::NotFound => ProgramRefusal::Missing,
        _ => ProgramRefusal::Unreadable,
    }
}

struct Observation<'a> {
    chosen: &'a str,
    cached: Option<&'a ProgramReading>,
    reading: ProgramReading,
}

impl<'a> Observation<'a> {
    fn new(chosen: &'a str, cached: Option<&'a ProgramReading>) -> Self {
        Self {
            chosen,
            cached,
            reading: ProgramReading::refused(ProgramRefusal::Unreadable),
        }
    }
}

fn inspect_resolved(
    resolved: &Path,
    expired: &impl Fn() -> bool,
    observations: &mut [Observation<'_>],
) -> Result<(), InspectError> {
    let file = resolved
        .to_str()
        .filter(|path| valid_program_path(path))
        .ok_or(ProgramRefusal::PathUnsafe)?;
    for observation in &mut *observations {
        observation.reading.file = Some(file.to_owned());
    }

    before_deadline(expired)?;
    let fd = open(
        resolved,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| match err {
        rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            InspectError::Changed
        }
        _ => ProgramRefusal::Unreadable.into(),
    })?;
    let mut opened = File::from(fd);
    before_deadline(expired)?;
    let meta = opened.metadata()?;
    let found = identity(&meta);
    for observation in &mut *observations {
        observation.reading.identity = Some(found);
        observation.cached = observation.cached.filter(|cached| {
            cached.rule_version == RULE_VERSION
                && cached.file.as_deref() == Some(file)
                && cached.identity == Some(found)
                && cached.sha256.is_some()
        });
    }
    let regular = meta.is_file();

    let mut head = Vec::new();
    let mut hash = None;
    let mut raises = false;
    let mut content: Result<(), InspectError> = Ok(());
    if regular {
        content = (|| {
            check_size(found.size)?;
            if observations
                .iter()
                .any(|observation| observation.cached.is_none())
            {
                before_deadline(expired)?;
                raises = raises_rights(&opened, &meta)?;
                hash = Some(read_content(&mut opened, found.size, &mut head, expired)?);
            }
            Ok(())
        })();
    }
    if matches!(content, Err(InspectError::Changed)) {
        return content;
    }

    // The fd supplies every file fact; check that it stayed unchanged and still
    // names the same resolved file before returning those facts to the caller.
    for observation in &*observations {
        before_deadline(expired)?;
        if fs::canonicalize(observation.chosen).ok().as_deref() != Some(resolved) {
            return Err(InspectError::Changed);
        }
    }
    before_deadline(expired)?;
    let named = fs::metadata(resolved).map_err(|_| InspectError::Changed)?;
    before_deadline(expired)?;
    if identity(&opened.metadata()?) != found || identity(&named) != found {
        return Err(InspectError::Changed);
    }
    before_deadline(expired)?;
    content?;
    for observation in observations {
        let reading = &mut observation.reading;
        if let Some(cached) = observation.cached.filter(|_| regular && hash.is_none()) {
            reading.sha256.clone_from(&cached.sha256);
            reading.refusal = cached.refusal;
        } else {
            reading.sha256.clone_from(&hash);
            reading.refusal = program_place(&ProgramFacts {
                platform: platform(),
                chosen: observation.chosen,
                resolved: file,
                regular_file: regular,
                executable: meta.mode() & 0o111 != 0,
                raises_rights: raises,
                head: &head,
            })
            .err()
            .map(ProgramRefusal::Rule);
        }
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
