//! Inspect a program without running it or keeping a store transaction open.

use icu_properties::{props, CodePointMapData, CodePointSetData};
use secret_rules::program_place::Refused;
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

const MAX_PROGRAM_PATH_BYTES: usize = 1024;

/// Validate the spelling on the card, without normalizing the chosen path.
pub fn valid_program_path(path: &str) -> bool {
    let segments = |c| c == '/' || (cfg!(windows) && c == '\\');
    Path::new(path).is_absolute()
        && path.len() <= MAX_PROGRAM_PATH_BYTES
        && !path.split(segments).any(|s| matches!(s, "." | ".."))
        && !path.chars().any(unreadable_program_card_character)
}

pub(crate) fn unreadable_program_card_character(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || c == '\u{2800}'
        || CodePointMapData::<props::GeneralCategory>::new().get(c)
            == props::GeneralCategory::Format
        || CodePointSetData::new::<props::DefaultIgnorableCodePoint>().contains(c)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramRefusal {
    Missing,
    Unreadable,
    TooLarge,
    PathUnsafe,
    Rule(Refused),
}

impl ProgramRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
            Self::TooLarge => "too_large",
            Self::PathUnsafe => "path_unsafe",
            Self::Rule(reason) => reason.code(),
        }
    }

    pub(crate) fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "missing" => Self::Missing,
            "unreadable" => Self::Unreadable,
            "too_large" => Self::TooLarge,
            "path_unsafe" => Self::PathUnsafe,
            _ => Self::Rule(Refused::from_code(code)?),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramReadError {
    InvalidPath,
    UnsupportedPlatform,
    ChangedDuringRead,
    /// No worker was started. Report `unreadable`, but do not replace the cache.
    Busy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProgramFileIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

/// The facts from one inspection, independent of any confirmation or request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramReading {
    pub(crate) file: Option<String>,
    pub(crate) identity: Option<ProgramFileIdentity>,
    pub(crate) sha256: Option<String>,
    pub(crate) rule_version: u32,
    pub(crate) refusal: Option<ProgramRefusal>,
}

impl ProgramReading {
    pub fn file(&self) -> Option<&str> {
        self.file.as_deref()
    }

    pub fn identity(&self) -> Option<ProgramFileIdentity> {
        self.identity
    }

    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }

    pub fn refusal(&self) -> Option<ProgramRefusal> {
        self.refusal
    }

    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    pub(crate) fn refused(reason: ProgramRefusal) -> Self {
        Self {
            file: None,
            identity: None,
            sha256: None,
            rule_version: secret_rules::program_place::RULE_VERSION,
            refusal: Some(reason),
        }
    }
}

/// Read a chosen path afresh, without touching any place or its cache.
pub async fn check_program_path(path: &str) -> Result<ProgramReading, ProgramReadError> {
    read_program_path(path, ProgramReadSource::Check, None).await
}

pub(crate) enum ProgramReadSource<'a> {
    Check,
    Place(&'a str),
    List,
}

pub(crate) struct RequestPaths {
    pub program: String,
    pub written: String,
    /// Chosen paths and their confirmed resolved paths, in place-id order.
    pub places: Vec<(String, String)>,
    /// A successful observation of these same names on an open request.
    pub cached: Option<ProgramReading>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestReadError {
    // Only the native reader compares the caller's file with the approved places.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Stale,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    NotListed,
    Refused(ProgramRefusal),
}

pub(crate) struct RequestReadings {
    pub written: Result<ProgramReading, RequestReadError>,
    /// Only paths actually observed get a reading; never copy the verdict for `written`.
    pub places: Vec<Option<ProgramReading>>,
}

pub(crate) async fn read_request_paths(paths: RequestPaths) -> RequestReadings {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        unix::read_request_paths(paths).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (paths.program, paths.written, paths.places, paths.cached);
        RequestReadings {
            written: Err(RequestReadError::Refused(ProgramRefusal::Unreadable)),
            places: Vec::new(),
        }
    }
}

pub(crate) async fn read_program_path(
    path: &str,
    source: ProgramReadSource<'_>,
    cached: Option<&ProgramReading>,
) -> Result<ProgramReading, ProgramReadError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if !valid_program_path(path) {
            return Err(ProgramReadError::InvalidPath);
        }
        unix::read_program_path(path, source, cached).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        if let ProgramReadSource::Place(place_id) = source {
            let _ = place_id;
        }
        let _ = (path, cached);
        Err(ProgramReadError::UnsupportedPlatform)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn program_path_accepts_1024_bytes_without_normalizing_and_refuses_1025() {
        // A Unicode scalar counts by its UTF-8 bytes, not as one character.
        let last = format!("/é{}", "x".repeat(1021));
        assert!(valid_program_path(&last));
        assert!(!valid_program_path(&(last + "x")));
        assert!(valid_program_path("/share//my tools/.tool"));
        for path in [
            "",
            "relative",
            "/a/./b",
            "/a/../b",
            "/a/.",
            "/a/..",
            "/a\nb",
            "/a\u{85}b",
            "/a\u{a0}b",
            "/a\u{200b}b",
            "/a\u{202e}b",
            "/a\u{2800}b",
            "/a\u{3164}b",
            "/a\u{fe0f}b",
        ] {
            assert!(!valid_program_path(path), "{path:?}");
        }
    }
}
