use std::path::{Path, PathBuf};

/// The destination may not exist yet, so resolve just the directory for the expected path.
pub fn printed_destination(dest: &Path) -> PathBuf {
    dest.parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join(dest.file_name().unwrap())
}
