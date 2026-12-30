//! Read the supervisor's machine identity without opening a vault.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

pub fn read_machine_id(data_home: &Path) -> Option<String> {
    let path = data_home.join("cortexkit").join("machine-id");
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let file = open_id(&path)?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(34).read_to_end(&mut bytes).ok()?;
    let id = std::str::from_utf8(bytes.strip_suffix(b"\n").unwrap_or(&bytes)).ok()?;
    crate::federation::is_lower_hex_16_bytes(id).then(|| id.to_owned())
}

#[cfg(unix)]
fn open_id(path: &Path) -> Option<File> {
    use rustix::fs::{open, Mode, OFlags};
    open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .ok()
    .map(File::from)
}

#[cfg(windows)]
fn open_id(path: &Path) -> Option<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()
}

#[cfg(not(any(unix, windows)))]
fn open_id(_path: &Path) -> Option<File> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_place_machine_id_reads_only_a_local_regular_id_file() {
        let home = crate::test_support::TestTempDir::new("program-machine-id");
        let path = home.join("cortexkit/machine-id");
        fs::create_dir(path.parent().unwrap()).unwrap();
        assert_eq!(read_machine_id(&home), None);
        let id = "0123456789abcdef0123456789abcdef";
        for valid in [id.to_owned(), format!("{id}\n")] {
            fs::write(&path, valid).unwrap();
            assert_eq!(read_machine_id(&home).as_deref(), Some(id));
        }
        for invalid in [
            id[..31].to_owned(),
            id.to_uppercase(),
            format!("{id}\n\n"),
            format!("{id}\nabc"),
        ] {
            fs::write(&path, invalid).unwrap();
            assert_eq!(read_machine_id(&home), None);
        }
        fs::remove_file(&path).unwrap();
        #[cfg(unix)]
        {
            let target = home.join("outside");
            fs::write(&target, id).unwrap();
            std::os::unix::fs::symlink(target, &path).unwrap();
            assert_eq!(read_machine_id(&home), None);
            fs::remove_file(&path).unwrap();
        }
        fs::create_dir(&path).unwrap();
        assert_eq!(read_machine_id(&home), None);
    }
}
