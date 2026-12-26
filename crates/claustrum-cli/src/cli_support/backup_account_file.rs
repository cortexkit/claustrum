//! Read the private account token file used to start backup recovery.

use std::{borrow::Cow, fs::File, io::Read, path::Path};
#[cfg(unix)]
use std::{fs, os::unix::fs::MetadataExt};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::secret::Secret;
#[cfg(unix)]
use rustix::fs::{open, Mode, OFlags};
use serde::Deserialize;

use crate::recovery_cli::RecoveryRefusal;

const MAX_ACCOUNT_FILE_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub(crate) struct BackupAccount {
    pub(crate) account_id: String,
    pub(crate) jwt: Secret<String>,
}

pub(crate) fn read_account_file(path: &Path) -> Result<BackupAccount, RecoveryRefusal> {
    let invalid = RecoveryRefusal::BackupAccountFileInvalid;
    let file = open_account_file(path)?;

    // Read one extra byte to detect growth past the limit after the metadata check.
    let mut bytes = Secret::new(Vec::with_capacity(MAX_ACCOUNT_FILE_BYTES + 1)).into_inner();
    file.take((MAX_ACCOUNT_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid)?;
    if bytes.len() > MAX_ACCOUNT_FILE_BYTES {
        return Err(invalid);
    }
    let jwt = std::str::from_utf8(&bytes).map_err(|_| invalid)?;
    let jwt = jwt
        .strip_suffix("\r\n")
        .or_else(|| jwt.strip_suffix('\n'))
        .unwrap_or(jwt);
    let account_bytes = account_bytes(jwt).ok_or(invalid)?;
    Ok(BackupAccount {
        account_id: format!("{:032x}", u128::from_be_bytes(account_bytes)),
        jwt: Secret::new(jwt.to_owned()),
    })
}

#[cfg(unix)]
fn open_account_file(path: &Path) -> Result<File, RecoveryRefusal> {
    let invalid = RecoveryRefusal::BackupAccountFileInvalid;
    check_metadata(&fs::symlink_metadata(path).map_err(|_| invalid)?)?;
    // A replacement symlink must not be followed, and a replacement FIFO must not
    // block the open before we can check the type of the opened file.
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| invalid)?;
    let file = File::from(fd);
    check_metadata(&file.metadata().map_err(|_| invalid)?)?;
    Ok(file)
}

#[cfg(windows)]
fn open_account_file(path: &Path) -> Result<File, RecoveryRefusal> {
    let invalid = RecoveryRefusal::BackupAccountFileInvalid;
    let file = subc_os::open_regular_nofollow(path).map_err(|_| invalid)?;
    subc_os::windows_acl::verify_owner_only(&file).map_err(|_| invalid)?;
    Ok(file)
}

#[cfg(unix)]
fn check_metadata(metadata: &fs::Metadata) -> Result<(), RecoveryRefusal> {
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_ACCOUNT_FILE_BYTES as u64
    {
        return Err(RecoveryRefusal::BackupAccountFileInvalid);
    }
    Ok(())
}

#[derive(Deserialize)]
struct Claims<'a> {
    #[serde(borrow)]
    sub: Cow<'a, str>,
}

fn account_bytes(jwt: &str) -> Option<[u8; 16]> {
    let mut segments = jwt.split('.');
    let (header, payload, signature) = (segments.next()?, segments.next()?, segments.next()?);
    if header.is_empty() || payload.is_empty() || signature.is_empty() || segments.next().is_some()
    {
        return None;
    }

    // Check the encoding of all three segments. Engram, not the CLI, verifies the signature.
    let mut decoded = Secret::new(vec![0; jwt.len()]).into_inner();
    URL_SAFE_NO_PAD.decode_slice(header, &mut decoded).ok()?;
    URL_SAFE_NO_PAD.decode_slice(signature, &mut decoded).ok()?;
    let len = URL_SAFE_NO_PAD.decode_slice(payload, &mut decoded).ok()?;
    let payload = &decoded[..len];
    // Serde also accepts sequences for structs, but JWT claims must be an object.
    if payload.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let claims: Claims<'_> = serde_json::from_slice(payload).ok()?;
    decode_ulid(&claims.sub)
}

fn decode_ulid(sub: &str) -> Option<[u8; 16]> {
    const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let bytes = sub.as_bytes();
    // A ULID has 130 encoded bits; the first two must be zero to fit in 128 bits.
    if bytes.len() != 26 || !matches!(bytes[0], b'0'..=b'7') {
        return None;
    }
    let mut value = 0u128;
    for byte in bytes {
        let digit = CROCKFORD.iter().position(|candidate| candidate == byte)?;
        value = (value << 5) | digit as u128;
    }
    Some(value.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::test_support::TestTempDir;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::{fs, io::Write, path::PathBuf};

    const VALID_ULID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const ACCOUNT_ID: &str = "01563e3ab5d3d6764c61efb99302bd5b";

    fn token_payload(payload: &str) -> String {
        format!("e30.{}.AA", URL_SAFE_NO_PAD.encode(payload))
    }

    fn token() -> String {
        token_payload(&format!(r#"{{"sub":"{VALID_ULID}"}}"#))
    }

    fn test_dir(label: &str) -> TestTempDir {
        TestTempDir::new(format!("backup-account-{label}-{}", std::process::id()))
    }

    fn private_file(dir: &TestTempDir, name: &str, contents: &str) -> PathBuf {
        let path = dir.join(name);
        cortexkit_lease::create_private_file(&path)
            .unwrap()
            .write_all(contents.as_bytes())
            .unwrap();
        path
    }

    fn assert_invalid(path: &Path) {
        assert!(matches!(
            read_account_file(path),
            Err(RecoveryRefusal::BackupAccountFileInvalid)
        ));
    }

    #[test]
    fn decodes_canonical_ulids_to_big_endian_bytes() {
        assert_eq!(
            decode_ulid(VALID_ULID),
            Some([
                0x01, 0x56, 0x3e, 0x3a, 0xb5, 0xd3, 0xd6, 0x76, 0x4c, 0x61, 0xef, 0xb9, 0x93, 0x02,
                0xbd, 0x5b,
            ])
        );
        assert_eq!(decode_ulid("7ZZZZZZZZZZZZZZZZZZZZZZZZZ"), Some([0xff; 16]));
    }

    #[test]
    fn rejects_ulid_overflow_aliases_lowercase_and_wrong_length() {
        assert!(decode_ulid("80000000000000000000000000").is_none());
        for alias in ['I', 'L', 'O', 'U'] {
            assert!(decode_ulid(&format!("{}{alias}", &VALID_ULID[..25])).is_none());
        }
        assert!(decode_ulid(&VALID_ULID.to_ascii_lowercase()).is_none());
        assert!(decode_ulid(&VALID_ULID[..25]).is_none());
        assert!(decode_ulid(&format!("{VALID_ULID}0")).is_none());
    }

    #[test]
    fn accepts_one_optional_line_ending_without_verifying_the_signature() {
        let dir = test_dir("line-ending");
        let jwt = token();
        for (i, ending) in ["", "\n", "\r\n"].into_iter().enumerate() {
            let path = private_file(&dir, &i.to_string(), &format!("{jwt}{ending}"));
            let account = read_account_file(&path).unwrap();
            assert_eq!(account.account_id, ACCOUNT_ID);
            assert!(account.jwt.expose() == &jwt);
            let debug = format!("{account:?}");
            assert!(debug.contains("<redacted>") && !debug.contains(&jwt));
        }
    }

    #[test]
    fn account_file_accepts_8192_bytes_and_refuses_8193() {
        let dir = test_dir("size");
        let jwt = token();
        let token = format!("{jwt}{}", "A".repeat(8191 - jwt.len()));
        let accepted = format!("{token}\n");
        let refused = format!("{token}\r\n");
        assert_eq!(accepted.len(), 8192);
        assert_eq!(refused.len(), 8193);
        let path = private_file(&dir, "accepted", &accepted);
        assert!(read_account_file(&path).unwrap().jwt.expose() == &token);
        assert_invalid(&private_file(&dir, "refused", &refused));
    }

    #[test]
    fn rejects_symlinks_nonregular_and_missing_files() {
        let dir = test_dir("file-type");
        #[cfg(unix)]
        {
            let target = private_file(&dir, "target", &token());
            let link = dir.join("link");
            symlink(target, &link).unwrap();
            assert_invalid(&link);
        }
        let folder = dir.join("folder");
        fs::create_dir(&folder).unwrap();
        assert_invalid(&folder);
        assert_invalid(&dir.join("missing"));
    }

    #[test]
    fn rejects_account_file_readable_by_others() {
        let dir = test_dir("mode");
        let path = private_file(&dir, "group-readable", &token());
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        #[cfg(windows)]
        subc_os::windows_acl::test_support::grant_everyone_read(&path);
        assert_invalid(&path);
    }

    #[test]
    fn rejects_malformed_token_lines_and_segments() {
        let dir = test_dir("token-shape");
        let jwt = token();
        for (i, malformed) in [
            String::new(),
            format!(" {jwt}"),
            format!("{jwt}\r"),
            format!("{jwt}\n\n"),
            format!("{jwt}\n{jwt}"),
            format!("{jwt}.AA"),
            format!("{jwt}=="),
            format!(".{}", jwt.split_once('.').unwrap().1),
            jwt.rsplit_once('.').unwrap().0.to_owned(),
            format!("{}.", jwt.rsplit_once('.').unwrap().0),
            format!("{jwt}+"),
            format!("{jwt}/"),
            format!("{jwt}AAA"),
            "e30..AA".into(),
        ]
        .into_iter()
        .enumerate()
        {
            assert_invalid(&private_file(&dir, &i.to_string(), &malformed));
        }
    }

    #[test]
    fn rejects_payload_without_a_canonical_string_sub_in_a_json_object() {
        let dir = test_dir("sub");
        for (i, payload) in [
            "not json",
            "{}",
            r#"{"sub":12}"#,
            r#"{"sub":"not-a-ulid"}"#,
            &format!(r#"["{VALID_ULID}"]"#),
        ]
        .into_iter()
        .enumerate()
        {
            assert_invalid(&private_file(&dir, &i.to_string(), &token_payload(payload)));
        }
    }
}
