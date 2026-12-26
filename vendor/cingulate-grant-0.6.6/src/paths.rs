//! Absolute paths as the computer that files them writes them.
//!
//! Only the text decides, never the system this code runs on: a path written on
//! a Windows computer is read on a phone or another computer, and has to be read
//! the same way there. No function here changes a path's spelling.

/// Whether `path` starts at `/`, a drive or a network share, without NUL.
///
/// A Windows path must have a capital drive letter (`C:\…`, also a whole drive
/// `C:\`, or `\\server\share\…`) and be free of everything that makes Windows
/// open another place than the one the text names: `.` and `..`, device names
/// (`\\?\`, `\\.\`) and a colon that names a stream inside the file. A path that
/// starts with `/` has no further checks here, so callers that need a length
/// limit check it themselves.
pub fn is_absolute(path: &str) -> bool {
    !path.contains('\0') && (path.starts_with('/') || WindowsPath::parse(path).is_some())
}

/// Whether two absolute paths name one place. Windows ignores case; paths with
/// `/` compare byte for byte.
///
/// Both Windows spellings of a drive letter name one place in a running program:
/// `C:\Src\App` and `c:\src\app` are the same folder, although a signed payload
/// may only write the capital letter (see [`is_absolute`]). A path that is no
/// plain Windows path — such as one with `..` or `/` separators — is compared
/// byte for byte with the other.
pub fn same_place(a: &str, b: &str) -> bool {
    if WindowsPath::parse_request(a).is_some() && WindowsPath::parse_request(b).is_some() {
        same_part(a, b)
    } else {
        a == b
    }
}

/// Whether a folder reported for a request can be read as an absolute folder.
///
/// A request's folder comes from a running program rather than a signed
/// payload, so its drive letter may be small. Any other text may be a spelling
/// of a folder that this check can't see, so [`crate::covers`] answers
/// `CannotTell` rather than `No` when this returns `false`.
pub(crate) fn is_request_folder(path: &str) -> bool {
    is_absolute(path) || WindowsPath::parse_request(path).is_some()
}

/// Whether one part of a path names an entry in the folder before it.
///
/// Only the empty part, `.` and `..` do not: `...` or `.git` are ordinary names.
/// Callers that split on `/` as well as `\` decide which separators apply.
pub fn is_plain_part(part: &str) -> bool {
    !matches!(part, "" | "." | "..")
}

fn same_part(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// A Windows path split into its root and the parts after it, read without
/// changing any letter.
///
/// [`WindowsPath::parse`] accepts only the one spelling a signed payload may
/// carry: a capital drive letter and plain parts separated by `\`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsPath<'a> {
    /// `C:\` or `\\server\share`.
    root: &'a str,
    parts: Vec<&'a str>,
}

impl<'a> WindowsPath<'a> {
    /// Reads `path` if it is a Windows drive path with a capital drive letter or
    /// a network share path, in canonical form. Returns `None` for `/` paths,
    /// lowercase drive letters and any part or separator [`is_absolute`]
    /// refuses.
    pub fn parse(path: &'a str) -> Option<Self> {
        Self::parse_with(path, false)
    }

    /// Reads a Windows folder reported by a running program, whose drive letter
    /// may be small. Signed payloads never use this form.
    pub(crate) fn parse_request(path: &'a str) -> Option<Self> {
        Self::parse_with(path, true)
    }

    fn parse_with(path: &'a str, lowercase_drive: bool) -> Option<Self> {
        let (root, rest) = match path.as_bytes() {
            [letter @ (b'A'..=b'Z' | b'a'..=b'z'), b':', b'\\', ..]
                if lowercase_drive || letter.is_ascii_uppercase() =>
            {
                let (root, rest) = path.split_at(3);
                // A drive is the one path that may end in a backslash.
                (root, (!rest.is_empty()).then_some(rest))
            }
            [b'\\', b'\\', ..] => {
                let mut parts = path[2..].splitn(3, '\\');
                let (server, share) = (parts.next()?, parts.next()?);
                // `\\?\` turns off Windows' own checks of the rest. `\\.\`, the
                // other device form, is no plain part.
                if server == "?" || !is_plain_part(server) || !is_plain_part(share) {
                    return None;
                }
                (&path[..2 + server.len() + 1 + share.len()], parts.next())
            }
            _ => return None,
        };
        let parts: Vec<_> = rest.map_or_else(Vec::new, |rest| rest.split('\\').collect());
        let drive = root.ends_with(":\\");
        let foreign = |text: &str| text.contains(['/', ':', '\0']);
        if (!drive && foreign(root))
            || parts
                .iter()
                .any(|part| !is_plain_part(part) || foreign(part))
        {
            return None;
        }
        Some(Self { root, parts })
    }

    /// The root of the path: `C:\` for a drive or `\\server\share` for a share.
    pub fn root(&self) -> &'a str {
        self.root
    }

    /// The parts after [`WindowsPath::root`], in order. Empty for a whole drive
    /// (`C:\`) or a share's top folder (`\\server\share`).
    pub fn parts(&self) -> &[&'a str] {
        &self.parts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_windows_paths_ignore_case() {
        assert!(same_place(r"C:\Src\App", r"C:\src\app"));
        assert!(same_place(r"\\Server\share\a", r"\\server\SHARE\a"));
        assert!(!same_place(r"C:\src\app", r"D:\src\app"));
        assert!(!same_place("/src/App", "/src/app"));
        assert!(same_place("/src/app", "/src/app"));
    }

    #[test]
    fn a_small_drive_letter_names_the_same_windows_place_but_is_no_payload_spelling() {
        assert!(same_place(r"C:\Src\App", r"c:\src\app"));
        assert!(same_place(r"c:\SRC\APP", r"C:\Src\App"));
        assert!(!same_place(r"C:\Src\App", r"c:\src\other"));
        assert!(same_place(r"C:\", r"c:\"));
        assert!(!is_absolute(r"c:\src\app"));
        assert!(WindowsPath::parse(r"c:\src\app").is_none());
        assert!(is_request_folder(r"c:\src\app"));
        // A path that cannot be read as one plain folder still compares only byte
        // for byte in `same_place` and is no readable request folder.
        assert!(!same_place(r"C:\Src\App", r"c:\src\..\app"));
        assert!(!is_request_folder(r"c:\src\..\app"));
    }

    #[test]
    fn a_windows_path_splits_into_its_root_and_plain_parts() {
        for (path, root, parts) in [
            (r"C:\", r"C:\", &[][..]),
            (r"C:\Users\zoe\demo", r"C:\", &["Users", "zoe", "demo"][..]),
            (r"\\server\share", r"\\server\share", &[][..]),
            (
                r"\\server\share\folder\Größe.txt",
                r"\\server\share",
                &["folder", "Größe.txt"][..],
            ),
            (
                r"\\10.0.0.7\C$\Größe.txt",
                r"\\10.0.0.7\C$",
                &["Größe.txt"][..],
            ),
            (
                r"Z:\...\.git\..config",
                r"Z:\",
                &["...", ".git", "..config"][..],
            ),
        ] {
            let parsed = WindowsPath::parse(path).unwrap_or_else(|| panic!("{path} refused"));
            assert_eq!(parsed.root(), root, "{path}");
            assert_eq!(parsed.parts(), parts, "{path}");
            assert!(is_absolute(path), "{path}");
        }
    }

    #[test]
    fn a_windows_path_refuses_every_other_spelling() {
        for path in [
            "",
            "demo",
            r"Users\zoe\demo",
            r"\Users\zoe\demo",
            "~/demo",
            "C:",
            r"c:\",
            r"c:\demo",
            "C:demo",
            r"CC:\demo",
            "C:/demo",
            r"C:\Users/zoe\demo",
            r"C:\Users\.\demo",
            r"C:\a\..\b",
            r"C:\Users\\demo",
            r"C:\\Users\demo",
            r"C:\demo\",
            r"\\server\share\",
            r"\\server",
            r"\\server\",
            r"\\\share\a",
            r"\\.\PhysicalDrive0",
            r"\\?\C:\demo",
            r"\\?\UNC\server\share\demo",
            r"\\server/share\a",
            r"C:\Users\demo:hidden",
            r"\\server\share\a:hidden",
            "C:\\Users\\zoe\0",
            r"\\server:80\share",
        ] {
            assert!(WindowsPath::parse(path).is_none(), "{path:?}");
            assert!(!is_absolute(path), "{path:?}");
        }
    }

    #[test]
    fn slash_paths_keep_the_first_character_rule_in_is_absolute() {
        for path in [
            "/",
            "/home/zoe/report.txt",
            r"/home/zoe/a\b:c",
            "/home//zoe/../report.txt/",
        ] {
            assert!(is_absolute(path), "{path:?}");
        }
        assert!(!is_absolute("/home/\0report.txt"));
        // Length is a limit of the payload member, not of `is_absolute`.
        assert!(is_absolute(&format!("/{}", "a".repeat(2_000))));
    }

    #[test]
    fn only_dot_and_empty_parts_are_no_plain_part() {
        for part in ["", ".", ".."] {
            assert!(!is_plain_part(part), "{part:?}");
        }
        for part in ["...", ".git", "..config", "a b", "Größe", "a:b"] {
            assert!(is_plain_part(part), "{part:?}");
        }
    }
}
