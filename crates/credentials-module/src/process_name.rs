//! The name that `ps` and `top` show for this process on Linux.

/// The CortexKit service starts a module through an open file it has already checked, so
/// Linux names the process after that file's number, such as `20`. Take the name from the
/// program's own path again. A name that isn't just a number stays as it is.
///
/// Call it on the main thread, whose name is the process's name. The service can't do this
/// from outside, because the vault closes its `/proc` files to its own account. Failing is
/// harmless.
#[cfg(target_os = "linux")]
pub(crate) fn restore() {
    let Ok(current) = rustix::thread::name() else {
        return;
    };
    let Some(program) = std::env::args_os().next() else {
        return;
    };
    if let Some(name) = replacement(&current.to_string_lossy(), std::path::Path::new(&program)) {
        let _ = rustix::thread::set_name(&name);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn restore() {}

#[cfg(any(target_os = "linux", test))]
fn replacement(current: &str, program: &std::path::Path) -> Option<std::ffi::CString> {
    let is_number = |name: &str| name.bytes().all(|byte| byte.is_ascii_digit());
    let name = program.file_name()?.to_str()?;
    if !is_number(current) || is_number(name) {
        return None;
    }
    std::ffi::CString::new(name).ok()
}

#[cfg(test)]
mod tests {
    use super::replacement;
    use std::path::Path;

    #[test]
    fn only_a_numbered_process_gets_its_programs_name() {
        let named = |current, program| {
            replacement(current, Path::new(program)).map(|name| name.into_string().unwrap())
        };
        assert_eq!(
            named("20", "/opt/bin/ck-claustrum").as_deref(),
            Some("ck-claustrum")
        );
        assert_eq!(named("ckdev-claustrum", "/opt/bin/ck-claustrum"), None);
        assert_eq!(named("20", "/proc/self/fd/20"), None);
    }

    /// Only the calling thread is renamed, so this doesn't touch the test runner.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_numbered_thread_takes_the_programs_name() {
        std::thread::spawn(|| {
            rustix::thread::set_name(c"20").unwrap();
            super::restore();
            let name = rustix::thread::name().unwrap().into_string().unwrap();
            let program = std::env::current_exe().unwrap();
            let program = program.file_name().unwrap().to_str().unwrap();
            // Linux keeps the first 15 bytes.
            assert_eq!(name, program[..program.len().min(15)]);
        })
        .join()
        .unwrap();
    }
}
