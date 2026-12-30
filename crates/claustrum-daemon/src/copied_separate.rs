use std::{ffi::OsStr, process::ExitCode};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn run(folder: &OsStr, file: &OsStr, id: &OsStr) -> ExitCode {
    use std::{env, io::Write, path::Path};

    let Some(id) = id.to_str().and_then(|id| id.parse().ok()) else {
        return ExitCode::FAILURE;
    };
    let Ok(recorded_operator_key) = credentials_core::resolver::prepare_separate_vault(
        &super::effective_data_home(),
        Path::new(folder),
        Path::new(file),
        id,
    ) else {
        return ExitCode::FAILURE;
    };
    let operator_key = recorded_operator_key
        || env::var_os("CK_MASTER_KEY_PATH").is_some_and(|path| !path.is_empty());
    let answer = if operator_key {
        r#"{"separate":true,"operator_key":true}"#
    } else {
        r#"{"separate":true}"#
    };
    let mut output = std::io::stdout().lock();
    match writeln!(output, "{answer}").and_then(|()| output.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn run(_folder: &OsStr, _file: &OsStr, _id: &OsStr) -> ExitCode {
    ExitCode::from(54)
}
