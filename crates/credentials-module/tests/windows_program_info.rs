#![cfg(windows)]
//! Windows shows a person what stands inside the finished program, so the test asks Windows.

use cortexkit_windows_program_info::{check_program, module_name, Program};

#[test]
fn windows_shows_the_names_version_and_icon_of_both_programs() {
    for (path, file, description) in [
        (
            env!("CARGO_BIN_EXE_ck-claustrum"),
            "ck-claustrum",
            module_name("claustrum"),
        ),
        (
            env!("CARGO_BIN_EXE_ck-auth"),
            "ck-auth",
            "Credential Vault commands",
        ),
    ] {
        check_program(
            path.as_ref(),
            &Program {
                file,
                description,
                version: env!("CARGO_PKG_VERSION"),
            },
        )
        .unwrap_or_else(|wrong| panic!("{wrong}"));
    }
}
