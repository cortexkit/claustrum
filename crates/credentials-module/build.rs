//! Puts the name, version and icon that Windows shows a person into both programs.

use cortexkit_windows_program_info::{embed, module_name, Program};

fn main() {
    for (file, description) in [
        ("ck-claustrum", module_name("claustrum")),
        ("ck-auth", "Credential Vault commands"),
    ] {
        embed(&Program {
            file,
            description,
            version: env!("CARGO_PKG_VERSION"),
        });
    }
}
