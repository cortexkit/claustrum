use std::fs;
use std::path::Path;

const ROW_CONSTANTS: [&str; 2] = ["RECOVERY_KEY_ROW", "RECOVERY_KEY_PENDING_ROW"];
const ROW_NAMES: [&str; 2] = ["recovery_key", "recovery_key_pending"];

#[test]
fn recovery_row_names_are_private_to_the_recovery_module() {
    let core = Path::new(env!("CARGO_MANIFEST_DIR"));
    let recovery_dir = core.join("src/recovery");
    let recovery_root = core.join("src/recovery.rs");
    for entry in fs::read_dir(core.parent().unwrap()).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            scan_source(&src, &recovery_dir, &recovery_root);
        }
    }
}

fn scan_source(dir: &Path, recovery_dir: &Path, recovery_root: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path == recovery_root || path == recovery_dir {
            continue;
        }
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            scan_source(&path, recovery_dir, recovery_root);
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let source = fs::read_to_string(&path).unwrap();
            for token in source.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                assert!(
                    !ROW_CONSTANTS.contains(&token),
                    "{} references {token} outside the recovery module",
                    path.display(),
                );
            }
            // Catch hard-coded row names as well as references to the constants.
            for name in ROW_NAMES {
                assert!(
                    !source.contains(&format!("\"{name}\""))
                        && !source.contains(&format!("'{name}'")),
                    "{} hard-codes {name} outside the recovery module",
                    path.display(),
                );
            }
        }
    }
}
