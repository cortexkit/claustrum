use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) fn pin(tag: &str, sample: &Value) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/bot-grants-switch-v1");
    let file = format!("{tag}.json");
    let mut bytes = serde_json::to_vec_pretty(sample).unwrap();
    bytes.push(b'\n');
    if std::env::var_os("CK_EMIT_BOT_GRANTS_SWITCH_SAMPLES").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        let output =
            std::env::var_os("CK_BOT_GRANTS_SWITCH_SAMPLE_DIR").map_or(root, PathBuf::from);
        fs::create_dir_all(&output).unwrap();
        fs::write(output.join(file), &bytes).unwrap();
    } else {
        let path = root.join(file);
        assert_eq!(
            bytes,
            fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display())),
            "producer sample {tag} changed"
        );
    }
}
