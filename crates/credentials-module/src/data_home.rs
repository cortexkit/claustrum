use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub(crate) const ROAMING_HELP: &str = "ck auth help windows-roaming";

/// Resolve the data home the way the CortexKit service does: `XDG_DATA_HOME`, then on
/// Windows `LOCALAPPDATA` and `USERPROFILE\AppData\Local`, then `HOME/.local/share`.
/// The CLI's data-home golden test pins this order against the service's own.
pub(crate) fn resolve_data_home_from(
    xdg: Option<OsString>,
    local_appdata: Option<OsString>,
    userprofile: Option<OsString>,
    home: Option<OsString>,
) -> PathBuf {
    let present = |v: Option<OsString>| v.filter(|s| !s.is_empty());
    if let Some(v) = present(xdg) {
        return PathBuf::from(v);
    }
    #[cfg(windows)]
    {
        if let Some(v) = present(local_appdata) {
            return PathBuf::from(v);
        }
        if let Some(v) = present(userprofile) {
            return PathBuf::from(v).join("AppData").join("Local");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (&local_appdata, &userprofile);
    }
    if let Some(v) = present(home) {
        return PathBuf::from(v).join(".local").join("share");
    }
    PathBuf::from(".local").join("share")
}

/// Recognize a vault left behind by the change from Roaming to Local data home.
/// Compare against the actual destination so a supervisor-provided custom store
/// does not get mistaken for a missing default vault.
pub(crate) fn vault_still_in_roaming(
    windows: bool,
    env: impl Fn(&str) -> Option<OsString>,
    store: &Path,
    module_id: &str,
    explicit_override: bool,
) -> Option<PathBuf> {
    let env_path = |name| env(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if !windows || explicit_override || env_path("XDG_DATA_HOME").is_some() {
        return None;
    }
    let local = env_path("LOCALAPPDATA")
        .or_else(|| env_path("USERPROFILE").map(|p| p.join("AppData").join("Local")))?
        .join("cortexkit")
        .join(module_id);
    if store != local.join("store.db") || store.exists() {
        return None;
    }
    let roaming = env_path("APPDATA")?.join("cortexkit").join(module_id);
    roaming.join("store.db").is_file().then_some(roaming)
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::{contract::MODULE_ID, test_support::TestTempDir};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Layout {
        root: TestTempDir,
        local_home: PathBuf,
        roaming_home: PathBuf,
        xdg: Option<OsString>,
    }

    impl Layout {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = TestTempDir::new(format!("windows-roaming-{}-{n}", std::process::id()));
            Self {
                local_home: root.join("Local"),
                roaming_home: root.join("Roaming"),
                xdg: None,
                root,
            }
        }

        fn env(&self, name: &str) -> Option<OsString> {
            match name {
                "APPDATA" => Some(self.roaming_home.clone().into_os_string()),
                "LOCALAPPDATA" => Some(self.local_home.clone().into_os_string()),
                "XDG_DATA_HOME" => self.xdg.clone(),
                _ => None,
            }
        }

        fn vault(home: &Path) -> PathBuf {
            home.join("cortexkit").join(MODULE_ID)
        }

        fn store(home: &Path) -> PathBuf {
            Self::vault(home).join("store.db")
        }

        fn plant_store(home: &Path) {
            std::fs::create_dir_all(Self::vault(home)).unwrap();
            std::fs::File::create(Self::store(home)).unwrap();
        }

        fn detect(&self, windows: bool, explicit_override: bool) -> Option<PathBuf> {
            vault_still_in_roaming(
                windows,
                |name| self.env(name),
                &Self::store(&self.local_home),
                MODULE_ID,
                explicit_override,
            )
        }
    }

    #[test]
    fn windows_roaming_detects_only_the_old_store() {
        let layout = Layout::new();
        assert_eq!(layout.detect(true, false), None);
        Layout::plant_store(&layout.roaming_home);
        assert_eq!(
            layout.detect(true, false),
            Some(Layout::vault(&layout.roaming_home))
        );
        assert_eq!(layout.detect(false, false), None);
    }

    #[test]
    fn windows_roaming_ignores_old_store_when_local_store_exists() {
        let layout = Layout::new();
        Layout::plant_store(&layout.roaming_home);
        Layout::plant_store(&layout.local_home);
        assert_eq!(layout.detect(true, false), None);
    }

    #[test]
    fn windows_roaming_respects_overrides() {
        let mut layout = Layout::new();
        Layout::plant_store(&layout.roaming_home);
        assert_eq!(layout.detect(true, true), None);
        assert_eq!(
            vault_still_in_roaming(
                true,
                |name| layout.env(name),
                &layout.root.join("custom").join("store.db"),
                MODULE_ID,
                false,
            ),
            None
        );
        layout.xdg = Some(layout.local_home.clone().into_os_string());
        assert_eq!(layout.detect(true, false), None);
    }
}
