use serde_json::Value;

use super::sync_conflict_fixture::{
    apply_copy, assert_no_material, expected_conflict, KEY_ID, SECRET_NAME, THIRD_ITEM,
};
use super::{open_leased_store, GrantCliVault};

fn stdout(vault: &GrantCliVault, args: &[&str]) -> String {
    let output = vault.run(args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_no_material(&text);
    text
}

fn key_row(vault: &GrantCliVault) -> Value {
    let report: Value = serde_json::from_str(&stdout(vault, &["list", "--json"])).unwrap();
    let row = &report["credentials"][0];
    assert_eq!(row["id"], KEY_ID);
    row.clone()
}

fn assert_no_conflicts(vault: &GrantCliVault) {
    assert!(key_row(vault).get("sync_conflict").is_none());
    for (args, name) in [
        (&["list"][..], KEY_ID),
        (&["secret", "list"][..], SECRET_NAME),
    ] {
        let text = stdout(vault, args);
        assert!(text.contains(name));
        assert!(!text.contains("versions from different computers"));
    }
}

#[test]
fn sync_conflict_listing_cli_shows_resolvable_candidates() {
    let vault = GrantCliVault::new("sync-conflict-listing");
    vault.bootstrap();
    apply_copy(&open_leased_store(&vault.data_dir, &vault.key_path), 0);
    assert_no_conflicts(&vault);
    apply_copy(&open_leased_store(&vault.data_dir, &vault.key_path), 1);

    let row = key_row(&vault);
    assert_eq!(row["sync_conflict"], expected_conflict(false));
    let mut picks = Vec::new();
    for (args, selector, conflict) in [
        (
            &["list"][..],
            format!("credential:{KEY_ID}"),
            row["sync_conflict"].clone(),
        ),
        (
            &["secret", "list"][..],
            format!("secret:{SECRET_NAME}"),
            expected_conflict(true),
        ),
    ] {
        let listed = stdout(&vault, args);
        let mut lines = listed.lines();
        let name = selector.split_once(':').unwrap().1;
        assert!(lines.by_ref().any(|line| line.contains(name)));
        let hint = lines.next().expect("conflict hint under the row");
        assert!(hint.contains(&format!("2 versions from different computers; pick one with `ck auth sync resolve --id {selector} --keep <item_id>`")));
        for (index, date) in ["2023-11-14 22:13:20 UTC", "2023-11-14 22:13:21 UTC"]
            .into_iter()
            .enumerate()
        {
            let candidate = &conflict["candidates"][index];
            let item = candidate["item_id"].as_str().unwrap();
            let owner = candidate["owner"].as_str().unwrap();
            let in_use = if index == 0 { ", in use" } else { "" };
            assert!(hint.contains(&format!("{item}:1 ({owner} at {date}{in_use})")));
        }
        let (_, second) = hint.rsplit_once(", ").unwrap();
        let (item_version, _) = second.split_once(' ').unwrap();
        let (keep, _) = item_version.split_once(':').unwrap();
        assert_eq!(keep, conflict["candidates"][1]["item_id"].as_str().unwrap());
        let mut ids: Vec<_> = conflict["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|candidate| {
                format!(
                    "{}:{}",
                    candidate["item_id"].as_str().unwrap(),
                    candidate["version"]
                )
            })
            .collect();
        ids.sort_unstable();
        picks.push((selector, keep.to_owned(), ids.join(",")));
    }

    let saved = vault.root.join("saved.key");
    std::fs::rename(&vault.key_path, &saved).unwrap();
    for args in [&["list"][..], &["secret", "list"][..]] {
        let keyless = stdout(&vault, args);
        assert!(keyless.contains("Sync duplicates can't be shown without the master key."));
        assert!(!keyless.contains("versions from different computers"));
    }
    std::fs::rename(saved, &vault.key_path).unwrap();

    apply_copy(&open_leased_store(&vault.data_dir, &vault.key_path), 2);
    let (selector, keep, candidates) = &mut picks[0];
    let stale = vault.run(&[
        "sync",
        "resolve",
        "--id",
        selector,
        "--keep",
        keep,
        "--candidates",
        candidates,
    ]);
    assert_eq!(stale.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("not_found/permanent"));
    assert_eq!(
        key_row(&vault)["sync_conflict"]["candidates"][2]["item_id"],
        THIRD_ITEM
    );
    candidates.push(',');
    candidates.push_str(THIRD_ITEM);
    candidates.push_str(":1");

    for (selector, keep, candidates) in picks {
        stdout(
            &vault,
            &[
                "sync",
                "resolve",
                "--id",
                &selector,
                "--keep",
                &keep,
                "--candidates",
                &candidates,
            ],
        );
    }
    assert_no_conflicts(&vault);
}
