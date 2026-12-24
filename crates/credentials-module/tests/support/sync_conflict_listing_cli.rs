use serde_json::Value;

use super::sync_conflict_fixture::{
    apply_copy, apply_copy_generation, apply_later_version, assert_no_material, expected_conflict,
    KEY_ID, SECRET_NAME, THIRD_ITEM,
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
fn sync_change_sets_cli_warns_and_sends_reviewed_items_without_a_flag() {
    let vault = GrantCliVault::new("sync-change-sets-cli");
    vault.bootstrap();
    apply_copy(&open_leased_store(&vault.data_dir, &vault.key_path), 0);
    let row = key_row(&vault);
    assert_eq!(row["sync"]["items"][0]["version"], 1);
    assert_eq!(row["sync"]["items"][0]["in_use"], true);
    let listed = stdout(&vault, &["secret", "list"]);
    assert!(listed.contains("sync 33333333333333333333333333333333:1"));
    for (args, name) in [
        (&["remove", "--id", KEY_ID][..], KEY_ID),
        (&["secret", "delete", SECRET_NAME][..], SECRET_NAME),
    ] {
        let output = vault.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{name}: {stderr}");
        assert_eq!(
            stderr
                .matches("This change removes the value on all your computers.")
                .count(),
            1
        );
    }
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert!(store.meta(KEY_ID).is_err());
}

#[test]
fn a_key_that_waits_for_an_update_is_marked_in_the_list_and_cannot_be_removed() {
    let vault = GrantCliVault::new("sync-update-needed-cli");
    vault.bootstrap();
    {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        apply_copy(&store, 0);
        assert!(key_row(&vault)["sync"].get("update_needed").is_none());
        apply_later_version(&store);
    }
    let sync = &key_row(&vault)["sync"];
    assert_eq!(sync, &serde_json::json!({"items":[],"update_needed":true}));
    assert!(stdout(&vault, &["secret", "list"]).contains(SECRET_NAME));
    let status = stdout(&vault, &["sync", "status"]);
    assert!(status
        .lines()
        .any(|line| line == "  conditions: update_needed"));
    for args in [
        &["remove", "--id", KEY_ID][..],
        &["secret", "delete", SECRET_NAME][..],
        &["set-plan", "--id", KEY_ID, "--tier", "plus"][..],
    ] {
        let output = vault.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr.contains("Update CortexKit here first."),
            "{args:?}: {stderr}"
        );
    }
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert!(store.meta(KEY_ID).is_ok());
}

#[test]
fn synced_billing_metadata_cli_sends_reviewed_items_for_each_verb() {
    let vault = GrantCliVault::new("sync-billing-cli");
    vault.bootstrap();
    apply_copy(&open_leased_store(&vault.data_dir, &vault.key_path), 0);
    for args in [
        &[
            "set-plan",
            "--id",
            KEY_ID,
            "--tier",
            "plus",
            "--since",
            "2025-01-01",
        ][..],
        &[
            "set-charge-basis",
            "--id",
            KEY_ID,
            "--basis",
            "metered_api",
            "--allowance",
            "5.00",
            "--unit",
            "usd",
        ],
        &["set-charge-basis", "--id", KEY_ID, "--clear"],
        &["set-plan", "--id", KEY_ID, "--clear"],
    ] {
        let output = vault.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        assert_eq!(
            stderr
                .matches("This change replaces the value on all your computers.")
                .count(),
            1
        );
    }
}

#[test]
fn sync_change_sets_cli_login_warns_once_across_two_guarded_writes() {
    let vault = GrantCliVault::new("sync-change-sets-cli-login");
    vault.bootstrap();
    let id = "apikey:cheapllm";
    apply_copy_generation(
        &open_leased_store(&vault.data_dir, &vault.key_path),
        id,
        0,
        1,
    );
    let payload = vault.root.join("fixture-key");
    std::fs::write(&payload, "fixture-cli-login-replacement\n").unwrap();
    let output = vault.run(&[
        "login",
        "--provider",
        "cheapllm",
        "--replace",
        "--no-browser",
        "--payload-file",
        payload.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        stderr
            .matches("This change replaces the value on all your computers.")
            .count(),
        1
    );
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert_eq!(store.provider_ids(id).unwrap(), ["cheapllm"]);
    assert_eq!(
        store.sync_items_for("credential", id).unwrap().unwrap()[0].version,
        2
    );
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
