use super::*;
use crate::program_place_reading::{ProgramReading, ProgramRefusal};
use crate::store::FleetPageInputs;
use serde_json::{json, Value};

fn list(store: &EncryptedStore, machine: Option<&str>) -> Value {
    store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine,
                ..Default::default()
            },
            || NOW,
        )
        .unwrap()
}

#[test]
fn program_place_list_sample_contains_all_states_and_only_this_computers_places() {
    use crate::program_place_reading::ProgramFileIdentity;
    use crate::test_support::secret_page::agent_secret;

    let (_root, store) = rig("program-place-list-sample", 51);
    let website = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let web = "00000000000000000000000000000001";
    let only = "00000000000000000000000000000002";
    agent_secret(&store, "web", web, &website);
    agent_secret(&store, "only", only, &SecretScope::ProgramsOnly);
    agent_secret(
        &store,
        "empty",
        "00000000000000000000000000000003",
        &website,
    );
    agent_secret(
        &store,
        "login",
        "00000000000000000000000000000004",
        &SecretScope::SiteLogin {
            origin: "https://x.test".into(),
        },
    );
    let web_owner = owner("web", web);
    let only_owner = owner("only", only);
    let confirmed = file("/opt/sample/backup-a");
    let mut ids = Vec::new();
    for (owner, chosen, resolved, refusal) in [
        (
            web_owner,
            "/opt/sample/working",
            confirmed.file.as_str(),
            None,
        ),
        (web_owner, "/opt/sample/moved", "/opt/sample/backup-b", None),
        (
            only_owner,
            "/opt/sample/gone",
            confirmed.file.as_str(),
            Some(ProgramRefusal::Missing),
        ),
        (
            only_owner,
            "/opt/sample/refused",
            confirmed.file.as_str(),
            Some(ProgramRefusal::PathUnsafe),
        ),
    ] {
        let place = store
            .add_secret_program_place(owner, chosen, &confirmed, NOW)
            .unwrap()
            .place;
        let ticket = store
            .begin_secret_program_reading(owner, &place.place_id)
            .unwrap();
        let observed = match refusal {
            Some(reason) => ProgramReading::refused(reason),
            None => ProgramReading {
                file: Some(resolved.to_owned()),
                identity: Some(ProgramFileIdentity {
                    device: 1,
                    inode: 2,
                    size: 37,
                    ctime: 3,
                    ctime_nsec: 4,
                }),
                sha256: Some(confirmed.sha256.clone()),
                rule_version: secret_rules::program_place::RULE_VERSION,
                refusal: None,
            },
        };
        assert!(store
            .complete_secret_program_reading(ticket, &observed)
            .unwrap());
        ids.push(place.place_id);
    }
    store
        .add_secret_program_place(
            SecretProgramPlaceOwner {
                machine_id: Some(AWAY),
                ..web_owner
            },
            "/opt/sample/away",
            &confirmed,
            NOW,
        )
        .unwrap();
    for row in list(&store, None)["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "agent_api_key")
    {
        assert_eq!(row["programs"], json!([]));
    }
    let mut result = list(&store, Some(HERE));
    for rows in ["secrets", "program_secrets"] {
        for row in result[rows].as_array_mut().unwrap() {
            if let Some(places) = row.get_mut("programs").and_then(Value::as_array_mut) {
                for place in &mut *places {
                    let id = place["place_id"].as_str().unwrap();
                    let index = ids.iter().position(|actual| actual == id).unwrap();
                    place["place_id"] = json!(format!("{:032x}", index + 1));
                }
                places.sort_by(|a, b| a["place_id"].as_str().cmp(&b["place_id"].as_str()));
            }
        }
    }
    let sample = json!({"request":{"method":"secret.list","params":{}}, "reply":{"result":result}});
    let sample = serde_json::to_string_pretty(&sample).unwrap() + "\n";
    let path = "tests/fixtures/program-place-list-v1.json";
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(Path::new(env!("CARGO_MANIFEST_DIR")).join(path), sample).unwrap();
    } else {
        assert_eq!(
            sample,
            include_str!("../tests/fixtures/program-place-list-v1.json")
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_place_list_during_a_held_refresh_shows_the_cache_and_rechecks_an_older_rule() {
    use crate::program_place_reading::check_program_path;
    use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
    use tokio::sync::oneshot;

    let (root, store) = rig("program-place-list-refresh", 51);
    let store = Arc::new(store);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = fs::canonicalize(&*root).unwrap().join("backup");
    fs::write(&path, b"#!/usr/bin/sample\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let path = path.to_str().unwrap();
    let mut observed = check_program_path(path).await.unwrap();
    assert_eq!(
        observed.refusal(),
        Some(ProgramRefusal::Rule(
            secret_rules::program_place::Refused::Script
        ))
    );
    observed.refusal = None;
    observed.rule_version = 0;
    let confirmed = reading::as_file(&observed).unwrap();
    let place = store
        .add_secret_program_place(owner, path, &confirmed, NOW)
        .unwrap()
        .place;
    let seed = store
        .begin_secret_program_reading(owner, &place.place_id)
        .unwrap();
    assert!(store
        .complete_secret_program_reading(seed, &observed)
        .unwrap());

    let writes = store.subscribe_writes();
    let initial = list(&store, Some(HERE));
    let (started, wait_for_start) = oneshot::channel();
    let (release, stay_held) = oneshot::channel();
    let signals = std::sync::Mutex::new(Some((started, stay_held)));
    let refresh = store
        .start_listed_program_refresh(Some(HERE), &initial, move |ticket| {
            let (started, stay_held) = signals.lock().unwrap().take().unwrap();
            async move {
                let observed = ticket.read_for_list().await;
                started.send(()).unwrap();
                stay_held.await.unwrap();
                (ticket, observed)
            }
        })
        .unwrap();
    wait_for_start.await.unwrap();
    let during = list(&store, Some(HERE));
    assert_eq!(during, initial);
    assert_eq!(during["secrets"][0]["programs"][0]["state"], "ok");
    assert!(store
        .start_listed_program_refresh(Some(HERE), &during, |_| async {
            panic!("a list while a refresh is held must not enqueue another worker")
        })
        .is_none());
    release.send(()).unwrap();
    refresh.await.unwrap();
    let after = list(&store, Some(HERE));
    let row = &after["secrets"][0]["programs"][0];
    assert_eq!(row["state"], "refused");
    assert_eq!(row["reason"], "script");
    assert_eq!(row["sha256"], confirmed.sha256);
    assert!(row.get("found").is_none());
    assert!(
        !writes.has_changed().unwrap(),
        "list readings must not publish events"
    );
}
