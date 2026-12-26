//! An app that asks to sign in, or to save a key, under the id of a login that lives on
//! another of the person's computers.

use super::*;
use credentials_core::federation::{RemoteHomeState, RemoteWatchApplyMode, RemoteWatchRow};

const STUDIO: &str = "fed-computer:0123456789abcdef0123456789abcdef";

fn share(rig: &Rig, id: &str, adapter: &str) {
    let row = RemoteWatchRow {
        credential_id: id.into(),
        state: RemoteHomeState::Active,
        refresh_adapter: Some(adapter.into()),
        identity: Default::default(),
        categories: Vec::new(),
        provider_ids: None,
        detected_plan: None,
        home_version: 1,
        condition: None,
        resource: None,
    };
    rig.store
        .remote_watch_apply_audited(
            STUDIO,
            "pair",
            &[row],
            RemoteWatchApplyMode::InsertOnly,
            &[],
        )
        .unwrap();
}

fn name_the_studio(rig: &Rig) {
    let names = [(STUDIO.to_owned(), "Mac Studio".to_owned())].into();
    assert!(rig.store.record_computer_names(&names).unwrap());
}

fn refusal(rig: &Rig, id: &str, detail: Value) -> Value {
    json!({"error": {
        "code": "credential_id_is_remote",
        "class": "permanent",
        "message": rig.store.shared_copy(id).unwrap().unwrap().refusal(),
        "detail": detail,
    }})
}

#[tokio::test]
async fn login_start_says_where_a_shared_login_lives_before_it_asks_a_provider() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    for (id, adapter) in [
        ("oauth:anthropic", "anthropic"),
        ("oauth:xai", "xai"),
        ("oauth:mcp:tools", "mcp"),
        ("oauth:slack", "slack"),
        ("oauth:google-workspace", "google-workspace"),
        ("apikey:openai:shared", "openai"),
    ] {
        share(&rig, id, adapter);
    }
    let unnamed = json!({"home_computer": STUDIO});
    let named = json!({"home_computer": STUDIO, "home_computer_name": "Mac Studio"});
    for detail in [unnamed, named] {
        if detail.get("home_computer_name").is_some() {
            name_the_studio(&rig);
        }
        let audit = rig.store.read_audit(None).unwrap();
        for (id, params) in [
            // A browser, a device code, an MCP server, an own app and a pasted key.
            ("oauth:anthropic", json!({"provider": "anthropic"})),
            ("oauth:xai", json!({"provider": "xai", "device": true})),
            (
                "oauth:mcp:tools",
                json!({"provider": "mcp", "resource": "https://tools.example.test/mcp"}),
            ),
            (
                "oauth:slack",
                json!({"provider": "slack", "client_id": "app", "client_secret": "secret"}),
            ),
            (
                "oauth:google-workspace",
                json!({"provider": "google-workspace", "client_id": "app", "client_secret": "secret"}),
            ),
            ("apikey:openai:shared", json!({"provider": "openai"})),
        ] {
            for replace in [false, true] {
                let mut params = params.clone();
                params["id"] = json!(id);
                params["replace"] = json!(replace);
                assert_eq!(
                    call(&rig, "login.start", params).await,
                    refusal(&rig, id, detail.clone()),
                    "{id} replace={replace}"
                );
            }
        }
        // Signing in again by id, without a provider.
        assert_eq!(
            call(
                &rig,
                "login.start",
                json!({"id": "oauth:anthropic", "replace": true})
            )
            .await,
            refusal(&rig, "oauth:anthropic", detail)
        );
        assert_no_session(&rig);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    }

    // The name that the refusal gives for another account starts a sign-in.
    let free = rig
        .store
        .shared_copy("oauth:anthropic")
        .unwrap()
        .unwrap()
        .free_id;
    let started = call(
        &rig,
        "login.start",
        json!({"provider": "anthropic", "id": free, "replace": false}),
    )
    .await;
    assert!(started["session"].is_string(), "{started}");
    call(&rig, "login.cancel", json!({"session": id(&started)})).await;
}

#[tokio::test]
async fn apikey_create_says_where_a_shared_login_lives() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    share(&rig, "apikey:my-service", "anthropic");
    name_the_studio(&rig);
    assert_eq!(
        call(
            &rig,
            "apikey.create",
            json!({"name": "my-service", "key": "synthetic-key"})
        )
        .await,
        refusal(
            &rig,
            "apikey:my-service",
            json!({"home_computer": STUDIO, "home_computer_name": "Mac Studio"})
        )
    );
}

/// The login arrives from the other computer while the person types the key.
#[tokio::test]
async fn a_session_that_loses_its_id_to_a_shared_login_says_where_it_lives() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let store = &rig.store;
    let target = |id: &str| Target {
        id: id.into(),
        replace: false,
        items: None,
        connect_ref: None,
        media: None,
        keep_granted_scopes: false,
        replace_account: false,
        actor: "test",
    };
    let record = || PreparedRecord {
        record: VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"key".to_vec(), None),
        key: true,
        notes: Vec::new(),
    };
    share(&rig, "apikey:openai:late", "openai");
    name_the_studio(&rig);
    let event = commit_locked(store, target("apikey:openai:late"), record(), None, None);
    let copy = store.shared_copy("apikey:openai:late").unwrap().unwrap();
    assert_eq!(
        event,
        json!({
            "event": "failed",
            "reason": "store_error",
            "message": copy.refusal(),
            "detail": {"home_computer": STUDIO, "home_computer_name": "Mac Studio"},
        })
    );
}
