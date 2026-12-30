use super::*;
use credentials_core::{key::MasterKey, test_support::TestTempDir};
use serde_json::json;
use subc_protocol::scope::{ScopeAttributes, ScopeParent};

#[path = "secret_use_first_book_tests.rs"]
mod first_book_tests;

fn rig(tag: &str) -> (TestTempDir, Arc<EncryptedStore>) {
    let root = TestTempDir::new(format!("secret-use-{tag}-{}", std::process::id()));
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    (
        root,
        Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([91; 32])).unwrap()),
    )
}
fn principal(module: &str) -> Principal {
    Principal::Reserved {
        module_id: module.into(),
    }
}
fn stamp(kind: ScopeKind) -> ScopeStamp {
    ScopeStamp::new(principal("prefrontal-core"), "H", 7, kind)
        .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-A".into())))
}
fn params() -> Value {
    json!({"name":"key","stamp":stamp(ScopeKind::Head),"target":{"scheme":"https","host":"x.test","path":"/repos/a/canary-token"}})
}
/// The refusal AFT and Cerebellum get, spelled out so a changed wire value fails here.
fn not_found_because(reason: &str) -> Value {
    json!({"error":{"code":"not_found","class":"permanent","reason":reason}})
}
fn body(answer: UseAnswer) -> Value {
    match answer {
        UseAnswer::Reply(v) => v,
        UseAnswer::InvalidParams => json!({"transport":"invalid_params"}),
    }
}

#[test]
fn secret_targets_accepts_64_names_and_refuses_65() {
    let (_root, store) = rig("targets-grammar");
    let aft = principal("aft");
    let names = |count: usize| (0..count).map(|n| format!("key-{n}")).collect::<Vec<_>>();
    let ask = |params: &Value| body(serve_targets(&store, Some(&aft), params));
    let with = |names: Value| json!({"names":names,"stamp":stamp(ScopeKind::Head)});
    let empty = json!({"targets":[]});
    let invalid = json!({"transport":"invalid_params"});
    assert_eq!(ask(&with(json!(names(MAX_SECRET_TARGET_NAMES)))), empty);
    assert_eq!(
        ask(&with(json!(names(MAX_SECRET_TARGET_NAMES + 1)))),
        invalid
    );
    assert_eq!(ask(&with(json!([]))), empty);
    for malformed in [
        json!(["bad name"]),
        json!([""]),
        json!([7]),
        json!("key"),
        Value::Null,
    ] {
        assert_eq!(ask(&with(malformed.clone())), invalid, "{malformed}");
    }
    let mut unknown = with(json!(["key"]));
    unknown["target"] = json!({});
    assert_eq!(ask(&unknown), invalid);
}

#[test]
fn secret_targets_admits_the_caller_and_the_fonso_like_secret_use() {
    let (_root, store) = rig("targets-admission");
    let refused = SecretError::NotFound.body();
    let good = json!({"names":["key"],"stamp":stamp(ScopeKind::Head)});
    for caller in ["cerebellum", "basal", "cingulate", "prefrontal"] {
        for params in [&good, &json!({})] {
            assert_eq!(
                body(serve_targets(&store, Some(&principal(caller)), params)),
                refused
            );
        }
    }
    assert_eq!(
        body(serve_targets(&store, Some(&Principal::Direct), &good)),
        refused
    );
    let aft = principal("aft");
    let mut flow_read = good.clone();
    flow_read["stamp"]["attributes"]["flow_id"] = json!("daily-fetch");
    for stamp in [json!({}), flow_read["stamp"].clone()] {
        let call = json!({"names":["key"],"stamp":stamp});
        assert_eq!(
            body(serve_targets(&store, Some(&aft), &call)),
            not_found_because("no_fonso")
        );
        let mut used = params();
        used["stamp"] = stamp;
        assert_eq!(
            body(serve(&store, Some(&aft), &used, || 1000)),
            not_found_because("no_fonso")
        );
    }
}

#[test]
fn secret_use_query_accepts_2048_bytes_and_refuses_2049() {
    let (_root, store) = rig("query-grammar");
    let aft = principal("aft");
    let mut request = params();
    let use_aft = |request: &Value| body(serve(&store, Some(&aft), request, || 1000));

    for query in [
        "x".to_owned(),
        "q=%2f+%2F&x=?raw".to_owned(),
        "x".repeat(2048),
    ] {
        request["target"]["query"] = json!(query);
        assert_eq!(use_aft(&request), not_found_because("unknown_name"));
    }
    for query in [
        Value::Null,
        json!(42),
        json!(""),
        json!("?x"),
        json!("x#y"),
        json!("x y"),
        json!("x\u{7f}"),
        json!("é"),
        json!("x".repeat(2049)),
    ] {
        request["target"]["query"] = query;
        assert_eq!(use_aft(&request), json!({"transport":"invalid_params"}));
    }
}

#[test]
fn secret_use_only_trusted_senders_parse_and_write_diagnostics() {
    let (_root, store) = rig("caller");
    for p in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(principal("callosum")),
        Some(principal("prefrontal-core")),
        Some(principal("cingulate")),
        Some(principal("harness:aft")),
    ] {
        assert_eq!(
            body(serve(&store, p.as_ref(), &json!({}), || 1000)),
            SecretError::NotFound.body(),
            "non-senders must refuse before parsing"
        );
    }
    assert!(
        store.recent_auth_events(100).unwrap().is_empty(),
        "step one must not write diagnostics"
    );
    for module in ["aft", "cerebellum"] {
        assert_eq!(
            body(serve(&store, Some(&principal(module)), &json!({}), || 1000)),
            json!({"transport":"invalid_params"})
        );
        assert_eq!(
            body(serve(&store, Some(&principal(module)), &params(), || 1000)),
            not_found_because("unknown_name")
        );
    }
    let events = store.recent_auth_events(100).unwrap();
    assert_eq!(events.len(), 4);
    assert!(events
        .iter()
        .all(|e| e.credential_id == "secret-use|unaddressed"
            && e.kind == "secret_use_refusal"
            && e.principal_kind.as_deref() == Some("reserved")));
    assert!(!format!("{events:?}").contains("canary-token"));
}

#[test]
fn secret_federated_scope_maps_to_nothing_and_is_refused() {
    // A federated agent scope comes from another computer and has no approval shape on
    // this one, so it must not map even with a linked prefrontal parent.
    let parent = ScopeParent::new(principal("prefrontal-core"), "parent-H", 7);
    let federated = stamp(ScopeKind::Federated)
        .with_parent(Some(parent))
        .with_parent_state(Some(ParentState::Linked));
    assert!(asking(&federated).is_none());
    let (_root, store) = rig("federated");
    let mut p = params();
    p["stamp"] = json!(federated);
    for module in ["aft", "cerebellum"] {
        assert_eq!(
            body(serve(&store, Some(&principal(module)), &p, || 1000)),
            not_found_because("no_fonso")
        );
    }
    assert!(store
        .recent_auth_events(100)
        .unwrap()
        .iter()
        .all(|e| e.kind == "secret_use_refusal"));
}

#[test]
fn secret_ephemeral_mapping_requires_live_prefrontal_parent_and_equal_epoch() {
    let parent = ScopeParent::new(principal("prefrontal"), "parent-H", 7);
    let base = stamp(ScopeKind::Ephemeral)
        .with_parent(Some(parent))
        .with_parent_state(Some(ParentState::Linked));
    let (mapped, worker) = asking(&base).expect("live prefrontal parent maps");
    assert_eq!(
        (
            mapped.owner.as_str(),
            mapped.kind.as_str(),
            mapped.scope_ref.as_str(),
            mapped.epoch
        ),
        ("reserved:prefrontal", "head", "parent-H", 7)
    );
    assert!(worker.is_none());
    // The module's id before its rename no longer maps, nor does a look-alike.
    for owner in ["prefrontal-core", "prefrontal-x"] {
        let mut other = base.clone();
        other.parent.as_mut().unwrap().owner = principal(owner);
        assert!(asking(&other).is_none(), "{owner} must not map");
    }
    for mode in [
        "no-parent",
        "no-state",
        "pending",
        "ended",
        "owner",
        "epoch",
        "flow",
    ] {
        let mut s = base.clone();
        match mode {
            "no-parent" => s.parent = None,
            "no-state" => s.parent_state = None,
            "pending" => s.parent_state = Some(ParentState::Pending),
            "ended" => s.parent_state = Some(ParentState::Ended),
            "owner" => s.parent.as_mut().unwrap().owner = principal("other"),
            "epoch" => s.parent.as_mut().unwrap().scope_epoch = 6,
            "flow" => s.attributes.flow_id = Some("flow:read".into()),
            _ => unreachable!(),
        }
        assert!(
            asking(&s).is_none(),
            "Ephemeral mapping must require live prefrontal parent and equal epoch: {mode}"
        );
    }
    let (_root, store) = rig("unmapped");
    let expected = serde_json::to_vec(&not_found_because("no_fonso")).unwrap();
    for field in ["owner", "ref", "scope_epoch", "kind", "owner_authorized"] {
        let mut p = params();
        p["stamp"].as_object_mut().unwrap().remove(field);
        assert_eq!(
            serde_json::to_vec(&body(serve(&store, Some(&principal("aft")), &p, || 1000))).unwrap(),
            expected,
            "missing stamp facts are uniform not_found"
        );
    }
    let mut p = params();
    p["stamp"] = json!(base.with_parent_state(None));
    assert_eq!(
        serde_json::to_vec(&body(serve(&store, Some(&principal("aft")), &p, || 1000))).unwrap(),
        expected
    );
    p["stamp"] = json!(stamp(ScopeKind::Head)
        .with_attributes(ScopeAttributes::new().with_flow_id(Some("flow-read".into()))));
    assert_eq!(
        body(serve(&store, Some(&principal("aft")), &p, || 1000)),
        not_found_because("no_fonso")
    );
}

#[test]
fn secret_worker_under_head_requires_owner_ref_live_state_and_equal_epoch() {
    for (owner, expected) in [
        (Principal::Direct, "direct"),
        (Principal::Unverified, "unverified"),
        (principal("other"), "reserved:other"),
    ] {
        let s = ScopeStamp::new(owner, "H", 7, ScopeKind::Head);
        assert_eq!(
            asking(&s).unwrap().0.owner,
            expected,
            "Head mapping preserves the stamped owner without a stored-state lookup"
        );
    }
    let base = stamp(ScopeKind::Worker)
        .with_parent(Some(ScopeParent::new(
            principal("prefrontal-core"),
            "parent-H",
            7,
        )))
        .with_parent_state(Some(ParentState::Linked));
    let (mapped, parent) = asking(&base).unwrap();
    assert_eq!(mapped.kind, "worker");
    assert_eq!(
        parent.unwrap().scope_ref,
        "parent-H",
        "live Worker can inherit Head coverage"
    );
    for mode in ["no-parent", "no-state", "pending", "ended", "epoch"] {
        let mut s = base.clone();
        match mode {
            "no-parent" => s.parent = None,
            "no-state" => s.parent_state = None,
            "pending" => s.parent_state = Some(ParentState::Pending),
            "ended" => s.parent_state = Some(ParentState::Ended),
            "epoch" => s.parent.as_mut().unwrap().scope_epoch = 6,
            _ => unreachable!(),
        }
        assert!(
            asking(&s).unwrap().1.is_none(),
            "Worker under Head requires live parent and equal epoch: {mode}"
        );
    }
    let (_root, store) = rig("coverage");
    let mut p = params();
    p["coverage"] = json!("agent_and_workers");
    p["stamp"] = json!(base);
    assert_eq!(
        body(serve(&store, Some(&principal("aft")), &p, || 1000)),
        json!({"transport":"invalid_params"})
    );
    p["stamp"] = json!(stamp(ScopeKind::Ephemeral)
        .with_parent(Some(ScopeParent::new(
            principal("prefrontal"),
            "parent-H",
            7
        )))
        .with_parent_state(Some(ParentState::Linked)));
    assert_eq!(
        body(serve(&store, Some(&principal("aft")), &p, || 1000)),
        not_found_because("unknown_name"),
        "mapped Ephemeral Head coverage gets as far as the name lookup"
    );
    assert_eq!(
        store.recent_auth_events(1).unwrap()[0].detail.as_deref(),
        Some("unknown_name")
    );
}

#[test]
fn secret_use_grammar_targets_and_key_sets() {
    let (_root, store) = rig("grammar");
    let run = |p: &Value| body(serve(&store, Some(&principal("aft")), p, || 1000));
    let invalid = json!({"transport":"invalid_params"});
    let mut p = params();
    p["stamp"]["scope_epoch"] = json!(9_007_199_254_740_991u64);
    assert_eq!(run(&p), not_found_because("unknown_name"));
    p["stamp"]["scope_epoch"] = json!(9_007_199_254_740_992u64);
    assert_eq!(run(&p), invalid);
    for name in ["", ".leading", "a b", "a|b", "a\n", "é", "a\u{202e}"] {
        let mut p = params();
        p["name"] = json!(name);
        assert_eq!(run(&p), invalid);
    }
    let mut p = params();
    p["name"] = json!("a".repeat(64));
    assert_eq!(run(&p), not_found_because("unknown_name"));
    p["name"] = json!("a".repeat(65));
    assert_eq!(run(&p), SecretError::LimitExceeded.body());
    // The vault takes no caller-supplied agent name; passing one is an unknown key.
    let mut p = params();
    p["display_name"] = json!("Alice");
    assert_eq!(run(&p), invalid);
    for path in ["/repos/a?x=1", "/repos/a#f", "/a//b", "/a/%2e", "/a/%25"] {
        let mut p = params();
        p["target"]["path"] = json!(path);
        assert_eq!(run(&p), invalid);
    }
    // Only the name may be omitted: a target-only request now selects a Basic
    // sign-in secret, and an empty vault has no matching candidate.
    let mut nameless = params();
    nameless.as_object_mut().unwrap().remove("name");
    assert_eq!(run(&nameless), not_found_because("unknown_name"));
    for key in ["stamp", "target"] {
        let mut p = params();
        p.as_object_mut().unwrap().remove(key);
        assert_eq!(run(&p), invalid);
    }
    let mut p = params();
    p["extra"] = json!(true);
    assert_eq!(run(&p), invalid);
    for key in ["scheme", "host", "path"] {
        let mut p = params();
        p["target"].as_object_mut().unwrap().remove(key);
        assert_eq!(run(&p), invalid);
    }
    let mut p = params();
    p["target"]["extra"] = json!(1);
    assert_eq!(run(&p), invalid);
    for port in [json!(-1), json!(65536), json!(443.5), json!("443")] {
        let mut p = params();
        p["target"]["port"] = port;
        assert_eq!(run(&p), invalid);
    }
    for target in [
        json!({"scheme":"https","host":"x.test","port":443,"path":"/"}),
        json!({"origin":"https://x.test:443"}),
    ] {
        let mut p = params();
        p["target"] = target;
        assert_eq!(run(&p), not_found_because("unknown_name"));
    }
}

fn local_params() -> Value {
    json!({"name":"sudo","stamp":stamp(ScopeKind::Head),"target":{
        "program":"sudo","use":"sudo_password","target":{"user":"root"},
        "command":"apt upgrade","workdir":"/home/alice","purpose":"update packages",
        "expects":"password prompt","undoable":"no"
    }})
}

fn ssh_params() -> Value {
    json!({"key":"signing:ssh:1","stamp":stamp(ScopeKind::Head),
        "target":{"user":"alice","host":params()["target"]["host"],"port":22},
        "command":"ssh server","workdir":"/home/alice","data":""})
}

fn programs_on(store: &EncryptedStore) {
    store
        .set_secret_local_programs_audited(
            true,
            credentials_core::audit::AuditCtx::admin(
                credentials_core::audit::AuditOp::SecretLocalProgramsSet,
            ),
        )
        .unwrap();
}

#[test]
fn ssh_sign_refuses_unreadable_card_key_ids_before_lookup_without_writes() {
    let (_root, store) = rig("ssh-card-id");
    for id in [
        "signing:".to_owned(),
        format!("signing:{}x", "é".repeat(124)),
        "signing:a\nb".to_owned(),
        "signing:a\u{e007f}b".to_owned(),
        "signing:a\u{2028}b".to_owned(),
        "signing:a\u{2029}b".to_owned(),
        "signing:bad|id".to_owned(),
    ] {
        let mut p = ssh_params();
        p["key"] = json!(id);
        assert_eq!(
            body(serve_ssh_sign(&store, Some(&principal("aft")), &p, || 1000)),
            json!({"transport":"invalid_params"})
        );
    }
    assert!(store.recent_auth_events(100).unwrap().is_empty());
    assert!(store.read_audit(None).unwrap().is_empty());
}

#[test]
fn local_ops_check_admission_closed_params_setting_then_scope_and_text() {
    let (_root, store) = rig("local-order");
    assert!(
        !store.secret_local_programs_enabled().unwrap(),
        "missing means off"
    );
    let invalid = json!({"transport":"invalid_params"});
    let disabled = SecretError::SecretLocalProgramsDisabled.body();
    for ssh in [false, true] {
        let run = |who: Option<&Principal>, p: &Value| {
            body(if ssh {
                serve_ssh_sign(&store, who, p, || 1000)
            } else {
                serve(&store, who, p, || 1000)
            })
        };
        let mut p = if ssh { ssh_params() } else { local_params() };
        p["stamp"] = json!({});
        if ssh {
            p["command"] = json!("x".repeat(MAX_LOCAL_COMMAND_BYTES + 1));
        } else {
            p["target"]["command"] = json!("x".repeat(MAX_LOCAL_COMMAND_BYTES + 1));
        }
        for who in [
            None,
            Some(Principal::Direct),
            Some(principal("basal")),
            Some(principal("cerebellum")),
            Some(principal("cingulate")),
        ] {
            assert_eq!(run(who.as_ref(), &p), SecretError::NotFound.body());
        }
        let mut extra = p.clone();
        extra["unknown"] = json!(true);
        assert_eq!(
            run(Some(&principal("aft")), &extra),
            invalid,
            "closed before off"
        );
        if ssh {
            extra = p.clone();
            extra["key"] = json!("apikey:ssh");
            assert_eq!(
                run(Some(&principal("aft")), &extra),
                invalid,
                "key grammar before off"
            );
        } else {
            for required in ["expects", "undoable"] {
                extra = p.clone();
                extra["target"].as_object_mut().unwrap().remove(required);
                assert_eq!(
                    run(Some(&principal("aft")), &extra),
                    invalid,
                    "missing {required} before off"
                );
            }
        }
        assert_eq!(
            run(Some(&principal("aft")), &p),
            disabled,
            "off before stamp or cap"
        );
    }
    assert!(
        store.recent_auth_events(100).unwrap().is_empty(),
        "steps 1–3 are silent"
    );
    programs_on(&store);
    assert!(store.secret_local_programs_enabled().unwrap());
    for ssh in [false, true] {
        let run = |p: &Value| {
            body(if ssh {
                serve_ssh_sign(&store, Some(&principal("aft")), p, || 1000)
            } else {
                serve(&store, Some(&principal("aft")), p, || 1000)
            })
        };
        let base = if ssh { ssh_params() } else { local_params() };
        let mut p = base.clone();
        p["stamp"] = json!({});
        if ssh {
            p["command"] = json!("x".repeat(MAX_LOCAL_COMMAND_BYTES + 1));
        } else {
            p["target"]["command"] = json!("x".repeat(MAX_LOCAL_COMMAND_BYTES + 1));
        }
        let unmapped = if ssh {
            SecretError::NotFound.body()
        } else {
            not_found_because("no_fonso")
        };
        assert_eq!(run(&p), unmapped, "stamp before text");
        p["stamp"] = base["stamp"].clone();
        p["coverage"] = json!("agent_and_workers");
        assert_eq!(run(&p), invalid, "coverage before text");
        p["coverage"] = json!("scope");
        assert_eq!(
            run(&p),
            json!({"error":{"code":"limit_exceeded","class":"permanent"}}),
            "cap before lookup"
        );
        for text in ["", "echo\npassword", "echo\u{202e}password"] {
            p = base.clone();
            if ssh {
                p["command"] = json!(text);
            } else {
                p["target"]["command"] = json!(text);
            }
            assert_eq!(run(&p), invalid);
        }
    }
    let events = store.recent_auth_events(100).unwrap();
    assert!(events
        .iter()
        .all(|e| e.credential_id == "secret|sudo" || e.credential_id == "signing:ssh:1"));
    assert!(!format!("{events:?}").contains("password"));
}

#[test]
fn local_use_closed_target_and_legacy_limit_framing_stay_distinct() {
    let (_root, store) = rig("local-shapes");
    programs_on(&store);
    let run = |p: &Value| body(serve(&store, Some(&principal("aft")), p, || 1000));
    let invalid = json!({"transport":"invalid_params"});
    for key in [
        "program", "use", "target", "command", "workdir", "purpose", "expects", "undoable",
    ] {
        let mut p = local_params();
        p["target"].as_object_mut().unwrap().remove(key);
        assert_eq!(run(&p), invalid, "missing {key}");
    }
    for (key, value) in [
        ("extra", json!(1)),
        ("expects", Value::Null),
        ("undoable", Value::Null),
        ("workdir", json!("C:/windows")),
        ("use", json!("ssh_sign")),
    ] {
        let mut p = local_params();
        p["target"][key] = value;
        assert_eq!(run(&p), invalid, "bad {key}");
    }
    let mut local = local_params();
    local["target"]["command"] = json!("x".repeat(MAX_LOCAL_COMMAND_BYTES));
    assert_eq!(
        run(&local),
        not_found_because("unknown_name"),
        "last accepted command length"
    );
    local["target"]["command"] = json!("x".repeat(MAX_LOCAL_COMMAND_BYTES + 1));
    assert_eq!(
        run(&local),
        json!({"error":{"code":"limit_exceeded","class":"permanent"}})
    );
    let mut legacy = params();
    legacy["name"] = json!("a".repeat(65));
    assert_eq!(
        serde_json::to_vec(&run(&legacy)).unwrap(),
        br#"{"error":{"class":"context_overflow","code":"limit_exceeded"}}"#
    );
    for target in [
        params()["target"].clone(),
        json!({"origin":"https://x.test"}),
    ] {
        let mut legacy = params();
        legacy["target"] = target;
        legacy["target"]["command"] = json!("unexpected local field");
        assert_eq!(
            body(serve(
                &store,
                Some(&principal("cerebellum")),
                &legacy,
                || 1000
            )),
            invalid
        );
    }
}

fn put_basic(store: &EncryptedStore, name: &str) {
    put_basic_bytes(store, name, b"token");
}

fn put_basic_bytes(store: &EncryptedStore, name: &str, value: &[u8]) {
    use credentials_core::audit::{AuditCtx, AuditOp};
    store
        .set_federation_self_member_audited(
            "fed-computer:22222222222222222222222222222222",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store
        .set_secret_basic_auth_audited(true, AuditCtx::admin(AuditOp::SecretBasicAuthSet))
        .unwrap();
    store
        .secret_put_audited(
            &SecretPut {
                port: None,
                name: name.into(),
                kind: "agent_api_key".into(),
                host: Some("x.test".into()),
                path_prefix: Some("/repos/a".into()),
                location: Some("authorization_basic:git".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::ApiKey(
                        credentials_core::secret::Secret::new(value.to_vec()),
                    ))
                    .expose(),
                ),
            },
            "operator",
        )
        .unwrap();
}

#[test]
fn nameless_secret_use_refuses_cerebellum_basal_and_flow_with_uniform_not_found() {
    let (_root, store) = rig("nameless-admission");
    put_basic(&store, "key");
    let mut request = params();
    request.as_object_mut().unwrap().remove("name");
    for module in ["cerebellum", "basal", "unknown"] {
        assert_eq!(
            serde_json::to_vec(&body(serve(
                &store,
                Some(&principal(module)),
                &request,
                || 1000
            )))
            .unwrap(),
            serde_json::to_vec(&SecretError::NotFound.body()).unwrap()
        );
        assert!(sender_call("secret.use", Some(&principal(module)), &request).is_none());
    }
    request["stamp"]["attributes"]["flow_id"] = json!("flow-A");
    for (module, expected) in [
        ("aft", not_found_because("no_fonso")),
        ("cerebellum", SecretError::NotFound.body()),
        ("basal", SecretError::NotFound.body()),
    ] {
        assert_eq!(
            body(serve(&store, Some(&principal(module)), &request, || 1000)),
            expected
        );
    }
}

#[test]
fn nameless_secret_use_parses_only_absence_and_reuses_the_named_card() {
    let (_root, store) = rig("nameless-parsing");
    put_basic(&store, "key");
    let named = body(serve(&store, Some(&principal("aft")), &params(), || 1000));
    assert_eq!(named["status"], "approval_required");
    let mut request = params();
    request.as_object_mut().unwrap().remove("name");
    assert!(sender_call("secret.use", Some(&principal("aft")), &request).is_some());
    assert_eq!(
        serde_json::to_vec(&named).unwrap(),
        serde_json::to_vec(&body(serve(
            &store,
            Some(&principal("aft")),
            &request,
            || 1000
        )))
        .unwrap()
    );
    for name in [json!(""), Value::Null, json!(42)] {
        request["name"] = name;
        assert_eq!(
            body(serve(&store, Some(&principal("aft")), &request, || 1000)),
            json!({"transport":"invalid_params"})
        );
    }
    request.as_object_mut().unwrap().remove("name");
    put_basic(&store, "other");
    assert_eq!(
        body(serve(&store, Some(&principal("aft")), &request, || 1000)),
        SecretError::Ambiguous.body()
    );
}

const MACHINE: &str = "fed-computer:22222222222222222222222222222222";

fn put_login(store: &EncryptedStore, name: &str) {
    store
        .secret_put_audited(
            &SecretPut {
                port: None,
                name: name.into(),
                kind: "site_login".into(),
                host: None,
                path_prefix: None,
                location: None,
                origin: Some("https://x.test".into()),
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::SiteLogin {
                        username: credentials_core::secret::Secret::new("alice".into()),
                        password: credentials_core::secret::Secret::new("password".into()),
                        otpauth: None,
                    })
                    .expose(),
                ),
            },
            "operator",
        )
        .unwrap();
}

/// Run `check` against each way a local use is decided: a vault in forwarded or fleet
/// mode, with or without a computer id, first asking for a grant and then for a new card.
fn in_every_local_mode(
    tag: &str,
    check: impl Fn(&EncryptedStore, &rusqlite::Connection, &dyn Fn(&str, &Value) -> Value),
) {
    for fleet in [false, true] {
        for machine in [None, Some(MACHINE)] {
            for fresh_card in [false, true] {
                // A fleet vault that has no computer id files no card, so it answers a
                // request for a new one before it looks at the secret.
                if fleet && machine.is_none() && fresh_card {
                    continue;
                }
                let (root, store) =
                    rig(&format!("{tag}-{fleet}-{}-{fresh_card}", machine.is_some()));
                put_basic(&store, "key");
                put_login(&store, "login");
                let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
                if fleet {
                    db.execute("UPDATE secret_permission_state SET mode = 'fleet'", [])
                        .unwrap();
                }
                check(&store, &db, &|module, params| {
                    body(serve_agent_use_attempt(
                        &store,
                        machine,
                        Some(&principal(module)),
                        params,
                        fresh_card,
                        || 1000,
                    ))
                });
            }
        }
    }
}

fn login_params() -> Value {
    json!({"name":"login","stamp":stamp(ScopeKind::Head),"target":{"origin":"https://x.test"}})
}

#[test]
fn sudo_start_grammar_is_closed_before_persisting_requests_in_both_modes() {
    in_every_local_mode("sudo-start-grammar", |store, db, ask| {
        programs_on(store);
        let invalid = json!({"transport":"invalid_params"});
        for id in [
            json!(null),
            json!(32),
            json!([]),
            json!("a".repeat(31)),
            json!("a".repeat(33)),
            json!("A".repeat(32)),
            json!("g".repeat(32)),
            json!("é".repeat(16)),
        ] {
            let mut call = local_params();
            call["target"]["start_id"] = id;
            assert_eq!(ask("aft", &call), invalid);
        }
        let id = "0123456789abcdef0123456789abcdef";
        for (sender, mut call) in [("aft", params()), ("cerebellum", login_params())] {
            call["target"]["start_id"] = json!(id);
            assert_eq!(ask(sender, &call), invalid);
        }
        let mut ssh = local_params();
        ssh["target"]["program"] = json!("ssh");
        ssh["target"]["use"] = json!("ssh_sign");
        ssh["target"]["start_id"] = json!(id);
        assert_eq!(ask("aft", &ssh), invalid);
        assert_eq!(
            db.query_row(
                "SELECT (SELECT COUNT(*) FROM secret_pending_requests) +
                                 (SELECT COUNT(*) FROM secret_agent_cards) +
                                 (SELECT COUNT(*) FROM secret_grants)",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let mut good = local_params();
        good["target"]["start_id"] = json!(id);
        assert!(well_formed_sudo_start(&good));
        assert_eq!(ask("aft", &good), not_found_because("unknown_name"));
    });
}

fn program_input_params() -> Value {
    use credentials_core::test_support::absolute_program_test_path;
    json!({"name":"key","stamp":stamp(ScopeKind::Head),"target":{
        "use":"program_input", "program":absolute_program_test_path("/opt/tools/archiver"),
        "written":absolute_program_test_path("/bin/archiver"),
        "sha256":"a".repeat(64), "args":["", "a b\"c"],
        "workdir":absolute_program_test_path("/work/example"),
        "start_id":"0123456789abcdef0123456789abcdef", "purpose":"save an archive",
        "expects":"an archive", "undoable":"no"
    }})
}

#[test]
fn forwarded_program_input_is_refused_before_looking_up_the_key() {
    let (_root, store) = rig("program-input-forwarded");
    put_basic(&store, "key");
    programs_on(&store);
    let request = ReleaseRequest {
        requester: "fed-computer:11111111111111111111111111111111",
        pairing_id: "pair-A",
        nonce: "00000000000000000000000000000000",
        aad: b"aad",
    };
    let ask = |sender| {
        serve_forwarded(
            &store,
            sender,
            &program_input_params(),
            &request,
            |_| -> Result<SealedRelease, ()> {
                panic!("a forwarded program call must not release a key")
            },
            || 1000,
        )
    };
    assert!(matches!(
        ask(SecretSender::Aft),
        ForwardedUseAnswer::InvalidParams
    ));
    assert!(matches!(
        ask(SecretSender::Cerebellum),
        ForwardedUseAnswer::Reply(reply) if reply == SecretError::NotFound.body()
    ));
    assert!(store.recent_auth_events(100).unwrap().is_empty());
}

// These fixtures exercise real file reads. Don't fill the shared worker slots
// merely because the test runner starts the fixtures at the same time.
#[cfg(any(target_os = "linux", target_os = "macos"))]
static PROGRAM_INPUT_FIXTURES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn program_input_ask(
    store: &Arc<EncryptedStore>,
    aft: &Principal,
    machine: Option<&str>,
    call: Value,
) -> Value {
    body(
        serve_program_input(store, machine, Some(aft), &call, || 1000, async {
            ProgramInputReadiness::Unavailable
        })
        .await
        .unwrap(),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn program_input_bytes() -> &'static [u8] {
    #[cfg(target_os = "linux")]
    {
        b"\x7fELF synthetic program"
    }
    #[cfg(target_os = "macos")]
    {
        b"\xcf\xfa\xed\xfe synthetic program"
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn program_input_fixture(root: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    use std::{fs, os::unix::fs::PermissionsExt};
    let path = root.canonicalize().unwrap().join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn program_input_place(
    store: &EncryptedStore,
    db: &rusqlite::Connection,
    name: &str,
    chosen: &std::path::Path,
    file: &std::path::Path,
    bytes: &[u8],
) -> (
    credentials_core::store::secret_program_places::SecretProgramPlace,
    String,
) {
    use credentials_core::store::secret_program_places::{
        SecretProgramFile, SecretProgramPlaceOwner,
    };
    use sha2::{Digest, Sha256};
    let incarnation: String = db
        .query_row(
            "SELECT incarnation FROM agent_secrets WHERE name=?1",
            [name],
            |r| r.get(0),
        )
        .unwrap();
    let place = store
        .add_secret_program_place(
            SecretProgramPlaceOwner {
                name,
                incarnation: &incarnation,
                machine_id: Some(MACHINE),
            },
            chosen.to_str().unwrap(),
            &SecretProgramFile {
                file: file.to_str().unwrap().into(),
                size: bytes.len() as u64,
                sha256: format!("{:x}", Sha256::digest(bytes)),
            },
            1000,
        )
        .unwrap()
        .place;
    (place, incarnation)
}

fn program_input_refusal_samples() -> Value {
    serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/program-input-v1/refusals.json"
    ))
    .unwrap()
}

#[test]
fn program_input_checks_caller_shape_origin_platform_home_and_switch_in_order() {
    use credentials_core::audit::{AuditCtx, AuditOp};
    let (_root, store) = rig("program-input-order");
    let aft = principal("aft");
    let samples = program_input_refusal_samples();
    let result = &samples["use_result"];
    let invalid = json!({"transport":samples["use_transport_error"]["code"]});
    let run = |who: Option<&Principal>, p: &Value, supported| {
        let Err(refused) = preflight_program_input(&store, None, who, p, supported, || 1000) else {
            panic!("the call should have been refused before reading its file");
        };
        body(refused.explained())
    };
    let mut call = program_input_params();
    call["stamp"] = json!({});
    call["coverage"] = json!("agent_and_workers");
    call["target"]["workdir"] = json!("relative");
    call["target"]["start_id"] = json!("A".repeat(32));
    let home = "fed-computer:11111111111111111111111111111111";
    store
        .set_federation_self_member_audited(MACHINE, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    store
        .set_secret_home_audited(Some(home), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();

    for who in [
        None,
        Some(Principal::Direct),
        Some(principal("cerebellum")),
        Some(principal("basal")),
    ] {
        assert_eq!(run(who.as_ref(), &call, false), result["wrong_caller"]);
    }
    for bad_start in [
        json!(null),
        json!(32),
        json!("0".repeat(31)),
        json!("0".repeat(33)),
        json!("A".repeat(32)),
        json!("g".repeat(32)),
    ] {
        call["target"]["start_id"] = bad_start;
        assert_eq!(run(Some(&aft), &call, false), invalid);
    }
    call["target"]["start_id"] = program_input_params()["target"]["start_id"].clone();
    let mut remote = call.clone();
    remote["stamp"] = json!(stamp(ScopeKind::Federated));
    assert_eq!(run(Some(&aft), &remote, false), invalid);
    assert!(sender_call("secret.use", Some(&aft), &call).is_none());
    assert_eq!(
        run(Some(&aft), &call, false),
        result["unsupported_platform"]
    );
    assert_eq!(run(Some(&aft), &call, true), result["home_elsewhere"]);
    store
        .set_secret_home_audited(None, AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert_eq!(run(Some(&aft), &call, true), result["switch_off"]);
    assert!(store.recent_auth_events(100).unwrap().is_empty());

    programs_on(&store);
    assert_eq!(run(Some(&aft), &call, true), result["no_fonso"]);
    call["stamp"] = json!(stamp(ScopeKind::Head));
    assert_eq!(run(Some(&aft), &call, true), invalid);
    call["target"]["workdir"] = program_input_params()["target"]["workdir"].clone();
    assert_eq!(
        run(Some(&aft), &call, true),
        invalid,
        "coverage checks before key lookup"
    );
    call["coverage"] = json!("scope");
    call["target"]["purpose"] = json!("x".repeat(513));
    assert_eq!(run(Some(&aft), &call, true), result["card_limit"]);
}

#[tokio::test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn program_input_checks_key_before_machine_and_never_stores_a_card() {
    let _fixture = PROGRAM_INPUT_FIXTURES.lock().await;
    let samples = program_input_refusal_samples();
    let result = &samples["use_result"];
    for mode in ["forwarded", "fleet"] {
        let (root, store) = rig(&format!("program-input-no-card-{mode}"));
        put_basic(&store, "key");
        put_basic(&store, "broken");
        put_login(&store, "login");
        programs_on(&store);
        let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
        db.execute("UPDATE secret_permission_state SET mode=?1", [mode])
            .unwrap();
        if mode == "fleet" {
            let fleet = "a".repeat(32);
            store.fleet_name_current(&fleet).unwrap();
            store.fleet_records_caught_up(&fleet, 1).unwrap();
        }
        db.execute(
            "UPDATE agent_secrets SET envelope=x'00' WHERE name='broken'",
            [],
        )
        .unwrap();
        let aft = principal("aft");
        let ask = |machine, params| program_input_ask(&store, &aft, machine, params);
        let mut call = program_input_params();
        for name in ["absent", "broken", "login"] {
            call["name"] = json!(name);
            assert_eq!(ask(None, call.clone()).await, result["unknown_name"]);
        }
        call["name"] = json!("key");
        assert_eq!(ask(None, call.clone()).await, result["missing_machine_id"]);
        let native = program_input_fixture(&root, "archive-tool", program_input_bytes());
        let (place, _) =
            program_input_place(&store, &db, "key", &native, &native, program_input_bytes());
        call["target"]["program"] = json!(native);
        call["target"]["written"] = json!(native);
        call["target"]["sha256"] = json!(place.confirmed.sha256);
        let no_card = json!({"status":"approval_required"});
        assert_eq!(ask(Some(MACHINE), call.clone()).await, no_card);
        assert_eq!(ask(Some(MACHINE), call.clone()).await, no_card);

        let invalid = json!({"transport":"invalid_params"});
        let mut with_extra = call.clone();
        with_extra["target"]["command"] = json!("other command");
        assert_eq!(ask(Some(MACHINE), with_extra).await, invalid);
        for field in [
            "program", "written", "sha256", "args", "workdir", "start_id", "purpose", "expects",
            "undoable",
        ] {
            let mut missing = call.clone();
            missing["target"].as_object_mut().unwrap().remove(field);
            assert_eq!(
                ask(Some(MACHINE), missing).await,
                invalid,
                "missing {field}"
            );
        }
        for (field, unsafe_member) in [
            ("program", json!("/tools/../archiver")),
            ("written", json!("/tools/./archiver")),
            ("workdir", json!("/work/\u{200b}hidden")),
            ("args", json!(["a\u{00a0}b"])),
            ("sha256", json!("A".repeat(64))),
            ("undoable", json!("maybe")),
        ] {
            let mut bad = call.clone();
            bad["target"][field] = unsafe_member;
            assert_eq!(ask(Some(MACHINE), bad).await, invalid, "unsafe {field}");
        }
        for table in [
            "secret_pending_requests",
            "secret_filed_requests",
            "secret_agent_cards",
            "secret_grants",
            "secret_program_open_starts",
            "secret_program_spent_starts",
        ] {
            assert_eq!(
                db.query_row::<i64, _, _>(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        let (scope, _) = asking(&stamp(ScopeKind::Head)).unwrap();
        db.execute(
            "INSERT INTO secret_program_spent_starts VALUES (?1,?2,?3,?4,?5,2000)",
            rusqlite::params![
                scope.owner,
                scope.kind,
                scope.scope_ref,
                i64::try_from(scope.epoch).unwrap(),
                call["target"]["start_id"].as_str().unwrap(),
            ],
        )
        .unwrap();
        std::fs::remove_file(native).unwrap();
        assert_eq!(ask(Some(MACHINE), call).await, result["start_used"]);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_input_resolves_before_reading_and_does_not_expose_unlisted_files() {
    use std::{fs, os::unix::fs::symlink};
    let _fixture = PROGRAM_INPUT_FIXTURES.lock().await;
    let (root, store) = rig("program-input-resolve");
    put_basic(&store, "key");
    programs_on(&store);
    let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let aft = principal("aft");
    let ask = |call| program_input_ask(&store, &aft, Some(MACHINE), call);
    let accepted = program_input_fixture(&root, "archive-tool", program_input_bytes());
    let oversized = program_input_fixture(&root, "oversized-tool", program_input_bytes());
    fs::OpenOptions::new()
        .write(true)
        .open(&oversized)
        .unwrap()
        .set_len((1 << 30) + 1)
        .unwrap();
    let absent = accepted.with_file_name("absent");
    let chosen = accepted.with_file_name("archive-link");
    symlink(&accepted, &chosen).unwrap();
    let (place, _) = program_input_place(
        &store,
        &db,
        "key",
        &chosen,
        &accepted,
        program_input_bytes(),
    );
    let call = |program: &std::path::Path, written: &std::path::Path| {
        let mut call = program_input_params();
        call["target"]["program"] = json!(program);
        call["target"]["written"] = json!(written);
        call["target"]["sha256"] = json!(place.confirmed.sha256);
        call
    };
    let samples = program_input_refusal_samples();
    let stale = &samples["use_result"]["stale"];
    let not_listed = &samples["use_result"]["not_listed"];
    let refused = |reason: &str| &samples["file_refusals"][reason];

    assert_eq!(&ask(call(&accepted, &oversized)).await, stale);
    assert_eq!(&ask(call(&oversized, &oversized)).await, not_listed);
    assert_eq!(&ask(call(&absent, &absent)).await, not_listed);
    assert_eq!(&ask(call(&accepted, &absent)).await, refused("missing"));
    let not_a_directory = accepted.join("unreachable");
    assert_eq!(
        &ask(call(&accepted, &not_a_directory)).await,
        refused("missing")
    );
    let looped = accepted.with_file_name("loop-link");
    symlink(&looped, &looped).unwrap();
    assert_eq!(&ask(call(&accepted, &looped)).await, refused("unreadable"));

    fs::remove_file(&accepted).unwrap();
    assert_eq!(&ask(call(&oversized, &chosen)).await, refused("unreadable"));
    fs::remove_file(&chosen).unwrap();
    assert_eq!(&ask(call(&oversized, &chosen)).await, refused("missing"));
    symlink(&oversized, &chosen).unwrap();
    assert_eq!(&ask(call(&oversized, &chosen)).await, refused("too_large"));
    let other_tool = principal("cerebellum");
    assert_eq!(
        program_input_ask(
            &store,
            &other_tool,
            Some(MACHINE),
            call(&oversized, &chosen)
        )
        .await,
        SecretError::NotFound.body()
    );
    assert_eq!(
        &program_input_ask(
            &store,
            &aft,
            Some("another-machine"),
            call(&oversized, &chosen)
        )
        .await,
        not_listed
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_input_judges_written_and_places_separately_and_value_last() {
    use credentials_core::store::secret_program_places::SecretProgramPlaceOwner;
    use std::{fs, os::unix::fs::symlink};
    let _fixture = PROGRAM_INPUT_FIXTURES.lock().await;
    let (root, store) = rig("program-input-verdicts");
    put_basic(&store, "key");
    put_basic_bytes(&store, "multiline", b"token\nsecond");
    programs_on(&store);
    let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let aft = principal("aft");
    let ask = |call| program_input_ask(&store, &aft, Some(MACHINE), call);
    let file = program_input_fixture(&root, "archive-tool", program_input_bytes());
    let shell = file.with_file_name("bash");
    symlink(&file, &shell).unwrap();
    let (place, incarnation) =
        program_input_place(&store, &db, "key", &shell, &file, program_input_bytes());
    let owner = SecretProgramPlaceOwner {
        name: "key",
        incarnation: &incarnation,
        machine_id: Some(MACHINE),
    };
    let mut call = program_input_params();
    call["target"]["program"] = json!(file);
    call["target"]["written"] = json!(file);
    call["target"]["sha256"] = json!(place.confirmed.sha256);
    let samples = program_input_refusal_samples();
    let shell_refused = &samples["file_refusals"]["shell"];
    assert_eq!(&ask(call.clone()).await, shell_refused);
    program_input_place(&store, &db, "key", &file, &file, program_input_bytes());
    assert_eq!(
        ask(call.clone()).await,
        json!({"status":"approval_required"})
    );
    let mut from_shell = call.clone();
    from_shell["target"]["written"] = json!(shell);
    assert_eq!(&ask(from_shell).await, shell_refused);
    let places = store.list_secret_program_places(owner).unwrap();
    let good = places
        .iter()
        .find(|row| row.path == file.to_str().unwrap())
        .unwrap();
    let shell = places
        .iter()
        .find(|row| row.place_id == place.place_id)
        .unwrap();
    assert_eq!(good.last_reading.as_ref().unwrap().state.as_str(), "ok");
    assert_eq!(
        shell.last_reading.as_ref().unwrap().state.as_str(),
        "refused"
    );
    assert_eq!(
        ask(call.clone()).await,
        json!({"status":"approval_required"})
    );

    program_input_place(
        &store,
        &db,
        "multiline",
        &file,
        &file,
        program_input_bytes(),
    );
    call["name"] = json!("multiline");
    assert_eq!(
        ask(call.clone()).await,
        samples["use_result"]["value_unusable"]
    );
    call["target"]["sha256"] = json!("0".repeat(64));
    assert_eq!(ask(call.clone()).await, samples["use_result"]["stale"]);
    // Neither a wrong sent hash nor an unusable value can turn a list row red.
    fs::write(&file, [program_input_bytes(), b"changed"].concat()).unwrap();
    assert_eq!(ask(call).await, samples["use_result"]["changed"]);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_input_link_move_is_stale_then_changed_and_updates_the_list() {
    use credentials_core::store::secret_program_places::SecretProgramPlaceOwner;
    use std::{fs, os::unix::fs::symlink};
    let _fixture = PROGRAM_INPUT_FIXTURES.lock().await;
    let (root, store) = rig("program-input-retarget");
    put_basic(&store, "key");
    programs_on(&store);
    let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let aft = principal("aft");
    let ask = |call| program_input_ask(&store, &aft, Some(MACHINE), call);
    let mut bytes = program_input_bytes().to_vec();
    bytes.resize(8192, b'x');
    for keep_old in [true, false] {
        let old = program_input_fixture(&root, &format!("old-{keep_old}"), &bytes);
        // The confirmation includes the resolved path, not just the same bytes.
        let new = program_input_fixture(&root, &format!("new-{keep_old}"), &bytes);
        let chosen = old.with_file_name(format!("chosen-{keep_old}"));
        symlink(&old, &chosen).unwrap();
        let (place, incarnation) = program_input_place(&store, &db, "key", &chosen, &old, &bytes);
        let owner = SecretProgramPlaceOwner {
            name: "key",
            incarnation: &incarnation,
            machine_id: Some(MACHINE),
        };
        let list = || {
            store
                .list_secret_program_places(owner)
                .unwrap()
                .into_iter()
                .find(|row| row.place_id == place.place_id)
                .unwrap()
                .last_reading
                .unwrap()
        };
        let mut call = program_input_params();
        call["target"]["program"] = json!(old);
        call["target"]["written"] = json!(chosen);
        call["target"]["sha256"] = json!(place.confirmed.sha256);
        assert_eq!(
            ask(call.clone()).await,
            json!({"status":"approval_required"})
        );
        assert_eq!(list().state.as_str(), "ok");

        fs::remove_file(&chosen).unwrap();
        symlink(&new, &chosen).unwrap();
        if !keep_old {
            fs::remove_file(&old).unwrap();
        }
        assert_eq!(
            ask(call.clone()).await,
            json!({"error":{"code":"program_stale","class":"transient"}})
        );
        call["target"]["program"] = json!(new);
        assert_eq!(
            ask(call).await,
            json!({"error":{"code":"program_changed","class":"permanent"}})
        );
        let reading = list();
        assert_eq!(reading.state.as_str(), "changed");
        let found = reading.found().unwrap();
        assert_eq!(found.file, new.to_str().unwrap());
        assert_eq!(found.size, bytes.len() as u64);
        assert_eq!(found.sha256, place.confirmed.sha256);
    }
}

#[test]
fn secret_use_reports_an_uncovered_target_as_another_destination() {
    in_every_local_mode("destination", |store, _, ask| {
        // The saved secrets are usable where they are approved, so only the destination
        // can be what the refusals below report.
        assert_eq!(ask("aft", &params())["status"], "approval_required");
        assert_eq!(
            ask("cerebellum", &login_params())["status"],
            "approval_required"
        );
        for (field, value) in [
            ("host", json!("other.test")),
            ("path", json!("/repos/b")),
            ("scheme", json!("http")),
            ("port", json!(8443)),
        ] {
            let mut elsewhere = params();
            elsewhere["target"][field] = value;
            assert_eq!(
                ask("aft", &elsewhere),
                not_found_because("other_destination"),
                "{field}"
            );
        }
        for origin in ["https://other.test", "https://x.test:8443", "http://x.test"] {
            let mut elsewhere = login_params();
            elsewhere["target"]["origin"] = json!(origin);
            assert_eq!(
                ask("cerebellum", &elsewhere),
                not_found_because("other_destination"),
                "{origin}"
            );
        }
        assert_eq!(
            store.recent_auth_events(1).unwrap()[0].detail.as_deref(),
            Some("target")
        );
    });
}

#[test]
fn secret_use_reports_a_kind_the_caller_never_receives_as_an_unknown_name() {
    in_every_local_mode("kind", |store, db, ask| {
        let unknown = not_found_because("unknown_name");
        let detail = || store.recent_auth_events(1).unwrap()[0].detail.clone();
        for (module, own, other_kind) in [
            ("aft", params(), "login"),
            ("cerebellum", login_params(), "key"),
        ] {
            let mut absent = own.clone();
            absent["name"] = json!("absent");
            assert_eq!(ask(module, &absent), unknown, "{module}");
            assert_eq!(detail().as_deref(), Some("unknown_name"));
            for target in [params()["target"].clone(), login_params()["target"].clone()] {
                let mut other = own.clone();
                other["name"] = json!(other_kind);
                other["target"] = target;
                assert_eq!(ask(module, &other), unknown, "{module} {other}");
                assert_eq!(detail().as_deref(), Some("kind"));
            }
        }
        // Damage is found before the kind is known, so it must not single a record out.
        db.execute("UPDATE agent_secrets SET state = 'corrupt'", [])
            .unwrap();
        for module in ["aft", "cerebellum"] {
            for request in [params(), login_params()] {
                assert_eq!(ask(module, &request), unknown, "{module} {request}");
                assert_eq!(detail().as_deref(), Some("corrupt"));
            }
        }
    });
}

#[test]
fn secret_use_reports_a_stamp_without_a_fonso() {
    in_every_local_mode("stamp", |store, _, ask| {
        let mut flow = stamp(ScopeKind::Head);
        flow.attributes.flow_id = Some("flow-read".into());
        let orphan = stamp(ScopeKind::Ephemeral);
        for (module, request) in [("aft", params()), ("cerebellum", login_params())] {
            for unmapped in [json!({}), json!(flow), json!(orphan)] {
                let mut request = request.clone();
                request["stamp"] = unmapped;
                assert_eq!(
                    ask(module, &request),
                    not_found_because("no_fonso"),
                    "{module}"
                );
            }
            // Only a fleet vault needs the stamp to name one.
            let mut unnamed = request;
            unnamed["stamp"]["attributes"] = json!({});
            let answer = ask(module, &unnamed);
            if store.secret_permissions_fleet().unwrap() {
                assert_eq!(answer, not_found_because("no_fonso"), "{module}");
            } else {
                assert_eq!(answer["status"], "approval_required", "{module}");
            }
        }
    });
}

#[test]
fn secret_use_without_a_name_reports_an_unknown_name() {
    in_every_local_mode("nameless", |_, _, ask| {
        let mut request = params();
        request.as_object_mut().unwrap().remove("name");
        assert_eq!(ask("aft", &request)["status"], "approval_required");
        for target in [
            json!({"scheme":"https","host":"other.test","path":"/repos/a"}),
            json!({"scheme":"http","host":"x.test","path":"/repos/a"}),
            json!({"origin":"https://x.test"}),
        ] {
            request["target"] = target;
            assert_eq!(
                ask("aft", &request),
                not_found_because("unknown_name"),
                "{request}"
            );
        }
        // Cerebellum may not send this form at all, so it learns nothing from it.
        assert_eq!(ask("cerebellum", &request), SecretError::NotFound.body());
    });
}

#[test]
fn forwarded_secret_use_answers_without_a_reason() {
    let (_root, store) = rig("forwarded-reason");
    put_basic(&store, "key");
    let request = ReleaseRequest {
        requester: "fed-computer:11111111111111111111111111111111",
        pairing_id: "pair-A",
        nonce: "00000000000000000000000000000000",
        aad: b"aad",
    };
    let mut unmapped = params();
    unmapped["stamp"] = json!({});
    let mut nameless_login = login_params();
    nameless_login.as_object_mut().unwrap().remove("name");
    for call in [unmapped, nameless_login] {
        let answer = serve_forwarded(
            &store,
            SecretSender::Aft,
            &call,
            &request,
            |_| Err::<SealedRelease, _>("nothing is released"),
            || 1000,
        );
        let ForwardedUseAnswer::Reply(reply) = answer else {
            panic!("expected a refusal for {call}: {answer:?}");
        };
        assert_eq!(reply, SecretError::NotFound.body(), "{call}");
    }
}

// Windows refuses program input before it would compare arguments with a request
// already waiting for approval.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn program_input_conflicting_arguments_cannot_take_or_end_the_original_request() {
    let (root, store) = rig("program-input-start-bound");
    put_basic(&store, "key");
    programs_on(&store);
    let call = program_input_params();
    let mut filed = call["target"].clone();
    filed["args"] = json!(["original"]);
    let filed: ProgramInputTarget = serde_json::from_value(filed).unwrap();
    let (scope, _) = asking(&stamp(ScopeKind::Head)).unwrap();
    let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
    db.execute(
        "INSERT INTO secret_filed_requests(request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode)
         VALUES ('filed',x'00','digest',2000,'fleet')",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO secret_program_open_starts (asking_owner,asking_kind,asking_ref,asking_epoch,
            start_id,request_id,call_digest,binding_digest,machine_id,place_id,confirmation_id,
            inspected_identity)
         VALUES (?1,?2,?3,?4,?5,'filed',?6,zeroblob(32),'machine','place','confirmed',x'00')",
        rusqlite::params![
            scope.owner,
            scope.kind,
            scope.scope_ref,
            i64::try_from(scope.epoch).unwrap(),
            filed.start_id,
            filed.call_digest("key").as_slice(),
        ],
    )
    .unwrap();

    let Err(refused) = preflight_program_input(
        &store,
        Some(MACHINE),
        Some(&principal("aft")),
        &call,
        true,
        || 1000,
    ) else {
        panic!("the conflicting start must be refused before reading its file");
    };
    assert_eq!(
        body(refused.explained()),
        json!({"error":{"code":"start_used","class":"permanent"}})
    );

    let without_machine = |params: &Value| match preflight_program_input(
        &store,
        None,
        Some(&principal("aft")),
        params,
        true,
        || 1000,
    ) {
        Ok(_) => panic!("a caller without a machine must be refused"),
        Err(refused) => body(refused.explained()),
    };
    let open = || {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_program_open_starts WHERE request_id='filed')",
            [],
            |row| row.get::<_, bool>(0),
        )
        .unwrap()
    };
    assert_eq!(
        without_machine(&call),
        SecretError::SecretSetupIncomplete.body()
    );
    assert!(
        open(),
        "refusing a different command must not close the original caller's request"
    );

    let mut original = call;
    original["target"]["args"] = json!(["original"]);
    assert_eq!(
        without_machine(&original),
        SecretError::SecretSetupIncomplete.body()
    );
    assert!(
        !open(),
        "refusing the original command must close its request"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn saved_program_call(
    root: &std::path::Path,
    store: &EncryptedStore,
    db: &rusqlite::Connection,
) -> Value {
    put_basic(store, "key");
    programs_on(store);
    let file = program_input_fixture(root, "archive-tool", program_input_bytes());
    let (place, _) = program_input_place(store, db, "key", &file, &file, program_input_bytes());
    let mut call = program_input_params();
    call["target"]["program"] = json!(file);
    call["target"]["written"] = json!(file);
    call["target"]["sha256"] = json!(place.confirmed.sha256);
    call
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_input_can_retry_the_same_approval_request_after_a_store_error() {
    let _fixture = PROGRAM_INPUT_FIXTURES.lock().await;
    let (root, store) = rig("program-input-store-error");
    let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let call = saved_program_call(&root, &store, &db);
    let aft = principal("aft");
    let ask = || async {
        body(
            serve_program_input(&store, Some(MACHINE), Some(&aft), &call, || 1000, async {
                ProgramInputReadiness::Ready
            })
            .await
            .unwrap(),
        )
    };
    let original = ask().await;
    assert_eq!(original["status"], "approval_required");
    assert!(original["request_id"].is_string());

    // Fail the place-reading write without breaking preflight or request cleanup.
    db.execute_batch(
        "CREATE TRIGGER fail_place_read BEFORE UPDATE OF reading_started ON secret_program_places
         BEGIN SELECT RAISE(ABORT, 'fixture store error'); END;",
    )
    .unwrap();
    assert_eq!(ask().await, SecretError::StoreError.body());
    db.execute_batch("DROP TRIGGER fail_place_read").unwrap();
    assert_eq!(
        ask().await,
        original,
        "a transient store error must not make the caller ask the person for approval again"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn cancelling_a_program_request_wakes_the_sender_to_withdraw_its_card() {
    use crate::{dispatch_request, RouteEpochs, RouteRequest, SecretCarrier};
    use credentials_core::{
        audit::{AuditCtx, AuditOp},
        test_support::secret_page,
    };
    use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
    use tokio::sync::mpsc;

    let _fixture = PROGRAM_INPUT_FIXTURES.lock().await;
    let (surface, admin, store, path, root) = crate::tests::scoped_rig_with_db(246);
    let db = rusqlite::Connection::open(path).unwrap();
    let call = saved_program_call(&root, &store, &db);
    store
        .set_federation_self_member_audited(MACHINE, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    secret_page::switched(&store, "11111111111111111111111111111111", true);
    let now = chrono::Utc::now().timestamp_millis();
    let aft = principal("aft");
    let asked = body(
        serve_program_input(
            &store,
            Some(MACHINE),
            Some(&aft),
            &call,
            move || now,
            async { ProgramInputReadiness::Ready },
        )
        .await
        .unwrap(),
    );
    assert_eq!(asked["status"], "approval_required", "{asked}");
    let id = asked["request_id"].as_str().unwrap();
    assert!(store
        .claim_agent_card_filing(id, now, false, false)
        .unwrap()
        .is_some());
    store
        .record_agent_card_filing(id, Some("card-archive"), false, false)
        .unwrap();

    let channel = 91;
    let stamp = stamp(ScopeKind::Head);
    admin.record_connector_bind(
        channel,
        1,
        aft,
        "harness:aft",
        None,
        Some(&stamp),
        None,
        None,
    );
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        channel,
        1,
        1,
        serde_json::to_vec(&json!({"method":"secret.cancel","params":{
            "stamp":stamp,"start_id":call["target"]["start_id"],
        }}))
        .unwrap(),
    )
    .unwrap();
    let routes = Arc::new(RouteEpochs::default());
    let waiter = routes.access_card_wake().notified();
    tokio::pin!(waiter);
    assert!(!waiter.as_mut().enable());
    let (writer, mut responses) = mpsc::channel(1);
    dispatch_request(
        RouteRequest::decode(frame),
        &writer,
        &surface,
        &admin,
        admin.route_caller(channel),
        SecretCarrier::NotRequired,
        &routes,
    )
    .await
    .unwrap();

    let reply = responses.recv().await.unwrap();
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        json!({"result":{"status":"cancelled"}})
    );
    assert_eq!(store.agent_card_withdrawals(now).unwrap(), ["card-archive"]);
    assert!(
        waiter.as_mut().enable(),
        "the withdrawal must wake the card sender"
    );
}
