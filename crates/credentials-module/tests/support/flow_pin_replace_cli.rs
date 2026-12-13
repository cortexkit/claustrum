use super::{open_leased_store, payload_file, GrantCliVault};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::{
    admin_approval::ApprovalGuard,
    agent_secret::{
        ApprovalEnvelope, ApprovalItem, FlowIdentity, SecretFlowApproval, UseTarget,
        USE_ENVELOPE_TAG,
    },
    audit::{AuditCtx, AuditOp},
    catalog::PROVIDER_CATALOG,
    record::{CredentialKind, VaultRecord},
    store::{DesktopApprovalCheck, DesktopApprovalOp, EntryApprovalSelector},
};

#[test]
fn flow_pin_carry_offline_cli_replacement_reports_waiting_and_does_not_carry() {
    const NOW: i64 = 1_700_000_000_000;
    const FP: &str = "00000000000000000000000000000011";
    const CARD: &str = "test-card";
    const REPLACEMENT: &str = "offline-fixture-replacement";
    let vault = GrantCliVault::new("offline-flow-key-replacement");
    vault.bootstrap();
    let provider = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let id = provider.default_id;

    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{FP}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let request = store
        .request_entry_flow_approval(
            &SecretFlowApproval {
                name: "review-key".into(),
                flow: FlowIdentity {
                    flow_id: "release-watcher".into(),
                    version: 3,
                    code_hash: "0a".repeat(32),
                    install_id: "install-one".into(),
                },
                target: UseTarget::ApiKey {
                    scheme: "https".into(),
                    query: None,
                    port: 443,
                    host: provider.hosts[0].into(),
                    path: "/apps".into(),
                },
                methods: Some(vec!["GET".into()]),
            },
            &EntryApprovalSelector::Provider {
                provider: provider.key.into(),
                connect_ref: Some(CARD.into()),
            },
            PROVIDER_CATALOG,
            || NOW,
        )
        .unwrap();
    let bytes = URL_SAFE_NO_PAD
        .decode(request["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = ApprovalEnvelope {
        v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
        items: vec![ApprovalItem {
            request_id: request["request_id"].as_str().unwrap().into(),
            statement_sha256: ring::digest::digest(&ring::digest::SHA256, &bytes)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        }],
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: FP.into(),
        issued_at_ms: NOW as u64,
    };
    let DesktopApprovalCheck::Confirm(plan) = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope.canonical_bytes().unwrap(),
            None,
            NOW,
        )
        .unwrap()
    else {
        panic!("expected a pending flow approval");
    };
    assert_eq!(
        store.commit_desktop_approval(plan, || NOW).unwrap()["results"][0]["outcome"],
        "granted"
    );
    store
        .create_login_key_with_connect_ref(
            PROVIDER_CATALOG,
            id,
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "fixture",
                b"offline-fixture-original".to_vec(),
                None,
            ),
            CARD,
            "fixture",
            None,
            ApprovalGuard::EXEMPT,
        )
        .unwrap();
    drop(store);

    let output = vault.run(&[
        "put",
        "--id",
        id,
        "--replace",
        "--payload-file",
        &payload_file(REPLACEMENT),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line == "1 automation waits for a fresh approval."));
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert!(store.get(id).unwrap().payload.expose() == REPLACEMENT.as_bytes());
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    let replaced: (bool, bool) = conn.query_row(
        "SELECT b.replaced, g.replaced FROM flow_connect_bindings b JOIN flow_entry_grants g USING (provider, connect_ref)",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(replaced, (true, true));
}
