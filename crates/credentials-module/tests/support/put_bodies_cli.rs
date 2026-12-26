//! What `ck auth put` sends to a running vault for each choice of its options.

use super::*;
use credentials_core::settings::{MediaKeysForNewKeys, SafetySettings};
use credentials_core::VaultRecord;
use serde_json::{json, Value};

/// One way to write a key. The bodies are written out without `id` and `record`.
struct Put {
    name: &'static str,
    /// Without the end that tells the two ids of a case apart.
    id: &'static str,
    kind: CredentialKind,
    /// The key is saved once before, so this put writes over it.
    replaces: bool,
    flags: Vec<String>,
    body: Value,
    marked_body: Value,
}

/// A vault refuses a body it does not know, so the op's name and version decide which
/// vaults accept a choice. Neither may change for a choice that already exists.
#[test]
fn put_sends_the_same_body_as_ever_for_every_allowed_choice() {
    let flags = |flags: &[&str]| flags.iter().map(|flag| flag.to_string()).collect();
    let old_hash: String = credentials_core::store::payload_hash(b"first")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let puts = [
        Put {
            name: "plain create",
            id: "opaque:plain",
            kind: CredentialKind::Opaque,
            replaces: false,
            flags: flags(&[]),
            body: json!({
                "op": "admin.store", "v": 1, "audit_op": "put", "mode": {"kind": "create"},
            }),
            marked_body: json!({
                "op": "admin.store", "v": 2, "audit_op": "put", "mode": {"kind": "create"},
                "this_computer_only": true,
            }),
        },
        Put {
            name: "create of a key that media could use",
            id: "apikey:openai:media",
            kind: CredentialKind::ApiKey,
            replaces: false,
            flags: flags(&[]),
            body: json!({
                "op": "admin.store_with_media_choice", "v": 2, "audit_op": "put",
                "mode": {"kind": "create"}, "media": false,
            }),
            marked_body: json!({
                "op": "admin.store_with_media_choice", "v": 3, "audit_op": "put",
                "mode": {"kind": "create"}, "media": false, "this_computer_only": true,
            }),
        },
        Put {
            name: "create with groups",
            id: "opaque:grouped",
            kind: CredentialKind::Opaque,
            replaces: false,
            flags: flags(&["--category", "zulu", "--category", "alpha"]),
            body: json!({
                "op": "admin.store_with_categories", "v": 1, "categories": ["zulu", "alpha"],
            }),
            marked_body: json!({
                "op": "admin.store_with_categories", "v": 2, "categories": ["zulu", "alpha"],
                "this_computer_only": true,
            }),
        },
        Put {
            name: "gateway create",
            id: "apikey:anthropic-gw-acme:eu",
            kind: CredentialKind::ApiKey,
            replaces: false,
            flags: flags(&[
                "--gateway-base-url",
                "HTTP://LOCALHOST:4000/v1/",
                "--gateway-auth-header",
                "Authorization",
                "--gateway-auth-scheme",
                "bearer",
                "--gateway-header",
                "X-Team=blue",
                "--provider-id",
                "anthropic-gw-acme",
            ]),
            body: json!({
                "op": "admin.gateway_create", "v": 2, "audit_op": "put",
                "base_url": "http://localhost:4000/v1", "auth_header": "authorization",
                "auth_scheme": "bearer", "headers": [{"name": "x-team", "value": "blue"}],
                "provider_ids": ["anthropic-gw-acme"],
            }),
            marked_body: json!({
                "op": "admin.gateway_create", "v": 3, "audit_op": "put",
                "base_url": "http://localhost:4000/v1", "auth_header": "authorization",
                "auth_scheme": "bearer", "headers": [{"name": "x-team", "value": "blue"}],
                "provider_ids": ["anthropic-gw-acme"], "this_computer_only": true,
            }),
        },
        Put {
            name: "replacement of a known value",
            id: "opaque:compared",
            kind: CredentialKind::Opaque,
            replaces: true,
            flags: flags(&["--expected-hash", &old_hash]),
            body: json!({
                "op": "admin.store", "v": 1, "audit_op": "overwrite",
                "mode": {"kind": "replace_cas", "expected_hash_hex": old_hash},
            }),
            marked_body: json!({
                "op": "admin.store", "v": 3, "audit_op": "overwrite",
                "mode": {"kind": "replace_cas", "expected_hash_hex": old_hash},
                "this_computer_only": true,
            }),
        },
        Put {
            name: "replacement of any value",
            id: "opaque:replaced",
            kind: CredentialKind::Opaque,
            replaces: true,
            flags: flags(&["--replace"]),
            body: json!({
                "op": "admin.store_with_identity_policy", "v": 1, "audit_op": "overwrite",
                "clear_identity": false,
            }),
            marked_body: json!({
                "op": "admin.store", "v": 3, "audit_op": "overwrite",
                "mode": {"kind": "replace_unconditional"}, "this_computer_only": true,
            }),
        },
    ];

    let vault = GrantCliVault::new("put-bodies");
    vault.bootstrap();
    open_leased_store(&vault.data_dir, &vault.key_path)
        .record_safety_raises(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Ask,
            ..SafetySettings::default()
        })
        .unwrap();
    let peer = ProviderRoutePeer::start(&vault);
    // The first op of a put is its write. A put of a known service adds provider ids after.
    let put = |name: &str, id: &str, kind: CredentialKind, payload: &str, flags: &[String]| {
        peer.observed.lock().unwrap().clear();
        let output = cli()
            .args(["put", "--id", id, "--kind", kind.as_str()])
            .args(["--payload-file", &payload_file(payload)])
            .args(flags)
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .arg("--subc")
            .arg(&peer.connection)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        peer.observed.lock().unwrap().remove(0)
    };

    for case in puts {
        for marked in [false, true] {
            let name = format!("{}, marked={marked}", case.name);
            let id = format!("{}{}", case.id, if marked { "-here" } else { "" });
            let mut flags = case.flags.clone();
            if marked {
                flags.push("--this-computer-only".into());
            }
            if case.replaces {
                put(&name, &id, case.kind, "first", &[]);
            }
            let sent = put(&name, &id, case.kind, "second", &flags);

            let mut expected = if marked {
                case.marked_body.clone()
            } else {
                case.body.clone()
            };
            expected["id"] = json!(id);
            expected["record"] = serde_json::to_value(VaultRecord::new_static(
                case.kind,
                "operator",
                b"second".to_vec(),
                None,
            ))
            .unwrap();
            // `==` and no diff: the panic text would otherwise print the record.
            assert!(sent == expected, "{name}: put sent another body");
        }
    }
}
