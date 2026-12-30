use std::path::Path;

use credentials_core::{oauth::OAuthCredential, record::VaultRecord, store::EncryptedStore};

pub(crate) const DATED_ID: &str = "oauth:anthropic:dated";
pub(crate) const REFRESHING_ID: &str = "oauth:anthropic:refreshing";
// An already-ended token qualifies for the warning without depending on the day the test runs.
pub(crate) const ENDS_AT_MS: i64 = 1_735_689_600_000; // 2025-01-01 UTC

pub(crate) fn seed_inventory(store: &EncryptedStore, db_path: &Path) {
    for (id, refresh) in [(DATED_ID, ""), (REFRESHING_ID, "fixture-private-refresh")] {
        let record = VaultRecord::new_oauth(
            "fixture",
            "anthropic",
            OAuthCredential {
                access_token: "fixture-private-access".to_owned().into(),
                refresh_token: refresh.to_owned().into(),
                expires_at_ms: Some(ENDS_AT_MS),
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec![],
            },
            b"fixture-private-access".to_vec(),
        );
        store.create(id, &record).unwrap();
    }

    let mut conn = rusqlite::Connection::open(db_path).unwrap();
    let tx = conn.transaction().unwrap();
    for (id, incarnation) in [
        (DATED_ID, "11111111111111111111111111111111"),
        (REFRESHING_ID, "22222222222222222222222222222222"),
    ] {
        tx.execute(
            "UPDATE credentials SET incarnation = ?1 WHERE credential_id = ?2",
            [incarnation, id],
        )
        .unwrap();
        // Keep the derived row current after fixing the random incarnation for the sample.
        tx.execute(
            "UPDATE credential_token_ends SET incarnation = ?1 WHERE credential_id = ?2",
            [incarnation, id],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

pub(crate) fn pin_sample(filename: &str, bytes: &[u8]) {
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/vectors/claude-token-v1");
    let path = dir.join(filename);
    for secret in ["fixture-private-access", "fixture-private-refresh"] {
        assert!(
            !std::str::from_utf8(bytes).unwrap().contains(secret),
            "sample contains private token material: {filename}"
        );
    }
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert!(
            std::fs::read(path).unwrap() == bytes,
            "recorded sample bytes changed: {filename}"
        );
    }
}
