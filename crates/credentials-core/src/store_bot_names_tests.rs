use super::*;
use crate::{
    record::{CredentialKind, VaultRecord},
    store::taxonomy_tests::rig,
};

fn app(store: &EncryptedStore, slug: &str, app_id: &str) {
    let id = format!("github_app:{slug}");
    let record = VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![8; 32], None);
    store.create(&id, &record).unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET github_app_id = ?2, github_app_slug = ?3
                  WHERE credential_id = ?1",
                [&id, app_id, slug],
            )
        })
        .unwrap();
}

#[test]
fn bot_name_is_the_one_active_apps_slug() {
    let (_root, store) = rig("bot-name", 97);
    app(&store, "example-one-alfonso", "20418");
    app(&store, "Not_A_Slug", "20419");
    let before = crate::store::CREDENTIAL_OPEN_COUNT.get();
    let name = |app_id: &str| store.bot_name(app_id).unwrap();
    assert_eq!(name("20418").as_deref(), Some("example-one-alfonso"));
    assert_eq!(name("20419"), None, "a malformed slug is no name");
    assert_eq!(name("20420"), None);
    assert_eq!(crate::store::CREDENTIAL_OPEN_COUNT.get(), before);

    app(&store, "example-copy", "20418");
    assert_eq!(name("20418"), None, "two active Apps share the id");
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET state = 'retired'
                  WHERE credential_id = 'github_app:example-one-alfonso'",
                [],
            )
        })
        .unwrap();
    assert_eq!(name("20418").as_deref(), Some("example-copy"));
}

#[test]
fn bot_name_accepts_64_scalars_and_refuses_65() {
    let (_root, store) = rig("bot-name-length", 98);
    let longest = "a".repeat(MAX_SUBJECT_NAME_SCALARS);
    assert_eq!(longest.len(), 64);
    app(&store, &longest, "1");
    app(&store, &format!("{longest}a"), "2");
    assert_eq!(store.bot_name("1").unwrap(), Some(longest));
    assert_eq!(store.bot_name("2").unwrap(), None);
}
