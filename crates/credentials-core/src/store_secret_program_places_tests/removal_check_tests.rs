use super::*;
use crate::test_support::absolute_program_test_path;

#[test]
fn program_removal_checks_route_and_phone_home_but_allows_terminal_cleanup_without_value() {
    let (_root, store) = rig("program-removal-gates", 52);
    let incarnation = put(&store, &api_key("sample", "authorization_bearer"));
    let owner = owner("sample", &incarnation);
    let path = absolute_program_test_path("/synthetic/entry");
    let place = store
        .add_secret_program_place(owner, &path, &file(&path), NOW)
        .unwrap()
        .place;
    let remove = |allow_elsewhere, live| {
        store.remove_secret_program_audited(
            owner,
            &place.place_id,
            "fixture",
            allow_elsewhere,
            || live,
        )
    };
    let audit_count = || {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM audit_log WHERE op='secret_program_remove'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap()
    };

    assert_eq!(
        remove(false, false),
        Err(ProgramPlaceOperationError::RouteClosed)
    );
    assert_eq!(
        store.list_secret_program_places(owner).unwrap().as_slice(),
        std::slice::from_ref(&place)
    );
    assert_eq!(audit_count(), 0);

    let remote_home = format!("fed-computer:{AWAY}");
    // Install the setting directly: the operator setter requires an empty vault,
    // whereas a vault serving elsewhere can hold copies left by synchronization.
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO settings (name, value, updated_at_ms)
                 VALUES ('secrets.home_member', ?1, ?2), (?3, ?4, ?2)",
                params![
                    remote_home,
                    NOW,
                    crate::federation::SELF_MEMBER_SETTING,
                    format!("fed-computer:{HERE}")
                ],
            )
        })
        .unwrap();
    assert_eq!(
        remove(false, true),
        Err(ProgramPlaceOperationError::HomeElsewhere(remote_home))
    );
    assert_eq!(
        store.list_secret_program_places(owner).unwrap().as_slice(),
        std::slice::from_ref(&place)
    );
    assert_eq!(audit_count(), 0);

    // The local metadata remains removable even if the stored value cannot be opened.
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET envelope=x'00' WHERE name=?1",
                [owner.name],
            )
        })
        .unwrap();
    assert_eq!(remove(true, true), Ok(true));
    assert!(store.list_secret_program_places(owner).unwrap().is_empty());
    assert_eq!(audit_count(), 1);
}
