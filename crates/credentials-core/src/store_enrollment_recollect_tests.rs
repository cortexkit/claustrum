//! Collecting an enrollment token again after the reply that carried it was lost.

use super::*;
use crate::store::taxonomy_tests::rig;

const SECRET_BYTE: u8 = 0x5a;

struct Collected {
    request_id: String,
    enrollment_id: String,
    secret: String,
    token: String,
}

/// Enroll `name` and collect its token for the first time at `now`.
fn collect(store: &EncryptedStore, name: &str, now: i64) -> Collected {
    let secret = format!("{SECRET_BYTE:02x}").repeat(32);
    let request = store
        .propose_enrollment_at(name, &enrollment_secret_hash(&secret).unwrap(), now)
        .unwrap();
    let enrollment_id = store
        .approve_enrollment(&request.request_id, name, "fixture")
        .unwrap();
    let token = poll(store, &request.request_id, &secret, now).unwrap();
    Collected {
        request_id: request.request_id,
        enrollment_id,
        secret,
        token,
    }
}

/// Poll and return the token, checking that the reply looks like a first collection.
fn poll(
    store: &EncryptedStore,
    request_id: &str,
    secret: &str,
    now: i64,
) -> Result<String, EnrollmentRefusal> {
    match store.poll_enrollment_at(request_id, secret, now) {
        Ok(EnrollmentPoll::Approved {
            token,
            token_generation,
            ..
        }) => {
            assert_eq!(token_generation, 1);
            Ok(token)
        }
        Err(EnrollmentError::Refused(refusal)) => Err(refusal),
        other => panic!("expected a token or a refusal, got {other:?}"),
    }
}

fn is_live(store: &EncryptedStore, token: &str) -> bool {
    store.resolve_enrollment_token(token).unwrap().is_some()
}

/// Each poll entry in the history with how often it happened in a row; the history joins
/// identical neighbours into one entry with a count.
fn poll_history(store: &EncryptedStore) -> Vec<(String, i64)> {
    store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT detail, repeat_count FROM auth_events WHERE credential_id = ?1 ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([ENROLL_POLL_SUBJECT], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect();
            rows
        })
        .unwrap()
}

fn token_hash(store: &EncryptedStore, enrollment_id: &str) -> Option<String> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT token_hash FROM enrolled_consumers WHERE enrollment_id = ?1",
                [enrollment_id],
                |row| row.get(0),
            )
        })
        .unwrap()
}

#[test]
fn enrollment_token_is_collected_again_until_ten_minutes_after_the_first_time() {
    let (_root, store) = rig("enrollment-recollect-window", 141);
    let start = now_ms();
    let first = collect(&store, "plugin", start);

    // Collecting again halfway through must not move the end of the window.
    let halfway = start + ENROLLMENT_RECOLLECT_LIMIT_MS / 2;
    let second = poll(&store, &first.request_id, &first.secret, halfway).unwrap();
    assert_ne!(second, first.token);
    assert!(!is_live(&store, &first.token));
    assert!(is_live(&store, &second));

    let last = start + 10 * 60 * 1_000 - 1;
    let third = poll(&store, &first.request_id, &first.secret, last).unwrap();
    assert!(!is_live(&store, &second));
    assert!(is_live(&store, &third));

    assert_eq!(
        poll(&store, &first.request_id, &first.secret, last + 1),
        Err(EnrollmentRefusal::AlreadyConsumed)
    );
    assert!(is_live(&store, &third), "a refused poll changes nothing");
    assert_eq!(
        poll_history(&store),
        [
            ("approved".to_owned(), 1),
            ("collected_again".to_owned(), 2),
            ("already_consumed".to_owned(), 1),
        ]
    );
}

#[test]
fn enrollment_token_is_not_collected_again_after_a_rotation_or_a_reissue() {
    let (_root, store) = rig("enrollment-recollect-newer", 142);
    let start = now_ms();
    let rotated = collect(&store, "rotated", start);
    let reissued = collect(&store, "reissued", start);
    let rotation = store.rotate_enrollment(&rotated.token, 1).unwrap();
    let reissue = store.reissue_enrollment("reissued", "fixture").unwrap();

    for (first, current) in [(&rotated, &rotation.token), (&reissued, &reissue.token)] {
        assert_eq!(
            poll(&store, &first.request_id, &first.secret, start + 1),
            Err(EnrollmentRefusal::AlreadyConsumed)
        );
        assert!(!is_live(&store, &first.token));
        assert!(is_live(&store, current), "the newer token keeps working");
    }
}

#[test]
fn enrollment_token_is_not_collected_again_after_a_revoke() {
    let (_root, store) = rig("enrollment-recollect-revoked", 143);
    let start = now_ms();
    let first = collect(&store, "plugin", start);
    store.revoke_enrollment("plugin", "fixture").unwrap();
    let hash = token_hash(&store, &first.enrollment_id);

    assert_eq!(
        poll(&store, &first.request_id, &first.secret, start + 1),
        Err(EnrollmentRefusal::AlreadyConsumed)
    );
    assert!(!is_live(&store, &first.token));
    assert_eq!(token_hash(&store, &first.enrollment_id), hash);

    // A later enrollment under the same name keeps its token too.
    let next = collect(&store, "plugin", start + 2);
    assert_eq!(
        poll(&store, &first.request_id, &first.secret, start + 3),
        Err(EnrollmentRefusal::AlreadyConsumed)
    );
    assert!(is_live(&store, &next.token));
}

#[test]
fn enrollment_token_is_not_collected_again_when_the_name_no_longer_matches() {
    let (_root, store) = rig("enrollment-recollect-name", 144);
    let start = now_ms();
    let first = collect(&store, "plugin", start);
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE enrolled_consumers SET name = 'other' WHERE enrollment_id = ?1",
                [&first.enrollment_id],
            )
        })
        .unwrap();

    assert_eq!(
        poll(&store, &first.request_id, &first.secret, start + 1),
        Err(EnrollmentRefusal::AlreadyConsumed)
    );
    assert!(is_live(&store, &first.token));
}

#[test]
fn enrollment_wrong_secret_after_a_collection_changes_nothing() {
    let (_root, store) = rig("enrollment-recollect-wrong-secret", 145);
    let start = now_ms();
    let first = collect(&store, "plugin", start);

    assert_eq!(
        poll(&store, &first.request_id, &"0b".repeat(32), start + 1),
        Err(EnrollmentRefusal::NotFound)
    );
    assert!(is_live(&store, &first.token));
    assert_eq!(
        poll_history(&store),
        [("approved".to_owned(), 1), ("not_found".to_owned(), 1)]
    );
}

#[test]
fn enrollment_polls_racing_after_a_collection_leave_one_returned_token_live() {
    let (_root, store) = rig("enrollment-recollect-race", 146);
    let start = now_ms();
    let first = collect(&store, "plugin", start);
    let together = std::sync::Barrier::new(2);

    let returned: Vec<String> = std::thread::scope(|scope| {
        let polls: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    together.wait();
                    poll(&store, &first.request_id, &first.secret, start + 1).unwrap()
                })
            })
            .collect();
        polls.into_iter().map(|poll| poll.join().unwrap()).collect()
    });

    assert_ne!(returned[0], returned[1]);
    let live = returned.iter().filter(|token| is_live(&store, token));
    assert_eq!(live.count(), 1);
    assert!(!is_live(&store, &first.token));
}
