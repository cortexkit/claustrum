//! Tells the person, on the computer and on the phone, that a Claude sign-in ends within
//! three days. Agent Coordination shows the notice; this only posts and closes it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use credentials_core::health::{is_claude, token_end_words_utc};
use credentials_core::store::{EncryptedStore, RecordState};
use serde_json::{json, Value};

use crate::federation::{management_surface, OutboundClient, OutboundError, RouteCall};

/// The person's own choice of 25 November 2026: a year-long login needs no earlier notice.
const NOTICE_BEFORE_END_MS: i64 = 3 * 24 * 60 * 60 * 1000;
const LOOK_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// An Agent Coordination that doesn't take notices from the vault yet learns it by an update.
const NOT_ADMITTED_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CALL_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Notice {
    /// Posted for a login that ends on this day.
    Ends(String),
    Closed,
}

struct Login {
    id: String,
    state: RecordState,
    refresh_adapter: Option<String>,
    ends_at_ms: Option<i64>,
}

/// What Agent Coordination should show about each login, by the notice's key. A login that
/// isn't here keeps the notice that it has.
fn wanted(logins: &[Login], now_ms: i64) -> BTreeMap<String, (Notice, &'static str, Value)> {
    let mut wanted = BTreeMap::new();
    for login in logins {
        if !is_claude(login.refresh_adapter.as_deref()) {
            continue;
        }
        let id = &login.id;
        let key = notice_key(id);
        let end = login.ends_at_ms;
        let ends_soon = end.is_some_and(|end| end <= now_ms.saturating_add(NOTICE_BEFORE_END_MS));
        let closed = |reason: &str| {
            let params = json!({"key": key, "resolution": reason});
            (Notice::Closed, "notice.resolve", params)
        };
        let entry = match (login.state, end.and_then(token_end_words_utc)) {
            (RecordState::Retired, _) => closed("Signed out"),
            (RecordState::Active, _) if !ends_soon => closed("Signed in again"),
            (RecordState::Active, Some((day, moment))) if end.is_some_and(|end| end > now_ms) => {
                let params = json!({
                    "title": format!("A Claude sign-in ends on {day}"),
                    "body": format!(
                        "{id} ends on {moment}. Until then it works as usual. To keep it, sign in \
                         again before that: in Alfonso under Settings, Sign-ins & keys, or with \
                         `ck auth login` in the terminal."
                    ),
                    "severity": "attention",
                    "key": key,
                    // The day, because a renewal may move the exact end a little. The same
                    // post after a restart then doesn't bring a dismissed notice back.
                    "client_id": format!("{key}:{day}"),
                });
                (Notice::Ends(day), "notice.post", params)
            }
            // Ended, or refused by the provider: what the notice says is still to be done.
            _ => continue,
        };
        wanted.insert(key, entry);
    }
    wanted
}

/// A key takes fewer characters than an id does.
fn notice_key(id: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, id.as_bytes());
    let hex: String = digest.as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("login-ends:{hex}")
}

/// Bring the notices up to date. Returns how long to wait before the next look.
async fn look(
    logins: &[Login],
    now_ms: i64,
    client: &OutboundClient,
    said: &mut BTreeMap<String, Notice>,
) -> Duration {
    let mut calls = wanted(logins, now_ms);
    let keys: Vec<String> = logins.iter().map(|login| notice_key(&login.id)).collect();
    said.retain(|key, notice| keys.contains(key) || *notice != Notice::Closed);
    for key in said.keys().filter(|key| !keys.contains(key)) {
        let params = json!({"key": key, "resolution": "Removed"});
        calls.insert(key.clone(), (Notice::Closed, "notice.resolve", params));
    }
    for (key, (notice, method, params)) in calls {
        if said.get(&key) == Some(&notice) {
            continue;
        }
        let call = RouteCall {
            target: management_surface("prefrontal"),
            prelude: None,
            request: json!({"method": method, "params": params}),
        };
        match client.call("login-end-notice", call, CALL_DEADLINE).await {
            Ok(_) => {}
            Err(
                OutboundError::Refused { code, .. } | OutboundError::ModuleRefused { code, .. },
            ) => match code.as_str() {
                // There was no notice to close.
                "notice.not_found" => {}
                "notice.module_principal_refused" => return NOT_ADMITTED_INTERVAL,
                _ => continue,
            },
            Err(OutboundError::Unavailable(_)) => return LOOK_INTERVAL,
        }
        if keys.contains(&key) {
            said.insert(key, notice);
        } else {
            said.remove(&key);
        }
    }
    LOOK_INTERVAL
}

pub(crate) async fn run(store: Arc<EncryptedStore>, client: OutboundClient) {
    let mut said = BTreeMap::new();
    loop {
        let reader = Arc::clone(&store);
        let wait = match tokio::task::spawn_blocking(move || reader.list_meta()).await {
            Ok(Ok(rows)) => {
                let logins: Vec<Login> = rows
                    .into_iter()
                    .map(|(id, meta)| Login {
                        id,
                        state: meta.state,
                        refresh_adapter: meta.refresh_adapter,
                        ends_at_ms: meta.token_ends_at_ms,
                    })
                    .collect();
                let now = chrono::Utc::now().timestamp_millis();
                look(&logins, now, &client, &mut said).await
            }
            _ => LOOK_INTERVAL,
        };
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::federation_fixture_support::{
        self as support, Ledger, Reply, SharedCallosumStandIn,
    };

    const DAY_MS: i64 = 24 * 60 * 60 * 1000;
    const NOW: i64 = 1_798_200_000_000;

    fn login(id: &str, state: RecordState, adapter: &str, end: Option<i64>) -> Login {
        Login {
            id: id.into(),
            state,
            refresh_adapter: Some(adapter.into()),
            ends_at_ms: end,
        }
    }

    fn claude(end: i64) -> Login {
        login(
            "oauth:anthropic:a@b.test",
            RecordState::Active,
            "anthropic",
            Some(end),
        )
    }

    fn only(logins: &[Login]) -> Option<(&'static str, Value)> {
        let mut wanted = wanted(logins, NOW);
        assert!(wanted.len() <= 1);
        wanted
            .pop_first()
            .map(|(_, (_, method, params))| (method, params))
    }

    #[test]
    fn a_claude_login_gets_one_notice_from_three_days_before_its_end() {
        let at_the_limit = NOW + NOTICE_BEFORE_END_MS;
        let (method, params) = only(&[claude(at_the_limit)]).unwrap();
        assert_eq!(method, "notice.post");
        assert_eq!(params["severity"], "attention");
        let body = params["body"].as_str().unwrap();
        assert!(
            body.starts_with("oauth:anthropic:a@b.test ends on "),
            "{body}"
        );
        for (name, longest) in [
            ("title", 120),
            ("body", 2000),
            ("key", 128),
            ("client_id", 128),
        ] {
            assert!(params[name].as_str().unwrap().len() <= longest, "{name}");
        }
        let key = params["key"].as_str().unwrap();
        assert!(key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)));

        assert_eq!(
            only(&[claude(at_the_limit + 1)]).unwrap().0,
            "notice.resolve"
        );
        assert_eq!(only(&[claude(NOW)]), None, "health says that it ended");
        assert_eq!(only(&[claude(NOW + 1)]).unwrap().0, "notice.post");
    }

    #[test]
    fn other_logins_and_refused_ones_change_no_notice() {
        let soon = Some(NOW + DAY_MS);
        let id = "oauth:x";
        assert_eq!(
            only(&[login(id, RecordState::Active, "openai", soon)]),
            None
        );
        assert_eq!(
            only(&[login(id, RecordState::NeedsReauth, "anthropic", soon)]),
            None
        );
        let (method, params) = only(&[login(id, RecordState::Retired, "anthropic", soon)]).unwrap();
        assert_eq!(
            (method, &params["resolution"]),
            ("notice.resolve", &json!("Signed out"))
        );
    }

    #[tokio::test]
    async fn a_notice_is_posted_once_and_closed_after_the_new_sign_in() {
        let root = support::temp_root("login-end-notice");
        let stand_in = SharedCallosumStandIn::start(&root).await;
        for method in ["notice.post", "notice.resolve"] {
            stand_in.answer(support::TARGET_MODULE, method, Reply::Ok(json!({"id": 1})));
        }
        let client =
            OutboundClient::for_daemon(stand_in.connection_file(), "claustrum", Some("nonce"));
        let mut said = BTreeMap::new();
        let ending = [claude(NOW + DAY_MS)];
        for _ in 0..2 {
            look(&ending, NOW, &client, &mut said).await;
        }
        assert_eq!(stand_in.methods("prefrontal"), ["notice.post"]);
        look(&[claude(NOW + 300 * DAY_MS)], NOW, &client, &mut said).await;
        look(&[], NOW, &client, &mut said).await;
        assert!(said.is_empty(), "a closed notice needs nothing more");
        // A login that is removed while its notice stands.
        look(&ending, NOW, &client, &mut said).await;
        look(&[], NOW, &client, &mut said).await;
        look(&[], NOW, &client, &mut said).await;
        let keys: Vec<Value> = stand_in
            .ledger()
            .into_iter()
            .filter_map(|entry| match entry {
                Ledger::Request { params, .. } => Some(params["key"].clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            stand_in.methods("prefrontal"),
            [
                "notice.post",
                "notice.resolve",
                "notice.post",
                "notice.resolve"
            ]
        );
        assert!(keys.iter().all(|key| *key == keys[0]));
        assert!(said.is_empty());
    }
}
