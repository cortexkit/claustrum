//! A short-lived receipt for a bot key created by this vault process.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use serde::Deserialize;
use serde_json::Value;

pub(crate) const OP: &str = "key.take_back";
pub(crate) const CAPABILITY: &str = "key-take-back/v1";
// THRESHOLD: keep only the newest receipts; this is not a durable removal grant.
const MAX_KEY_RECEIPTS: usize = 64;
// THRESHOLD: a receipt cannot authorize deletion after this age.
const KEY_TAKE_BACK_LIMIT: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Owner {
    Desktop,
    Phone {
        fingerprint: String,
        pairing: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub id: String,
    pub incarnation: String,
}

impl Request {
    pub(crate) fn parse(params: Value) -> Option<Self> {
        let request: Self = serde_json::from_value(params).ok()?;
        credentials_core::federation::is_lower_hex_16_bytes(&request.incarnation).then_some(request)
    }
}

#[derive(Clone, Copy)]
struct Time {
    wall: SystemTime,
    running: Instant,
}

impl Time {
    fn now() -> Self {
        Self {
            wall: SystemTime::now(),
            running: Instant::now(),
        }
    }

    fn still_fresh(self, now: Self) -> bool {
        // The wall clock counts sleep even on systems whose monotonic clock stops.
        // The monotonic clock also expires the receipt if the wall clock runs slowly.
        now.wall
            .duration_since(self.wall)
            .ok()
            .zip(now.running.checked_duration_since(self.running))
            .is_some_and(|(wall, running)| wall.max(running) <= KEY_TAKE_BACK_LIMIT)
    }
}

struct Receipt {
    id: String,
    incarnation: String,
    owner: Owner,
    saved: Time,
}

pub(crate) struct Receipts {
    entries: Mutex<VecDeque<Receipt>>,
    clock: Box<dyn Fn() -> Time + Send + Sync>,
}

impl Default for Receipts {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            clock: Box::new(Time::now),
        }
    }
}

impl Receipts {
    pub(crate) fn saved_from_reply(&self, owner: Owner, reply: &Value) {
        if let (Some(id), Some(incarnation)) = (reply["id"].as_str(), reply["incarnation"].as_str())
        {
            self.saved(owner, id, incarnation);
        }
    }

    pub(crate) fn saved(&self, owner: Owner, id: &str, incarnation: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let saved = (self.clock)();
        if entries.len() == MAX_KEY_RECEIPTS {
            entries.pop_front();
        }
        entries.push_back(Receipt {
            owner,
            id: id.into(),
            incarnation: incarnation.into(),
            saved,
        });
    }

    pub(crate) fn permits(&self, owner: &Owner, id: &str, incarnation: &str) -> bool {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let now = (self.clock)();
        entries.retain(|entry| entry.saved.still_fresh(now));
        entries.iter().any(|entry| {
            &entry.owner == owner && entry.id == id && entry.incarnation == incarnation
        })
    }

    pub(crate) fn forget(&self, id: &str, incarnation: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .retain(|entry| entry.id != id || entry.incarnation != incarnation);
    }
}

pub(crate) async fn desktop(
    params: Value,
    admin: &crate::admin_surface::AdminSurface,
    routes: &crate::RouteEpochs,
    bind: &crate::operator_admission::OperatorBind,
) -> Value {
    use credentials_core::{
        agent_secret::SecretError, catalog::field_key_provider_for_credential, store::StoreOpError,
    };
    use serde_json::json;

    let Some(request) = Request::parse(params) else {
        return crate::uniform_not_found();
    };
    if field_key_provider_for_credential(&request.id).is_none() {
        return crate::uniform_not_found();
    }
    let engine = admin.login_engine();
    let lock = engine.acquire_admin_lock(&request.id).await;
    let store = Arc::clone(engine.store());
    let receipts = Arc::clone(&admin.key_receipts);
    let actor = bind.actor();
    let Some(worker) = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            let id = &request.id;
            let incarnation = &request.incarnation;
            let result = store.take_back_field_key(id, incarnation, actor, || {
                receipts.permits(&Owner::Desktop, id, incarnation)
            });
            if result.is_ok() {
                receipts.forget(id, incarnation);
            }
            result
        })
    }) else {
        return crate::uniform_not_found();
    };
    match worker.await {
        Ok(Ok(())) => crate::wrap_result(json!({})),
        Ok(Err(StoreOpError::Store(_))) | Err(_) => {
            crate::wrap_result(SecretError::StoreError.body())
        }
        Ok(Err(_)) => crate::uniform_not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_op_tests::{desktop_samples::sample, Rig};
    use serde_json::json;

    fn telegram_params(label: &str) -> Value {
        json!({"provider":"telegram-bot","label":label,"fields":{"bot_token":format!("000000:{}", "_".repeat(30))}})
    }

    #[tokio::test]
    async fn key_take_back_desktop_only_deletes_new_bot_keys_at_the_saved_incarnation() {
        let rig = Rig::new(vec![]);
        rig.bind_desktop().await;
        let first = sample(&rig.request("key.create", telegram_params("replace")).await)["body"]
            ["result"]
            .clone();
        let mut replace = telegram_params("replace");
        replace["replace"] = json!(true);
        let second = sample(&rig.request("key.create", replace).await)["body"]["result"].clone();
        assert_eq!(first["id"], "apikey:telegram-bot:replace");
        assert_eq!(second["id"], first["id"]);
        assert_ne!(first["incarnation"], second["incarnation"]);
        let missing = crate::uniform_not_found();
        for request in [first, second] {
            let reply = rig.request(OP, request).await;
            assert_eq!(sample(&reply)["body"], missing);
        }
        assert!(rig.store.get("apikey:telegram-bot:replace").is_ok());

        let provider = "tokenkey:appstoreconnect";
        rig.store
            .store_token_key_audited(
                provider,
                b"fixture".to_vec(),
                &[],
                &[],
                credentials_core::store::TokenKeyWriteMode::Create { media: None },
                "fixture",
                credentials_core::admin_approval::ApprovalGuard::EXEMPT,
            )
            .unwrap();
        let incarnation = rig.store.credential_incarnation(provider).unwrap();
        // Even a receipt must not make a non-bot credential eligible.
        rig.admin
            .key_receipts
            .saved(Owner::Desktop, provider, &incarnation);
        assert_eq!(
            sample(
                &rig.request(OP, json!({"id":provider,"incarnation":incarnation}))
                    .await
            )["body"],
            missing
        );
        assert!(rig.store.get(provider).is_ok());

        let created = sample(&rig.request("key.create", telegram_params("undo")).await)["body"]
            ["result"]
            .clone();
        assert_eq!(created["id"], "apikey:telegram-bot:undo");
        let wrong = json!({"id":created["id"],"incarnation":"00000000000000000000000000000000"});
        assert_eq!(sample(&rig.request(OP, wrong).await)["body"], missing);
        let removed = sample(&rig.request(OP, created.clone()).await);
        assert_eq!(removed["body"]["result"], json!({}));
        let repeated = sample(&rig.request(OP, created).await);
        assert_eq!(repeated["body"], missing);
        assert!(rig.store.get("apikey:telegram-bot:undo").is_err());

        let mut corpus = json!({
            "params":{"id":"apikey:telegram-bot:undo","incarnation":"<incarnation>"},
            "reply":removed,"repeat":repeated,
        });
        corpus.sort_all_objects();
        let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
        let path = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../credentials-module"
        ))
        .join("tests/fixtures/chat-bot-key-v1/desktop-take-back.json");
        if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }

    #[test]
    fn key_take_back_expires_after_ten_minutes_including_sleep() {
        use std::sync::Arc;

        let start = Time::now();
        let now = Arc::new(Mutex::new(start));
        let clock = Arc::clone(&now);
        let receipts = Receipts {
            entries: Mutex::default(),
            clock: Box::new(move || *clock.lock().unwrap()),
        };
        receipts.saved(Owner::Desktop, "key", "first");
        // The wall clock reflects sleep; the running clock does not advance.
        now.lock().unwrap().wall = start.wall + Duration::from_secs(600);
        assert!(receipts.permits(&Owner::Desktop, "key", "first"));
        now.lock().unwrap().wall += Duration::from_millis(1);
        assert!(!receipts.permits(&Owner::Desktop, "key", "first"));

        *now.lock().unwrap() = start;
        receipts.saved(Owner::Desktop, "key", "second");
        now.lock().unwrap().running += Duration::from_secs(601);
        assert!(!receipts.permits(&Owner::Desktop, "key", "second"));
        *now.lock().unwrap() = start;
        receipts.saved(Owner::Desktop, "key", "third");
        now.lock().unwrap().wall -= Duration::from_secs(1);
        assert!(!receipts.permits(&Owner::Desktop, "key", "third"));
    }

    #[test]
    fn key_take_back_retains_only_the_newest_sixty_four_receipts() {
        let now = Time::now();
        let receipts = Receipts {
            entries: Mutex::default(),
            clock: Box::new(move || now),
        };
        for id in 0..64 {
            receipts.saved(Owner::Desktop, &id.to_string(), "incarnation");
        }
        assert!(receipts.permits(&Owner::Desktop, "0", "incarnation"));
        receipts.saved(Owner::Desktop, "64", "incarnation");
        assert!(!receipts.permits(&Owner::Desktop, "0", "incarnation"));
        assert!(receipts.permits(&Owner::Desktop, "1", "incarnation"));
        assert!(receipts.permits(&Owner::Desktop, "64", "incarnation"));
        assert!(!Receipts::default().permits(&Owner::Desktop, "64", "incarnation"));
    }
}
