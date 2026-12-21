// Model Catalog trust, replayed through the poller, both listing readers and a real
// watch. The replies and trust files are the producer's own samples.

use crate::catalog_copy::{follow_trust, poll_once};
use crate::federation::OutboundError;
use credentials_core::{admin_approval::ApprovalContext, admin_ops, charge_basis::ChargeBasis};
use std::{future::ready, path::Path};

// Not in git until Model Catalog publishes the release these samples belong to.
const SAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../.cortexkit/internal-docs/contract-ref"
);
/// Within the supplied claims, which all start before it and have no end.
const NOW_MS: u64 = 1_797_900_000_000;
const OVERRIDE: &str = "apikey:openai:trust-override";
const PLAN: &str = "apikey:openai:trust-plan";
const METHOD: &str = "apikey:openai:trust-method";
const DERIVED: [Option<&str>; 3] = [Some("override"), Some("plan"), Some("method")];
const WITHHELD: [Option<&str>; 3] = [Some("override"), None, None];

type Reply = Result<serde_json::Value, OutboundError>;

fn sample(dir: &str, name: &str) -> Vec<u8> {
    let path = Path::new(SAMPLES).join(dir).join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn trust_bytes(name: &str) -> Vec<u8> {
    sample("fusiform-110-private/fusiform-catalog-trust-v1", name)
}

fn trust(name: &str) -> serde_json::Value {
    serde_json::from_slice(&trust_bytes(name)).unwrap()
}

/// A real reply, with plans and claims.
fn prices(name: &str) -> serde_json::Value {
    let bytes = sample("fusiform-protocol-0.110.0-private-2/plan-prices", name);
    serde_json::from_slice(&bytes).unwrap()
}

/// A reply of the same trust period from a catalog that has no claims.
fn empty_prices(name: &str) -> serde_json::Value {
    let bytes = sample("fusiform-110-private/fusiform-protocol-0.110.0-private/plan-prices", name);
    serde_json::from_slice(&bytes).unwrap()
}

/// What an older Model Catalog sends: the same reply without its trust period.
fn legacy(mut reply: serde_json::Value) -> serde_json::Value {
    let reply_fields = reply.as_object_mut().unwrap();
    reply_fields.remove("trust");
    reply_fields.remove("trust_id");
    reply
}

fn outage() -> Reply {
    Err(OutboundError::Unavailable("not running".into()))
}

fn withdrawal(body: serde_json::Value) -> Reply {
    Err(OutboundError::ModuleRefused {
        code: body["code"].as_str().unwrap().into(),
        message: body["message"].as_str().unwrap().into(),
        refusal: Some(body),
    })
}

async fn poll(
    store: &Arc<EncryptedStore>,
    status: Reply,
    prices: Reply,
) -> (Result<(), &'static str>, Vec<&'static str>) {
    let mut calls = Vec::new();
    let outcome = poll_once(store, |tool, _| {
        calls.push(tool);
        ready(if tool == "catalog.status" { status.clone() } else { prices.clone() })
    })
    .await;
    (outcome, calls)
}

struct Vault {
    rig: Rig,
    corr: u64,
}

impl Vault {
    fn new() -> Self {
        let rig = Rig::new();
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"fixture".to_vec(), None);
        for id in [OVERRIDE, PLAN, METHOD] {
            rig.store.create(id, &record).unwrap();
            grant_for(&rig.store, "trust-reader", id, GrantOperation::Read);
        }
        for id in [OVERRIDE, PLAN] {
            rig.store
                .set_plan_audited(id, Some("plus"), AuditCtx::admin(AuditOp::SetPlan))
                .unwrap();
        }
        admin_ops::apply(
            &rig.store,
            admin_ops::AdminOpBody::SetChargeBasis {
                v: admin_ops::ADMIN_OP_SCHEMA_V2,
                credential_id: OVERRIDE.into(),
                incarnation: None,
                charge_basis: Some(ChargeBasis::MeteredApi),
                allowance: None,
                items: None,
            },
            "fixture",
            ApprovalContext::Exempt,
        )
        .unwrap();
        std::fs::create_dir_all(rig._root.join("fusiform")).unwrap();
        assert!(rig.surface.watches.charge_basis_clock.set(Box::new(|| NOW_MS)).is_ok());
        rig.store.catalog_trust().set_vault_dir(&rig._root.join("claustrum"));
        rig.bind(1, reserved("trust-reader"));
        rig.bind(2, reserved("trust-reader"));
        Self { rig, corr: 100 }
    }

    fn file(&self) -> std::path::PathBuf {
        self.rig._root.join("fusiform").join("catalog-trust.json")
    }

    /// Replace the trust file whole, as its writer does.
    fn write(&self, bytes: &[u8]) {
        let next = self.file().with_extension("next");
        std::fs::write(&next, bytes).unwrap();
        std::fs::rename(next, self.file()).unwrap();
    }

    /// Replace the trust file and check it now, rather than after the second for which
    /// readers may reuse their last check.
    fn trust_file(&self, name: &str) {
        self.write(&trust_bytes(name));
        self.recheck();
    }

    fn remove_file(&self) {
        std::fs::remove_file(self.file()).unwrap();
        self.recheck();
    }

    fn recheck(&self) {
        self.rig.store.catalog_trust().recheck();
    }

    /// Poll once with these replies. Returns the outcome and the tools that were called.
    async fn poll(&self, status: Reply, prices: Reply) -> (Result<(), &'static str>, Vec<&'static str>) {
        poll(&self.rig.store, status, prices).await
    }

    async fn save(&self, status: serde_json::Value, prices: serde_json::Value) {
        let (outcome, calls) = self.poll(Ok(status), Ok(prices)).await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(calls, ["catalog.status", "plan.prices"]);
    }

    /// Each credential's `charge_basis_source`, which both listings must agree on.
    async fn sources(&mut self) -> [Option<String>; 3] {
        self.corr += 1;
        self.rig.dispatch(2, self.corr, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
        let scoped: serde_json::Value = serde_json::from_slice(&self.rig.next().await.body).unwrap();
        let (connectors, _) = crate::connectors::list(&self.rig.store, NOW_MS).unwrap();
        [OVERRIDE, PLAN, METHOD].map(|id| {
            let row = |rows: &serde_json::Value| {
                let rows = rows.as_array().unwrap();
                rows.iter().find(|row| row["id"] == id).unwrap().clone()
            };
            let scoped = row(&scoped["result"]["credentials"]);
            let connector = row(&connectors["rows"]);
            for field in ["charge_basis", "charge_basis_source"] {
                assert_eq!(scoped.get(field), connector.get(field), "{id} {field}");
            }
            assert_eq!(scoped.get("charge_basis").is_some(), scoped.get("charge_basis_source").is_some());
            scoped["charge_basis_source"].as_str().map(str::to_owned)
        })
    }

    async fn assert_sources(&mut self, expected: [Option<&str>; 3], when: &str) {
        assert_eq!(self.sources().await, expected.map(|source| source.map(str::to_owned)), "{when}");
    }
}

#[tokio::test]
async fn catalog_trust_enforcement_replays_every_supplied_reply() {
    let mut vault = Vault::new();
    vault.trust_file("verified-file.json");
    vault.save(trust("verified-status.json"), prices("verified.json")).await;
    vault.assert_sources(DERIVED, "verified").await;

    // A reply with no claims replaces the ones above.
    let mut newer = trust("verified-status.json");
    newer["rates_version"] = json!(2002);
    vault.save(newer, empty_prices("verified.json")).await;
    vault.assert_sources(WITHHELD, "verified reply without claims").await;
    vault.save(trust("verified-status.json"), prices("verified.json")).await;
    vault.assert_sources(DERIVED, "claims published again").await;

    vault.trust_file("withdrawn-file.json");
    vault.assert_sources(WITHHELD, "withdrawn").await;
    // Reading the credential itself does not depend on Model Catalog.
    vault.rig.dispatch(2, 1, FrameType::Request, OP_GET_SCOPED, json!({"credential_id":PLAN})).await;
    let read: serde_json::Value = serde_json::from_slice(&vault.rig.next().await.body).unwrap();
    assert_eq!(read["result"]["payload"], json!(b"fixture"));

    let (outcome, calls) = vault.poll(outage(), outage()).await;
    assert_eq!(outcome, Err("Model Catalog withdrew its data"));
    assert!(calls.is_empty());
    assert!(vault.rig.store.catalog_copy().unwrap().is_none());
    // A restored backup names the old trust period until Model Catalog repairs it.
    vault.trust_file("restored-file-before.json");
    vault.assert_sources(WITHHELD, "restored file").await;

    // The rates version is the same as before the withdrawal.
    assert_eq!(trust("recovered-status.json")["rates_version"], trust("verified-status.json")["rates_version"]);
    vault.trust_file("recovered-file.json");
    let (outcome, _) = vault.poll(Ok(trust("recovered-status.json")), Ok(prices("verified.json"))).await;
    assert_eq!(outcome, Err("catalog trust changed during the read"));
    vault.assert_sources(WITHHELD, "a reply from the old trust period").await;
    vault.save(trust("recovered-status.json"), prices("recovered.json")).await;
    vault.assert_sources(DERIVED, "recovered at the same rates").await;
    let mut newer = trust("recovered-status.json");
    newer["rates_version"] = json!(2002);
    vault.save(newer, empty_prices("recovered.json")).await;
    vault.assert_sources(WITHHELD, "recovered reply without claims").await;
    vault.save(trust("recovered-status.json"), prices("recovered.json")).await;
    vault.assert_sources(DERIVED, "claims published again after recovery").await;

    // Startup repairs a restored store with a third id and unchanged rates.
    vault.trust_file("restored-file-after.json");
    vault.assert_sources(WITHHELD, "repaired store").await;
    let mut repaired = prices("recovered.json");
    repaired["trust_id"] = trust("restored-status.json")["trust"]["id"].clone();
    vault.save(trust("restored-status.json"), repaired).await;
    vault.assert_sources(DERIVED, "repaired store read again").await;
    // Model Catalog may still be checking an old snapshot against a retired signing key
    // (`proof_pending`). The trust period stays verified, so an unchanged rates version
    // confirms the copy as usual.
    let (outcome, calls) = vault.poll(Ok(trust("proof-pending-status.json")), outage()).await;
    assert_eq!((outcome, calls), (Ok(()), vec!["catalog.status"]));
    vault.assert_sources(DERIVED, "proof pending").await;

    vault.trust_file("first-release-pending-file.json");
    vault.assert_sources(WITHHELD, "first release pending").await;
    let mut same_id = trust("first-release-pending-file.json");
    same_id["id"] = trust("restored-status.json")["trust"]["id"].clone();
    vault.write(same_id.to_string().as_bytes());
    vault.recheck();
    vault.assert_sources(WITHHELD, "first release pending under the held id").await;
    let (outcome, calls) = vault.poll(Ok(trust("first-release-pending-status.json")), outage()).await;
    assert_eq!(outcome, Err("Model Catalog has no verified release yet"));
    assert!(calls.is_empty());
}

#[tokio::test]
async fn catalog_trust_enforcement_acts_on_a_withdrawal_reply_before_the_file_changes() {
    for (status, prices_reply) in [
        (withdrawal(trust("withdrawn-catalog-get.json")), outage()),
        (Ok(trust("withdrawn-status.json")), outage()),
        // A newer rates version makes the poller ask for prices, which are refused.
        (
            {
                let mut newer = trust("verified-status.json");
                newer["rates_version"] = json!(2002);
                Ok(newer)
            },
            withdrawal(prices("withdrawn.json")),
        ),
    ] {
        let mut vault = Vault::new();
        vault.trust_file("verified-file.json");
        vault.save(trust("verified-status.json"), prices("verified.json")).await;
        let (outcome, _) = vault.poll(status, prices_reply).await;
        assert_eq!(outcome, Err("Model Catalog withdrew its data"));
        assert!(vault.rig.store.catalog_copy().unwrap().is_none());
        vault.assert_sources(WITHHELD, "refused as withdrawn").await;
    }
}

#[tokio::test]
async fn catalog_trust_enforcement_rejects_replies_overtaken_by_a_trust_change() {
    // The file changes while prices are in flight, once to withdrawn and once through a
    // withdrawal back to the period the reply was read under.
    for files in [&["recovered-file.json"][..], &["withdrawn-file.json", "verified-file.json"]] {
        let mut vault = Vault::new();
        vault.trust_file("verified-file.json");
        let outcome = poll_once(&vault.rig.store, |tool, _| {
            ready(Ok::<_, OutboundError>(if tool == "catalog.status" {
                trust("verified-status.json")
            } else {
                files.iter().for_each(|file| vault.trust_file(file));
                prices("verified.json")
            }))
        })
        .await;
        assert_eq!(outcome, Err("catalog trust changed during the read"));
        assert!(vault.rig.store.catalog_copy().unwrap().is_none());
        vault.assert_sources(WITHHELD, "overtaken prices").await;
    }

    // A status reply from the old period must not confirm the saved copy either.
    let vault = Vault::new();
    vault.trust_file("verified-file.json");
    vault.save(trust("verified-status.json"), prices("verified.json")).await;
    let saved = vault.rig.store.catalog_copy().unwrap().unwrap();
    let far = saved.fetched_at_ms + 60_000;
    vault.rig.store.confirm_catalog_copy(saved.rates_version, None, far);
    vault.rig.store.confirm_catalog_copy(saved.rates_version, Some("other"), far);
    assert_eq!(vault.rig.store.catalog_copy_confirmed_at_ms(&saved), saved.fetched_at_ms);
    let outcome = poll_once(&vault.rig.store, |tool, _| {
        assert_eq!(tool, "catalog.status");
        vault.trust_file("recovered-file.json");
        ready(Ok::<_, OutboundError>(trust("verified-status.json")))
    })
    .await;
    assert_eq!(outcome, Err("catalog trust changed during the read"));
    assert_eq!(vault.rig.store.catalog_copy_confirmed_at_ms(&saved), saved.fetched_at_ms);
}

#[tokio::test]
async fn catalog_trust_compatibility_with_older_services_ends_with_the_first_trust_period() {
    let mut vault = Vault::new();
    let old_status = legacy(trust("verified-status.json"));
    let old_prices = legacy(prices("verified.json"));
    // The row an earlier vault release left behind, written without a trust period.
    let claim = |key: &str, basis: &str| {
        json!({"provider_id":"openai", "key":key, "basis":basis, "established_at_ms":25, "until_ms":null})
    };
    rusqlite::Connection::open(&vault.rig.db_path)
        .unwrap()
        .execute(
            "INSERT INTO catalog_charge_basis_copy VALUES (1, 2001, ?1, ?2)",
            rusqlite::params![
                i64::try_from(crate::callosum_fleet::now_ms()).unwrap(),
                json!({"plans":[claim("plus", "subscription_included")], "methods":[claim("apikey", "metered_api")]}).to_string(),
            ],
        )
        .unwrap();
    assert_eq!(vault.rig.store.catalog_copy().unwrap().unwrap().trust_id, None);

    vault.assert_sources(WITHHELD, "nothing proves an older service yet").await;
    assert_eq!(vault.poll(outage(), outage()).await.0, Err("catalog.status unavailable"));
    vault.assert_sources(WITHHELD, "an outage is no proof").await;
    let (outcome, calls) = vault.poll(Ok(old_status.clone()), outage()).await;
    assert_eq!((outcome, calls), (Ok(()), vec!["catalog.status"]));
    vault.assert_sources(DERIVED, "older service").await;
    assert_eq!(vault.poll(outage(), outage()).await.0, Err("catalog.status unavailable"));
    vault.assert_sources(DERIVED, "outage of an older service").await;

    // The initial rollout keeps the old copy until it is read again, at the same rates.
    vault.trust_file("upgraded-file.json");
    vault.assert_sources(DERIVED, "upgraded").await;
    let mut bound = prices("verified.json");
    bound["trust_id"] = trust("upgraded-status.json")["trust"]["id"].clone();
    vault.save(trust("upgraded-status.json"), bound).await;
    vault.assert_sources(DERIVED, "upgraded and read again").await;

    // A missing file, an outage and an old status alone don't prove a downgrade.
    vault.remove_file();
    vault.assert_sources(WITHHELD, "missing file").await;
    assert!(vault.poll(outage(), outage()).await.0.is_err());
    vault.assert_sources(WITHHELD, "missing file and outage").await;
    let (outcome, calls) = vault.poll(Ok(old_status.clone()), outage()).await;
    assert_eq!((outcome, calls), (Err("plan.prices unavailable"), vec!["catalog.status", "plan.prices"]));
    vault.assert_sources(WITHHELD, "downgrade without fresh prices").await;
    vault.save(old_status.clone(), old_prices.clone()).await;
    vault.assert_sources(DERIVED, "downgraded").await;
    assert_eq!(vault.rig.store.catalog_copy().unwrap().unwrap().trust_id, None);
    assert_eq!(vault.poll(outage(), outage()).await.0, Err("catalog.status unavailable"));
    vault.assert_sources(DERIVED, "outage after a downgrade").await;

    // A trust period in a reply ends legacy use even while the file is missing.
    let (outcome, calls) = vault.poll(Ok(trust("verified-status.json")), outage()).await;
    assert_eq!((outcome, calls), (Err("catalog trust file missing"), vec!["catalog.status"]));
    vault.assert_sources(WITHHELD, "status names a trust period").await;
    let (outcome, _) = vault.poll(Ok(old_status.clone()), Ok(prices("verified.json"))).await;
    assert_eq!(outcome, Err("catalog trust file missing"));
    vault.assert_sources(WITHHELD, "prices name a trust period").await;
    vault.save(old_status.clone(), old_prices).await;
    vault.assert_sources(DERIVED, "downgraded again").await;

    // So does a file that exists but can't be read.
    vault.write(b"{");
    vault.recheck();
    vault.assert_sources(WITHHELD, "unreadable file").await;
    assert_eq!(vault.poll(Ok(old_status), outage()).await.0, Err("catalog trust file unreadable"));
    vault.remove_file();
    vault.assert_sources(WITHHELD, "unreadable file removed").await;
}

#[tokio::test]
async fn catalog_trust_enforcement_wakes_watches_and_the_poller() {
    let vault = Vault::new();
    vault.trust_file("verified-file.json");
    vault.save(trust("verified-status.json"), prices("verified.json")).await;
    let mut vault = vault;
    vault.rig.open(1, 1, json!({})).await;
    let derived = vault.rig.notice(1, 1, 1).await;

    let changed = Arc::new(tokio::sync::Notify::new());
    let follower = tokio::spawn({
        let (store, changed) = (Arc::clone(&vault.rig.store), Arc::clone(&changed));
        async move { follow_trust(&store, &changed).await }
    });
    // The follower's first check wakes the watch, which finds nothing new.
    let mut completed = vault.rig.surface.watches.completed.subscribe();
    completed.wait_for(|count| *count >= 2).await.unwrap();

    vault.write(&trust_bytes("withdrawn-file.json"));
    let withheld = vault.rig.notice(1, 1, 2).await;
    assert_ne!(withheld["view"], derived["view"]);
    changed.notified().await;
    assert!(vault.rig.store.catalog_copy().unwrap().is_none());

    vault.write(&trust_bytes("recovered-file.json"));
    changed.notified().await;
    vault.save(trust("recovered-status.json"), prices("recovered.json")).await;
    let recovered = vault.rig.notice(1, 1, 3).await;
    assert_eq!(recovered["view"], derived["view"]);
    follower.abort();
    assert!(follower.await.unwrap_err().is_cancelled());
}

/// A vault whose store can be closed and opened again. What the process learned about
/// trust is lost with the store; only the rows on disk carry over.
struct RestartedVault {
    root: TestTempDir,
    store: Option<Arc<EncryptedStore>>,
}

impl RestartedVault {
    fn new(name: &str) -> Self {
        let root = TestTempDir::new(name);
        for dir in ["claustrum", "fusiform"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut vault = Self { root, store: None };
        vault.restart();
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"fixture".to_vec(), None);
        vault.store().create(METHOD, &record).unwrap();
        vault
    }

    fn restart(&mut self) {
        self.store = None;
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.root.join("claustrum/store.db").to_string_lossy().into_owned(),
            },
        };
        let store = open_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate(&store).unwrap();
        let store = EncryptedStore::open(store, MasterKey::from_bytes([151; MASTER_KEY_LEN])).unwrap();
        store.catalog_trust().set_vault_dir(&self.root.join("claustrum"));
        self.store = Some(Arc::new(store));
    }

    fn store(&self) -> &Arc<EncryptedStore> {
        self.store.as_ref().unwrap()
    }

    fn trust_file(&self, name: Option<&str>) {
        let file = self.root.join("fusiform/catalog-trust.json");
        match name {
            Some(name) => std::fs::write(file, trust_bytes(name)).unwrap(),
            None => std::fs::remove_file(file).unwrap(),
        }
        self.store().catalog_trust().recheck();
    }

    fn derived(&self) -> bool {
        let (listing, _) = crate::connectors::list(self.store(), NOW_MS).unwrap();
        listing["rows"][0]["charge_basis_source"] == "method"
    }
}

#[tokio::test]
async fn catalog_trust_enforcement_remembers_a_withdrawal_across_a_restart_and_a_rollback() {
    let withdrawn = Err("Model Catalog withdrew its data");
    let old_status = || Ok(legacy(trust("verified-status.json")));
    let old_prices = || Ok(legacy(prices("verified.json")));
    for only_a_listing_saw_it in [false, true] {
        let mut vault = RestartedVault::new("catalog-trust-restart-withdrawn");
        vault.trust_file(Some("verified-file.json"));
        let saved = poll(
            vault.store(),
            Ok(trust("verified-status.json")),
            Ok(prices("verified.json")),
        )
        .await;
        assert_eq!(saved.0, Ok(()));
        assert!(vault.derived());

        vault.trust_file(Some("withdrawn-file.json"));
        assert!(!vault.derived());
        if only_a_listing_saw_it {
            vault.trust_file(None);
            vault.restart();
        }
        assert_eq!(poll(vault.store(), old_status(), old_prices()).await.0, withdrawn);
        if !only_a_listing_saw_it {
            vault.trust_file(None);
        }

        // An older Model Catalog without a file can't take over, before or after a restart.
        assert_eq!(poll(vault.store(), old_status(), old_prices()).await.0, withdrawn);
        for _ in 0..2 {
            vault.restart();
            let (outcome, calls) = poll(vault.store(), old_status(), old_prices()).await;
            assert_eq!((outcome, calls), (withdrawn, vec!["catalog.status"]));
            assert!(!vault.derived());
        }
        // Neither does a catalog that has no verified release yet.
        vault.trust_file(Some("first-release-pending-file.json"));
        assert!(poll(vault.store(), outage(), outage()).await.0.is_err());
        vault.trust_file(None);
        assert_eq!(poll(vault.store(), old_status(), old_prices()).await.0, withdrawn);

        // A verified trust period lifts it, from the file or from status, and survives a
        // restart too. Prices must still be fetched again.
        if only_a_listing_saw_it {
            let (outcome, _) = poll(vault.store(), Ok(trust("recovered-status.json")), outage()).await;
            assert_eq!(outcome, Err("catalog trust file missing"));
        } else {
            vault.trust_file(Some("recovered-file.json"));
            assert!(poll(vault.store(), outage(), outage()).await.0.is_err());
            vault.trust_file(None);
        }
        vault.restart();
        assert_eq!(poll(vault.store(), old_status(), outage()).await.0, Err("plan.prices unavailable"));
        assert!(!vault.derived());
        assert_eq!(poll(vault.store(), old_status(), old_prices()).await.0, Ok(()));
        assert!(vault.derived());
    }
}

#[tokio::test]
async fn catalog_trust_compatibility_after_a_verified_period_and_a_restart_needs_fresh_prices() {
    let old_status = || Ok(legacy(trust("verified-status.json")));
    let old_prices = || Ok(legacy(prices("verified.json")));
    let mut vault = RestartedVault::new("catalog-trust-restart-verified");
    assert_eq!(poll(vault.store(), old_status(), old_prices()).await.0, Ok(()));
    vault.restart();
    // The same older service needs only to answer again.
    assert_eq!(poll(vault.store(), old_status(), outage()).await, (Ok(()), vec!["catalog.status"]));
    assert!(vault.derived());

    // The upgraded service is seen but its prices are not fetched before a rollback, so
    // the saved copy still has no trust id.
    vault.trust_file(Some("upgraded-file.json"));
    assert!(poll(vault.store(), outage(), outage()).await.0.is_err());
    assert!(vault.derived());
    vault.trust_file(None);
    vault.restart();
    assert_eq!(poll(vault.store(), old_status(), outage()).await.0, Err("plan.prices unavailable"));
    assert!(!vault.derived());
    assert_eq!(poll(vault.store(), old_status(), old_prices()).await.0, Ok(()));
    assert!(vault.derived());
    vault.restart();
    assert_eq!(poll(vault.store(), old_status(), outage()).await.0, Ok(()));
    assert!(vault.derived());
}

/// The trust reader's scoped surface over this store.
fn scoped(store: &Arc<EncryptedStore>) -> (ReadSurface, crate::federation::ingress::ScopedCaller) {
    let http = Arc::new(crate::test_support::NoHttp);
    let engine = Arc::new(RefreshEngine::new(Arc::clone(store), Vec::new(), http));
    let surface = ReadSurface::new(engine, FetchLimiter::new(Caps::default()));
    assert!(surface.watches.charge_basis_clock.set(Box::new(|| NOW_MS)).is_ok());
    let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(reserved("trust-reader")));
    (surface, caller)
}

fn connector_answer(store: &Arc<EncryptedStore>) -> bool {
    let (listing, _) = crate::connectors::list(store, NOW_MS).unwrap();
    listing["rows"][0].get("charge_basis").is_some()
}

async fn saved_vault(name: &str) -> RestartedVault {
    let vault = RestartedVault::new(name);
    grant_for(vault.store(), "trust-reader", METHOD, GrantOperation::Read);
    vault.trust_file(Some("verified-file.json"));
    let status = Ok(trust("verified-status.json"));
    assert_eq!(poll(vault.store(), status, Ok(prices("verified.json"))).await.0, Ok(()));
    assert!(vault.derived());
    vault
}

#[tokio::test]
async fn catalog_trust_enforcement_stores_a_withdrawal_at_its_first_sighting() {
    /// Whether the reader still returned an answer from the catalog.
    type Reader = fn(&Arc<EncryptedStore>) -> bool;
    let readers: [(&str, Reader); 6] = [
        ("connector list", connector_answer),
        ("status", |store| store.trusted_catalog_copy().unwrap().is_some()),
        ("inventory", |store| store.charge_basis_inventory().unwrap().catalog.is_some()),
        ("scoped list", |store| {
            let (surface, caller) = scoped(store);
            let params = ListScopedParams { enrollment_token: None };
            surface.list_scoped(&caller, &params).unwrap().credentials[0].charge_basis.is_some()
        }),
        ("scoped watch", |store| {
            let (surface, caller) = scoped(store);
            let params = ListScopedParams { enrollment_token: None };
            surface.watch_scoped_with_expiry(&caller, &params).unwrap();
            false
        }),
        ("poller", |store| !store.recheck_catalog_trust().0.withdrawn()),
    ];
    for (name, answers) in readers {
        let mut vault = saved_vault("catalog-trust-first-sighting").await;
        // In a new process this reader is the first and only one to see the withdrawal.
        vault.restart();
        let file = vault.root.join("fusiform/catalog-trust.json");
        std::fs::write(&file, trust_bytes("withdrawn-file.json")).unwrap();
        let mut writes = vault.store().subscribe_writes();
        assert!(!answers(vault.store()), "{name}");
        assert!(vault.store().catalog_copy_stamp().unwrap().unwrap().withdrawn(), "{name}");
        assert!(writes.has_changed().unwrap(), "{name} wakes watches");

        // Seeing the same withdrawal again neither writes nor wakes anyone.
        writes.borrow_and_update();
        assert!(!answers(vault.store()), "{name}");
        assert!(vault.store().recheck_catalog_trust().0.withdrawn());
        assert!(poll(vault.store(), outage(), outage()).await.0.is_err());
        assert!(!writes.has_changed().unwrap(), "{name} wakes watches once");

        std::fs::remove_file(&file).unwrap();
        vault.restart();
        let old_status = Ok(legacy(trust("verified-status.json")));
        let old_prices = Ok(legacy(prices("verified.json")));
        assert_eq!(
            poll(vault.store(), old_status, old_prices).await,
            (Err("Model Catalog withdrew its data"), vec!["catalog.status"]),
            "{name}"
        );
        assert!(!vault.derived(), "{name}");
    }
}

#[tokio::test]
async fn catalog_trust_enforcement_writes_once_while_replies_and_the_file_disagree() {
    let mut vault = saved_vault("catalog-trust-stale-file").await;
    let withdrawn = Err("Model Catalog withdrew its data");
    let refused = || withdrawal(trust("withdrawn-catalog-get.json"));
    assert_eq!(poll(vault.store(), refused(), outage()).await.0, withdrawn);
    // The file still names the period that was withdrawn, which doesn't confirm it.
    for restart in [false, true] {
        if restart {
            vault.restart();
        }
        let writes = vault.store().subscribe_writes();
        for _ in 0..2 {
            assert_eq!(poll(vault.store(), refused(), outage()).await.0, withdrawn);
            assert!(poll(vault.store(), outage(), outage()).await.0.is_err());
            assert!(!vault.derived());
        }
        assert!(!writes.has_changed().unwrap());
        assert!(vault.store().catalog_copy_stamp().unwrap().unwrap().withdrawn());
    }
    // Status naming that same period as verified does, and prices are fetched again.
    let status = || Ok(trust("verified-status.json"));
    assert_eq!(poll(vault.store(), status(), outage()).await.0, Err("plan.prices unavailable"));
    assert!(vault.store().catalog_copy_stamp().unwrap().is_none());
    assert!(!vault.derived());
    assert_eq!(poll(vault.store(), status(), Ok(prices("verified.json"))).await.0, Ok(()));
    assert!(vault.derived());
}

#[tokio::test]
async fn catalog_trust_enforcement_keeps_newer_prices_when_an_old_sighting_is_stored_late() {
    let vault = saved_vault("catalog-trust-late-sighting").await;
    let store = vault.store();
    // A reader sees the withdrawal but is overtaken before it can store it.
    vault.trust_file(Some("withdrawn-file.json"));
    vault.trust_file(Some("recovered-file.json"));
    let status = Ok(trust("recovered-status.json"));
    assert_eq!(poll(store, status, Ok(prices("recovered.json"))).await.0, Ok(()));
    store.record_catalog_withdrawal().unwrap();
    assert!(vault.derived());

    // Overtaken by the new period but not by its prices, only the old copy goes.
    vault.trust_file(Some("withdrawn-file.json"));
    vault.trust_file(Some("restored-file-after.json"));
    store.record_catalog_withdrawal().unwrap();
    assert!(store.catalog_copy_stamp().unwrap().is_none());
    assert!(!vault.derived());
}

#[tokio::test]
async fn catalog_trust_enforcement_lets_concurrent_readers_store_one_withdrawal() {
    let vault = saved_vault("catalog-trust-concurrent").await;
    let file = vault.root.join("fusiform/catalog-trust.json");
    std::fs::write(file, trust_bytes("withdrawn-file.json")).unwrap();
    // Odd readers may still reuse the check made before the withdrawal.
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for reader in 0..8 {
            let (start, store) = (&start, vault.store());
            scope.spawn(move || {
                start.wait();
                if reader % 2 == 0 {
                    store.recheck_catalog_trust();
                }
                assert!(!connector_answer(store) || reader % 2 == 1);
                store.recheck_catalog_trust();
                assert!(!connector_answer(store));
            });
        }
    });
    assert!(vault.store().catalog_copy_stamp().unwrap().unwrap().withdrawn());
}
