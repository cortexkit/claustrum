//! Two or three real vaults and one provider that ends a login when a used renewal token
//! comes back. The vaults reach each other through a stand-in for Connected Devices that
//! can lose a call or its answer.

use super::*;
use std::collections::{BTreeMap, VecDeque};

use async_trait::async_trait;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    federation::{
        RemoteHomeState, RemoteWatchApplyMode, RemoteWatchRow, VaultSharingMember,
        VAULT_TRANSFER_ID,
    },
    kem,
    key::MasterKey,
    oauth::OAuthCredential,
    record::{CredentialKind, RecordIdentity, VaultRecord},
    refresh_adapters::{
        fixture::FixtureTransport, HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens,
    },
    store::{NewLoginMove, SetCategoryMode},
    test_support::TestTempDir,
};

use crate::federation::{
    hub::stand_in::StandIn, hub_binding::HubBindings, hub_home_writer, hub_member_watcher,
    HomeAnswer, RemoteAnswer, RemoteReader,
};

pub(crate) const ID: &str = "oauth:work";
const PAIR: &str = "pair:1";
const HOUR_MS: i64 = 3_600_000;

fn budget() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn wall() -> i64 {
    crate::federation::transfer::wall_now_ms()
}

/// Every exchange needs the newest renewal token. An older one ends the login, as the real
/// providers do.
#[derive(Default)]
pub(crate) struct Provider {
    exchanges: u64,
    current: String,
    ended: bool,
    /// How long new access tokens last.
    lifetime_ms: i64,
    pause: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
}

#[derive(Clone)]
pub(crate) struct StubAdapter(pub(crate) Arc<Mutex<Provider>>);

#[async_trait]
impl RefreshAdapter for StubAdapter {
    fn name(&self) -> &str {
        "stub"
    }

    async fn refresh(
        &self,
        login: &OAuthCredential,
        _: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let pause = self.0.lock().unwrap().pause.take();
        if let Some((entered, release)) = pause {
            entered.notify_one();
            release.notified().await;
        }
        let mut provider = self.0.lock().unwrap();
        if provider.ended || provider.current != *login.refresh_token.expose() {
            provider.ended = true;
            return Err(RefreshError::InvalidGrant("used token".into()));
        }
        provider.exchanges += 1;
        provider.current = format!("refresh-{}", provider.exchanges);
        Ok(RefreshedTokens {
            access_token: format!("access-{}", provider.exchanges).into(),
            refresh_token: provider.current.clone().into(),
            expires_at_ms: Some(wall() + provider.lifetime_ms),
            github_app_permissions: None,
            scope: Default::default(),
        })
    }
}

/// What happens to the next call of a method.
#[derive(Clone, Debug)]
pub(crate) enum Fault {
    /// The call never arrives.
    LoseCall,
    /// The other vault does its work, but the answer is lost.
    LoseAnswer,
    /// Connected Devices refuses it before it passes it on.
    Refuse(&'static str),
}

pub(crate) struct Vault {
    pub(crate) member: String,
    engine: Arc<RefreshEngine>,
    home: Arc<HomeVault>,
    pub(crate) moves: Arc<LoginMoves>,
    reader: Arc<RemoteReader>,
}

impl Vault {
    pub(crate) fn store(&self) -> &Arc<EncryptedStore> {
        self.engine.store()
    }

    /// A program on this computer asks for the login, wherever it lives now.
    async fn read(&self) -> Result<String, String> {
        if let Some(copy) = self.store().remote_record(ID).unwrap() {
            return match self.reader.get(&copy, None).await {
                RemoteAnswer::Served(served) => Ok(String::from_utf8(served.payload).unwrap()),
                RemoteAnswer::Refused(refusal) => Err(refusal.code.to_owned()),
            };
        }
        match self.engine.get(ID, None, false).await {
            Ok(record) => Ok(String::from_utf8(record.payload.expose().to_vec()).unwrap()),
            Err(error) => Err(crate::federation::ingress::engine_error_wire(&error).0),
        }
    }

    fn state(&self, move_id: &str) -> LoginMoveState {
        self.store().login_move_out(move_id).unwrap().unwrap().state
    }

    async fn begin(&self, plan: &LoginMovePlan) -> LoginMoveOut {
        self.engine
            .with_admin_lock(&plan.credential_id, |store| {
                store.begin_login_move_audited(
                    &NewLoginMove {
                        move_id: &plan.move_id,
                        credential_id: &plan.credential_id,
                        to: &plan.to,
                        drop_handles: false,
                    },
                    "operator",
                )
            })
            .await
            .unwrap()
    }
}

struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One call that waits. It ends when the caller gives up.
struct Hanging(Arc<std::sync::atomic::AtomicUsize>);

impl Hanging {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Hanging {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

pub(crate) struct Net {
    pub(crate) root: TestTempDir,
    pub(crate) names: Arc<Mutex<BTreeMap<String, String>>>,
    pub(crate) provider: Arc<Mutex<Provider>>,
    vaults: Arc<Mutex<BTreeMap<String, Arc<Vault>>>>,
    /// Pairs of vaults whose switch from the first to the second is off.
    pub(crate) switched_off: Arc<Mutex<Vec<(String, String)>>>,
    faults: Arc<Mutex<BTreeMap<String, VecDeque<Fault>>>>,
    /// Vaults that take every call and never answer.
    silent: Arc<Mutex<Vec<String>>>,
    /// How many calls wait for such a vault now.
    hanging: Arc<std::sync::atomic::AtomicUsize>,
    /// Every call that left a vault: receiver, method and parameters.
    calls: Calls,
}

pub(crate) fn member(name: char) -> String {
    format!("fed-computer:{}", String::from(name).repeat(32))
}

fn box_of(member: &str) -> String {
    format!("{}0", member.chars().last().unwrap()).repeat(16)
}

fn public_hex(store: &EncryptedStore) -> String {
    let key = store.get(VAULT_TRANSFER_ID).unwrap();
    let pem = std::str::from_utf8(key.payload.expose()).unwrap();
    let (public, _) = kem::public_half(pem).unwrap();
    public.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn transfer_key() -> VaultRecord {
    let pem = kem::generate_key().unwrap();
    VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None)
}

impl Net {
    fn new(names: &[char]) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "login-move-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let net = Self {
            root,
            provider: Arc::new(Mutex::new(Provider {
                current: "refresh-0".into(),
                lifetime_ms: HOUR_MS,
                ..Provider::default()
            })),
            vaults: Arc::default(),
            switched_off: Arc::default(),
            names: Arc::new(Mutex::new(
                [('a', "Laptop"), ('b', "Mac Studio"), ('c', "Mini")]
                    .into_iter()
                    .map(|(name, shown)| (member(name), shown.to_owned()))
                    .collect(),
            )),
            faults: Arc::default(),
            silent: Arc::default(),
            hanging: Arc::default(),
            calls: Arc::default(),
        };
        for (seed, name) in names.iter().enumerate() {
            net.add(*name, seed as u8 + 89);
        }
        for name in names {
            net.vault(*name)
                .store()
                .reconcile_vault_sharing_audited(
                    &names
                        .iter()
                        .filter(|other| *other != name)
                        .map(|other| VaultSharingMember {
                            member_id: member(*other),
                            pairing_id: PAIR.into(),
                        })
                        .collect::<Vec<_>>(),
                )
                .unwrap();
        }
        net
    }

    /// The first vault has the login, and every other one an automatic copy of it.
    pub(crate) fn with_login(names: &[char]) -> Self {
        Self::with_record(names, &login("refresh-0", wall() + HOUR_MS))
    }

    /// The same with a one-year Claude token, which no vault can renew.
    pub(crate) fn with_token(names: &[char]) -> Self {
        let mut token = login("", wall() + 300 * 24 * HOUR_MS);
        token.refresh_adapter = Some("anthropic".into());
        Self::with_record(names, &token)
    }

    fn with_record(names: &[char], record: &VaultRecord) -> Self {
        let net = Self::new(names);
        let first = net.vault(names[0]);
        first.store().create(ID, record).unwrap();
        let copy = RemoteWatchRow {
            refresh_adapter: record.refresh_adapter.clone(),
            ..copy_row(ID, 1)
        };
        first
            .store()
            .set_categories_audited(
                ID,
                SetCategoryMode::Set,
                &["llm-provider".into()],
                AuditCtx::vault(AuditOp::SetCategory),
            )
            .unwrap();
        for name in &names[1..] {
            net.vault(*name)
                .store()
                .remote_watch_apply_audited(
                    &member(names[0]),
                    PAIR,
                    std::slice::from_ref(&copy),
                    RemoteWatchApplyMode::InsertOnly,
                    &[],
                )
                .unwrap();
        }
        net
    }

    /// One more login of `a`, with a copy at each of the others.
    fn add_login(&self, id: &str, others: &[char]) {
        let a = self.vault('a');
        a.store()
            .create(id, &login("another-login", wall() + HOUR_MS))
            .unwrap();
        a.store()
            .set_categories_audited(
                id,
                SetCategoryMode::Set,
                &["llm-provider".into()],
                AuditCtx::vault(AuditOp::SetCategory),
            )
            .unwrap();
        for name in others {
            self.vault(*name)
                .store()
                .remote_watch_apply_audited(
                    &a.member,
                    PAIR,
                    &[copy_row(id, 1)],
                    RemoteWatchApplyMode::InsertOnly,
                    &[],
                )
                .unwrap();
        }
    }

    fn hanging(&self) -> usize {
        self.hanging.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn silence(&self, name: char) {
        self.silent.lock().unwrap().push(member(name));
    }

    fn add(&self, name: char, seed: u8) {
        // The lease of a store covers its folder.
        let folder = self.root.join(name.to_string());
        std::fs::create_dir(&folder).unwrap();
        let db = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: folder.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&db).unwrap();
        let store = EncryptedStore::open(db, MasterKey::from_bytes([seed; 32])).unwrap();
        store
            .set_federation_self_member_audited(
                &member(name),
                AuditCtx::vault(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::vault(AuditOp::FederationGateSet),
            )
            .unwrap();
        store.create(VAULT_TRANSFER_ID, &transfer_key()).unwrap();
        self.start(name, store);
    }

    /// Everything of a vault that is only in memory, over a store.
    fn start(&self, name: char, store: EncryptedStore) {
        let store = Arc::new(store);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![
                Arc::new(StubAdapter(Arc::clone(&self.provider))),
                Arc::new(credentials_core::refresh_adapters::anthropic::AnthropicAdapter::new()),
            ],
            Arc::new(FixtureTransport::new(vec![])),
        ));
        let own = member(name);
        let answers = self.answers(&own);
        let home = Arc::new(
            HomeVault::new(Arc::clone(&engine))
                .with_op_deadline(Duration::from_secs(60))
                .with_callosum_stub(Arc::new(move |method| Some(answers(method)))),
        );
        let moves = Arc::new(LoginMoves::new(Arc::clone(&engine)));
        assert!(moves.attach_route_stub(self.routes(&own)));
        let reader = Arc::new(RemoteReader::new(
            store,
            ["stub".to_owned(), "anthropic".to_owned()],
        ));
        assert!(reader.attach_route_stub(self.routes(&own)));
        self.vaults.lock().unwrap().insert(
            own.clone(),
            Arc::new(Vault {
                member: own,
                engine,
                home,
                moves,
                reader,
            }),
        );
    }

    /// The vault found its transfer key damaged and made a new one.
    fn replace_key(&self, vault: &Vault) {
        self.sql(
            vault.member.chars().last().unwrap(),
            &format!(
                "UPDATE credentials SET state = 'corrupt' \
                 WHERE credential_id = '{VAULT_TRANSFER_ID}'"
            ),
        );
        vault
            .store()
            .recover_vault_transfer_key_audited(
                &transfer_key(),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
    }

    pub(crate) fn vault(&self, name: char) -> Arc<Vault> {
        Arc::clone(&self.vaults.lock().unwrap()[&member(name)])
    }

    /// Connected Devices' two rosters, as `own` reads them.
    fn answers(&self, own: &str) -> impl Fn(&str) -> Value + Send + Sync + 'static {
        let vaults = Arc::clone(&self.vaults);
        let switched_off = Arc::clone(&self.switched_off);
        let names = Arc::clone(&self.names);
        let own = own.to_owned();
        move |method| {
            let vaults = vaults.lock().unwrap();
            let others = vaults.values().filter(|vault| vault.member != own);
            let fingerprint = |vault: &Vault| vault.member.split(':').nth(1).unwrap().to_owned();
            match method {
                "callosum.paired_devices_read" => json!({
                    "self": { "static_public_key_hex": "00".repeat(32) },
                    "devices": others.map(|vault| {
                        let off = switched_off
                            .lock()
                            .unwrap()
                            .contains(&(own.clone(), vault.member.clone()));
                        json!({
                            "fingerprint": fingerprint(vault), "pairing_id": PAIR,
                            "class": "computer",
                            "shares": [{ "share": "vault", "enabled": !off }],
                        })
                    }).collect::<Vec<_>>(),
                }),
                "callosum.peer_keys_read" => json!({
                    "peers": others.map(|vault| json!({
                        "fingerprint": fingerprint(vault),
                        "class": "computer", "pairing_id": PAIR,
                        "machine_id": box_of(&vault.member),
                        "key_record": { "keys": { "vault_transfer_x25519": {
                            "pub": public_hex(vault.store()),
                        }}},
                    })).collect::<Vec<_>>(),
                }),
                "callosum.computers_read" => {
                    let names = names.lock().unwrap();
                    let entry = |vault: &Vault| {
                        json!({
                            "fingerprint": fingerprint(vault),
                            "machine_id": box_of(&vault.member),
                            "name": names[&vault.member],
                        })
                    };
                    json!({
                        "self": vaults.get(&own).map(|vault| entry(vault)),
                        "computers": others.map(|vault| entry(vault)).collect::<Vec<_>>(),
                    })
                }
                other => panic!("unexpected lookup {other}"),
            }
        }
    }

    pub(crate) fn routes(&self, own: &str) -> RouteStub {
        let answers = Arc::new(self.answers(own));
        let vaults = Arc::clone(&self.vaults);
        let faults = Arc::clone(&self.faults);
        let (silent, hanging) = (Arc::clone(&self.silent), Arc::clone(&self.hanging));
        let calls = Arc::clone(&self.calls);
        let own = own.to_owned();
        Arc::new(move |route, request| {
            let method = request["method"].as_str().unwrap().to_owned();
            if route == "callosum" {
                let answer = answers(&method);
                return Box::pin(async move { Ok(answer) });
            }
            let to = route.strip_prefix("home:").unwrap().to_owned();
            let params = request["params"].clone();
            calls
                .lock()
                .unwrap()
                .push((to.clone(), method.clone(), params.clone()));
            if silent.lock().unwrap().contains(&to) {
                let hanging = Hanging::new(&hanging);
                return Box::pin(async move {
                    let _hanging = hanging;
                    std::future::pending::<Result<Value, OutboundError>>().await
                });
            }
            let fault = faults
                .lock()
                .unwrap()
                .get_mut(&method)
                .and_then(VecDeque::pop_front);
            let receiver = vaults.lock().unwrap().get(&to).cloned();
            let own = own.clone();
            Box::pin(async move {
                let lost = || Err(OutboundError::Unavailable("lost".into()));
                match fault {
                    Some(Fault::LoseCall) => return lost(),
                    Some(Fault::Refuse(code)) => {
                        return Err(OutboundError::ModuleRefused {
                            code: code.into(),
                            message: String::new(),
                            refusal: None,
                        })
                    }
                    _ => {}
                }
                let Some(receiver) = receiver else {
                    return lost();
                };
                let answer = serve(&receiver, &own, &method, &params).await;
                if matches!(fault, Some(Fault::LoseAnswer)) {
                    return lost();
                }
                Ok(answer)
            })
        })
    }

    fn bindings(&self, own: &str) -> HubBindings {
        let answers = self.answers(own);
        let pairs = decode_snapshot(&answers("callosum.paired_devices_read")).unwrap();
        let peers = answers("callosum.peer_keys_read");
        HubBindings::join(&box_of(own), &pairs, &peers).unwrap()
    }

    /// The rows that `from` publishes for `to`.
    pub(crate) fn published(&self, from: char, to: char) -> Vec<Value> {
        let bindings = self.bindings(&member(from));
        let vault = self.vault(from);
        hub_home_writer::published_rows(vault.store(), &member(to), PAIR, &bindings)
    }

    /// Every vault publishes its list and reads the others', as in the daemon.
    fn connect_hub(&self) -> Vec<Task> {
        let hub = StandIn::new();
        let vaults: Vec<_> = self.vaults.lock().unwrap().values().cloned().collect();
        let mut tasks = Vec::new();
        for vault in vaults {
            let answers = self.answers(&vault.member);
            let own_box = box_of(&vault.member);
            let pairs =
                Arc::new(decode_snapshot(&answers("callosum.paired_devices_read")).unwrap());
            let bindings = self.bindings(&vault.member);
            let client = Arc::new(hub.client(&own_box));
            let (bindings, bindings_seen) = tokio::sync::watch::channel(Some(bindings));
            let (pairs, pairs_seen) = tokio::sync::watch::channel(Some(pairs));
            let writer = hub_home_writer::run(
                Arc::clone(vault.store()),
                Arc::clone(&client) as _,
                bindings_seen.clone(),
            );
            let watcher = hub_member_watcher::run(
                Arc::clone(vault.store()),
                client,
                bindings_seen,
                pairs_seen,
            );
            tasks.push(Task(tokio::spawn(async move {
                // The views stay open as long as the tasks that read them.
                let _views = (bindings, pairs);
                tokio::join!(writer, watcher);
            })));
        }
        tasks
    }

    /// Change the stored file of a vault directly.
    pub(crate) fn sql(&self, name: char, statement: &str) {
        rusqlite::Connection::open(self.root.join(name.to_string()).join("store.db"))
            .unwrap()
            .execute_batch(statement)
            .unwrap();
    }

    fn homes(&self) -> Vec<String> {
        let vaults = self.vaults.lock().unwrap();
        vaults
            .values()
            .map(|vault| match vault.store().remote_record(ID).unwrap() {
                Some(copy) => copy.home_member,
                None => vault.member.clone(),
            })
            .collect()
    }

    /// Wait until every vault knows `home` as the one that renews the login.
    async fn all_follow(&self, home: &str) {
        // Virtual time: the clock of these tests is paused.
        tokio::time::timeout(Duration::from_secs(600), async {
            while self.homes().iter().any(|seen| seen != home) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("not all follow to {home}: {:?}", self.homes()));
    }

    pub(crate) fn fail_next(&self, method: &str, faults: impl IntoIterator<Item = Fault>) {
        self.faults
            .lock()
            .unwrap()
            .entry(method.to_owned())
            .or_default()
            .extend(faults);
    }

    pub(crate) fn count(&self, method: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, called, _)| called == method)
            .count()
    }

    pub(crate) fn last_params(&self, method: &str) -> Value {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(_, called, _)| called == method)
            .unwrap()
            .2
            .clone()
    }

    fn assert_login_alive(&self) {
        assert!(
            !self.provider.lock().unwrap().ended,
            "a used renewal token came back: the provider ended the login"
        );
    }
}

pub(crate) async fn serve(vault: &Vault, from: &str, method: &str, params: &Value) -> Value {
    match vault.home.serve(from, method, params).await {
        HomeAnswer::Reply(body) => body,
        HomeAnswer::InvalidParams(_) => json!({ "code": "invalid_params" }),
    }
}

pub(crate) fn login(refresh: &str, expires_at_ms: i64) -> VaultRecord {
    VaultRecord::new_oauth(
        "ck-auth",
        "stub",
        OAuthCredential {
            access_token: "access-0".to_string().into(),
            refresh_token: refresh.to_string().into(),
            expires_at_ms: Some(expires_at_ms),
            token_url: "https://t.test/token".into(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"access-0".to_vec(),
    )
}

fn copy_row(id: &str, version: u64) -> RemoteWatchRow {
    RemoteWatchRow {
        credential_id: id.into(),
        state: RemoteHomeState::Active,
        refresh_adapter: Some("stub".into()),
        identity: RecordIdentity::default(),
        categories: vec!["llm-provider".into()],
        provider_ids: None,
        detected_plan: None,
        home_version: version,
        condition: None,
        resource: None,
    }
}

fn code(stop: LoginMoveStop) -> String {
    match stop {
        LoginMoveStop::Store(error) => error.wire_code().unwrap_or("untyped").to_owned(),
        LoginMoveStop::Refused { code, .. } => code,
    }
}

fn open(code: &str) -> LoginMoveProgress {
    LoginMoveProgress::Open { code: code.into() }
}

pub(crate) fn hold_vault(net: &Net, name: char) {
    // The store tests exercise the transition; routing only needs its committed hold.
    net.sql(
        name,
        "INSERT INTO replacement_ledger (id, at_ms, original_state, state) \
         VALUES ('dddddddddddddddddddddddddddddddd', 10, 'replaced', 'replaced');",
    );
}

#[tokio::test]
async fn replacement_ready_and_take_refusals_keep_the_auth_required_class_and_open_code() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    hold_vault(&net, 'b');

    assert!(matches!(
        a.moves.prepare(ID, &b.member, budget()).await,
        Err(LoginMoveStop::Refused { code, class: "auth_required", .. }) if code == "needs_reauth"
    ));
    let copy = b.store().remote_record(ID).unwrap();
    a.begin(&plan).await;
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        open("needs_reauth")
    );
    let last = a.store().login_move_out(&plan.move_id).unwrap().unwrap();
    assert_eq!(last.last_code.as_deref(), Some("needs_reauth"));
    assert!(last.last_attempt_at_ms.is_some());
    assert_eq!(b.store().remote_record(ID).unwrap(), copy);
    assert_eq!(
        serve(
            &b,
            &a.member,
            OP_LOGIN_MOVE_TAKE,
            &net.last_params(OP_LOGIN_MOVE_TAKE)
        )
        .await,
        json!({"error": {"code": "needs_reauth", "class": "auth_required"}})
    );
    assert_eq!(
        a.moves.cancel(ID, "operator", budget()).await.unwrap().1,
        LoginMoveProgress::Cancelled
    );
}

#[tokio::test]
async fn replacement_send_refusal_leaves_an_unsent_move_open_with_needs_reauth() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    let unsent = a.begin(&plan).await;
    net.sql(
        'a',
        "ALTER TABLE replacement_ledger RENAME TO inaccessible_ledger;",
    );
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        open("store_error")
    );
    assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 0);
    assert_eq!(
        a.store().login_move_out(&plan.move_id).unwrap(),
        Some(unsent)
    );
    net.sql(
        'a',
        "ALTER TABLE inaccessible_ledger RENAME TO replacement_ledger;",
    );
    hold_vault(&net, 'a');
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        open("needs_reauth")
    );
    assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 0);
    let last = a.store().login_move_out(&plan.move_id).unwrap().unwrap();
    assert_eq!(last.last_code.as_deref(), Some("needs_reauth"));
    assert_eq!(last.last_attempt_at_ms, None);
    assert_eq!(last.state, LoginMoveState::Leaving);
    assert_eq!(
        a.moves.cancel(ID, "operator", budget()).await.unwrap().1,
        LoginMoveProgress::Cancelled
    );
    assert_eq!(net.count(OP_LOGIN_MOVE_CANCEL), 0);
}

#[tokio::test(start_paused = true)]
async fn replacement_prevents_retry_of_lost_replies_but_cancel_and_the_peer_list_settle_moves() {
    for (fault, settle_by_list, expected) in [
        (Fault::LoseCall, false, LoginMoveState::Cancelled),
        (Fault::LoseAnswer, false, LoginMoveState::Moved),
        (Fault::LoseAnswer, true, LoginMoveState::Moved),
    ] {
        let net = Net::with_login(&['a', 'b']);
        let (a, b) = (net.vault('a'), net.vault('b'));
        let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
        a.begin(&plan).await;
        net.fail_next(OP_LOGIN_MOVE_TAKE, [fault]);
        assert_eq!(
            a.moves.attempt(&plan.move_id, budget()).await,
            open("home_unreachable")
        );
        let sent = a.store().login_move_out(&plan.move_id).unwrap().unwrap();
        assert!(sent.last_attempt_at_ms.is_some());
        hold_vault(&net, 'a');
        assert_eq!(
            a.moves.attempt(&plan.move_id, budget()).await,
            open("needs_reauth")
        );
        assert_eq!(
            a.store()
                .login_move_out(&plan.move_id)
                .unwrap()
                .unwrap()
                .last_attempt_at_ms,
            sent.last_attempt_at_ms
        );

        if settle_by_list {
            let _hub = net.connect_hub();
            net.all_follow(&b.member).await;
        } else {
            a.moves.cancel(ID, "operator", budget()).await.unwrap();
        }
        assert_eq!(a.state(&plan.move_id), expected);
        assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 1);
    }
}

#[tokio::test]
async fn a_login_goes_there_and_back_and_programs_on_both_sides_get_tokens_all_the_time() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    for (from, to) in [(&a, &b), (&b, &a), (&a, &b)] {
        from.read().await.unwrap();
        to.read().await.unwrap();
        let plan = from.moves.prepare(ID, &to.member, budget()).await.unwrap();
        from.begin(&plan).await;
        from.read().await.unwrap();
        to.read().await.unwrap();
        assert_eq!(
            from.moves.attempt(&plan.move_id, budget()).await,
            LoginMoveProgress::Moved
        );
        // The new home renews now, and both sides get the token it got.
        to.engine.get(ID, None, true).await.unwrap();
        let token = to.read().await.unwrap();
        assert_eq!(
            token,
            format!("access-{}", net.provider.lock().unwrap().exchanges)
        );
        from.read().await.unwrap();
        assert!(matches!(from.store().get(ID), Err(StoreOpError::NotFound)));
        net.assert_login_alive();
    }
    assert_eq!(net.provider.lock().unwrap().exchanges, 3);
}

#[tokio::test]
async fn a_renewal_that_is_running_ends_before_the_login_leaves() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    net.provider.lock().unwrap().pause = Some((Arc::clone(&entered), Arc::clone(&release)));
    let renewal = tokio::spawn({
        let engine = Arc::clone(&a.engine);
        async move { engine.get(ID, None, true).await }
    });
    entered.notified().await;
    let begin = tokio::spawn({
        let (a, plan) = (Arc::clone(&a), plan.clone());
        async move { a.begin(&plan).await }
    });
    tokio::task::yield_now().await;
    assert!(a.store().open_login_moves().unwrap().is_empty());
    release.notify_one();
    renewal.await.unwrap().unwrap();
    assert_eq!(begin.await.unwrap().version, 2, "the renewed login leaves");
    a.moves.attempt(&plan.move_id, budget()).await;
    b.engine.get(ID, None, true).await.unwrap();
    net.assert_login_alive();
}

#[tokio::test]
async fn ten_lost_answers_and_a_new_key_change_nothing_about_who_renews() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, vec![Fault::LoseAnswer; 10]);
    for lost in 0..10 {
        assert_eq!(
            a.moves.attempt(&plan.move_id, budget()).await,
            open("home_unreachable")
        );
        if lost == 4 {
            // The new home got another key, which the next delivery is sealed to. It has
            // also renewed the login meanwhile.
            b.engine.get(ID, None, true).await.unwrap();
            net.replace_key(&b);
        }
        assert!(a.engine.get(ID, None, true).await.is_err());
        assert_eq!(a.read().await.as_deref(), Ok("access-0"));
    }
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        LoginMoveProgress::Moved
    );
    assert_eq!(b.store().meta(ID).unwrap().record_version, 3);
    b.engine.get(ID, None, true).await.unwrap();
    net.assert_login_alive();
}

/// The key changes before the login has arrived. The first delivery can't be opened then,
/// and the next one is sealed to the new key.
#[tokio::test]
async fn a_delivery_that_the_new_home_cannot_open_is_sealed_again() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    a.moves.attempt(&plan.move_id, budget()).await;
    net.replace_key(&b);
    let late = net.last_params(OP_LOGIN_MOVE_TAKE);
    let answer = serve(&b, &a.member, OP_LOGIN_MOVE_TAKE, &late).await;
    assert_eq!(answer["error"]["code"], "remote_seal_invalid");
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        LoginMoveProgress::Moved
    );
}

#[tokio::test]
async fn a_late_delivery_after_a_cancel_is_refused_and_the_login_stays() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    a.moves.attempt(&plan.move_id, budget()).await;

    // Without an answer the move stays open, however often the person asks.
    net.fail_next(OP_LOGIN_MOVE_CANCEL, [Fault::LoseCall, Fault::LoseAnswer]);
    for _ in 0..2 {
        let (_, progress) = a.moves.cancel(ID, "operator", budget()).await.unwrap();
        assert_eq!(progress, open("home_unreachable"));
        assert!(a.engine.get(ID, None, true).await.is_err());
    }
    let (_, progress) = a.moves.cancel(ID, "operator", budget()).await.unwrap();
    assert_eq!(progress, LoginMoveProgress::Cancelled);
    a.engine.get(ID, None, true).await.unwrap();

    let late = net.last_params(OP_LOGIN_MOVE_TAKE);
    let answer = serve(&b, &a.member, OP_LOGIN_MOVE_TAKE, &late).await;
    assert_eq!(answer["error"]["code"], "login_move_cancelled");
    assert!(b.store().remote_record(ID).unwrap().is_some());
    net.assert_login_alive();
}

#[tokio::test]
async fn a_cancel_of_a_taken_login_ends_the_move_on_the_other_side() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseAnswer]);
    a.moves.attempt(&plan.move_id, budget()).await;
    let (_, progress) = a.moves.cancel(ID, "operator", budget()).await.unwrap();
    assert_eq!(progress, LoginMoveProgress::Moved);
    b.engine.get(ID, None, true).await.unwrap();
    a.read().await.unwrap();
    net.assert_login_alive();
}

/// The cancel arrived and only its answer was lost. The next delivery then learns that the
/// other vault will never take this move.
#[tokio::test]
async fn a_cancel_whose_answer_was_lost_ends_with_the_next_attempt() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    a.moves.attempt(&plan.move_id, budget()).await;
    net.fail_next(OP_LOGIN_MOVE_CANCEL, [Fault::LoseAnswer]);
    a.moves.cancel(ID, "operator", budget()).await.unwrap();
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        LoginMoveProgress::Cancelled
    );
    a.engine.get(ID, None, true).await.unwrap();
    net.assert_login_alive();
}

/// Only refusals that Connected Devices gives before it passes a call on prove that the
/// other vault never saw the login.
#[tokio::test]
async fn a_move_counts_as_unsent_only_after_a_refusal_that_proves_it() {
    for (code, unsent) in [
        ("fed_busy", true),
        ("fed_not_exposed", true),
        ("fed_not_ready", true),
        ("fed_unknown_module", true),
        ("fed_target_unavailable", true),
        ("fed_partition", false),
        ("fed_deadline", false),
        ("fed_cancelled", false),
        ("module_restarted", false),
        ("fed_something_new", false),
    ] {
        let net = Net::with_login(&['a', 'b']);
        let (a, b) = (net.vault('a'), net.vault('b'));
        let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
        a.begin(&plan).await;
        net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::Refuse(code)]);
        a.moves.attempt(&plan.move_id, budget()).await;
        assert_eq!(a.state(&plan.move_id), LoginMoveState::Leaving, "{code}");
        a.moves.cancel(ID, "operator", budget()).await.unwrap();
        assert_eq!(a.state(&plan.move_id), LoginMoveState::Cancelled, "{code}");
        assert_eq!(net.count(OP_LOGIN_MOVE_CANCEL) == 0, unsent, "{code}");
    }
    // A delivery before that may have arrived, whatever the last one met.
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(
        OP_LOGIN_MOVE_TAKE,
        [Fault::LoseAnswer, Fault::Refuse("fed_busy")],
    );
    for _ in 0..2 {
        a.moves.attempt(&plan.move_id, budget()).await;
    }
    let (_, progress) = a.moves.cancel(ID, "operator", budget()).await.unwrap();
    assert_eq!(progress, LoginMoveProgress::Moved);
}

/// The point of moving a one-year token: the new home works while the old one is off.
#[tokio::test]
async fn a_login_that_no_vault_can_renew_works_at_the_new_home_alone() {
    let net = Net::with_token(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let token = a.read().await.unwrap();
    assert_eq!(b.read().await.unwrap(), token, "the copy asks the old home");

    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseAnswer]);
    let progress = a.moves.attempt(&plan.move_id, budget()).await;
    assert_eq!(progress, open("home_unreachable"));
    assert_eq!(a.read().await.unwrap(), token, "still served on its way");
    let progress = a.moves.attempt(&plan.move_id, budget()).await;
    assert_eq!(progress, LoginMoveProgress::Moved);

    let held = b.store().get(ID).unwrap();
    assert_eq!(held.payload.expose(), token.as_bytes());
    assert_eq!(a.read().await.unwrap(), token, "the copy asks the new home");
    // No call leaves the new home for this: the old one could be switched off.
    let calls = net.calls.lock().unwrap().len();
    assert_eq!(b.read().await.unwrap(), token);
    assert_eq!(net.calls.lock().unwrap().len(), calls);
    assert_eq!(net.provider.lock().unwrap().exchanges, 0);

    let back = b.moves.prepare(ID, &a.member, budget()).await.unwrap();
    b.begin(&back).await;
    let progress = b.moves.attempt(&back.move_id, budget()).await;
    assert_eq!(progress, LoginMoveProgress::Moved);
    assert!(a.store().remote_record(ID).unwrap().is_none());
    assert_eq!(a.read().await.unwrap(), token);
}

#[tokio::test]
async fn the_command_says_what_is_missing_before_the_login_leaves() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let refused =
        async |id: &str, to: &str| code(a.moves.prepare(id, to, budget()).await.unwrap_err());
    assert_eq!(refused(ID, &member('c')).await, "member_not_paired");
    assert_eq!(refused(ID, "studio").await, "invalid_params");
    assert_eq!(refused(ID, &a.member).await, "invalid_params");
    let key = VaultRecord::new_static(CredentialKind::ApiKey, "x", b"k".to_vec(), None);
    a.store().create("apikey:x", &key).unwrap();
    assert_eq!(refused("apikey:x", &b.member).await, "login_not_movable");
    let copy = code(b.moves.prepare(ID, &a.member, budget()).await.unwrap_err());
    assert_eq!(copy, "manage_home_elsewhere");

    let off = (a.member.clone(), b.member.clone());
    net.switched_off.lock().unwrap().push(off);
    assert_eq!(refused(ID, &b.member).await, "login_move_own_sharing_off");
    net.switched_off.lock().unwrap().clear();

    for (code, shown) in [
        ("fed_not_exposed", "vault_update_needed"),
        ("fed_unknown_module", "home_unreachable"),
        ("fed_partition", "home_unreachable"),
    ] {
        net.fail_next(OP_LOGIN_MOVE_READY, [Fault::Refuse(code)]);
        assert_eq!(refused(ID, &b.member).await, shown);
    }
    net.fail_next(OP_LOGIN_MOVE_READY, [Fault::LoseCall]);
    assert_eq!(refused(ID, &b.member).await, "home_unreachable");

    // The other computer doesn't share back.
    b.store()
        .set_login_sharing_audited(false, "operator")
        .unwrap();
    assert_eq!(refused(ID, &b.member).await, "login_move_sharing_off");
    assert!(a.store().open_login_moves().unwrap().is_empty());
    assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 0);
}

#[tokio::test]
async fn the_new_home_answers_only_a_paired_vault_with_the_permission_for_transfers() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    a.moves.attempt(&plan.move_id, budget()).await;
    let ready = json!({ "credential_id": ID, "refresh_adapter": "stub" });
    let take = net.last_params(OP_LOGIN_MOVE_TAKE);
    let cancel = json!({ "move_id": "0".repeat(32) });
    let all = [
        (OP_LOGIN_MOVE_READY, &ready),
        (OP_LOGIN_MOVE_TAKE, &take),
        (OP_LOGIN_MOVE_CANCEL, &cancel),
    ];
    for (method, params) in all {
        let answer = serve(&b, &member('c'), method, params).await;
        assert_eq!(answer["error"]["code"], "not_found", "{method}: not paired");
    }
    b.store().reconcile_vault_sharing_audited(&[]).unwrap();
    for (method, params) in all {
        let answer = serve(&b, &a.member, method, params).await;
        assert_eq!(
            answer["error"]["code"], "not_found",
            "{method}: no permission"
        );
    }
    assert!(b
        .store()
        .incoming_login_move(&a.member, &plan.move_id)
        .unwrap()
        .is_none());
    assert!(b.store().get(ID).is_err());
}

#[tokio::test]
async fn a_delivery_is_opened_only_for_the_two_vaults_it_names() {
    let net = Net::with_login(&['a', 'b', 'c']);
    let (a, b, c) = (net.vault('a'), net.vault('b'), net.vault('c'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    a.moves.attempt(&plan.move_id, budget()).await;
    let sent = net.last_params(OP_LOGIN_MOVE_TAKE);
    assert!(
        !sent.to_string().contains("refresh-0"),
        "the login is sealed"
    );

    let refused = async |vault: &Vault, from: &str, params: &Value| {
        serve(vault, from, OP_LOGIN_MOVE_TAKE, params).await["error"]["code"].clone()
    };
    // To another vault, from another vault, and with a changed header.
    assert_eq!(refused(&c, &a.member, &sent).await, "remote_seal_invalid");
    assert_eq!(refused(&b, &c.member, &sent).await, "remote_seal_invalid");
    let mut aad: Value = serde_json::from_str(sent["aad"].as_str().unwrap()).unwrap();
    aad["move_id"] = json!("f".repeat(32));
    let mut changed = sent.clone();
    changed["aad"] = json!(aad.to_string());
    assert_eq!(
        refused(&b, &a.member, &changed).await,
        "remote_seal_invalid"
    );
    let malformed = serve(&b, &a.member, OP_LOGIN_MOVE_TAKE, &json!({ "enc": "!" })).await;
    assert_eq!(malformed["code"], "invalid_params");
    let answer = serve(&b, &a.member, OP_LOGIN_MOVE_TAKE, &sent).await;
    assert_eq!(answer, json!({ "state": "taken" }));
}

#[tokio::test]
async fn a_vault_without_the_providers_adapter_refuses_before_the_login_leaves() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let answer = serve(
        &b,
        &a.member,
        OP_LOGIN_MOVE_READY,
        &json!({ "credential_id": ID, "refresh_adapter": "unknown" }),
    )
    .await;
    assert_eq!(answer["error"]["code"], "refresh_unsupported");
}

/// Reads while the login is on its way, and the third computer that still asks its old
/// home afterwards.
#[tokio::test]
async fn readers_are_told_to_wait_once_the_last_token_has_ended() {
    let net = Net::with_login(&['a', 'b', 'c']);
    let (a, b, c) = (net.vault('a'), net.vault('b'), net.vault('c'));
    a.store()
        .overwrite_unconditional_audited(
            ID,
            &login("refresh-0", wall() - 1),
            AuditCtx::admin(AuditOp::Import),
        )
        .unwrap();
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    for vault in [&a, &b, &c] {
        assert_eq!(vault.read().await.unwrap_err(), "credential_moving");
    }
    a.moves.attempt(&plan.move_id, budget()).await;
    a.read().await.unwrap();
    b.read().await.unwrap();
    assert_eq!(c.read().await.unwrap_err(), "credential_moving");
    let state = c
        .store()
        .remote_record(ID)
        .unwrap()
        .unwrap()
        .last_home_state;
    assert_eq!(
        state,
        RemoteHomeState::Active,
        "nothing is wrong with the login"
    );
    net.assert_login_alive();
}

#[tokio::test]
async fn a_new_sign_in_on_the_old_home_ends_the_move_there() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    a.moves.attempt(&plan.move_id, budget()).await;
    a.store()
        .overwrite_unconditional_audited(
            ID,
            &login("another-grant", wall() + HOUR_MS),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        LoginMoveProgress::Replaced
    );
    assert_eq!(
        net.count(OP_LOGIN_MOVE_TAKE),
        1,
        "the old login isn't sent again"
    );
    let kept = a.store().get(ID).unwrap().oauth.unwrap();
    assert_eq!(kept.refresh_token.expose(), "another-grant");
}

/// The token of `a`'s login ends in five minutes and was stored eleven minutes ago, so
/// serving it to another computer starts a renewal in the background.
fn let_the_token_end_soon(net: &Net) {
    let a = net.vault('a');
    a.store()
        .overwrite_unconditional_audited(
            ID,
            &login("refresh-0", wall() + 300_000),
            AuditCtx::admin(AuditOp::Import),
        )
        .unwrap();
    net.sql(
        'a',
        &format!(
            "UPDATE credentials SET updated_at_ms = updated_at_ms - 660000 \
             WHERE credential_id = '{ID}'"
        ),
    );
}

#[tokio::test]
async fn a_move_waits_for_a_renewal_in_the_background_and_takes_its_token_along() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let_the_token_end_soon(&net);
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    net.provider.lock().unwrap().pause = Some((Arc::clone(&entered), Arc::clone(&release)));
    // The other computer gets the token that is still good, and the renewal begins.
    assert_eq!(b.read().await.as_deref(), Ok("access-0"));
    entered.notified().await;

    let begin = tokio::spawn({
        let (a, plan) = (Arc::clone(&a), plan.clone());
        async move { a.begin(&plan).await }
    });
    tokio::task::yield_now().await;
    assert!(a.store().open_login_moves().unwrap().is_empty());
    release.notify_one();
    assert_eq!(begin.await.unwrap().version, 3, "the renewed login leaves");
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        LoginMoveProgress::Moved
    );
    b.engine.get(ID, None, true).await.unwrap();
    assert_eq!(net.provider.lock().unwrap().exchanges, 2);
    net.assert_login_alive();
}

#[tokio::test]
async fn a_token_served_while_its_login_leaves_starts_no_renewal() {
    let net = Net::with_login(&['a', 'b', 'c']);
    let (a, b, c) = (net.vault('a'), net.vault('b'), net.vault('c'));
    let_the_token_end_soon(&net);
    let incarnation = a.store().meta(ID).unwrap().incarnation.unwrap();
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    assert_eq!(c.read().await.as_deref(), Ok("access-0"));
    // What serving the token starts, waited for here.
    a.engine.renew_ahead(ID, &incarnation).await;
    assert_eq!(net.provider.lock().unwrap().exchanges, 0);
    a.moves.attempt(&plan.move_id, budget()).await;
    b.engine.get(ID, None, true).await.unwrap();
    net.assert_login_alive();
}

/// "On its way" isn't "busy": the home has said all it can say. It is asked once for each
/// read, and the answer isn't kept for the next one.
#[tokio::test]
async fn a_moving_login_is_asked_for_once_by_each_read() {
    let net = Net::with_login(&['a', 'b', 'c']);
    let (a, b, c) = (net.vault('a'), net.vault('b'), net.vault('c'));
    a.store()
        .overwrite_unconditional_audited(
            ID,
            &login("refresh-0", wall() - 1),
            AuditCtx::admin(AuditOp::Import),
        )
        .unwrap();
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    for reads in 1..=3 {
        assert_eq!(c.read().await.unwrap_err(), "credential_moving");
        assert_eq!(net.count("federation.remote_token"), reads);
    }
    // At home again the very next read is served.
    a.moves.cancel(ID, "operator", budget()).await.unwrap();
    assert_eq!(c.read().await.as_deref(), Ok("access-1"));
    assert_eq!(net.count("federation.remote_token"), 4);
}

/// A program's read waits for the home while this computer learns that the login went on.
/// The program is told to come back. If the copy is simply gone, it hears that.
#[tokio::test]
async fn a_read_that_waits_while_its_copy_goes_on_is_told_to_come_back() {
    for (change, heard) in [
        (
            format!(
                "UPDATE remote_records SET home_member = '{}', incarnation = '{}'",
                member('b'),
                "f".repeat(32)
            ),
            "credential_moving",
        ),
        ("DELETE FROM remote_records".to_owned(), "not_found"),
    ] {
        let net = Net::with_login(&['a', 'b', 'c']);
        let c = net.vault('c');
        let store = net.root.join("c").join("store.db");
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        // The first lookup comes before the question to the home, the second one after it.
        assert!(c.reader.before_lookup_for_test(Arc::new(move |_: &str| {
            if lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                rusqlite::Connection::open(&store)
                    .unwrap()
                    .execute_batch(&change)
                    .unwrap();
            }
        })));
        assert_eq!(c.read().await.unwrap_err(), heard);
    }
}

/// The same for a program's report of a refused token. "Not found" would say that the login
/// is gone.
#[tokio::test]
async fn a_report_about_a_copy_that_went_on_is_told_to_come_back() {
    let elsewhere = format!(
        "UPDATE remote_records SET home_member = '{}', incarnation = '{}'",
        member('b'),
        "f".repeat(32)
    );
    for (change, heard) in [
        (elsewhere.as_str(), ("credential_moving", "transient")),
        ("DELETE FROM remote_records", ("not_found", "permanent")),
    ] {
        let net = Net::with_login(&['a', 'b', 'c']);
        let c = net.vault('c');
        let copy = c.store().remote_record(ID).unwrap().unwrap();
        net.sql('c', change);
        let refusal = c
            .reader
            .report(&copy, 1, 401, None, None)
            .await
            .unwrap_err();
        assert_eq!((refusal.code, refusal.class), heard);
        assert_eq!(net.count("federation.report_auth_failure"), 0);
    }
}

/// The background task takes up a move that was open when the vault stopped, and tries
/// again after pauses that grow to a minute.
#[tokio::test(start_paused = true)]
async fn an_open_move_is_finished_after_a_restart_with_pauses_of_60_seconds_at_most() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, vec![Fault::LoseCall; 8]);
    let mut writes = a.store().subscribe_writes();
    let started = Instant::now();
    let task = tokio::spawn(Arc::clone(&a.moves).run());
    let mut at = Vec::new();
    while a.state(&plan.move_id) == LoginMoveState::Leaving {
        writes.changed().await.unwrap();
        let tried = net.count(OP_LOGIN_MOVE_TAKE);
        if tried > at.len() {
            at.push(started.elapsed().as_secs());
        }
    }
    let pauses: Vec<_> = at.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert_eq!(at[0], 0, "the first attempt comes at once");
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(a.state(&plan.move_id), LoginMoveState::Moved);
    assert!(b.store().get(ID).is_ok());
    task.abort();
}

/// A list that can't be read isn't an empty one. Nobody writes to the store meanwhile, so
/// only the task itself can look again.
#[tokio::test(start_paused = true)]
async fn an_open_move_is_found_after_the_first_look_failed() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.sql('a', "ALTER TABLE login_moves RENAME TO unreadable");
    let _task = Task(tokio::spawn(Arc::clone(&a.moves).run()));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 0);
    net.sql('a', "ALTER TABLE unreadable RENAME TO login_moves");
    until("the move ends", || {
        a.state(&plan.move_id) == LoginMoveState::Moved
    })
    .await;
}

/// The third computer has only a copy. It learns the new home from that vault's list,
/// each time the login goes on, and nobody does anything there.
#[tokio::test(start_paused = true)]
async fn a_third_computer_follows_the_login_there_and_back() {
    let net = Net::with_login(&['a', 'b', 'c']);
    let _hub = net.connect_hub();
    net.all_follow(&member('a')).await;
    for (from, to) in [('a', 'b'), ('b', 'a'), ('a', 'b'), ('b', 'c'), ('c', 'a')] {
        let (from, to) = (net.vault(from), net.vault(to));
        let plan = from.moves.prepare(ID, &to.member, budget()).await.unwrap();
        from.begin(&plan).await;
        assert_eq!(
            from.moves.attempt(&plan.move_id, budget()).await,
            LoginMoveProgress::Moved
        );
        net.all_follow(&to.member).await;
        to.engine.get(ID, None, true).await.unwrap();
        for name in ['a', 'b', 'c'] {
            let vault = net.vault(name);
            vault.read().await.unwrap();
            assert_eq!(vault.store().get(ID).is_ok(), vault.member == to.member);
        }
        net.assert_login_alive();
    }
}

/// The new home took the login, and nothing it answered arrived. Its list alone ends the
/// move at the old home, with no further delivery.
#[tokio::test(start_paused = true)]
async fn the_list_of_the_new_home_ends_a_move_whose_answer_was_lost() {
    let net = Net::with_login(&['a', 'b']);
    let _hub = net.connect_hub();
    let (a, b) = (net.vault('a'), net.vault('b'));
    let plan = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseAnswer]);
    a.moves.attempt(&plan.move_id, budget()).await;
    net.all_follow(&b.member).await;
    assert_eq!(a.state(&plan.move_id), LoginMoveState::Moved);
    assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 1);
    b.engine.get(ID, None, true).await.unwrap();
    a.read().await.unwrap();
    net.assert_login_alive();
}

/// Wait on the paused clock of these tests.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(600), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

const OTHER: &str = "oauth:other";

/// One login is on its way to a computer that takes the call and never answers. All that
/// time a person can move another login, stop that and move it again.
#[tokio::test(start_paused = true)]
async fn a_move_that_hangs_does_not_hold_up_what_a_person_does_with_another_login() {
    let net = Net::with_login(&['a', 'b', 'c']);
    net.add_login(OTHER, &['b', 'c']);
    let (a, b, c) = (net.vault('a'), net.vault('b'), net.vault('c'));
    let stuck = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&stuck).await;
    net.silence('b');
    let _task = Task(tokio::spawn(Arc::clone(&a.moves).run()));
    until("the first move hangs", || net.hanging() == 1).await;

    let plan = a.moves.prepare(OTHER, &c.member, budget()).await.unwrap();
    a.begin(&plan).await;
    net.fail_next(OP_LOGIN_MOVE_TAKE, [Fault::LoseCall]);
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        open("home_unreachable")
    );
    let (_, progress) = a.moves.cancel(OTHER, "operator", budget()).await.unwrap();
    assert_eq!(progress, LoginMoveProgress::Cancelled);
    assert_eq!(net.hanging(), 1, "the cancel waited for the other move");

    let plan = a.moves.prepare(OTHER, &c.member, budget()).await.unwrap();
    a.begin(&plan).await;
    assert_eq!(
        a.moves.attempt(&plan.move_id, budget()).await,
        LoginMoveProgress::Moved
    );
    assert_eq!(net.hanging(), 1, "the move waited for the other one");
    assert_eq!(a.state(&stuck.move_id), LoginMoveState::Leaving);
}

/// The same for two moves that the background task finds open after a restart.
#[tokio::test(start_paused = true)]
async fn the_background_task_finishes_one_move_while_another_one_hangs() {
    let net = Net::with_login(&['a', 'b', 'c']);
    net.add_login(OTHER, &['b', 'c']);
    let (a, b, c) = (net.vault('a'), net.vault('b'), net.vault('c'));
    let stuck = a.moves.prepare(ID, &b.member, budget()).await.unwrap();
    a.begin(&stuck).await;
    let plan = a.moves.prepare(OTHER, &c.member, budget()).await.unwrap();
    a.begin(&plan).await;
    // The one that hangs is the older one, so it comes first.
    net.sql(
        'a',
        &format!(
            "UPDATE login_moves SET created_at_ms = created_at_ms - 1000 \
             WHERE move_id = '{}'",
            stuck.move_id
        ),
    );
    net.silence('b');
    let _task = Task(tokio::spawn(Arc::clone(&a.moves).run()));
    until("the second move ends", || {
        a.state(&plan.move_id) == LoginMoveState::Moved
    })
    .await;
    assert_eq!(net.hanging(), 1, "it waited for the first one");
}

/// Four hang at once. The fifth waits for a free place, and gets it before any of the four
/// is tried again.
#[tokio::test(start_paused = true)]
async fn four_moves_are_tried_at_once_and_the_fifth_gets_the_next_free_place() {
    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    let mut ids = vec![ID.to_owned()];
    for number in 2..=5 {
        let id = format!("oauth:number-{number}");
        net.add_login(&id, &['b']);
        ids.push(id);
    }
    for id in &ids {
        let plan = a.moves.prepare(id, &b.member, budget()).await.unwrap();
        a.begin(&plan).await;
    }
    net.silence('b');
    let _task = Task(tokio::spawn(Arc::clone(&a.moves).run()));
    until("four hang", || net.hanging() == 4).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(net.count(OP_LOGIN_MOVE_TAKE), 4);

    until("the fifth is sent", || net.count(OP_LOGIN_MOVE_TAKE) == 5).await;
    let sent: std::collections::BTreeSet<_> = a
        .store()
        .open_login_moves()
        .unwrap()
        .into_iter()
        .filter(|row| row.last_attempt_at_ms.is_some())
        .map(|row| row.credential_id)
        .collect();
    assert_eq!(sent, ids.into_iter().collect());
}

#[test]
fn nothing_of_a_login_on_its_way_reaches_debug_output() {
    let body = LoginMoveBody {
        v: LOGIN_MOVE_BODY_VERSION,
        version: 1,
        sign_in_id: "0".repeat(32),
        record: login("the-secret-refresh", 0),
        categories: vec![],
        provider_ids: vec![],
        plan: None,
        signed_in_at_ms: None,
        token_refused: false,
        past_homes: vec![],
    };
    let shown = format!("{body:?}");
    assert!(!shown.contains("the-secret-refresh") && !shown.contains("access-0"));
}
