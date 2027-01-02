//! Fleet boundary: attested caller domains, closed grammar and checked Callosum peers.
//! All epoch transitions and membership decisions belong to the encrypted store.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::fleet::{
    valid_begin_key, valid_fleet_id, validate_batch, FleetError, FleetOpenInput, FleetPeer,
    FleetSealInput, FleetSealer, FleetWrap, MAX_BATCH_ITEMS, MAX_BYTES, MAX_HOLDERS,
};
use credentials_core::secret::Secret;
use credentials_core::EncryptedStore;
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::Principal;

use crate::federation::ingress::callosum_lookup;
use crate::federation::outbound::{OutboundClient, ADMIN_OP_BUDGET};
use crate::federation::sharing::learn_self_member;

pub const CAPABILITY: &str = "vault-fleet-begin/v1";

pub const OPS: [&str; 15] = [
    "fleet.epoch_seal",
    "fleet.epoch_open",
    "fleet.epoch_seal_batch",
    "fleet.epoch_open_batch",
    "fleet.epoch_status",
    "fleet.epoch_mint",
    "fleet.epoch_commit",
    "fleet.epoch_discard",
    "fleet.epoch_import",
    "fleet.epoch_wrap_for",
    "fleet.name_current",
    "fleet.list",
    "fleet.adopt",
    "fleet.drop",
    "fleet.begin",
];

pub fn is_op(method: &str) -> bool {
    OPS.contains(&method)
}

fn sealer(principal: Option<&Principal>) -> Option<FleetSealer> {
    match principal {
        Some(Principal::Reserved { module_id }) if module_id == "entorhinal" => {
            Some(FleetSealer::Entorhinal)
        }
        Some(Principal::Reserved { module_id }) if module_id == "prefrontal" => {
            Some(FleetSealer::Prefrontal)
        }
        Some(Principal::Reserved { module_id }) if module_id == "magic-context" => {
            Some(FleetSealer::MagicContext)
        }
        _ => None,
    }
}

pub fn admitted(principal: Option<&Principal>, method: &str) -> bool {
    match sealer(principal) {
        Some(FleetSealer::Entorhinal) => is_op(method),
        Some(FleetSealer::Prefrontal | FleetSealer::MagicContext) => matches!(
            method,
            "fleet.epoch_seal"
                | "fleet.epoch_open"
                | "fleet.epoch_seal_batch"
                | "fleet.epoch_open_batch"
        ),
        None => false,
    }
}

pub enum Answer {
    Reply(Value),
    InvalidParams,
}

fn body(error: FleetError) -> Value {
    json!({"error": {"code": error.code(), "class": error.class()}})
}

#[derive(Default)]
pub(crate) struct RefusalLog(Mutex<BTreeSet<(&'static str, &'static str)>>);

impl RefusalLog {
    fn record(&self, op: &'static str, error: FleetError, item: bool) {
        let code = error.code();
        let first = self
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((op, code));
        if first {
            let message = if item {
                "fleet item refused"
            } else {
                "fleet operation refused"
            };
            tracing::warn!(target: "fleet", %op, %code, class = %error.class(), "{message}");
        }
    }
}

static REFUSAL_LOG: RefusalLog = RefusalLog(Mutex::new(BTreeSet::new()));

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_REFUSAL_LOG: RefusalLog;
}

pub(crate) fn log_refusal(method: &str, error: FleetError) {
    log_event(method, error, false);
}

fn log_event(method: &str, error: FleetError, item: bool) {
    // Only canonical operations and typed codes can reach the log or its repeat set.
    let Some(op) = OPS.into_iter().find(|op| *op == method) else {
        return;
    };
    #[cfg(test)]
    if TEST_REFUSAL_LOG
        .try_with(|log| log.record(op, error, item))
        .is_ok()
    {
        return;
    }
    REFUSAL_LOG.record(op, error, item);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    aad: String,
    plaintext: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    epoch: u32,
    nonce: String,
    ciphertext: String,
    aad: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    // Each item is decoded with `parse`, so a positional array is refused at
    // the item level as it is at the request level.
    items: Vec<Value>,
}

struct SealItem {
    aad: Secret<Vec<u8>>,
    plaintext: Secret<Vec<u8>>,
}
impl SealItem {
    fn input(&self) -> FleetSealInput<'_> {
        FleetSealInput {
            aad: self.aad.expose(),
            plaintext: self.plaintext.expose(),
        }
    }
}
struct OpenItem {
    epoch: u32,
    nonce: Secret<Vec<u8>>,
    ciphertext: Secret<Vec<u8>>,
    aad: Secret<Vec<u8>>,
}
impl OpenItem {
    fn input(&self) -> FleetOpenInput<'_> {
        FleetOpenInput {
            epoch: self.epoch,
            nonce: self.nonce.expose(),
            ciphertext: self.ciphertext.expose(),
            aad: self.aad.expose(),
        }
    }
}

fn seal_item(p: Seal) -> Result<SealItem, FleetError> {
    Ok(SealItem {
        aad: decode(&p.aad, MAX_BYTES)?,
        plaintext: decode(&p.plaintext, MAX_BYTES)?,
    })
}
fn open_item(p: Open) -> Result<OpenItem, FleetError> {
    let item = OpenItem {
        epoch: p.epoch,
        nonce: decode(&p.nonce, 24)?,
        ciphertext: decode(&p.ciphertext, MAX_BYTES + 16)?,
        aad: decode(&p.aad, MAX_BYTES)?,
    };
    item.input().validate()?;
    Ok(item)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    fleet: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mint {
    members: Vec<String>,
    #[serde(default)]
    excluded: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transition {
    epoch: u32,
    mint_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    wrap: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    expected_fleet: String,
    request_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrapFor {
    member_id: String,
}

/// The wire contract names every field, so only a JSON object is accepted.
/// Serde would otherwise decode a positional array into the same struct.
fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, FleetError> {
    parse_owned(value.clone())
}

fn parse_owned<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, FleetError> {
    if !value.is_object() {
        return Err(FleetError::InvalidParams);
    }
    serde_json::from_value(value).map_err(|_| FleetError::InvalidParams)
}

fn checked_fleet(fleet: String) -> Result<String, FleetError> {
    if valid_fleet_id(&fleet) {
        Ok(fleet)
    } else {
        Err(FleetError::InvalidParams)
    }
}

fn target(params: &Value) -> Result<String, FleetError> {
    checked_fleet(parse::<Target>(params)?.fleet)
}

fn parse_scoped<T: serde::de::DeserializeOwned>(
    params: &Value,
    allow_fleet: bool,
) -> Result<(T, Option<String>), FleetError> {
    let mut params = params.clone();
    // Extract the selector only where admitted. The remaining object and any
    // batch items still use the closed grammar; a present null is not omission.
    let fleet = if allow_fleet {
        match params.as_object_mut().and_then(|p| p.remove("fleet")) {
            None => None,
            Some(Value::String(fleet)) => Some(checked_fleet(fleet)?),
            Some(_) => return Err(FleetError::InvalidParams),
        }
    } else {
        None
    };
    Ok((parse_owned(params)?, fleet))
}

fn decode(value: &str, max: usize) -> Result<Secret<Vec<u8>>, FleetError> {
    if value.len() > max.div_ceil(3) * 4 {
        return Err(FleetError::InvalidParams);
    }
    let bytes = Secret::new(
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| FleetError::InvalidParams)?,
    );
    if bytes.expose().len() > max || URL_SAFE_NO_PAD.encode(bytes.expose()) != value {
        return Err(FleetError::InvalidParams);
    }
    Ok(bytes)
}

/// A malformed snapshot is not an empty fleet. Invalid or absent wrap keys on
/// otherwise valid entries supply no peer, while duplicate fingerprints poison
/// the entire read, even if neither duplicate supplies a usable wrap key.
pub fn decode_peers(body: &Value) -> Result<Vec<FleetPeer>, FleetError> {
    let unavailable = FleetError::PeerKeysUnavailable;
    if body.get("error").is_some() {
        return Err(unavailable);
    }
    let entries = body
        .get("peers")
        .and_then(Value::as_array)
        .ok_or(unavailable)?;
    let mut seen = BTreeSet::new();
    let mut peers = Vec::new();
    for entry in entries {
        let fingerprint = entry
            .get("fingerprint")
            .and_then(Value::as_str)
            .ok_or(unavailable)?;
        if !credentials_core::federation::is_lower_hex_16_bytes(fingerprint)
            || !seen.insert(fingerprint)
        {
            return Err(unavailable);
        }
        if entry.get("class").and_then(Value::as_str) != Some("computer") {
            continue;
        }
        let Some(public) = entry
            .pointer("/key_record/keys/fleet_epoch_wrap_x25519/pub")
            .and_then(Value::as_str)
        else {
            continue;
        };
        if public.len() != 64
            || !public
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            continue;
        }
        let mut key = [0u8; 32];
        for (byte, pair) in key.iter_mut().zip(public.as_bytes().as_chunks::<2>().0) {
            // The alphabet and width were checked before splitting into pairs.
            *byte = u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII hex"), 16)
                .expect("validated hex");
        }
        if let Ok(peer) = FleetPeer::new(format!("fed-computer:{fingerprint}"), key) {
            peers.push(peer);
        }
    }
    Ok(peers)
}

/// The roster worker learns this computer's own id, but after a failed read it waits up
/// to a minute. On a new computer that would refuse the first epoch although Callosum
/// answers by now, so ask once here. Any failure here
/// ends in the store's own refusal, because the id is still unknown.
async fn learn_self_if_unset(store: &Arc<EncryptedStore>, client: Option<&OutboundClient>) {
    let read = Arc::clone(store);
    let unset = tokio::task::spawn_blocking(move || read.federation_self_member()).await;
    if !matches!(unset, Ok(Ok(None))) {
        return;
    }
    if let Ok(snapshot) = callosum_lookup(
        client,
        "callosum.paired_devices_read",
        tokio::time::Instant::now() + ADMIN_OP_BUDGET,
    )
    .await
    {
        let _ = learn_self_member(store, &snapshot).await;
    }
}

async fn peers(client: Option<&OutboundClient>) -> Result<Vec<FleetPeer>, FleetError> {
    let snapshot = callosum_lookup(
        client,
        "callosum.peer_keys_read",
        tokio::time::Instant::now() + ADMIN_OP_BUDGET,
    )
    .await
    .map_err(|_| FleetError::PeerKeysUnavailable)?;
    decode_peers(&snapshot)
}

// No Debug implementation: requests contain plaintext, ciphertext or wraps.
enum Command {
    Seal(SealItem),
    Open(OpenItem, Option<String>),
    SealBatch(Vec<SealItem>),
    OpenBatch(Vec<OpenItem>, Option<String>),
    Status(Option<String>),
    Mint(Mint),
    Commit(Transition),
    Discard(Transition),
    Import(FleetWrap, Option<String>),
    WrapFor(String),
    NameCurrent(String),
    List,
    Adopt(String),
    Drop(String),
    Begin(Begin),
}

fn command(method: &str, params: &Value, sealer: FleetSealer) -> Result<Command, FleetError> {
    let can_scope_open = matches!(sealer, FleetSealer::Entorhinal);
    Ok(match method {
        "fleet.epoch_seal" => Command::Seal(seal_item(parse(params)?)?),
        "fleet.epoch_open" => {
            let (p, fleet) = parse_scoped(params, can_scope_open)?;
            Command::Open(open_item(p)?, fleet)
        }
        "fleet.epoch_seal_batch" => {
            let p: Batch = parse(params)?;
            if !(1..=MAX_BATCH_ITEMS).contains(&p.items.len()) {
                return Err(FleetError::InvalidParams);
            }
            let items = p
                .items
                .into_iter()
                .map(|item| seal_item(parse_owned(item)?))
                .collect::<Result<Vec<_>, _>>()?;
            validate_batch(
                items.len(),
                items.iter().map(|item| item.input().validate()),
            )?;
            Command::SealBatch(items)
        }
        "fleet.epoch_open_batch" => {
            let (p, fleet): (Batch, _) = parse_scoped(params, can_scope_open)?;
            if !(1..=MAX_BATCH_ITEMS).contains(&p.items.len()) {
                return Err(FleetError::InvalidParams);
            }
            let items = p
                .items
                .into_iter()
                .map(|item| open_item(parse_owned(item)?))
                .collect::<Result<Vec<_>, _>>()?;
            validate_batch(
                items.len(),
                items.iter().map(|item| item.input().validate()),
            )?;
            Command::OpenBatch(items, fleet)
        }
        "fleet.epoch_status" => {
            let (_p, fleet): (Empty, _) = parse_scoped(params, true)?;
            Command::Status(fleet)
        }
        "fleet.epoch_mint" => {
            let p: Mint = parse(params)?;
            for ids in [&p.members, &p.excluded] {
                if ids
                    .iter()
                    .any(|m| !credentials_core::federation::valid_member_id(m))
                    || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
                {
                    return Err(FleetError::InvalidParams);
                }
            }
            if p.excluded.len() > MAX_HOLDERS {
                return Err(FleetError::EpochCapacity);
            }
            Command::Mint(p)
        }
        "fleet.epoch_commit" | "fleet.epoch_discard" => {
            let p: Transition = parse(params)?;
            if p.epoch == 0 || decode(&p.mint_id, 16)?.expose().len() != 16 {
                return Err(FleetError::InvalidParams);
            }
            if method == "fleet.epoch_commit" {
                Command::Commit(p)
            } else {
                Command::Discard(p)
            }
        }
        "fleet.epoch_import" => {
            let (p, fleet): (Import, _) = parse_scoped(params, true)?;
            let wrap: FleetWrap = parse_owned(p.wrap)?;
            if decode(&wrap.enc, 32)?.expose().len() != 32 {
                return Err(FleetError::InvalidParams);
            }
            decode(&wrap.ct, MAX_BYTES + 16)?;
            Command::Import(wrap, fleet)
        }
        "fleet.epoch_wrap_for" => {
            let p: WrapFor = parse(params)?;
            if !credentials_core::federation::valid_member_id(&p.member_id) {
                return Err(FleetError::InvalidParams);
            }
            Command::WrapFor(p.member_id)
        }
        "fleet.name_current" => Command::NameCurrent(target(params)?),
        "fleet.list" => {
            let _: Empty = parse(params)?;
            Command::List
        }
        "fleet.adopt" => Command::Adopt(target(params)?),
        "fleet.drop" => Command::Drop(target(params)?),
        "fleet.begin" => {
            let p: Begin = parse(params)?;
            if !valid_fleet_id(&p.expected_fleet) || !valid_begin_key(&p.request_key) {
                return Err(FleetError::InvalidParams);
            }
            Command::Begin(p)
        }
        _ => return Err(FleetError::NotFound),
    })
}

pub async fn serve(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    principal: Option<&Principal>,
    machine: Option<&str>,
    method: &str,
    params: &Value,
) -> Answer {
    // Admission implies a sealer; checking both keeps a caller with no domain out
    // without a panic path, whatever the admission table says.
    let Some(sealer) = sealer(principal).filter(|_| admitted(principal, method)) else {
        log_refusal(method, FleetError::NotFound);
        return Answer::Reply(body(FleetError::NotFound));
    };
    let result = async {
        let command = command(method, params, sealer)?;
        let peers = if matches!(
            &command,
            Command::Mint(_) | Command::Import(..) | Command::WrapFor(_)
        ) {
            learn_self_if_unset(&store, client).await;
            peers(client).await?
        } else {
            Vec::new()
        };
        let machine = machine.map(str::to_owned);
        let clock = crate::secret_phone::approval_clock();
        // The store re-reads Self and removals in its transaction after the peer read.
        tokio::task::spawn_blocking(move || {
            let mut item_refusals = Vec::new();
            let reply = execute(
                &store,
                (machine.as_deref(), clock()),
                sealer,
                command,
                &peers,
                &mut item_refusals,
            )?;
            Ok((reply, item_refusals))
        })
        .await
        .map_err(|_| FleetError::StoreError)?
    }
    .await;
    match result {
        Ok((reply, item_refusals)) => {
            for error in item_refusals {
                log_event(method, error, true);
            }
            Answer::Reply(reply)
        }
        Err(error) => {
            log_refusal(method, error);
            match error {
                FleetError::InvalidParams => Answer::InvalidParams,
                _ => Answer::Reply(body(error)),
            }
        }
    }
}

fn execute(
    store: &EncryptedStore,
    (machine, now_ms): (Option<&str>, i64),
    sealer: FleetSealer,
    command: Command,
    peers: &[FleetPeer],
    item_refusals: &mut Vec<FleetError>,
) -> Result<Value, FleetError> {
    fn wire(value: impl serde::Serialize) -> Result<Value, FleetError> {
        serde_json::to_value(value).map_err(|_| FleetError::StoreError)
    }
    match command {
        Command::Seal(item) => {
            wire(store.fleet_epoch_seal(sealer, item.aad.expose(), item.plaintext.expose())?)
        }
        Command::Open(item, fleet) => {
            let plaintext = store.fleet_epoch_open_in(
                fleet.as_deref(),
                sealer,
                item.epoch,
                item.nonce.expose(),
                item.ciphertext.expose(),
                item.aad.expose(),
            )?;
            Ok(json!({"plaintext": URL_SAFE_NO_PAD.encode(plaintext.expose())}))
        }
        Command::SealBatch(items) => {
            let inputs: Vec<_> = items.iter().map(SealItem::input).collect();
            Ok(json!({"items":store.fleet_epoch_seal_batch(sealer, &inputs)?}))
        }
        Command::OpenBatch(items, fleet) => {
            let inputs: Vec<_> = items.iter().map(OpenItem::input).collect();
            let replies: Vec<_> = store
                .fleet_epoch_open_batch_in(fleet.as_deref(), sealer, &inputs)?
                .into_iter()
                .map(|result| match result {
                    Ok(plaintext) => {
                        json!({"plaintext": URL_SAFE_NO_PAD.encode(plaintext.expose())})
                    }
                    Err(error) => {
                        item_refusals.push(error);
                        body(error)
                    }
                })
                .collect();
            Ok(json!({"items":replies}))
        }
        Command::Status(fleet) => wire(store.fleet_epoch_status_in(fleet.as_deref())?),
        Command::Mint(p) => {
            wire(store.fleet_epoch_mint_with_exclusions(&p.members, &p.excluded, peers)?)
        }
        Command::Commit(p) => wire(store.fleet_epoch_commit(p.epoch, &p.mint_id)?),
        Command::Discard(p) => wire(store.fleet_epoch_discard(p.epoch, &p.mint_id)?),
        Command::Import(wrap, fleet) => {
            wire(store.fleet_epoch_import_in(fleet.as_deref(), &wrap, peers)?)
        }
        Command::WrapFor(member) => {
            Ok(json!({"wrap": store.fleet_epoch_wrap_for(&member, peers)?}))
        }
        Command::NameCurrent(fleet) => {
            let (named, kept) = store.fleet_name_current_on(&fleet, machine, now_ms)?;
            log_kept(kept.bots, kept.keys);
            wire(named)
        }
        Command::List => wire(store.fleet_list()?),
        Command::Adopt(fleet) => {
            let (adopted, kept) = store.fleet_adopt_on(&fleet, machine, now_ms)?;
            log_kept(kept.bots, kept.keys);
            wire(adopted)
        }
        Command::Drop(fleet) => wire(store.fleet_drop(&fleet)?),
        Command::Begin(p) => wire(store.fleet_begin(&p.expected_fleet, &p.request_key)?),
    }
}

fn log_kept(bots: usize, keys: usize) {
    if bots + keys > 0 {
        tracing::info!(
            target: "claustrum",
            bots,
            keys,
            "wrote down which permissions counted before this computer joined another fleet"
        );
    }
}
