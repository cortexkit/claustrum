use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    federation::is_lower_hex_16_bytes,
    fleet_record_guard::{sign_record, Recheck, MAX_CONTAINER_B64URL},
    store::fleet_recovery_inventory::{RecoveryInventoryContinuation, RecoveryInventoryError},
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, Principal};
use tokio::sync::mpsc;

use crate::{
    blocking_task,
    federation::{OutboundClient, RouteCaller},
    invalid_params, route_error_frame, route_result_frame, send_route_result, uniform_not_found,
    wrap_result, InventoryBinds, ModuleError, ReadSurface, RouteEpochs, RouteRequest,
    SecretCarrier,
};

mod keybook;
pub(crate) use keybook::bound_record_keys;
mod lifecycle;
mod shown;
#[cfg(test)]
pub(crate) use lifecycle::Stub;
pub(crate) use lifecycle::{Callosum, Carrier, Ticket, RETRY_INTERVAL};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::fixture_watch_book;

pub(crate) const RECORD_SIGN: &str = "fleet.record_sign";
pub(crate) const CAPABILITY: &str = "fleet-record-sign/v1";
/// `fleet.record_sign` also signs a `fleet-deny/v1` record.
pub(crate) const DENY_CAPABILITY: &str = "fleet-deny-sign/v1";
pub(crate) const ROLE: &str = "fleet-guard/v1";
pub(crate) const DELIVER: &str = "fleet.record_deliver";
pub(crate) const SHOWN: &str = "fleet.record_shown";
pub(crate) const SHOWN_CAPABILITY: &str = "fleet-guard-shown/v1";
pub(crate) const HELD: &str = "fleet.records_held";
pub(crate) const CAUGHT_UP: &str = "fleet.records_caught_up";
const RECOVERY_INVENTORY: &str = "fleet.recovery_inventory";

impl RouteEpochs {
    pub(super) fn inventory_binds(&self) -> std::sync::MutexGuard<'_, InventoryBinds> {
        let Self(.., registrations, _, _, _) = self;
        registrations.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn replace_inventory_bind(&self, channel: u16, epoch: u32, nonce: Option<u128>) {
        let mut binds = self.inventory_binds();
        if let Some(nonce) = nonce {
            binds.insert(channel, (epoch, nonce));
        } else {
            binds.remove(&channel);
        }
    }

    fn inventory_registration(&self, header: EnvelopeHeader) -> Option<u128> {
        let (epoch, nonce) = *self.inventory_binds().get(&header.channel)?;
        (epoch == header.epoch).then_some(nonce)
    }
}

pub(crate) fn inventory_bind_nonce(
    principal: &Principal,
    harness: &str,
    scope: Option<&subc_protocol::scope::ScopeStamp>,
) -> Result<Option<u128>, ModuleError> {
    use crate::federation::ingress::{is_callosum, CALLOSUM_SELF_HARNESS};
    use ring::rand::{SecureRandom, SystemRandom};
    if !is_callosum(principal)
        || harness != CALLOSUM_SELF_HARNESS
        || scope.is_some_and(|stamp| stamp.kind == subc_protocol::scope::ScopeKind::Federated)
    {
        return Ok(None);
    }
    let mut nonce = [0; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| {
        ModuleError::Message("inventory registration randomness unavailable".into())
    })?;
    Ok(Some(u128::from_be_bytes(nonce)))
}

pub(crate) enum DesktopKeyOp {
    Register,
    Status,
    Remove,
}

impl DesktopKeyOp {
    pub(crate) fn parse(method: &str) -> Option<Self> {
        match method {
            "fleet.desktop_key_register" => Some(Self::Register),
            "fleet.desktop_key_status" => Some(Self::Status),
            "fleet.desktop_key_remove" => Some(Self::Remove),
            _ => None,
        }
    }

    pub(crate) async fn serve(
        self,
        writer: &mpsc::Sender<Frame>,
        header: EnvelopeHeader,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
        params: &Value,
    ) -> Result<(), ModuleError> {
        use credentials_core::{
            agent_secret::validate_approval_key, store::fleet_records::DesktopKeyChange,
        };

        let empty = params.as_object().is_some_and(serde_json::Map::is_empty);
        let reply = match self {
            Self::Register if params.is_object() => {
                let key = DesktopKeyParams::deserialize(params)
                    .ok()
                    .and_then(|params| URL_SAFE_NO_PAD.decode(params.public_key_b64url).ok())
                    .filter(|key| validate_approval_key(key).is_ok());
                let Some(key) = key else {
                    return bad_params(writer, header).await;
                };
                surface
                    .fleet_carrier
                    .change_desktop_key(surface, client, DesktopKeyChange::Register(&key))
                    .await
            }
            Self::Remove if empty => {
                surface
                    .fleet_carrier
                    .change_desktop_key(surface, client, DesktopKeyChange::Remove)
                    .await
            }
            Self::Status if empty => {
                let surface = Arc::clone(surface);
                blocking_task(move || match surface.store().fleet_desktop_key() {
                    Ok(key) => json!({"state": if key.is_some() { "registered" } else { "none" }}),
                    Err(_) => lifecycle::transient("store_error"),
                })
                .await?
            }
            _ => return bad_params(writer, header).await,
        };
        send_route_result(writer, header, wrap_result(reply)).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopKeyParams<'a> {
    public_key_b64url: &'a str,
}

const CALL_BUDGET: Duration = crate::federation::CONSUMER_FACING_DEADLINE;

#[cfg(test)]
tokio::task_local! {
    // Let paused carrier timer tests advance wall-clock deadlines without sleeping.
    static TEST_NOW_MS: Arc<std::sync::atomic::AtomicU64>;
}

pub(crate) fn now_ms() -> u64 {
    #[cfg(test)]
    if let Ok(now) = TEST_NOW_MS.try_with(|now| now.load(std::sync::atomic::Ordering::Relaxed)) {
        return now;
    }
    crate::read_surface::now_ms().max(0) as u64
}

pub(crate) enum Admission {
    Sign,
    List,
    Guard(GuardOp),
    Refuse,
}

#[derive(Clone, Copy)]
pub(crate) enum GuardOp {
    Deliver,
    Shown,
    Held,
    CaughtUp,
}

/// Admit only the local Callosum principal for record signing and guard RPCs.
/// Callosum also gets the read-only fleet list. `None` leaves an operation to
/// the normal dispatcher, including fleet listing by an authorized sealer.
pub(crate) fn admission(caller: &RouteCaller, method: &str) -> Option<Admission> {
    let callosum = matches!(caller, RouteCaller::Principal(context)
        if matches!(context.as_ref(), Some(Principal::Reserved { module_id }) if module_id == "callosum"));
    match (method, callosum) {
        (RECORD_SIGN, true) => Some(Admission::Sign),
        (DELIVER, true) => Some(Admission::Guard(GuardOp::Deliver)),
        (SHOWN, true) => Some(Admission::Guard(GuardOp::Shown)),
        (HELD, true) => Some(Admission::Guard(GuardOp::Held)),
        (CAUGHT_UP, true) => Some(Admission::Guard(GuardOp::CaughtUp)),
        (RECORD_SIGN | DELIVER | SHOWN | HELD | CAUGHT_UP, false) => Some(Admission::Refuse),
        ("fleet.list", true) => Some(Admission::List),
        _ => None,
    }
}

pub(crate) fn ordered(caller: &RouteCaller, method: &str) -> bool {
    matches!(admission(caller, method), Some(Admission::Guard(_)))
}

pub(super) fn capture(
    request: &mut RouteRequest,
    caller: &RouteCaller,
    surface: &ReadSurface,
    routes: &RouteEpochs,
) {
    if let Ok(body) = &request.body {
        if body.method == RECOVERY_INVENTORY {
            request.inventory_registration = routes.inventory_registration(request.header);
        } else if ordered(caller, &body.method) {
            request.fleet_ticket = Some(surface.fleet_carrier.ticket());
        }
    }
}

pub(super) async fn dispatch(
    decoded: &mut RouteRequest,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    client: Option<&OutboundClient>,
    caller: &RouteCaller,
    secret_carrier: &SecretCarrier,
    routes: &RouteEpochs,
) -> Option<Result<(), ModuleError>> {
    let request = decoded.body.as_ref().ok()?;
    let header = decoded.header;
    let params = &request.params;
    if request.method == RECOVERY_INVENTORY {
        let registration = decoded.inventory_registration.filter(|nonce| {
            caller
                .principal()
                .as_ref()
                .is_some_and(crate::federation::ingress::is_callosum)
                && routes.inventory_registration(header) == Some(*nonce)
        });
        return Some(match registration {
            Some(nonce) => serve_inventory(writer, header, surface, routes, nonce, params).await,
            None => send_route_result(writer, header, uniform_not_found()).await,
        });
    }
    if let Some(op) = DesktopKeyOp::parse(&request.method) {
        return Some(if matches!(secret_carrier, SecretCarrier::Desktop(_)) {
            op.serve(writer, header, surface, client, params).await
        } else {
            send_route_result(writer, header, uniform_not_found()).await
        });
    }
    let admission = admission(caller, &request.method)?;
    Some(
        admission
            .serve(
                writer,
                header,
                surface,
                params,
                client,
                decoded.fleet_ticket.take(),
            )
            .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignParams {
    record_b64url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainerParams {
    container_b64url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeldParams {
    #[serde(default, deserialize_with = "decode_cursor")]
    cursor: Option<i64>,
}

fn decode_cursor<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    let text = <&str>::deserialize(d)?;
    text.parse::<i64>()
        .ok()
        .filter(|cursor| *cursor > 0 && cursor.to_string() == text)
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("invalid held cursor"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryParams {
    hold: String,
    fleet_id: String,
    #[serde(default, deserialize_with = "present_string")]
    snapshot: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    cursor: Option<String>,
}

impl InventoryParams {
    fn parse(value: &Value) -> Option<Self> {
        let params = Self::deserialize(value).ok()?;
        (value.is_object() && params.snapshot.is_some() == params.cursor.is_some())
            .then_some(params)
    }

    fn continuation(&self) -> Option<RecoveryInventoryContinuation<'_>> {
        let (snapshot, cursor) = self.snapshot.as_deref().zip(self.cursor.as_deref())?;
        Some(RecoveryInventoryContinuation { snapshot, cursor })
    }
}

async fn serve_inventory(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    surface: &Arc<ReadSurface>,
    routes: &RouteEpochs,
    registration: u128,
    params: &Value,
) -> Result<(), ModuleError> {
    let frame = if let Some(params) = InventoryParams::parse(params) {
        let surface = Arc::clone(surface);
        let reply = blocking_task(move || inventory_reply(&surface, &params, registration)).await?;
        route_result_frame(header, reply)?
    } else {
        route_error_frame(
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "invalid_params",
            "params not decodable: invalid fleet parameters",
        )?
    };
    send_inventory_frame(writer, header, routes, registration, frame).await
}

async fn send_inventory_frame(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    routes: &RouteEpochs,
    registration: u128,
    frame: Frame,
) -> Result<(), ModuleError> {
    let permit = writer
        .reserve()
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))?;
    // Queue backpressure can span a rebind. Keep the registration check and
    // enqueue together so the page cannot reach the replacement route.
    let binds = routes.inventory_binds();
    if binds.get(&header.channel) == Some(&(header.epoch, registration)) {
        permit.send(frame);
    }
    Ok(())
}

fn inventory_reply(surface: &ReadSurface, params: &InventoryParams, registration: u128) -> Value {
    use RecoveryInventoryError::*;
    let page = surface
        .fleet_record_guard()
        .ok_or(StoreError)
        .and_then(|guard| {
            surface.store().fleet_recovery_inventory(
                guard.machine_id(),
                &params.fleet_id,
                &params.hold,
                params.continuation(),
                registration,
                now_ms(),
            )
        });
    match page {
        Ok(page) => wrap_result(page),
        Err(HoldUnknown) => wrap_result(lifecycle::transient("hold_unknown")),
        Err(CursorInvalid) => {
            wrap_result(json!({"error":{"code":"cursor_invalid","class":"final"}}))
        }
        Err(SnapshotChanged) => wrap_result(lifecycle::transient("snapshot_changed")),
        Err(StoreError) => wrap_result(lifecycle::transient("store_error")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CutParams {
    through: u64,
    #[serde(default, deserialize_with = "decode_cut_fleet")]
    fleet_id: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    request: Option<String>,
}

fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn decode_cut_fleet<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let id = String::deserialize(d)?;
    if !is_lower_hex_16_bytes(&id) {
        return Err(serde::de::Error::custom("invalid caught-up fleet id"));
    }
    Ok(Some(id))
}

impl Admission {
    pub(crate) async fn serve(
        self,
        writer: &mpsc::Sender<Frame>,
        header: EnvelopeHeader,
        surface: &Arc<ReadSurface>,
        params: &Value,
        client: Option<&OutboundClient>,
        ticket: Option<Ticket>,
    ) -> Result<(), ModuleError> {
        let surface = Arc::clone(surface);
        let reply = match self {
            Self::Refuse => uniform_not_found(),
            Self::List if params.as_object().is_some_and(serde_json::Map::is_empty) => {
                blocking_task(move || match surface.store().fleet_list_for_callosum() {
                    Ok((list, account)) => {
                        let mut reply = json!(list);
                        if let Some(account) = account {
                            reply["fleets"][0]["confirmed_account_id"] = Value::String(account);
                        }
                        wrap_result(reply)
                    }
                    Err(error) => {
                        wrap_result(json!({"error":{"code":error.code(),"class":error.class()}}))
                    }
                })
                .await?
            }
            Self::Sign if params.is_object() => {
                let Ok(params) = SignParams::deserialize(params) else {
                    return bad_params(writer, header).await;
                };
                let _serial = surface.fleet_carrier.serial.lock().await;
                if surface.fleet_carrier.adoption_pending() {
                    return send_route_result(
                        writer,
                        header,
                        wrap_result(lifecycle::transient("store_error")),
                    )
                    .await;
                }
                let surface = Arc::clone(&surface);
                blocking_task(move || {
                    match sign_record(
                        surface.store(),
                        surface.fleet_record_guard(),
                        &params.record_b64url,
                        now_ms(),
                    ) {
                        Ok(signed) => wrap_result(signed),
                        Err(error) => wrap_result(json!({"error":error})),
                    }
                })
                .await?
            }
            Self::Guard(op) if params.is_object() => {
                let ticket = ticket.unwrap_or_else(|| surface.fleet_carrier.ticket());
                let _ordered = ticket.enter().await;
                let Some(reply) = op.run(&surface, client, params).await? else {
                    return bad_params(writer, header).await;
                };
                wrap_result(reply)
            }
            _ => return bad_params(writer, header).await,
        };
        send_route_result(writer, header, reply).await
    }
}

// The guard RPCs use the carrier's shapes, not the guard's internal
// evaluation result. See the fleet-guard/v1 section in docs/wire-contract-v1.md.
impl GuardOp {
    async fn run(
        self,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
        params: &Value,
    ) -> Result<Option<Value>, ModuleError> {
        let reply = match self {
            Self::Deliver => {
                let Ok(params) = ContainerParams::deserialize(params) else {
                    return Ok(None);
                };
                let bytes = decode_container(&params.container_b64url);
                if let Some(bytes) = bytes {
                    surface.fleet_carrier.deliver(surface, client, &bytes).await
                } else {
                    lifecycle::warn_delivery("record_undecodable");
                    json!({})
                }
            }
            Self::Shown => return shown::ingest(surface, params).await,
            Self::Held => {
                let Ok(params) = HeldParams::deserialize(params) else {
                    return Ok(None);
                };
                let store = Arc::clone(surface.store());
                blocking_task(move || {
                    let after = params.cursor.unwrap_or(0);
                    match store.fleet_held_container_page(after, now_ms(), PAGE_CONTAINERS + 1) {
                        Ok(rows) => held_page(rows),
                        Err(_) => lifecycle::transient("store_error"),
                    }
                })
                .await?
            }
            Self::CaughtUp => {
                let Ok(params) = CutParams::deserialize(params) else {
                    return Ok(None);
                };
                let _serial = surface.fleet_carrier.serial.lock().await;
                let store = Arc::clone(surface.store());
                let receipt = blocking_task(move || {
                    store.record_fleet_caught_up(
                        params.fleet_id.as_deref(),
                        params.through,
                        params.request.as_deref(),
                    )
                })
                .await?;
                match receipt {
                    Ok(opened) => {
                        if opened {
                            surface
                                .fleet_carrier
                                .recheck(surface, client, Recheck::LocalChange)
                                .await;
                        }
                        json!({})
                    }
                    Err(_) => lifecycle::transient("store_error"),
                }
            }
        };
        Ok(Some(reply))
    }
}

const PAGE_CONTAINERS: u32 = 64;

fn decode_container(encoded: &str) -> Option<Vec<u8>> {
    (encoded.len() <= MAX_CONTAINER_B64URL)
        .then(|| URL_SAFE_NO_PAD.decode(encoded))
        .and_then(Result::ok)
}

fn held_page(rows: Vec<(i64, Vec<u8>)>) -> Value {
    let mut containers = Vec::new();
    let mut last = None;
    // The service delivers smaller frames than the parser accepts. Reserve room
    // for the result wrapper, field names and cursor, then count quotes and commas.
    let mut used = subc_protocol::HEADER_LEN + 256;
    for (order, container) in rows {
        let container = URL_SAFE_NO_PAD.encode(container);
        used += container.len() + 3;
        if containers.len() == PAGE_CONTAINERS as usize
            || used > subc_protocol::MAX_DELIVERED_FRAME_LEN
        {
            return json!({"containers_b64url": containers, "next_cursor": last});
        }
        containers.push(container);
        last = Some(order.to_string());
    }
    json!({"containers_b64url": containers})
}

async fn bad_params(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
) -> Result<(), ModuleError> {
    invalid_params(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        "invalid fleet parameters",
    )
    .await
}
