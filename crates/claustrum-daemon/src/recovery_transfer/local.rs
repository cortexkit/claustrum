//! Local entry points and views of daemon-owned recovery transfers.

use std::{path::PathBuf, sync::Arc};

use credentials_core::{
    federation::is_lower_hex_16_bytes,
    recovery_transfer::{offer_display_ids, Offer, RefusalCode},
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader};
use tokio::time::Instant;

use crate::{
    admin_surface::{AdminOutcome, AdminSurface},
    blocking_task,
    desktop_confirm::{self, Decline, HereRefusal},
    federation::CONSUMER_FACING_DEADLINE,
    operator_admission::{admitted_bind, OperatorBind},
    read_surface::ReadSurface,
    recovery_create_route::{check_keep_baseline, require_lease, Refusal},
    recovery_create_table::RecoveryBaseline,
    recovery_import_route::{preflight, Preflight, StatusView},
    RouteEpochs,
};

use super::{
    approvals::fit_question,
    receiving::{
        progress::failed_code, CancelOutcome, Carrier, Failure, ImportTarget, Phase, Prepared,
        ReceivingPeer, Report, StartChoice,
    },
};

pub(crate) const STATUS: &str = "recovery.transfer_status";
pub(crate) const CANCEL: &str = "recovery.transfer_cancel";
pub(crate) const START: &str = "recovery.transfer_start";
pub(crate) const CAPABILITY: &str = "recovery-key-transfer/v1";

pub(crate) fn is_op(method: &str) -> bool {
    matches!(method, STATUS | CANCEL | START)
}

pub(crate) enum Operation {
    Status {
        request_id: Option<String>,
        start_id: Option<String>,
    },
    Cancel(String),
    Start(StartParams),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartParams {
    pub(crate) from: String,
    pub(crate) expect_id: String,
    pub(crate) replace: bool,
    pub(crate) start_id: String,
}

impl Operation {
    fn decode(method: &str, body: &[u8]) -> Result<Self, Refusal> {
        #[derive(Deserialize)]
        struct Request<T> {
            params: T,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Status {
            #[serde(default, deserialize_with = "present_string")]
            request_id: Option<String>,
            #[serde(default, deserialize_with = "present_string")]
            start_id: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Cancel {
            request_id: String,
        }

        match method {
            STATUS => serde_json::from_slice::<Request<Status>>(body).map(|r| Self::Status {
                request_id: r.params.request_id,
                start_id: r.params.start_id,
            }),
            CANCEL => serde_json::from_slice::<Request<Cancel>>(body)
                .map(|r| Self::Cancel(r.params.request_id)),
            START => {
                serde_json::from_slice::<Request<StartParams>>(body).map(|r| Self::Start(r.params))
            }
            _ => return Err(Refusal::InvalidParams),
        }
        .map_err(|_| Refusal::InvalidParams)
    }

    fn validate(&self) -> Result<(), Refusal> {
        let id = match self {
            Self::Status {
                request_id: Some(_),
                start_id: Some(_),
            } => return Err(Refusal::InvalidParams),
            Self::Status {
                request_id,
                start_id,
            } => request_id.as_deref().or(start_id.as_deref()),
            Self::Cancel(id) => Some(id.as_str()),
            Self::Start(_) => None,
        };
        if id.is_none_or(is_lower_hex_16_bytes) {
            Ok(())
        } else {
            Err(Refusal::InvalidParams)
        }
    }

    pub(crate) fn invalid_params_body(&self) -> Value {
        if matches!(self, Self::Start(_)) {
            StartRefusal::local(Refusal::InvalidParams).body(false)
        } else {
            Refusal::InvalidParams.body()
        }
    }
}

fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

enum Route<'a> {
    Desktop(&'a OperatorBind, &'a RouteEpochs, EnvelopeHeader),
    Admin(&'a AdminSurface, &'a RouteEpochs, EnvelopeHeader),
}

impl Route<'_> {
    fn while_live<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        match self {
            Self::Desktop(bind, routes, _) => bind.while_live(&routes.0, action),
            Self::Admin(admin, routes, header) => {
                if !routes.matches(header.channel, header.epoch) {
                    return None;
                }
                admin.while_direct(header.channel, header.epoch, action)
            }
        }
    }

    fn carrier(&self) -> Carrier {
        match self {
            Self::Desktop(..) => Carrier::Desktop,
            Self::Admin(..) => Carrier::Admin,
        }
    }

    fn header(&self) -> EnvelopeHeader {
        match self {
            Self::Desktop(_, _, header) | Self::Admin(_, _, header) => *header,
        }
    }

    fn live_check(&self, routes: Arc<RouteEpochs>) -> impl Fn() -> bool + Send + 'static {
        let header = self.header();
        let admin_check = match self {
            Self::Admin(admin, _, _) => Some(admin.direct_route_live(header.channel, header.epoch)),
            Self::Desktop(..) => None,
        };
        move || {
            routes.matches(header.channel, header.epoch)
                && admin_check.as_ref().is_none_or(|check| check())
        }
    }
}

pub(crate) async fn serve_desktop(
    method: &str,
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&OperatorBind>,
    admin: &AdminSurface,
    params: (&Value, Option<&[u8]>),
) -> Option<Value> {
    let bind = admitted_bind(bind, &routes.0, header, params.0)?;
    let op = params
        .1
        .ok_or(Refusal::InvalidParams)
        .and_then(|raw| Operation::decode(method, raw));
    serve(
        op,
        surface,
        routes,
        admin,
        Route::Desktop(bind, routes, header),
        method == START,
    )
    .await
}

pub(crate) async fn serve_admin(
    op: Operation,
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    admin: &AdminSurface,
    header: EnvelopeHeader,
) -> AdminOutcome {
    let start_method = matches!(op, Operation::Start(_));
    match serve(
        Ok(op),
        surface,
        routes,
        admin,
        Route::Admin(admin, routes, header),
        start_method,
    )
    .await
    {
        Some(body) => AdminOutcome::Ok(body),
        None => AdminOutcome::Refused("admin ops require the same direct bind".into()),
    }
}

async fn serve(
    op: Result<Operation, Refusal>,
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    admin: &AdminSurface,
    route: Route<'_>,
    start_method: bool,
) -> Option<Value> {
    route.while_live(|| ())?;
    if start_method {
        let mut prompt_shown = false;
        let result = match op {
            Ok(Operation::Start(params)) => {
                start(surface, routes, admin, &route, params, &mut prompt_shown).await
            }
            _ => Err(StartRefusal::local(Refusal::InvalidParams)),
        };
        return route.while_live(|| result.unwrap_or_else(|error| error.body(prompt_shown)));
    }
    let result = match op.and_then(|op| {
        op.validate()?;
        Ok(op)
    }) {
        Ok(op) => execute(op, surface, admin, &route).await,
        Err(error) => Err(error),
    };
    route.while_live(|| result.unwrap_or_else(Refusal::body))
}

async fn execute(
    op: Operation,
    surface: &ReadSurface,
    admin: &AdminSurface,
    route: &Route<'_>,
) -> Result<Value, Refusal> {
    let peers = &surface.recovery_transfer_peers;
    let receiving = peers.receiving().ok_or(Refusal::Store)?;
    let boot_id = receiving.boot_id().to_owned();
    match op {
        Operation::Status {
            request_id: Some(request_id),
            ..
        } => {
            let report = blocking_task(move || receiving.report(Some(&request_id)))
                .await
                .map_err(|_| Refusal::Store)?
                .map_err(local_refusal)?
                .ok_or(Refusal::RequestUnknown)?;
            Ok(json!({"boot_id": boot_id, "transfer": transfer_body(&report)}))
        }
        Operation::Status {
            start_id: Some(start_id),
            ..
        } => {
            let (question, age) = blocking_task(move || receiving.start_timing(&start_id))
                .await
                .map_err(|_| Refusal::Store)?
                .map_err(local_refusal)?;
            Ok(json!({"boot_id": boot_id, "question": question, "handoff_age_ms": age}))
        }
        Operation::Status {
            request_id: None,
            start_id: None,
        } => {
            let giving = peers.giving().ok_or(Refusal::Store)?;
            let store = Arc::clone(surface.store());
            let fleet = admin.fleet_recovery();
            let offers = peers.passive_offers(
                Arc::clone(&store),
                admin.home().outbound(),
                &fleet,
                Instant::now() + CONSUMER_FACING_DEADLINE,
            );
            let (offers, receiving, giving) = tokio::join!(
                offers,
                blocking_task(move || receiving.latest_status(&store)),
                giving.on_blocking(|giving, now| Ok(giving.reports(now))),
            );
            let (transfer, progress) = receiving
                .map_err(|_| Refusal::Store)?
                .map_err(local_refusal)?;
            let giving = giving.map_err(|_| Refusal::Store)?;
            Ok(json!({
                "boot_id": boot_id,
                "offers": offers.offers,
                "offers_reason": offers.offers_reason,
                "known": offers.known,
                "conflict": offers.conflict,
                "transfer": transfer.as_ref().map(transfer_body),
                "giving": giving,
                "progress": progress,
            }))
        }
        Operation::Cancel(request_id) => {
            let carrier = route.carrier();
            // Once admitted, the daemon finishes cancellation even if this caller disconnects.
            let job = route
                .while_live(|| {
                    tokio::spawn(async move { receiving.cancel(&request_id, carrier).await })
                })
                .ok_or(Refusal::RouteClosed)?;
            let outcome = job
                .await
                .map_err(|_| Refusal::Store)?
                .map_err(local_refusal)?;
            Ok(cancel_body(outcome))
        }
        Operation::Start(_) => unreachable!("start uses its own refusal body"),
    }
}

fn local_refusal(failure: Failure) -> Refusal {
    match failure {
        Failure::Unknown => Refusal::RequestUnknown,
        _ => Refusal::Store,
    }
}

struct StartRefusal {
    code: Value,
    class: Value,
    origin: &'static str,
    retry_at_ms: Option<u64>,
    /// Nobody was asked, because the service had asked a moment before. Holds the wait in
    /// milliseconds, if the service named one.
    asked_too_soon: Option<Option<u64>>,
}

impl StartRefusal {
    fn new(code: &'static str, class: &'static str, origin: &'static str) -> Self {
        Self {
            code: json!(code),
            class: json!(class),
            origin,
            retry_at_ms: None,
            asked_too_soon: None,
        }
    }

    fn local(refusal: Refusal) -> Self {
        let (code, class, _) = refusal.parts();
        Self::new(code, class, "local")
    }

    fn failure(failure: Failure) -> Self {
        match failure {
            Failure::Peer(refused) => Self {
                code: json!(refused.code),
                class: json!(refused.class),
                origin: "sender",
                retry_at_ms: refused.retry_at_ms,
                asked_too_soon: None,
            },
            Failure::SenderUnavailable => {
                Self::new("transfer_sender_unavailable", "transient", "sender")
            }
            Failure::SenderChanged => Self::new("transfer_sender_changed", "permanent", "sender"),
            Failure::InvalidReply => Self::new("transfer_reply_invalid", "permanent", "sender"),
            Failure::UpdateNeeded => Self::new("vault_update_needed", "permanent", "sender"),
            Failure::ComputerRemoved => {
                Self::new("transfer_computer_removed", "permanent", "local")
            }
            Failure::KeyChanged => Self::local(Refusal::KeyChanged),
            Failure::Unfinished => Self::local(Refusal::Unfinished),
            Failure::Busy => Self::local(Refusal::Busy),
            Failure::InvalidStart => Self::local(Refusal::InvalidParams),
            Failure::Unknown | Failure::Store => Self::local(Refusal::Store),
        }
    }

    fn here(refusal: HereRefusal) -> Self {
        match refusal {
            HereRefusal::Declined(decline) => Self {
                asked_too_soon: match decline {
                    Decline::Now | Decline::WrongPassword => None,
                    Decline::Earlier { retry_after_ms } => Some(retry_after_ms),
                },
                ..Self::new("approval_declined", "permanent", "local")
            },
            HereRefusal::Unavailable => Self::new("approval_unavailable", "transient", "local"),
            HereRefusal::PasswordMissing => {
                Self::new("account_password_missing", "permanent", "local")
            }
        }
    }

    fn unusable_name() -> Self {
        Self::new("transfer_name_unusable", "permanent", "sender")
    }

    fn body(self, prompt_shown: bool) -> Value {
        let mut reply = json!({"error": {
            "code": self.code, "class": self.class, "origin": self.origin, "prompt_shown": prompt_shown && self.asked_too_soon.is_none(),
        }});
        if let Some(retry) = self.retry_at_ms {
            reply["error"]["retry_at_ms"] = json!(retry);
        }
        if let Some(wait) = self.asked_too_soon {
            reply["error"]["reason"] = json!("backoff");
            if let Some(wait) = wait {
                reply["error"]["retry_after_ms"] = json!(wait);
            }
        }
        reply
    }
}

async fn start(
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    admin: &AdminSurface,
    route: &Route<'_>,
    params: StartParams,
    prompt_shown: &mut bool,
) -> Result<Value, StartRefusal> {
    let store_error = || StartRefusal::local(Refusal::Store);
    let live = || {
        route
            .while_live(|| ())
            .ok_or_else(|| StartRefusal::local(Refusal::RouteClosed))
    };
    let receiving = surface
        .recovery_transfer_peers
        .receiving()
        .ok_or_else(store_error)?;
    let StartParams {
        from,
        expect_id,
        replace,
        start_id,
    } = params;
    let selection = (from.clone(), expect_id.clone());
    let service = Arc::clone(&receiving);
    let ticket = match blocking_task(move || {
        service.begin_start(start_id, &selection.0, &selection.1, replace)
    })
    .await
    .map_err(|_| store_error())?
    .map_err(StartRefusal::failure)?
    {
        StartChoice::Join(report) => return Ok(started(&report)),
        StartChoice::Open(ticket) => ticket,
    };
    live()?;

    let store = Arc::clone(surface.store());
    let read_routes = Arc::clone(routes);
    let expected = expect_id.clone();
    let view = StatusView {
        data_dir: admin
            .login_data_dir()
            .map(PathBuf::from)
            .ok_or_else(store_error)?,
        fleet: admin.fleet_recovery(),
    };
    let (baseline, view) = blocking_task(move || {
        require_lease(&store).map_err(StartRefusal::local)?;
        let baseline =
            preflight(&store, &read_routes, &view, &expected).map_err(StartRefusal::local)?;
        if store.removed_from_account().map_err(|_| store_error())? {
            return Err(StartRefusal::failure(Failure::ComputerRemoved));
        }
        require_lease(&store).map_err(StartRefusal::local)?;
        Ok((baseline, view))
    })
    .await
    .map_err(|_| store_error())??;
    live()?;
    let baseline = match baseline {
        Preflight::AlreadyKept(_) => {
            return Ok(json!({"result":"already_kept", "recovery_key_id":expect_id}))
        }
        Preflight::Confirm(baseline) => baseline,
    };
    let replacing = match &baseline {
        RecoveryBaseline::NoKey => false,
        RecoveryBaseline::Readable(_) if !replace => {
            return Err(StartRefusal::local(Refusal::KeyExists))
        }
        RecoveryBaseline::Unreadable(_) if !replace => {
            return Err(StartRefusal::local(Refusal::Unreadable))
        }
        _ => true,
    };
    let client = admin
        .home()
        .outbound()
        .cloned()
        .ok_or_else(|| StartRefusal::failure(Failure::SenderUnavailable))?;
    let peer = ReceivingPeer::new(
        &surface.recovery_transfer_peers,
        Arc::clone(surface.store()),
        client,
    );
    let offer = peer
        .offer(&from, &expect_id)
        .await
        .map_err(StartRefusal::failure)?;
    live()?;
    let target = ImportTarget {
        surface: Arc::clone(surface),
        routes: Arc::clone(routes),
        view,
        baseline,
    };
    let check_peer = peer.clone();
    let (target, offer) = blocking_task(move || {
        let guard = target
            .routes
            .recovery_change_lock()
            .lock()
            .map_err(|_| store_error())?;
        check_keep_baseline(target.surface.store(), &target.baseline)
            .map_err(StartRefusal::local)?;
        drop(guard);
        check_peer
            .check(&offer.candidate)
            .map_err(StartRefusal::failure)?;
        Ok::<_, StartRefusal>((target, offer))
    })
    .await
    .map_err(|_| store_error())??;

    let summary = receiving_question(offer.offered(), offer.names_match_here(), replacing)
        .ok_or_else(StartRefusal::unusable_name)?;
    let header = route.header();
    let confirmation = admin.desktop_confirmation();
    live()?;
    *prompt_shown = confirmation.is_some();
    desktop_confirm::confirm_here(
        confirmation,
        OperatorConfirmRequest::new(summary, header.channel, header.epoch),
        START,
    )
    .await
    .map_err(StartRefusal::here)?;
    live()?;
    ticket.handoff().map_err(StartRefusal::failure)?;

    let prepared = Prepared::after_confirmation(&peer, offer)
        .await
        .map_err(StartRefusal::failure)?;
    let carrier = route.carrier();
    let route_live = route.live_check(Arc::clone(routes));
    live()?;
    let report = blocking_task(move || {
        #[cfg(test)]
        if let Some(hook) = &target.routes.confirm_hooks().before_lock {
            hook();
        }
        receiving.install_and_drive(peer, prepared, carrier, target, Some(ticket), route_live)
    })
    .await
    .map_err(|_| store_error())?
    .map_err(StartRefusal::failure)?;
    Ok(started(&report))
}

fn receiving_question(offer: &Offer, names_match_here: bool, replacing: bool) -> Option<String> {
    let (own, other) = offer_display_ids(&offer.receiver.computer, &offer.sender.computer)?;
    let collision = own.len() > 8;
    let warning = if replacing {
        " Your previous recovery key may stop opening your cloud backups. Keep the new key somewhere safe."
    } else {
        ""
    };
    fit_question(&offer.sender.name, |name| {
        if collision && replacing {
            format!("Import key from {name} there ({other}) to {own}?{warning}")
        } else if collision || !names_match_here {
            format!("Import recovery key from {name}, as named there ({other}), to {own}?{warning}")
        } else {
            format!("Import the recovery key from {name} ({other})?{warning}")
        }
    })
}

fn started(report: &Report) -> Value {
    json!({"result": "started", "transfer": transfer_body(report)})
}

pub(super) fn transfer_body(report: &Report) -> Value {
    let state = match report.phase {
        Phase::Requesting => "requesting",
        Phase::Waiting => "waiting",
        Phase::Approved => "approved",
        Phase::Committing => "committing",
        Phase::Imported => "imported",
        Phase::Declined => "declined",
        Phase::Expired => "expired",
        Phase::Cancelled => "cancelled",
        Phase::Failed => "failed",
        Phase::Unfinished => "unfinished",
    };
    let reason = if report.cancel_unconfirmed {
        json!("cancel_unconfirmed")
    } else {
        match report.phase {
            Phase::Failed => json!(failed_code(report.failure.as_ref())),
            Phase::Unfinished => match report.failure {
                Some(Failure::Store) => json!("store_error"),
                _ => json!("recovery_change_unfinished"),
            },
            _ => Value::Null,
        }
    };
    let retry_at_ms = match (&report.phase, &report.failure) {
        (Phase::Failed, Some(Failure::Peer(refused)))
            if refused.code == RefusalCode::TransferReceiverBusy =>
        {
            refused.retry_at_ms
        }
        _ => None,
    };
    json!({
        "request_id": report.request_id,
        "recovery_key_id": report.recovery_key_id,
        "sender": report.sender,
        "receiver": report.receiver,
        "expires_at_ms": report.expires_at_ms,
        "state": state,
        "reason": reason,
        "answer_at": report.answer_at,
        "retry_at_ms": retry_at_ms,
    })
}

pub(super) fn cancel_body(outcome: CancelOutcome) -> Value {
    let (result, report) = match outcome {
        CancelOutcome::Cancelled(report) => ("cancelled", report),
        CancelOutcome::Cancelling(report) => ("cancelling", report),
        CancelOutcome::Committing(report) => ("committing", report),
        CancelOutcome::AlreadyFinal(report) => ("already_final", report),
    };
    json!({"result": result, "transfer": transfer_body(&report)})
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::recovery_transfer::{Endpoint, RefusalBody};

    #[derive(Debug)]
    struct PeerCodes(&'static [&'static str]);

    impl std::fmt::Display for PeerCodes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("expected a recognized peer refusal code")
        }
    }

    impl std::error::Error for PeerCodes {}

    impl serde::de::Error for PeerCodes {
        fn custom<T: std::fmt::Display>(message: T) -> Self {
            panic!("expected a refusal code enum: {message}");
        }

        fn unknown_variant(_: &str, variants: &'static [&'static str]) -> Self {
            Self(variants)
        }
    }

    #[test]
    fn recovery_transfer_desktop_refusals_match_the_contract_table() {
        use std::collections::BTreeMap;

        let doc = include_str!("../../../../docs/wire-contract-v1.md")
            .split_once("<!-- recovery-transfer-desktop-refusals:begin -->")
            .unwrap()
            .1
            .split_once("<!-- recovery-transfer-desktop-refusals:end -->")
            .unwrap()
            .0;
        let mut published = BTreeMap::new();
        for line in doc.lines().filter(|line| line.starts_with("| `")) {
            let mut cells = line
                .split('|')
                .skip(1)
                .map(|cell| cell.trim().trim_matches('`'));
            let (code, class) = (cells.next().unwrap(), cells.next().unwrap());
            assert!(
                published
                    .insert(code.to_owned(), class.to_owned())
                    .is_none(),
                "duplicate {code}"
            );
        }

        let mut implemented = BTreeMap::new();
        let mut add = |code: &Value, class: &Value| {
            let code = code.as_str().unwrap();
            let class = class.as_str().unwrap();
            if let Some(old_class) = implemented.insert(code.to_owned(), class.to_owned()) {
                assert_eq!(old_class, class, "different classes for {code}");
            }
        };
        for refusal in [
            Refusal::InvalidParams,
            local_refusal(Failure::Unknown),
            local_refusal(Failure::Store),
        ] {
            let body = refusal.body();
            add(&body["error"]["code"], &body["error"]["class"]);
        }
        let locked = crate::read_surface::ReadError::VaultLocked;
        add(&json!(locked), &json!(locked.class()));

        let mut add_start = |refusal: StartRefusal| add(&refusal.code, &refusal.class);
        for failure in [
            Failure::SenderUnavailable,
            Failure::SenderChanged,
            Failure::InvalidReply,
            Failure::UpdateNeeded,
            Failure::ComputerRemoved,
            Failure::KeyChanged,
            Failure::Unfinished,
            Failure::Store,
            Failure::Busy,
            Failure::InvalidStart,
            Failure::Unknown,
        ] {
            add_start(StartRefusal::failure(failure));
        }
        for refusal in [
            HereRefusal::Declined(Decline::Now),
            HereRefusal::Declined(Decline::Earlier {
                retry_after_ms: Some(24_000),
            }),
            HereRefusal::Unavailable,
            HereRefusal::PasswordMissing,
        ] {
            add_start(StartRefusal::here(refusal));
        }
        for refusal in [
            Refusal::KeyExists,
            Refusal::Unreadable,
            Refusal::RouteClosed,
        ] {
            add_start(StartRefusal::local(refusal));
        }
        add_start(StartRefusal::unusable_name());

        // Ask the wire enum for its vocabulary so adding a peer refusal cannot
        // leave the Desktop table stale even if current peers never use it for offers.
        let PeerCodes(codes) = RefusalCode::deserialize(serde::de::value::StrDeserializer::new(""))
            .expect_err("empty peer refusal code");
        for &name in codes {
            let code =
                RefusalCode::deserialize(serde::de::value::StrDeserializer::<PeerCodes>::new(name))
                    .unwrap();
            add_start(StartRefusal::failure(Failure::Peer(RefusalBody {
                code,
                class: code.class(),
                retry_at_ms: None,
            })));
        }
        assert_eq!(published, implemented);
    }

    #[test]
    fn recovery_transfer_local_start_question_preserves_ids_and_warning() {
        let endpoint = |id: &str, name: &str| Endpoint {
            computer: format!("fed-computer:{id}"),
            machine_id: id.into(),
            name: name.into(),
        };
        let mut offer = Offer {
            process_id: "a".repeat(32),
            sender_binding_sha256: "b".repeat(64),
            recovery_key_id: "c".repeat(32),
            fleet_id: "d".repeat(32),
            issued_at_ms: 0,
            sender: endpoint("11111111111111111111111111111111", "Studio 🌧\u{fe0f}"),
            receiver: endpoint("22222222222222222222222222222222", "Home"),
        };
        assert_eq!(
            receiving_question(&offer, true, false).unwrap(),
            "Import the recovery key from Studio 🌧 (11111111)?"
        );
        assert_eq!(
            receiving_question(&offer, false, false).unwrap(),
            "Import recovery key from Studio 🌧, as named there (11111111), to 22222222?"
        );
        assert_eq!(offer.sender.name, "Studio 🌧\u{fe0f}");
        offer.receiver.computer = "fed-computer:22222222222222222222222211111111".into();
        assert_eq!(receiving_question(&offer, true, false).unwrap(), "Import recovery key from Studio 🌧, as named there (11111111111111111111111111111111), to 22222222222222222222222211111111?");
        offer.sender.name = "é".repeat(200);
        let question = receiving_question(&offer, true, true).unwrap();
        assert_eq!(question.chars().count(), 200);
        assert!(question.starts_with("Import key from é"));
        assert!(question.ends_with("… there (11111111111111111111111111111111) to 22222222222222222222222211111111? Your previous recovery key may stop opening your cloud backups. Keep the new key somewhere safe."));
        offer.sender.name = " \u{fe0f} ".into();
        assert!(receiving_question(&offer, true, false).is_none());
        assert!(fit_question("A", |name| format!("{}{name}", "B".repeat(199))).is_some());
        assert!(fit_question("A", |name| format!("{}{name}", "B".repeat(200))).is_none());
    }
}
