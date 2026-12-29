//! Local views and cancellation of daemon-owned recovery transfers.

use std::sync::Arc;

use credentials_core::{federation::is_lower_hex_16_bytes, recovery_transfer::RefusalCode};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::EnvelopeHeader;
use tokio::time::Instant;

use crate::{
    admin_surface::{AdminOutcome, AdminSurface},
    blocking_task,
    federation::CONSUMER_FACING_DEADLINE,
    operator_admission::{admitted_bind, OperatorBind},
    read_surface::ReadSurface,
    recovery_create_route::Refusal,
    RouteEpochs,
};

use super::receiving::{progress::failed_code, CancelOutcome, Carrier, Failure, Phase, Report};

pub(crate) const STATUS: &str = "recovery.transfer_status";
pub(crate) const CANCEL: &str = "recovery.transfer_cancel";

pub(crate) fn is_op(method: &str) -> bool {
    matches!(method, STATUS | CANCEL)
}

pub(crate) enum Operation {
    Status(Option<String>),
    Cancel(String),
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
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Cancel {
            request_id: String,
        }

        match method {
            STATUS => serde_json::from_slice::<Request<Status>>(body)
                .map(|r| Self::Status(r.params.request_id)),
            CANCEL => serde_json::from_slice::<Request<Cancel>>(body)
                .map(|r| Self::Cancel(r.params.request_id)),
            _ => return Err(Refusal::InvalidParams),
        }
        .map_err(|_| Refusal::InvalidParams)
    }

    fn validate(&self) -> Result<(), Refusal> {
        let id = match self {
            Self::Status(id) => id.as_deref(),
            Self::Cancel(id) => Some(id.as_str()),
        };
        if id.is_none_or(is_lower_hex_16_bytes) {
            Ok(())
        } else {
            Err(Refusal::InvalidParams)
        }
    }
}

fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

enum Route<'a> {
    Desktop(&'a OperatorBind, &'a RouteEpochs),
    Admin(&'a AdminSurface, EnvelopeHeader),
}

impl Route<'_> {
    fn while_live<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        match self {
            Self::Desktop(bind, routes) => bind.while_live(&routes.0, action),
            Self::Admin(admin, header) => admin.while_direct(header.channel, header.epoch, action),
        }
    }

    fn carrier(&self) -> Carrier {
        match self {
            Self::Desktop(..) => Carrier::Desktop,
            Self::Admin(..) => Carrier::Admin,
        }
    }
}

pub(crate) async fn serve_desktop(
    method: &str,
    surface: &ReadSurface,
    routes: &RouteEpochs,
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
    serve(op, surface, admin, Route::Desktop(bind, routes)).await
}

pub(crate) async fn serve_admin(
    op: Operation,
    surface: &ReadSurface,
    admin: &AdminSurface,
    header: EnvelopeHeader,
) -> AdminOutcome {
    match serve(Ok(op), surface, admin, Route::Admin(admin, header)).await {
        Some(body) => AdminOutcome::Ok(body),
        None => AdminOutcome::Refused("admin ops require the same direct bind".into()),
    }
}

async fn serve(
    op: Result<Operation, Refusal>,
    surface: &ReadSurface,
    admin: &AdminSurface,
    route: Route<'_>,
) -> Option<Value> {
    route.while_live(|| ())?;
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
        Operation::Status(Some(request_id)) => {
            let report = blocking_task(move || receiving.report(Some(&request_id)))
                .await
                .map_err(|_| Refusal::Store)?
                .map_err(local_refusal)?
                .ok_or(Refusal::RequestUnknown)?;
            Ok(json!({"boot_id": boot_id, "transfer": transfer_body(&report)}))
        }
        Operation::Status(None) => {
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
    }
}

fn local_refusal(failure: Failure) -> Refusal {
    match failure {
        Failure::Unknown => Refusal::RequestUnknown,
        _ => Refusal::Store,
    }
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
