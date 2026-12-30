//! Federation: the vault as a member of a set of machines, each with its own vault.
//!
//! The federation work is split by surface: the outbound client calls a peer vault,
//! the ingress side answers a peer's call, the remote read serves this vault's
//! consumers from a home vault, and transfers move static keys. The operator's admin
//! ops that need outbound calls (send, accept, remote add, member grant, the self id)
//! are dispatched by `AdminSurface` through the stage functions exported here. Every
//! entry point is reached as `federation::*`.

#[allow(dead_code, reason = "used by the hub federation tasks at cutover")]
pub(crate) mod hub;
#[allow(dead_code, reason = "used by the hub federation tasks at cutover")]
pub(crate) mod hub_binding;
#[allow(
    dead_code,
    reason = "started by the daemon when the hub transport is available"
)]
pub(crate) mod hub_home_writer;
#[allow(dead_code, reason = "used by the hub federation tasks at cutover")]
pub(crate) mod hub_logins;
#[allow(
    dead_code,
    reason = "started by the daemon when the hub transport is available"
)]
pub(crate) mod hub_member_watcher;
#[allow(dead_code, reason = "the daemon starts the hub workers")]
pub(crate) mod hub_recovery_key;
#[cfg(test)]
mod hub_wire_tests;
#[allow(dead_code, reason = "used by the hub federation tasks")]
mod hub_work;
pub mod ingress;
pub mod login_move;
pub mod login_sharing;
pub mod remote_read;
pub(crate) mod replacement_watch;
pub mod secret_grant_states;
pub mod sharing;
pub(crate) mod shown_grant_states;
pub(crate) mod shown_revoke;
sync_worker_modules! {
    mod sync_handover;
    mod sync_reader;
    mod sync_restore;
    pub(crate) mod sync_writer;
}
#[allow(dead_code, reason = "the daemon registers the trusted desktop route")]
pub(crate) mod sync_resolve;
#[allow(dead_code, reason = "the daemon reports sync health")]
pub(crate) mod sync_status;
pub mod transfer;

/// Sign the canonical request with the active key only. The caller also fences its
/// frozen local generation before and after signing.
pub(crate) fn sign_recovery_transfer_request(
    store: &credentials_core::store::EncryptedStore,
    body: &credentials_core::recovery_transfer::RequestBody,
) -> Result<
    credentials_core::recovery_transfer::SignedMutation,
    crate::recovery_transfer::EvidenceError,
> {
    use crate::recovery_transfer::EvidenceError;
    use credentials_core::recovery_transfer::ContractError;

    let key = hub_work::SigningKeyCache::default()
        .read(store)
        .map_err(|_| EvidenceError::Unavailable)?
        .ok_or(EvidenceError::Changed)?;
    let pem = hub_work::pem(&key.record).map_err(|_| EvidenceError::Unavailable)?;
    body.sign(pem).map_err(|error| match error {
        ContractError::Signature => EvidenceError::Changed,
        _ => EvidenceError::Unavailable,
    })
}

pub use claustrum_outbound::outbound;
pub use ingress::{
    callosum_lookup, carries_bearer, decode_paired_devices, decode_removed_from_account,
    decode_self_member, is_federation_op, map_route_caller, member_id_for_static_key, HomeAnswer,
    HomeVault, Lookup, MappingGate, RouteCaller,
};
pub use login_move::LoginMoves;
pub use outbound::{
    bind_identity, management_surface, OutboundClient, OutboundError, RouteCall, ADMIN_OP_BUDGET,
    CONSUMER_FACING_DEADLINE, HOME_OP_DEADLINE,
};
pub use remote_read::{RemoteAnswer, RemoteGet, RemoteReader, RemoteRefusal};
pub use transfer::{
    transfer_eligibility, AcceptPlan, AcceptReport, AcceptStep, DeliveryReply, Ineligible,
    SendPlan, SendReport, TransferAad, TransferRefusal, Transfers, TRANSFER_INFO,
};
