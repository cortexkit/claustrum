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
#[allow(dead_code, reason = "used by the hub federation tasks at cutover")]
mod hub_manifest;
#[allow(
    dead_code,
    reason = "started by the daemon when the hub transport is available"
)]
pub(crate) mod hub_manifest_collector;
#[allow(
    dead_code,
    reason = "started by the daemon when the hub transport is available"
)]
pub(crate) mod hub_manifest_reporter;
#[cfg(test)]
mod hub_manifest_tests;
#[allow(
    dead_code,
    reason = "started by the daemon when the hub transport is available"
)]
pub(crate) mod hub_member_watcher;
#[allow(dead_code, reason = "the daemon starts the hub workers")]
pub(crate) mod hub_recovery_key;
#[cfg(test)]
mod hub_wire_tests;
pub mod ingress;
pub mod login_sharing;
pub mod manifest_watch;
pub mod manifest_watch_ingress;
pub mod outbound;
pub mod remote_read;
pub mod secret_grant_states;
pub mod sharing;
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

pub use ingress::{
    callosum_lookup, carries_bearer, decode_paired_devices, decode_removed_from_account,
    decode_self_member, is_federation_op, map_route_caller, member_id_for_static_key, HomeAnswer, HomeVault, Lookup, MappingGate,
    RouteCaller,
};
pub use outbound::{
    bind_identity, management_surface, OutboundClient, OutboundError, RouteCall, ADMIN_OP_BUDGET,
    CONSUMER_FACING_DEADLINE, HOME_OP_DEADLINE,
};
pub use remote_read::{RemoteAnswer, RemoteGet, RemoteReader, RemoteRefusal};
pub use transfer::{
    transfer_eligibility, AcceptPlan, AcceptReport, AcceptStep, DeliveryReply, Ineligible,
    SendPlan, SendReport, TransferAad, TransferRefusal, Transfers, TRANSFER_INFO,
};
