//! The isolated paired-device channel: grammar, an uncached pairing lookup, then dispatch.
use crate::{
    federation::{self, secret_grant_states, shown_revoke, Lookup, OutboundClient},
    key_take_back::{self, Owner as KeyOwner, Receipts as KeyReceipts},
    push_keys,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    agent_secret::{self, SecretError, SecretScope},
    catalog::PROVIDER_CATALOG,
    federation::{
        is_lower_hex_16_bytes, ApproverClass, ApproverDevice, ApproverPairing, MEMBER_ID_PREFIX,
    },
    recovery::passkey_phone::SealParams,
    store::{
        fleet_records::{CopyKey, GrantStateReports},
        flow_entries::valid_connect_ref,
        valid_sync_items, DepositReplaces, EncryptedStore, FleetPageInputs, KeyDeposit,
        KeyDepositEnvelope, PhoneDeposit, PhoneDepositReplacement, PhoneOperation,
        SignedDesktopApproval, SyncResolveCandidate,
    },
    MAX_PROVIDER_ID_LEN,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub const PHONE_OP_DEADLINE_LIMIT_MS: u64 = 1500;
pub const PHONE_OP_DEADLINE: std::time::Duration =
    std::time::Duration::from_millis(PHONE_OP_DEADLINE_LIMIT_MS);
pub const MAX_DEPOSIT_CIPHERTEXT: usize = 16384;
pub const MAX_SECRET_CARD_REF_BYTES: usize = 64;
pub(crate) const OP_ACCESS_APPROVE: &str = "access.approve";
pub(crate) const OP_PASSKEY_SEAL_PHONE: &str = "recovery.passkey_seal_phone";
pub(crate) const DEPOSIT_OP: &str = "secret.deposit";
pub(crate) const LIST_OP: &str = "secret.list";
pub(crate) const DELETE_OP: &str = "secret.delete";
pub(crate) const REVOKE_OP: &str = "secret.revoke_grant";
pub(crate) const KEY_DEPOSIT_OP: &str = "key.deposit";
pub(crate) const OP_CONNECT_DESCRIBE: &str = "connect.describe";
// THRESHOLD: bound the number of provider descriptions resolved by one request.
const MAX_DESCRIBED_PROVIDERS: usize = 32;
// THRESHOLD: bound the number of MCP resources resolved by one request.
const MAX_DESCRIBED_RESOURCES: usize = 32;
// THRESHOLD: limit the byte length of a user-supplied credential id suffix.
const MAX_KEY_LABEL_BYTES: usize = 64;
pub const PHONE_OPS: [&str; 15] = [
    "secret.phone_keys_register",
    "secret.deposit_keys",
    "secret.deposit",
    KEY_DEPOSIT_OP,
    key_take_back::OP,
    OP_CONNECT_DESCRIBE,
    "secret.approve",
    OP_ACCESS_APPROVE,
    OP_PASSKEY_SEAL_PHONE,
    LIST_OP,
    crate::secret_copies::CHECK_OP,
    crate::secret_copies::COPIES_OP,
    DELETE_OP,
    REVOKE_OP,
    push_keys::SECRETS_READ,
];

pub fn is_phone_op(method: &str) -> bool {
    PHONE_OPS.contains(&method)
}

/// These operations establish signing authority or act on it. Delete's
/// statement request is gated too, so an untrusted build cannot create pending work.
pub const ATTESTED_PHONE_OPS: [&str; 5] = [
    "secret.phone_keys_register",
    "secret.approve",
    DELETE_OP,
    OP_ACCESS_APPROVE,
    OP_PASSKEY_SEAL_PHONE,
];

/// The phone and trusted desktop query that says where this account's agent secrets
/// live. Unlike [`PHONE_OPS`], it answers even when the secrets live elsewhere.
pub const HOME_OP: &str = "secret.home";

/// Every op the phone route serves, including [`HOME_OP`].
pub fn is_phone_route_op(method: &str) -> bool {
    is_phone_op(method) || method == HOME_OP
}

fn before_deadline(now: tokio::time::Instant, deadline: tokio::time::Instant) -> bool {
    now < deadline
}

pub(crate) fn wall_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
thread_local! {
    pub(crate) static APPROVAL_TEST_CLOCK_MS: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn approval_clock() -> impl Fn() -> i64 {
    // Capture the test override before the transaction moves to the blocking pool.
    #[cfg(test)]
    let fixed = APPROVAL_TEST_CLOCK_MS.get();
    move || {
        #[cfg(test)]
        if let Some(fixed) = fixed {
            return fixed;
        }
        wall_now_ms()
    }
}

/// What a fleet-mode `secret.list` needs from the daemon besides the store: this
/// computer's machine id, the other computers' latest grant-state reports, and the paired
/// computers' fingerprints by machine id.
#[derive(Default)]
pub struct SecretPage {
    pub machine: Option<String>,
    pub reports: GrantStateReports,
    pub paired: BTreeMap<String, String>,
    pub relayed_ends: BTreeSet<CopyKey>,
    pub shown_groups: Vec<credentials_core::store::fleet_records::ShownGroup>,
    pub shown_statuses: BTreeMap<
        credentials_core::store::fleet_records::RecordKey,
        credentials_core::store::fleet_records::ShownStatus,
    >,
}

impl SecretPage {
    pub(crate) fn inputs(&self) -> FleetPageInputs<'_> {
        FleetPageInputs {
            machine: self.machine.as_deref(),
            reports: Some(&self.reports),
            paired: Some(&self.paired),
            relayed_ends: Some(&self.relayed_ends),
            shown_groups: &self.shown_groups,
            shown_statuses: Some(&self.shown_statuses),
        }
    }
}

/// THRESHOLD: the largest serialized response body that fits an ordinary local frame.
const SECRET_LIST_BODY_LIMIT: usize =
    subc_protocol::MAX_DELIVERED_FRAME_LEN - subc_protocol::HEADER_LEN;

pub(crate) fn limit_shown_grants(mut page: Value) -> Value {
    fit_shown_grants(&mut page, SECRET_LIST_BODY_LIMIT, wrapped_page_len);
    page
}

// Measure escaping and UTF-8 bytes without cloning the checked page or allocating
// another frame-sized buffer. The boundary test compares this with the real wrapper.
fn json_len(value: &impl serde::Serialize) -> usize {
    struct Size(usize);
    impl std::io::Write for Size {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = Size(0);
    serde_json::to_writer(&mut size, value).expect("a JSON value serializes");
    size.0
}

fn wrapped_page_len(page: &Value) -> usize {
    #[derive(serde::Serialize)]
    struct Wrapped<'a> {
        result: &'a Value,
    }
    json_len(&Wrapped { result: page })
}

fn fit_shown_grants(page: &mut Value, budget: usize, base_len: impl FnOnce(&Value) -> usize) {
    let Some(fields) = page.as_object_mut() else {
        return;
    };
    let Some(Value::Array(mut rows)) = fields.remove("shown_grants") else {
        return;
    };
    if rows.is_empty() {
        return;
    }
    // Measure the full checked result once. Every added byte is either part of this
    // member's syntax or one row's compact JSON, including any escaping.
    let overhead = b",\"shown_grants\":[]".len();
    let Some(mut space) = budget.checked_sub(base_len(page) + overhead) else {
        return;
    };
    let mut keep = vec![false; rows.len()];
    let mut any = false;
    let indices = 0..rows.len();
    let kept = |&i: &usize| rows[i]["grant"]["removing_since_ms"].is_number();
    for i in indices
        .clone()
        .filter(kept)
        .chain(indices.filter(|i| !kept(i)))
    {
        let bytes = json_len(&rows[i]) + usize::from(any);
        let Some(left) = space.checked_sub(bytes) else {
            break;
        };
        space = left;
        keep[i] = true;
        any = true;
    }
    if any {
        let mut keep = keep.into_iter();
        rows.retain(|_| keep.next().unwrap_or(false));
        page["shown_grants"] = Value::Array(rows);
    }
}

/// Builds the [`SecretPage`] for one `secret.list`, refreshing stale reports first. It runs
/// only for that op, after the caller is admitted.
pub type SecretPageSource<'a> =
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = SecretPage> + Send + 'a>> + Send + 'a>;

pub(crate) enum PageRead<'a> {
    List(SecretPageSource<'a>),
    DeleteRoster(Arc<dyn secret_grant_states::GrantStateAsker>),
    ShownRevoke {
        machine: Option<&'a str>,
        asker: Option<Arc<dyn secret_grant_states::GrantStateAsker>>,
    },
}

impl PageRead<'_> {
    fn applies_to(&self, op: &PhoneOperation) -> bool {
        matches!(
            (self, op),
            (Self::List(_), PhoneOperation::List)
                | (
                    Self::DeleteRoster(..),
                    PhoneOperation::DeleteElsewhereRequest { .. }
                )
        )
    }

    async fn load(self, store: &Arc<EncryptedStore>) -> Result<SecretPage, SecretError> {
        match self {
            Self::List(list) => Ok(list().await),
            Self::DeleteRoster(asker) => {
                let paired =
                    secret_grant_states::delete_target_roster(Arc::clone(store), asker).await?;
                Ok(SecretPage {
                    paired,
                    ..SecretPage::default()
                })
            }
            Self::ShownRevoke { .. } => unreachable!("shown revoke loads its own evidence"),
        }
    }
}

pub enum PhoneAnswer {
    Reply(Value),
    ConnectDescription {
        providers: Vec<String>,
        resources: Option<Vec<String>>,
        connected: credentials_core::store::CatalogConnections,
    },
    PushSecrets(push_keys::PhoneSecrets),
    InvalidParams(String),
    PermissionsOperatorRequired,
}

pub(crate) fn answer(result: Result<Value, SecretError>) -> PhoneAnswer {
    match result {
        Ok(body) => PhoneAnswer::Reply(body),
        Err(SecretError::InvalidParams) => {
            PhoneAnswer::InvalidParams("invalid secret params".to_owned())
        }
        Err(error) => PhoneAnswer::Reply(error.body()),
    }
}

pub(crate) fn parse_desktop_confirmation(
    method: &str,
    params: &Value,
) -> Result<(Vec<u8>, Option<String>), SecretError> {
    keys(
        params,
        &["envelope_b64url"],
        if method == "secret.approve" {
            &["card_ref"]
        } else {
            &[]
        },
    )?;
    let envelope = base64(text(params, "envelope_b64url")?)?;
    Ok((envelope, card_ref(params)?.map(str::to_owned)))
}

/// The trusted desktop app's own answer to a card with several signed things. Every member
/// is required, so a list without its signature is a mistyped call and never a question to
/// the person.
pub(crate) fn parse_signed_desktop_approval(
    params: &Value,
) -> Result<SignedDesktopApproval, SecretError> {
    keys(
        params,
        &["envelope_b64url", "signature_b64url", "digests"],
        &["card_ref"],
    )?;
    Ok(SignedDesktopApproval {
        envelope: base64(text(params, "envelope_b64url")?)?,
        signature: base64(text(params, "signature_b64url")?)?,
        digests: text_list(&params["digests"])?,
        card_ref: card_ref(params)?.map(str::to_owned),
    })
}

// THRESHOLD: maximum number of permissions admitted by one desktop batch.
const MAX_DESKTOP_APPROVAL_BATCH_ITEMS: usize = 32;

pub(crate) fn parse_desktop_approval_batch(
    params: &Value,
) -> Result<Vec<credentials_core::store::DesktopBatchItem>, SecretError> {
    use credentials_core::store::DesktopBatchItem;
    keys(params, &["items"], &[])?;
    let items = params["items"]
        .as_array()
        .ok_or(SecretError::InvalidParams)?;
    if items.is_empty() || items.len() > MAX_DESKTOP_APPROVAL_BATCH_ITEMS {
        return Err(SecretError::InvalidParams);
    }
    items
        .iter()
        .map(|item| match text(item, "kind")? {
            "flow" => {
                keys(item, &["kind", "envelope_b64url"], &["card_ref"])?;
                Ok(DesktopBatchItem::Flow {
                    bytes: base64(text(item, "envelope_b64url")?)?,
                    card_ref: card_ref(item)?.map(str::to_owned),
                })
            }
            "access" => {
                keys(item, &["kind", "envelope_b64url"], &[])?;
                Ok(DesktopBatchItem::Access {
                    bytes: base64(text(item, "envelope_b64url")?)?,
                })
            }
            _ => Err(SecretError::InvalidParams),
        })
        .collect()
}

/// Serve a phone request from the federation probe library.
#[allow(
    dead_code,
    reason = "the daemon dispatches both classes through serve_approver"
)]
pub async fn serve(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    fingerprint: &str,
    peer_build: Option<&str>,
    method: &str,
    params: &Value,
) -> PhoneAnswer {
    let caller = federation::ingress::PhoneCaller {
        peer_build: peer_build.map(str::to_owned),
        ..fingerprint.into()
    };
    serve_approver(store, client, &caller, method, params).await
}

pub(crate) async fn serve_approver(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    caller: &federation::ingress::PhoneCaller,
    method: &str,
    params: &Value,
) -> PhoneAnswer {
    serve_approver_with_page(store, client, caller, method, params, None).await
}

/// [`serve_approver`] with the daemon's inputs for listing and preparing a delete elsewhere.
pub(crate) async fn serve_approver_with_page(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    caller: &federation::ingress::PhoneCaller,
    method: &str,
    params: &Value,
    page: Option<PageRead<'_>>,
) -> PhoneAnswer {
    serve_with_passkey_and_page(store, client, caller, method, params, None, page, None).await
}

pub(crate) async fn serve_approver_with_key_receipts(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    caller: &federation::ingress::PhoneCaller,
    method: &str,
    params: &Value,
    page: Option<PageRead<'_>>,
    receipts: Arc<KeyReceipts>,
) -> PhoneAnswer {
    serve_with_passkey_and_page(
        store,
        client,
        caller,
        method,
        params,
        None,
        page,
        Some(receipts),
    )
    .await
}

type PasskeySealClock = Box<dyn FnOnce() -> i64 + Send>;

// The probe library shares admission but does not have the daemon's route state.
pub(crate) type PasskeySealContinuation<'a> = Box<
    dyn FnOnce(
            SealParams,
            Vec<u8>,
            PasskeySealClock,
        ) -> Pin<Box<dyn Future<Output = PhoneAnswer> + Send + 'a>>
        + Send
        + 'a,
>;

#[allow(
    dead_code,
    reason = "the daemon's passkey route calls it; the probe library does not"
)]
pub(crate) async fn serve_with_passkey(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    caller: &federation::ingress::PhoneCaller,
    method: &str,
    params: &Value,
    passkey_seal: Option<PasskeySealContinuation<'_>>,
) -> PhoneAnswer {
    serve_with_passkey_and_page(
        store,
        client,
        caller,
        method,
        params,
        passkey_seal,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_passkey_and_page(
    store: Arc<EncryptedStore>,
    client: Option<&OutboundClient>,
    caller: &federation::ingress::PhoneCaller,
    method: &str,
    params: &Value,
    passkey_seal: Option<PasskeySealContinuation<'_>>,
    page: Option<PageRead<'_>>,
    receipts: Option<Arc<KeyReceipts>>,
) -> PhoneAnswer {
    let deadline = tokio::time::Instant::now() + PHONE_OP_DEADLINE;
    let device = caller.device();
    let ports_store = Arc::clone(&store);
    serve_with_pairing(
        store,
        device,
        caller.peer_build.as_deref(),
        method,
        params,
        deadline,
        async {
            let reply =
                federation::callosum_lookup(client, "callosum.paired_devices_read", deadline).await;
            let pairing = federation::ingress::lookup_approver_pairing(&reply, device);
            if matches!(pairing, Lookup::Found(_))
                && (method == LIST_OP || deposits_port_or_address(method, params))
            {
                crate::secret_ports::refresh(&ports_store, client).await;
            }
            pairing
        },
        passkey_seal,
        page,
        receipts,
    )
    .await
}

/// Whether the phone deposits a secret that this computer's Approvals must be able to show
/// with its port or IP address.
fn deposits_port_or_address(method: &str, params: &Value) -> bool {
    method == "secret.deposit"
        && matches!(parse(method, params, false),
            Ok(PhoneOperation::Deposit(deposit)) if deposit.scope.names_port_or_address())
}

/// The trusted desktop bind replaces pairing and phone registration for these
/// operations. A delete statement alone cannot remove anything.
#[allow(
    dead_code,
    reason = "the daemon serves the trusted desktop through its admin surface"
)]
pub async fn serve_trusted_desktop(
    store: Arc<EncryptedStore>,
    method: &str,
    params: &Value,
) -> PhoneAnswer {
    serve_trusted_desktop_with_page(store, method, params, None).await
}

/// [`serve_trusted_desktop`] with the daemon's inputs for listing and preparing a delete elsewhere.
pub(crate) async fn serve_trusted_desktop_with_page(
    store: Arc<EncryptedStore>,
    method: &str,
    params: &Value,
    page: Option<PageRead<'_>>,
) -> PhoneAnswer {
    let op = match parse(method, params, false) {
        Ok(op) => op,
        Err(error) => return answer(Err(error)),
    };
    if let PhoneOperation::ConnectedProviders(catalog, providers, resources) = op {
        return tokio::task::spawn_blocking(move || {
            match store.connected_catalog_entries(
                catalog,
                &providers,
                resources.as_deref().unwrap_or_default(),
            ) {
                Ok(connected) => PhoneAnswer::ConnectDescription {
                    providers,
                    resources,
                    connected,
                },
                Err(_) => answer(Err(SecretError::StoreError)),
            }
        })
        .await
        .unwrap_or_else(|_| answer(Err(SecretError::StoreError)));
    }
    let page = match page.filter(|read| read.applies_to(&op)) {
        Some(read) => match read.load(&store).await {
            Ok(page) => page,
            Err(error) => return answer(Err(error)),
        },
        None => SecretPage::default(),
    };
    let clock = approval_clock();
    answer(
        tokio::task::spawn_blocking(move || match op {
            PhoneOperation::Home => store.secret_desktop_home_reply(),
            PhoneOperation::List => {
                let reply = store.secret_desktop_list_with(page.inputs(), clock)?;
                store.refresh_listed_program_places(page.machine.as_deref(), &reply);
                Ok(limit_shown_grants(reply))
            }
            PhoneOperation::DeleteRequest { name } => {
                store.secret_desktop_delete_request(&name, clock)
            }
            PhoneOperation::DeleteElsewhereRequest {
                name,
                computer,
                items,
            } => store.secret_desktop_delete_elsewhere_request(
                &name,
                &computer,
                &items,
                page.inputs().paired,
                clock,
            ),
            _ => Err(SecretError::NotFound),
        })
        .await
        .unwrap_or(Err(SecretError::StoreError)),
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) async fn serve_with_lookup(
    store: Arc<EncryptedStore>,
    fingerprint: &str,
    peer_build: Option<&str>,
    method: &str,
    params: &Value,
    deadline: tokio::time::Instant,
    lookup: impl std::future::Future<Output = Option<Value>>,
) -> PhoneAnswer {
    serve_with_lookup_and_page(
        store,
        fingerprint,
        peer_build,
        method,
        params,
        deadline,
        lookup,
        None,
    )
    .await
}

/// [`serve_with_lookup`] with a source for a fleet-mode `secret.list` page.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) async fn serve_with_lookup_and_page(
    store: Arc<EncryptedStore>,
    fingerprint: &str,
    peer_build: Option<&str>,
    method: &str,
    params: &Value,
    deadline: tokio::time::Instant,
    lookup: impl std::future::Future<Output = Option<Value>>,
    page: Option<SecretPageSource<'_>>,
) -> PhoneAnswer {
    serve_with_lookup_and_read(
        store,
        fingerprint,
        peer_build,
        method,
        params,
        deadline,
        lookup,
        page.map(PageRead::List),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) async fn serve_with_lookup_and_read(
    store: Arc<EncryptedStore>,
    fingerprint: &str,
    peer_build: Option<&str>,
    method: &str,
    params: &Value,
    deadline: tokio::time::Instant,
    lookup: impl std::future::Future<Output = Option<Value>>,
    read: Option<PageRead<'_>>,
) -> PhoneAnswer {
    serve_with_test_lookup(
        store,
        fingerprint,
        peer_build,
        method,
        params,
        deadline,
        lookup,
        read,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) async fn serve_with_test_lookup(
    store: Arc<EncryptedStore>,
    fingerprint: &str,
    peer_build: Option<&str>,
    method: &str,
    params: &Value,
    deadline: tokio::time::Instant,
    lookup: impl std::future::Future<Output = Option<Value>>,
    read: Option<PageRead<'_>>,
    receipts: Option<Arc<KeyReceipts>>,
) -> PhoneAnswer {
    let device = ApproverDevice {
        class: ApproverClass::Phone,
        fingerprint,
    };
    serve_with_pairing(
        store,
        device,
        peer_build,
        method,
        params,
        deadline,
        async {
            match lookup.await {
                Some(body) => federation::ingress::decode_approver_pairing(&body, device),
                None => Lookup::Unavailable,
            }
        },
        Some(Box::new(|_, _, _| {
            Box::pin(async { answer(Err(SecretError::NotFound)) })
        })),
        read,
        receipts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_pairing(
    store: Arc<EncryptedStore>,
    device: ApproverDevice<'_>,
    peer_build: Option<&str>,
    method: &str,
    params: &Value,
    deadline: tokio::time::Instant,
    pairing: impl std::future::Future<Output = Lookup<ApproverPairing>>,
    passkey_seal: Option<PasskeySealContinuation<'_>>,
    page: Option<PageRead<'_>>,
    receipts: Option<Arc<KeyReceipts>>,
) -> PhoneAnswer {
    if method == OP_PASSKEY_SEAL_PHONE && passkey_seal.is_none() {
        return answer(Err(SecretError::NotFound));
    }
    // Every phone needs the route's release mark, including one whose approval key the
    // pairing row decides. An app may lack App Attest, so Callosum records its
    // approval-key hash after platform attestation or a confirmation of the key on
    // the desktop that holds it.
    if device.class == ApproverClass::Phone
        && ATTESTED_PHONE_OPS.contains(&method)
        && peer_build != Some("production")
    {
        return answer(Err(SecretError::PhoneNotAttested));
    }
    if federation::carries_bearer(params) {
        return answer(Err(SecretError::InvalidParams));
    }
    if matches!(method, "permissions.list" | "permissions.revoke") {
        return PhoneAnswer::PermissionsOperatorRequired;
    }
    if !is_phone_route_op(method)
        || (device.class == ApproverClass::App
            && matches!(
                method,
                "secret.deposit" | KEY_DEPOSIT_OP | key_take_back::OP | push_keys::SECRETS_READ
            ))
    {
        return answer(Err(SecretError::NotFound));
    }
    let op = match parse_phone_operation(method, params, device.class) {
        Ok(op) => op,
        Err(reply) => return reply,
    };
    let pairing = if matches!(&op, RoutedOperation::Store(op) if matches!(**op, PhoneOperation::DepositKeys))
    {
        None
    } else {
        match tokio::time::timeout_at(deadline, pairing).await {
            Ok(Lookup::Found(pairing)) => Some(pairing),
            Ok(Lookup::Absent) => None,
            Ok(Lookup::Unavailable) | Err(_) => {
                return answer(Err(SecretError::PairingUnavailable));
            }
        }
    };
    let shared_clock = approval_clock();
    // Recorded samples can fix the clock shared with the desktop variants.
    let fixable_clock = matches!(
        method,
        OP_ACCESS_APPROVE
            | OP_PASSKEY_SEAL_PHONE
            | LIST_OP
            | DELETE_OP
            | KEY_DEPOSIT_OP
            | key_take_back::OP
            | OP_CONNECT_DESCRIBE
            | "secret.approve"
            | "secret.phone_keys_register"
    ) || matches!(&op, RoutedOperation::Store(op) if matches!(**op, PhoneOperation::ShownRevoke(_)));
    let clock = move || {
        if fixable_clock {
            shared_clock()
        } else {
            wall_now_ms()
        }
    };
    let op = match op {
        RoutedOperation::Store(op) => *op,
        RoutedOperation::KeyTakeBack(request) => {
            let id = request.id.clone();
            let incarnation = request.incarnation.clone();
            let fingerprint = device.fingerprint.to_owned();
            let receipts = receipts.clone();
            PhoneOperation::KeyTakeBack {
                id: request.id,
                incarnation: request.incarnation,
                eligible: Box::new(move |pairing| {
                    receipts.as_ref().is_some_and(|receipts| {
                        receipts.permits(
                            &KeyOwner::Phone {
                                fingerprint: fingerprint.clone(),
                                pairing: pairing.into(),
                            },
                            &id,
                            &incarnation,
                        )
                    })
                }),
            }
        }
        // This computer's own keys: neither the secrets home nor the keys the phone
        // registered for secrets matter here.
        RoutedOperation::PushSecrets => {
            if pairing.is_none() {
                return answer(Err(SecretError::PhoneNotRegistered));
            }
            return match push_keys::phone_secrets(store, device).await {
                Ok(secrets) => PhoneAnswer::PushSecrets(secrets),
                Err(error) => answer(Err(error)),
            };
        }
        RoutedOperation::Passkey(params) => {
            let Some(seal) = passkey_seal else {
                return answer(Err(SecretError::NotFound));
            };
            return continue_passkey_seal(
                store,
                device,
                pairing,
                deadline,
                *params,
                Box::new(clock),
                seal,
            )
            .await;
        }
    };
    // Fleet evidence waits outside the operation's admission budget. The write still
    // checks the deadline and admission, even when the shown lookup had no usable reply.
    let read = page.filter(|_| pairing.is_some());
    let (page, shown, deadline) = match (read, &op) {
        (Some(PageRead::ShownRevoke { machine, asker }), PhoneOperation::ShownRevoke(request)) => {
            let started = tokio::time::Instant::now();
            let evidence = shown_revoke::collect(
                Arc::clone(&store),
                request,
                machine,
                clock(),
                asker.as_deref(),
            )
            .await;
            (
                SecretPage::default(),
                Some((machine.map(str::to_owned), evidence)),
                deadline + started.elapsed(),
            )
        }
        (Some(read), _) if read.applies_to(&op) => {
            let started = tokio::time::Instant::now();
            let page = match read.load(&store).await {
                Ok(page) => page,
                Err(error) => return answer(Err(error)),
            };
            (page, None, deadline + started.elapsed())
        }
        _ => (SecretPage::default(), None, deadline),
    };
    let now = clock();
    let fingerprint = device.fingerprint.to_owned();
    let class = device.class;
    // Do not timeout the blocking job: it checks admission after acquiring SQLite's
    // write transaction, and an admitted transaction must finish even after the budget.
    let Ok((description, result)) = tokio::task::spawn_blocking(move || {
        let device = ApproverDevice {
            class,
            fingerprint: &fingerprint,
        };
        let admit = || before_deadline(tokio::time::Instant::now(), deadline);
        if let PhoneOperation::KeyDeposit(deposit) = op {
            let result = store
                .secret_approver_key_deposit(device, pairing.as_ref(), now, deposit, admit, clock)
                .map(|(reply, created)| {
                    if let (true, Some(receipts), Some(pairing)) = (created, &receipts, pairing) {
                        receipts.saved_from_reply(
                            KeyOwner::Phone {
                                fingerprint,
                                pairing: pairing.id,
                            },
                            &reply,
                        );
                    }
                    reply
                });
            return (None, result);
        }
        let result = match shown {
            Some((machine, evidence)) => store.secret_approver_operation_with_shown_revoke(
                device,
                pairing.as_ref(),
                now,
                &op,
                machine.as_deref(),
                &evidence,
                admit,
                clock,
            ),
            None => store.secret_approver_operation_with_page(
                device,
                pairing.as_ref(),
                now,
                &op,
                page.inputs(),
                admit,
                clock,
            ),
        };
        let result = if matches!(op, PhoneOperation::List) {
            result.map(|reply| {
                store.refresh_listed_program_places(page.machine.as_deref(), &reply);
                limit_shown_grants(reply)
            })
        } else {
            result
        };
        if let (
            PhoneOperation::KeyTakeBack {
                id, incarnation, ..
            },
            Some(receipts),
        ) = (&op, receipts)
        {
            if result.as_ref().is_ok_and(|reply| reply == &json!({})) {
                receipts.forget(id, incarnation);
            }
        }
        let description = match op {
            PhoneOperation::ConnectedProviders(_, providers, resources) => {
                Some((providers, resources))
            }
            _ => None,
        };
        (description, result)
    })
    .await
    else {
        return answer(Err(SecretError::StoreError));
    };
    match (description, result) {
        // The store returns role refusals unchanged; the daemon projects a
        // successful set of connected ids through the same catalog as the desktop.
        (Some((providers, resources)), Ok(value)) if value.get("providers").is_some() => {
            match serde_json::from_value(value) {
                Ok(connected) => PhoneAnswer::ConnectDescription {
                    providers,
                    resources,
                    connected,
                },
                Err(_) => answer(Err(SecretError::StoreError)),
            }
        }
        (_, result) => answer(result),
    }
}

async fn continue_passkey_seal(
    store: Arc<EncryptedStore>,
    device: ApproverDevice<'_>,
    pairing: Option<ApproverPairing>,
    deadline: tokio::time::Instant,
    params: SealParams,
    clock: PasskeySealClock,
    seal: PasskeySealContinuation<'_>,
) -> PhoneAnswer {
    let fingerprint = device.fingerprint.to_owned();
    let class = device.class;
    let approval_key = tokio::task::spawn_blocking(move || {
        store.secret_approver_approval_key(
            ApproverDevice {
                class,
                fingerprint: &fingerprint,
            },
            pairing.as_ref(),
            || before_deadline(tokio::time::Instant::now(), deadline),
        )
    })
    .await;
    match approval_key {
        Ok(Ok(key)) => seal(params, key, clock).await,
        Ok(Err(refusal)) => PhoneAnswer::Reply(refusal),
        Err(_) => answer(Err(SecretError::StoreError)),
    }
}

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, SecretError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or(SecretError::InvalidParams)
}

fn text_list(value: &Value) -> Result<Vec<String>, SecretError> {
    value
        .as_array()
        .ok_or(SecretError::InvalidParams)?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or(SecretError::InvalidParams)
}

fn card_ref(params: &Value) -> Result<Option<&str>, SecretError> {
    let Some(value) = params.get("card_ref") else {
        return Ok(None);
    };
    let card = value.as_str().ok_or(SecretError::InvalidParams)?;
    if card.is_empty()
        || card.len() > MAX_SECRET_CARD_REF_BYTES
        || !card.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(SecretError::InvalidParams);
    }
    Ok(Some(card))
}

fn keys(params: &Value, required: &[&str], optional: &[&str]) -> Result<(), SecretError> {
    keys_with_extra(params, required, optional, None)
}

fn keys_with_extra(
    params: &Value,
    required: &[&str],
    optional: &[&str],
    extra: Option<&str>,
) -> Result<(), SecretError> {
    let object = params.as_object().ok_or(SecretError::InvalidParams)?;
    if required.iter().any(|key| !object.contains_key(*key))
        || object.keys().any(|key| {
            !required.contains(&key.as_str())
                && !optional.contains(&key.as_str())
                && Some(key.as_str()) != extra
        })
    {
        return Err(SecretError::InvalidParams);
    }
    Ok(())
}

fn hex(value: &str, bytes: usize) -> Result<Vec<u8>, SecretError> {
    if value.len() != bytes * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SecretError::InvalidParams);
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| SecretError::InvalidParams))
        .collect()
}

fn base64(value: &str) -> Result<Vec<u8>, SecretError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| SecretError::InvalidParams)
}

pub use credentials_core::valid_ulid;

pub(crate) fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_KEY_LABEL_BYTES && label.bytes().all(label_byte)
}

fn label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn provider_id_valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PROVIDER_ID_LEN
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

pub(crate) struct ConnectDescribeParams {
    providers: Vec<String>,
    resources: Option<Vec<String>>,
}

pub(crate) fn parse_connect_describe(params: &Value) -> Result<ConnectDescribeParams, SecretError> {
    keys(params, &["providers"], &["resources"])?;
    let list = params["providers"]
        .as_array()
        .ok_or(SecretError::InvalidParams)?;
    if list.is_empty() || list.len() > MAX_DESCRIBED_PROVIDERS {
        return Err(SecretError::InvalidParams);
    }
    let mut ids = BTreeSet::new();
    for item in list {
        let id = item
            .as_str()
            .filter(|id| provider_id_valid(id))
            .ok_or(SecretError::InvalidParams)?;
        if !ids.insert(id) {
            return Err(SecretError::InvalidParams);
        }
    }
    let resources = params
        .get("resources")
        .map(|list| {
            list.as_array()
                .filter(|list| list.len() <= MAX_DESCRIBED_RESOURCES)
                .ok_or(SecretError::InvalidParams)?
                .iter()
                .map(|item| {
                    let exact = item.as_str().ok_or(SecretError::InvalidParams)?;
                    credentials_core::refresh_adapters::mcp::Resource::parse(exact.to_owned())
                        .map_err(|_| SecretError::InvalidParams)?;
                    Ok(exact.to_owned())
                })
                .collect::<Result<Vec<_>, SecretError>>()
        })
        .transpose()?;
    Ok(ConnectDescribeParams {
        providers: ids.into_iter().map(str::to_owned).collect(),
        resources,
    })
}

enum RoutedOperation {
    Store(Box<PhoneOperation>),
    KeyTakeBack(key_take_back::Request),
    Passkey(Box<SealParams>),
    PushSecrets,
}

fn parse_phone_operation(
    method: &str,
    params: &Value,
    class: ApproverClass,
) -> Result<RoutedOperation, PhoneAnswer> {
    let params_error = |error| answer(Err(error));
    let store_op = |op| RoutedOperation::Store(Box::new(op));
    match method {
        push_keys::SECRETS_READ => keys(params, &[], &[])
            .map(|()| RoutedOperation::PushSecrets)
            .map_err(params_error),
        OP_PASSKEY_SEAL_PHONE => SealParams::parse(params)
            .map(|params| RoutedOperation::Passkey(Box::new(params)))
            .map_err(params_error),
        KEY_DEPOSIT_OP => {
            let envelope = parse_key_deposit(params).map_err(params_error)?;
            KeyDeposit::prepare(envelope, PROVIDER_CATALOG)
                .map(|deposit| store_op(PhoneOperation::KeyDeposit(deposit)))
                .map_err(PhoneAnswer::Reply)
        }
        key_take_back::OP => key_take_back::Request::parse(params.clone())
            .map(RoutedOperation::KeyTakeBack)
            .ok_or_else(|| params_error(SecretError::NotFound)),
        _ => parse(method, params, class == ApproverClass::App)
            .map(store_op)
            .map_err(params_error),
    }
}

fn parse_key_deposit(params: &Value) -> Result<KeyDepositEnvelope, SecretError> {
    keys(
        params,
        &[
            "deposit_id",
            "member_id",
            "provider",
            "enc_b64url",
            "ciphertext_b64url",
        ],
        &["label", "connect_ref"],
    )?;
    let deposit_id = text(params, "deposit_id")?;
    let member_id = text(params, "member_id")?;
    let provider = text(params, "provider")?;
    let label = params
        .get("label")
        .map(|_| text(params, "label"))
        .transpose()?;
    let connect_ref = params
        .get("connect_ref")
        .map(|_| text(params, "connect_ref"))
        .transpose()?;
    if !valid_ulid(deposit_id)
        || !credentials_core::federation::valid_member_id(member_id)
        || !provider_id_valid(provider)
        || label.is_some_and(|label| !valid_label(label))
        || connect_ref.is_some_and(|reference| !valid_connect_ref(reference))
        || (connect_ref.is_some()
            && credentials_core::catalog::field_key_provider(provider).is_some())
    {
        return Err(SecretError::InvalidParams);
    }
    let enc = base64(text(params, "enc_b64url")?)?;
    if enc.len() != 32 {
        return Err(SecretError::InvalidParams);
    }
    let ciphertext = base64(text(params, "ciphertext_b64url")?)?;
    if ciphertext.len() > MAX_DEPOSIT_CIPHERTEXT {
        return Err(SecretError::LimitExceeded);
    }
    Ok(KeyDepositEnvelope {
        deposit_id: deposit_id.to_owned(),
        member_id: member_id.to_owned(),
        provider: provider.to_owned(),
        label: label.map(str::to_owned),
        connect_ref: connect_ref.map(str::to_owned),
        enc,
        ciphertext,
    })
}

pub(crate) fn parse(
    method: &str,
    params: &Value,
    allow_rsa: bool,
) -> Result<PhoneOperation, SecretError> {
    parse_store(method, params, allow_rsa, false)
}

pub(crate) fn parse_deposit_replacement(
    params: &Value,
) -> Result<PhoneDepositReplacement, SecretError> {
    let replaces: DepositReplaces = serde_json::from_value(
        params
            .get("replaces")
            .ok_or(SecretError::InvalidParams)?
            .clone(),
    )
    .map_err(|_| SecretError::InvalidParams)?;
    let PhoneOperation::Deposit(deposit) = parse_store(DEPOSIT_OP, params, false, true)? else {
        unreachable!("secret.deposit parses as a phone deposit");
    };
    PhoneDepositReplacement::prepare(deposit, replaces)
}

fn parse_store(
    method: &str,
    params: &Value,
    allow_rsa: bool,
    replacing: bool,
) -> Result<PhoneOperation, SecretError> {
    match method {
        OP_CONNECT_DESCRIBE => parse_connect_describe(params).map(|params| {
            PhoneOperation::ConnectedProviders(PROVIDER_CATALOG, params.providers, params.resources)
        }),
        "secret.deposit_keys" | LIST_OP | HOME_OP => {
            keys(params, &[], &[])?;
            Ok(match method {
                LIST_OP => PhoneOperation::List,
                HOME_OP => PhoneOperation::Home,
                _ => PhoneOperation::DepositKeys,
            })
        }
        "secret.phone_keys_register" => {
            keys(params, &["deposit_pub", "approval_pub"], &[])?;
            let deposit_pub = hex(text(params, "deposit_pub")?, 32)?;
            let approval_hex = text(params, "approval_pub")?;
            let bytes = match approval_hex.len() {
                len if len == 2 * agent_secret::P256_APPROVAL_PUBLIC_KEY_BYTES => {
                    agent_secret::P256_APPROVAL_PUBLIC_KEY_BYTES
                }
                len if allow_rsa && len == 2 * agent_secret::RSA_APPROVAL_PUBLIC_KEY_BYTES => {
                    agent_secret::RSA_APPROVAL_PUBLIC_KEY_BYTES
                }
                _ => return Err(SecretError::InvalidParams),
            };
            let approval_pub = hex(approval_hex, bytes)?;
            agent_secret::validate_approval_key(&approval_pub)?;
            Ok(PhoneOperation::Register {
                deposit_pub,
                approval_pub,
            })
        }
        DEPOSIT_OP => {
            let keys = |required: &[&str], optional: &[&str]| {
                keys_with_extra(params, required, optional, replacing.then_some("replaces"))
            };
            let kind = text(params, "kind")?;
            let programs_only = kind == "agent_api_key" && params.get("programs_only").is_some();
            let (fields, location) = match kind {
                "agent_api_key" if programs_only => {
                    keys(
                        &[
                            "deposit_id",
                            "member_id",
                            "name",
                            "kind",
                            "programs_only",
                            "enc_b64url",
                            "ciphertext_b64url",
                        ],
                        &[],
                    )?;
                    if params["programs_only"] != true {
                        return Err(SecretError::InvalidParams);
                    }
                    (Value::Null, None)
                }
                "local_program" => {
                    keys(
                        &[
                            "deposit_id",
                            "member_id",
                            "name",
                            "kind",
                            "program",
                            "use",
                            "targets",
                            "enc_b64url",
                            "ciphertext_b64url",
                        ],
                        &[],
                    )?;
                    (
                        json!({"program": text(params, "program")?, "use": text(params, "use")?, "targets": params["targets"]}),
                        None,
                    )
                }
                "agent_api_key" => {
                    let extended = params.get("rules").is_some();
                    keys(
                        &[
                            "deposit_id",
                            "member_id",
                            "name",
                            "kind",
                            if extended { "rules" } else { "host" },
                            "location",
                            "enc_b64url",
                            "ciphertext_b64url",
                        ],
                        if extended { &[] } else { &["path_prefix"] },
                    )?;
                    let fields = if extended {
                        json!({"rules": params["rules"]})
                    } else {
                        let mut fields = json!({"host": text(params, "host")?});
                        if params.get("path_prefix").is_some() {
                            fields["path_prefix"] = json!(text(params, "path_prefix")?);
                        }
                        fields
                    };
                    (fields, Some(text(params, "location")?))
                }
                "site_login" => {
                    let extended = params.get("origins").is_some();
                    keys(
                        &[
                            "deposit_id",
                            "member_id",
                            "name",
                            "kind",
                            if extended { "origins" } else { "origin" },
                            "enc_b64url",
                            "ciphertext_b64url",
                        ],
                        &[],
                    )?;
                    (
                        if extended {
                            json!({"origins": params["origins"]})
                        } else {
                            json!({"origin": text(params, "origin")?})
                        },
                        None,
                    )
                }
                _ => return Err(SecretError::InvalidParams),
            };
            let name = text(params, "name")?;
            agent_secret::validate_name(name)?;
            let scope = if programs_only {
                SecretScope::ProgramsOnly
            } else {
                SecretScope::from_input(kind, &fields, location)?
            };
            let deposit_id = text(params, "deposit_id")?;
            if !valid_ulid(deposit_id) {
                return Err(SecretError::InvalidParams);
            }
            let member_id = text(params, "member_id")?;
            if !credentials_core::federation::valid_member_id(member_id) {
                return Err(SecretError::InvalidParams);
            }
            let enc = base64(text(params, "enc_b64url")?)?;
            if enc.len() != 32 {
                return Err(SecretError::InvalidParams);
            }
            let ciphertext = base64(text(params, "ciphertext_b64url")?)?;
            if ciphertext.len() > MAX_DEPOSIT_CIPHERTEXT {
                return Err(SecretError::LimitExceeded);
            }
            Ok(PhoneOperation::Deposit(PhoneDeposit {
                deposit_id: deposit_id.to_owned(),
                member_id: member_id.to_owned(),
                name: name.to_owned(),
                scope,
                enc,
                ciphertext,
            }))
        }
        OP_ACCESS_APPROVE => {
            keys(params, &["envelope_b64url", "signature_b64url"], &[])?;
            let envelope = base64(text(params, "envelope_b64url")?)?;
            let signature = base64(text(params, "signature_b64url")?)?;
            Ok(PhoneOperation::AccessApprove {
                envelope,
                signature,
            })
        }
        "secret.approve" | DELETE_OP if params.get("envelope_b64url").is_some() => {
            keys(
                params,
                &["envelope_b64url", "signature_b64url"],
                match method {
                    "secret.approve" => &["card_ref", "digests"],
                    _ => &[],
                },
            )?;
            let envelope = base64(text(params, "envelope_b64url")?)?;
            let signature = base64(text(params, "signature_b64url")?)?;
            let card_ref = card_ref(params)?;
            Ok(match method {
                "secret.approve" => PhoneOperation::Approve {
                    envelope,
                    signature,
                    digests: params.get("digests").map(text_list).transpose()?,
                    card_ref: card_ref.map(str::to_owned),
                },
                _ => PhoneOperation::DeleteCommit {
                    envelope,
                    signature,
                },
            })
        }
        DELETE_OP => parse_delete_request(params),
        REVOKE_OP if params.get("shown").is_some() => {
            let params: shown_revoke::ShownParams =
                serde_json::from_value(params.clone()).map_err(|_| SecretError::InvalidParams)?;
            if !params.shown.is_valid() {
                return Err(SecretError::InvalidParams);
            }
            Ok(PhoneOperation::ShownRevoke(params.shown))
        }
        REVOKE_OP => {
            keys(params, &["grant_id"], &[])?;
            let grant_id = text(params, "grant_id")?;
            // A local grant id is a ULID; a fleet grant id is the record id, 32 lowercase
            // hex digits. The vault answers not_found for a fleet id until it
            // uses fleet permissions.
            if !valid_ulid(grant_id) && !is_fleet_record_id(grant_id) {
                return Err(SecretError::InvalidParams);
            }
            Ok(PhoneOperation::Revoke {
                grant_id: grant_id.to_owned(),
            })
        }
        _ => Err(SecretError::InvalidParams),
    }
}

fn parse_delete_request(params: &Value) -> Result<PhoneOperation, SecretError> {
    if params.get("computer").is_none() && params.get("items").is_none() {
        keys(params, &["name"], &[])?;
        let name = text(params, "name")?;
        agent_secret::validate_name(name)?;
        return Ok(PhoneOperation::DeleteRequest {
            name: name.to_owned(),
        });
    }

    keys(params, &["name", "computer", "items"], &[])?;
    let name = text(params, "name")?;
    agent_secret::validate_name(name)?;
    let computer = text(params, "computer")?;
    if !computer
        .strip_prefix(MEMBER_ID_PREFIX)
        .is_some_and(is_lower_hex_16_bytes)
    {
        return Err(SecretError::InvalidParams);
    }
    let mut items = params["items"]
        .as_array()
        .filter(|items| SyncResolveCandidate::valid_count(items.len()))
        .ok_or(SecretError::InvalidParams)?
        .iter()
        .map(|item| {
            keys(item, &["item_id", "version"], &[])?;
            Ok(SyncResolveCandidate {
                item_id: text(item, "item_id")?.to_owned(),
                version: item["version"].as_u64().ok_or(SecretError::InvalidParams)?,
            })
        })
        .collect::<Result<Vec<_>, SecretError>>()?;
    items.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
    if !valid_sync_items(&items) {
        return Err(SecretError::InvalidParams);
    }
    Ok(PhoneOperation::DeleteElsewhereRequest {
        name: name.to_owned(),
        computer: computer.to_owned(),
        items,
    })
}

fn is_fleet_record_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
#[path = "secret_phone_tests.rs"]
mod tests;
