//! Basal's install-time consent and flow-only release boundary.
use super::*;
use credentials_core::agent_secret;
use credentials_core::catalog::PROVIDER_CATALOG;
use credentials_core::secret::SecretString;
use credentials_core::store::{
    flow_entries::EntryFlowError, EntryApprovalSelector, EntryFlowUse, SecretUseOutcome,
};
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalParams {
    name: String,
    flow: FlowIdentity,
    target: Target,
    methods: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present_selector")]
    provider: Option<String>,
    #[serde(default, deserialize_with = "present_selector")]
    credential: Option<String>,
    #[serde(default, deserialize_with = "present_selector")]
    connect_ref: Option<String>,
}

fn present_selector<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UseParams {
    #[serde(default, deserialize_with = "present_selector")]
    name: Option<String>,
    #[serde(default, deserialize_with = "present_selector")]
    provider: Option<String>,
    stamp: Value,
    target: ReleaseTarget,
    method: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ReleaseTarget {
    Http(ReleaseHttpTarget),
    Login(LoginTarget),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseHttpTarget {
    scheme: String,
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    path: String,
    #[serde(default, deserialize_with = "present_selector")]
    query: Option<String>,
}

enum FlowUse {
    Named(SecretFlowUse),
    Entry(EntryFlowUse),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeParams {
    flow_install_id: String,
    flow_version: Option<u64>,
}

fn admitted(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "basal")
}

fn invalid(store: &EncryptedStore, error: ValidationError) -> UseAnswer {
    store.record_secret_use_refusal(
        SecretSender::Basal,
        None,
        if error == ValidationError::LimitExceeded {
            "limit"
        } else {
            "grammar"
        },
    );
    match error {
        ValidationError::InvalidParams => UseAnswer::InvalidParams,
        ValidationError::LimitExceeded => UseAnswer::Reply(SecretError::LimitExceeded.body()),
    }
}

fn outcome(
    store: &Arc<EncryptedStore>,
    result: Result<SecretUseOutcome, SecretError>,
) -> UseAnswer {
    match result {
        Ok(outcome) => {
            if let Some((id, now)) = outcome.last_use {
                let store = Arc::clone(store);
                tokio::task::spawn_blocking(move || store.secret_use_last_use(&id, now));
            }
            UseAnswer::Reply(outcome.reply)
        }
        Err(SecretError::InvalidParams) => invalid(store, ValidationError::InvalidParams),
        Err(error) => UseAnswer::Reply(error.body()),
    }
}

pub fn serve_approval(
    store: &Arc<EncryptedStore>,
    principal: Option<&Principal>,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    if !admitted(principal) {
        return UseAnswer::Reply(SecretError::NotFound.body());
    }
    match parse_approval(store, params, false) {
        Ok((call, None)) => outcome(store, store.secret_request_flow_approval(&call, clock)),
        Ok((call, Some(selector))) => {
            match store.request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, clock) {
                Ok(reply) => UseAnswer::Reply(reply),
                Err(EntryFlowError::Secret(SecretError::InvalidParams)) => {
                    invalid(store, ValidationError::InvalidParams)
                }
                Err(error) => UseAnswer::Reply(error.body()),
            }
        }
        Err(answer) => answer,
    }
}

/// `secret.request_flow_approval` forwarded by `asking_member`, a paired computer whose
/// basal asked its own vault. The params are parsed exactly as a local request's; the
/// pending request records the asker, so its approval grants that computer's flow only.
/// The caller must have authenticated `asking_member` and checked its `secret_use`
/// member grant.
pub fn serve_approval_forwarded(
    store: &Arc<EncryptedStore>,
    asking_member: &str,
    pairing_id: &str,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    match parse_approval(store, params, true) {
        Ok((call, _)) => outcome(
            store,
            store.secret_request_flow_approval_from(&call, asking_member, pairing_id, clock),
        ),
        Err(answer) => answer,
    }
}

fn parse_approval(
    store: &EncryptedStore,
    params: &Value,
    forwarded: bool,
) -> Result<(SecretFlowApproval, Option<EntryApprovalSelector>), UseAnswer> {
    let parsed: ApprovalParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(_) => return Err(invalid(store, ValidationError::InvalidParams)),
    };
    let target = match parsed.target.into_use_target() {
        Ok(target) => target,
        Err(error) => return Err(invalid(store, error)),
    };
    let has_selector = parsed.provider.is_some() || parsed.credential.is_some();
    let validation = (|| {
        validate_name(&parsed.name)?;
        parsed.flow.validate()?;
        // The statement encoder embeds the flow id in a JSON object beside its own tag, so
        // a flow id holding the statement's `v` value is refused at grammar rather than
        // left to whoever encodes it.
        if agent_secret::flow_id_is_v1_statement_tag(&parsed.flow.flow_id)
            || (forwarded && agent_secret::flow_id_is_v2_statement_tag(&parsed.flow.flow_id))
        {
            return Err(ValidationError::InvalidParams);
        }
        agent_secret::validate_credential_flow_id(&parsed.flow.flow_id, has_selector)?;
        target.validate()?;
        if (forwarded && has_entry_approval_params(params))
            || (parsed.provider.is_some() && parsed.credential.is_some())
            || (parsed.connect_ref.is_some() && parsed.provider.is_none())
            || (has_selector && !matches!(&target, UseTarget::ApiKey { .. }))
        {
            return Err(ValidationError::InvalidParams);
        }
        // Even a null methods key is forbidden for a login target.
        if matches!(target, UseTarget::SiteLogin { .. }) && params.get("methods").is_some() {
            return Err(ValidationError::InvalidParams);
        }
        validate_flow_methods(&target, parsed.methods.as_deref())
    })();
    match validation {
        Ok(methods) => Ok((
            SecretFlowApproval {
                name: parsed.name,
                flow: parsed.flow,
                target,
                methods,
            },
            match (parsed.provider, parsed.credential) {
                (Some(provider), _) => Some(EntryApprovalSelector::Provider {
                    provider,
                    connect_ref: parsed.connect_ref,
                }),
                (_, Some(id)) => Some(EntryApprovalSelector::Credential(id)),
                _ => None,
            },
        )),
        Err(error) => Err(invalid(store, error)),
    }
}

fn has_entry_approval_params(params: &Value) -> bool {
    ["provider", "credential", "connect_ref"]
        .iter()
        .any(|key| params.get(*key).is_some())
}

pub(crate) fn is_local_entry_call(call: &crate::federation::remote_read::SecretCall<'_>) -> bool {
    use crate::federation::remote_read::SecretCall;
    match call {
        SecretCall::RequestFlowApproval(params) => has_entry_approval_params(params),
        SecretCall::Use {
            sender: SecretSender::Basal,
            call,
        } => call.get("provider").is_some() || call.get("name").is_none(),
        _ => false,
    }
}

fn valid_query(query: &str) -> bool {
    query
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'#')
}

/// A name grant does not match the query, so the receiving vault need not understand it.
pub(crate) fn strip_forwarded_name_query(params: &Value) -> Result<Option<Value>, ()> {
    if params.get("name").is_none() || params.get("provider").is_some() {
        return Ok(None);
    }
    let Some(query) = params.get("target").and_then(|target| target.get("query")) else {
        return Ok(None);
    };
    if params["target"].get("path").is_none() || !query.as_str().is_some_and(valid_query) {
        return Err(());
    }
    let mut params = params.clone();
    if let Some(target) = params["target"].as_object_mut() {
        target.remove("query");
    }
    Ok(Some(params))
}

// Admission is performed by secret_use::serve before entering the flow parser.
pub(super) fn serve_use(
    store: &Arc<EncryptedStore>,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    match parse_use(store, params) {
        Ok(FlowUse::Named(call)) => outcome(store, store.secret_flow_use(&call, clock)),
        Ok(FlowUse::Entry(call)) => {
            // The local secret dispatcher is already on a blocking worker for vault I/O.
            // A token read may wait for a mint already started by another caller.
            let result = tokio::runtime::Handle::current().block_on(store.use_flow_entry(
                &call,
                PROVIDER_CATALOG,
                clock,
            ));
            UseAnswer::Reply(result.unwrap_or_else(EntryFlowError::body))
        }
        Err(answer) => answer,
    }
}

/// A flow run forwarded by a paired computer, whose release crosses back sealed. See
/// [`super::serve_forwarded`] for the caller's duties.
pub(super) fn serve_use_forwarded<E>(
    store: &Arc<EncryptedStore>,
    params: &Value,
    request: &ReleaseRequest<'_>,
    seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
    clock: impl Fn() -> i64,
) -> ForwardedUseAnswer<E> {
    match parse_use(store, params) {
        Ok(FlowUse::Named(call)) => {
            forwarded_answer(store.secret_flow_use_sealed(&call, request, seal, clock))
        }
        Ok(FlowUse::Entry(_)) => {
            store.record_secret_use_refusal(SecretSender::Basal, None, "not_found");
            ForwardedUseAnswer::Reply(SecretError::NotFound.body())
        }
        Err(answer) => answer.into(),
    }
}

fn parse_use(store: &EncryptedStore, params: &Value) -> Result<FlowUse, UseAnswer> {
    if params.is_object() && params.get("name").is_some() == params.get("provider").is_some() {
        store.record_secret_use_refusal(SecretSender::Basal, None, "invalid_request");
        return Err(UseAnswer::Reply(EntryFlowError::InvalidRequest.body()));
    }
    let parsed: UseParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(_) => return Err(invalid(store, ValidationError::InvalidParams)),
    };
    let (target, query) = match parsed.target {
        ReleaseTarget::Http(t) => (
            UseTarget::ApiKey {
                scheme: t.scheme,
                host: t.host,
                port: t.port,
                path: t.path,
            },
            t.query.map(SecretString::new),
        ),
        ReleaseTarget::Login(t) => (UseTarget::SiteLogin { origin: t.origin }, None),
    };
    let validation = (|| {
        if let Some(name) = &parsed.name {
            validate_name(name)?;
        }
        if query
            .as_ref()
            .is_some_and(|query| !valid_query(query.expose()))
            || (parsed.provider.is_some()
                && (!matches!(target, UseTarget::ApiKey { .. }) || parsed.method.is_none()))
        {
            return Err(ValidationError::InvalidParams);
        }
        target.validate()?;
        if matches!(target, UseTarget::SiteLogin { .. }) && params.get("method").is_some() {
            return Err(ValidationError::InvalidParams);
        }
        let methods = parsed.method.as_ref().map(std::slice::from_ref);
        validate_flow_methods(&target, methods)?;
        Ok(())
    })();
    if let Err(error) = validation {
        return Err(invalid(store, error));
    }
    let stamp: ScopeStamp = match serde_json::from_value(parsed.stamp) {
        Ok(stamp) => stamp,
        Err(error) if error.to_string().starts_with("missing field ") => {
            store.record_secret_use_refusal(SecretSender::Basal, None, "unmapped");
            return Err(UseAnswer::Reply(SecretError::NotFound.body()));
        }
        Err(_) => return Err(invalid(store, ValidationError::InvalidParams)),
    };
    if stamp.scope_epoch > MAX_SECRET_JSON_INTEGER
        || stamp
            .parent
            .as_ref()
            .is_some_and(|p| p.scope_epoch > MAX_SECRET_JSON_INTEGER)
        || stamp
            .attributes
            .flow_version
            .is_some_and(|v| v > MAX_SECRET_JSON_INTEGER)
    {
        return Err(invalid(store, ValidationError::InvalidParams));
    }
    let attributes = stamp.attributes;
    let (Some(flow_id), Some(version), Some(code_hash), Some(install_id)) = (
        attributes.flow_id,
        attributes.flow_version,
        attributes.flow_code_hash,
        attributes.flow_install_id,
    ) else {
        store.record_secret_use_refusal(SecretSender::Basal, None, "flow_identity");
        return Err(UseAnswer::Reply(SecretError::NotFound.body()));
    };
    let flow = FlowIdentity {
        flow_id,
        version,
        code_hash,
        install_id,
    };
    if let Some(name) = parsed.name {
        return Ok(FlowUse::Named(SecretFlowUse {
            name,
            flow,
            target,
            method: parsed.method,
        }));
    }
    match (parsed.provider, target, parsed.method) {
        (
            Some(provider),
            UseTarget::ApiKey {
                scheme,
                host,
                port,
                path,
            },
            Some(method),
        ) => Ok(FlowUse::Entry(EntryFlowUse {
            provider,
            flow,
            scheme,
            host,
            port,
            path,
            query,
            method,
        })),
        _ => Err(invalid(store, ValidationError::InvalidParams)),
    }
}

pub fn serve_revoke(
    store: &Arc<EncryptedStore>,
    principal: Option<&Principal>,
    params: &Value,
) -> UseAnswer {
    if !admitted(principal) {
        return UseAnswer::Reply(SecretError::NotFound.body());
    }
    match parse_revoke(store, params) {
        Ok(parsed) => {
            revoked(store.revoke_flow_grants(&parsed.flow_install_id, parsed.flow_version))
        }
        Err(answer) => answer,
    }
}

pub(crate) fn revoke_only_local_entries(
    store: &EncryptedStore,
    params: &Value,
) -> Result<usize, SecretError> {
    // A malformed call cannot remove entries. Leave its validation and refusal
    // diagnostics to the home, as for a forwarded agent-secret revoke.
    let Ok(parsed) = checked_revoke_params(params) else {
        return Ok(0);
    };
    store.revoke_local_entry_flow_grants(&parsed.flow_install_id, parsed.flow_version)
}

/// `secret.revoke_flow_grants` forwarded by `asking_member`, a paired computer whose
/// basal uninstalled a flow. It removes only that computer's grants and requests for
/// the flow; the same flow identity's grants on the home or on another computer stay.
/// The caller must have authenticated `asking_member` and checked its `secret_use`
/// member grant.
pub fn serve_revoke_forwarded(
    store: &Arc<EncryptedStore>,
    asking_member: &str,
    pairing_id: &str,
    params: &Value,
) -> UseAnswer {
    match parse_revoke(store, params) {
        Ok(parsed) => revoked(store.revoke_flow_grants_from(
            &parsed.flow_install_id,
            parsed.flow_version,
            asking_member,
            pairing_id,
        )),
        Err(answer) => answer,
    }
}

fn revoked(result: Result<usize, SecretError>) -> UseAnswer {
    UseAnswer::Reply(match result {
        Ok(grants) => json!({"status":"revoked", "grants":grants}),
        Err(error) => error.body(),
    })
}

fn parse_revoke(store: &EncryptedStore, params: &Value) -> Result<RevokeParams, UseAnswer> {
    checked_revoke_params(params).map_err(|error| invalid(store, error))
}

fn checked_revoke_params(params: &Value) -> Result<RevokeParams, ValidationError> {
    let parsed: RevokeParams =
        serde_json::from_value(params.clone()).map_err(|_| ValidationError::InvalidParams)?;
    if !(1..=256).contains(&parsed.flow_install_id.len())
        || !parsed
            .flow_install_id
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b))
        || parsed
            .flow_version
            .is_some_and(|v| !(1..=MAX_SECRET_JSON_INTEGER).contains(&v))
        || (params.get("flow_version").is_some() && parsed.flow_version.is_none())
        // The key set is closed: only `flow_install_id` and `flow_version` are allowed, and
        // a present `flow_version: null` is refused rather than treated as omitted.
        || params.as_object().is_some_and(|object| {
            object
                .keys()
                .any(|key| !matches!(key.as_str(), "flow_install_id" | "flow_version"))
        })
    {
        return Err(ValidationError::InvalidParams);
    }
    Ok(parsed)
}
