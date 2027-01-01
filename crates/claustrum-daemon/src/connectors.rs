//! The vault's non-secret account and key connector inventory.

use std::collections::BTreeMap;
use std::sync::Arc;

use credentials_core::{
    catalog::{connector_metadata, CatalogKeyKind, TokenKeyProvider, PROVIDER_CATALOG},
    fusiform_providers::fusiform_providers,
    plan_detection::{effective_plan, DetectedPlan},
    record::{RecordIdentity, RecordState},
    refresh_adapters::mcp,
    store::{Condition, EncryptedStore, LostLogin, StoreOpError},
    ListAuthMethod, PermissionHolder,
};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, FrameType};
use tokio::sync::mpsc;

use crate::{
    admin_surface::{AdminSurface, ConnectorAdmission as Admission},
    manage_phone::ModuleNames,
    read_surface::{
        project_inventory_provider, InventoryProviderProjection, ReadError, ReadSurface,
    },
    ModuleError,
};

const MAX_CONNECTOR_NAME_CHARS: usize = 80;
const MAX_CONNECTOR_IDENTITY_BYTES: usize = 254;

// (Model Catalog provider id, effective tier, display name)
const PLAN_NAMES: &[(&str, &str, &str)] = &[
    ("anthropic", "pro", "Pro"),
    ("anthropic", "max_5x", "Max 5x"),
    ("anthropic", "max_20x", "Max 20x"),
    ("anthropic", "enterprise", "Enterprise"),
    ("openai", "free", "Free"),
    ("openai", "go", "Go"),
    ("openai", "plus", "Plus"),
    ("openai", "pro_100", "Pro Lite"),
    ("openai", "pro_200", "Pro"),
    ("openai", "pro_500", "Pro Max"),
    ("openai", "edu", "Edu"),
    ("openai", "enterprise", "Enterprise"),
    ("google", "ultra_5x", "AI Ultra"),
    ("xai", "premium", "Premium"),
    ("xai", "free", "Free"),
    ("xai", "supergrok", "SuperGrok"),
    ("xai", "supergrok_lite", "SuperGrok Lite"),
    ("xai", "supergrok_heavy", "SuperGrok Heavy"),
    ("xai", "supergrok_plus", "SuperGrok Plus"),
    ("xai", "x_premium", "X Premium"),
    ("xai", "x_premium_plus", "X Premium+"),
    ("meta", "power_usage", "Power usage"),
    ("kimi-code-plan-global", "allegro", "Allegro"),
    ("ollama-cloud", "free", "Free"),
    ("opencode-go", "go", "Go"),
];

fn plan_name(provider_id: &str, tier: &str) -> Option<&'static str> {
    PLAN_NAMES
        .iter()
        .find_map(|&(provider, tag, name)| (provider == provider_id && tag == tier).then_some(name))
}

pub(crate) fn is_op(method: &str) -> bool {
    matches!(method, "connectors.list" | "connectors.watch")
}

pub(crate) async fn serve(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<AdminSurface>,
    method: &str,
    params: &Value,
) -> Result<(), ModuleError> {
    if method == "connectors.watch" {
        open_watch(
            header,
            writer.clone(),
            Arc::clone(surface),
            Arc::clone(admin),
            params.clone(),
        );
        return Ok(());
    }
    if !admit(header, writer, admin).await? {
        return Ok(());
    }
    if !params.as_object().is_some_and(|params| params.is_empty()) {
        return crate::invalid_params(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "connectors parameters must be an empty object",
        )
        .await;
    }
    let paired_device = matches!(
        admin.route_caller(header.channel),
        crate::federation::RouteCaller::Phone(_)
    );
    let surface = Arc::clone(surface);
    let reply = tokio::task::spawn_blocking(move || {
        list_with_holders(surface.store(), surface.watches.charge_basis_now())
    })
    .await
    .unwrap_or(Err(ReadError::StoreError));
    let body = match reply {
        Ok((mut reply, _, holders)) => {
            if paired_device {
                let modules = if names_a_module(&reply, &holders) {
                    let deadline =
                        tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE;
                    crate::manage_phone::read_module_names(admin.home().outbound(), deadline).await
                } else {
                    ModuleNames::default()
                };
                attach_permission_labels(&mut reply, &holders, &modules);
            }
            reply
        }
        Err(code) => json!({"error":{"code":code,"class":code.class()}}),
    };
    crate::send_route_result(writer, header, crate::wrap_result(body)).await
}

/// Whether a row lists a permission held by a module, whose name only the daemon's
/// `catalog.list` has.
fn names_a_module(reply: &Value, holders: &BTreeMap<String, PermissionHolder>) -> bool {
    permission_ids(reply).any(|id| {
        holders
            .get(id)
            .is_some_and(|holder| holder.principal_kind == "reserved" && holder.label.is_none())
    })
}

fn permission_ids(reply: &Value) -> impl Iterator<Item = &str> {
    reply["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|row| row["permissions"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
}

/// Give each row `permission_labels`: one `{id, label}` for each id in its
/// `permissions`, in the same order, labelled as the confirmation names the permission's
/// holder. Only the listing on a paired phone's or desktop app's route carries it.
pub(crate) fn attach_permission_labels(
    reply: &mut Value,
    holders: &BTreeMap<String, PermissionHolder>,
    modules: &ModuleNames,
) {
    for row in reply["rows"].as_array_mut().into_iter().flatten() {
        let labels: Vec<Value> = row["permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|id| {
                // The holders come from the same store snapshot as the rows, so
                // every listed id has one.
                let holder = holders.get(id)?;
                Some(json!({"id":id, "label":crate::manage_phone::permission_label(holder, modules)}))
            })
            .collect();
        row["permission_labels"] = json!(labels);
    }
}

fn open_watch(
    header: EnvelopeHeader,
    writer: mpsc::Sender<Frame>,
    surface: Arc<ReadSurface>,
    admin: Arc<AdminSurface>,
    params: Value,
) {
    let admission = admin.connector_admission(header.channel, header.epoch);
    if matches!(admission, Admission::Allowed)
        && params.as_object().is_some_and(|params| params.is_empty())
    {
        if !surface
            .watches
            .open_connectors(Arc::clone(&surface), writer.clone(), header, admin)
        {
            tokio::spawn(async move {
                let _ = crate::watch_scoped::refusal(
                    &writer,
                    header,
                    FrameType::Response,
                    ReadError::NotFound,
                )
                .await;
            });
        }
        return;
    }
    // Refusal output must not block ingress: a following cancellation, route close,
    // or drain still needs to run while the route's response lane is backpressured.
    tokio::spawn(async move {
        if matches!(answer_admission(header, &writer, admission).await, Ok(true)) {
            let _ = crate::invalid_params(
                &writer,
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                "connectors parameters must be an empty object",
            )
            .await;
        }
    });
}

pub(crate) async fn admit(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    admin: &AdminSurface,
) -> Result<bool, ModuleError> {
    answer_admission(
        header,
        writer,
        admin.connector_admission(header.channel, header.epoch),
    )
    .await
}

async fn answer_admission(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    admission: Admission,
) -> Result<bool, ModuleError> {
    match admission {
        Admission::Allowed => {}
        Admission::PhoneOff => {
            crate::send_route_result(
                writer,
                header,
                crate::wrap_result(
                    json!({"error":{"code":"phone_access_off","class":"permanent"}}),
                ),
            )
            .await?;
            return Ok(false);
        }
        Admission::PhoneRefused => {
            crate::send_route_result(writer, header, crate::uniform_not_found()).await?;
            return Ok(false);
        }
        Admission::PhoneScopeRefused => {
            crate::send_route_error(writer, header.ver, header.channel, header.epoch, header.corr, "permissions_operator_required", "permissions operations need reserved:cingulate or the local operator's direct route").await?;
            return Ok(false);
        }
        Admission::Denied => {
            crate::send_operator_carrier_required(writer, header).await?;
            return Ok(false);
        }
    }
    Ok(true)
}

fn category(groups: &[String], catalog: Option<&str>) -> Option<String> {
    for (names, category) in [
        (
            &["llm-provider", "llm-gateway", "media-provider"][..],
            "ai_models",
        ),
        (&["embedding-provider"][..], "embeddings"),
        (&["web-search"][..], "search"),
        (&["cloud-infrastructure"][..], "infrastructure"),
        (&["connector"][..], "connector"),
        (&["chat-bot"][..], "chat_bot"),
    ] {
        if groups.iter().any(|group| names.contains(&group.as_str())) {
            return Some(category.to_owned());
        }
    }
    catalog.map(str::to_owned)
}

struct ConnectorIdentity<'a> {
    id: &'a str,
    kind: &'a str,
    incarnation: &'a str,
    provider_ids: &'a [String],
}

fn catalog_connector_name(name: &str) -> &str {
    name.strip_suffix(" (API Key)").unwrap_or(name)
}

fn model_catalog_name(provider_ids: &[String]) -> Option<&'static str> {
    provider_ids.iter().find_map(|id| {
        fusiform_providers()
            .iter()
            .find(|provider| &provider.id == id)
            .map(|provider| provider.name.as_str())
    })
}

/// The catalog's token-key entry for a `token_key` row.
pub(crate) fn token_key_provider(id: &str, kind: &str) -> Option<&'static TokenKeyProvider> {
    (kind == "token_key")
        .then(|| {
            PROVIDER_CATALOG
                .inventory_provider(id, None, CatalogKeyKind::TokenKey)
                .token_key
        })
        .flatten()
}

/// A row's `name`: the catalog's name for it, else the Model Catalog name of one
/// of its providers, else its id, cut to [`MAX_CONNECTOR_NAME_CHARS`]. Also the
/// catalog's category for a login.
pub(crate) fn row_name(
    id: &str,
    kind: &str,
    token_key: Option<&TokenKeyProvider>,
    provider_ids: &[String],
) -> (String, Option<&'static str>) {
    let (name, catalog_category) = if kind == "token_key" {
        (token_key.map(|provider| provider.display_name), None)
    } else if let Some(provider) = field_key_provider(id, kind) {
        (Some(provider.display_name), None)
    } else {
        connector_metadata(id)
    };
    let name = name
        .map(catalog_connector_name)
        .or_else(|| model_catalog_name(provider_ids))
        .unwrap_or(id);
    (
        name.chars().take(MAX_CONNECTOR_NAME_CHARS).collect(),
        catalog_category,
    )
}

fn field_key_provider(
    id: &str,
    kind: &str,
) -> Option<&'static credentials_core::catalog::FieldKeyProvider> {
    if kind != "api_key" {
        return None;
    }
    credentials_core::catalog::field_key_provider_for_credential(id)
}

/// The vendor and name of a gateway row, from the service part of its id
/// (`apikey:<vendor>-gw-<name>[:<label>]`).
pub(crate) fn gateway_vendor_and_name(id: &str) -> Option<(&str, &str)> {
    id.split(':').nth(1).and_then(|s| s.split_once("-gw-"))
}

/// A row's `label`: the part of its id after the second `:`, when there is one.
fn row_label(id: &str) -> Option<&str> {
    id.splitn(3, ':').nth(2).filter(|label| !label.is_empty())
}

/// The display name of a plan tier on a row, as its `plan.name` shows it.
fn tier_name(
    kind: &str,
    provider: &InventoryProviderProjection,
    provider_ids: &[String],
    tier: &str,
) -> Option<&'static str> {
    match (kind != "token_key").then_some(provider) {
        Some(InventoryProviderProjection::Provider { catalog, .. }) if catalog.catalogued => {
            provider
                .fusiform_provider_id()
                .and_then(|id| plan_name(id, tier))
        }
        _ => provider_ids.iter().find_map(|id| plan_name(id, tier)),
    }
}

/// How `connectors.list` names one row, for text a person reads about that row
/// somewhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RowWords {
    /// The row's `name`. It is the id itself when nothing else names the row.
    pub(crate) name: String,
    pub(crate) label: Option<String>,
    /// The display name of the plan tier asked about, when the row's catalog has one.
    pub(crate) plan_name: Option<&'static str>,
}

impl RowWords {
    /// Whether the row has a name other than its id.
    pub(crate) fn named(&self, id: &str) -> bool {
        self.name
            != id
                .chars()
                .take(MAX_CONNECTOR_NAME_CHARS)
                .collect::<String>()
    }
}

/// The `name`, `label` and, for `tier`, the plan name the `connectors.list` row for
/// `id` shows. `None` when the list has no row for `id`.
pub(crate) fn row_words(
    store: &EncryptedStore,
    id: &str,
    tier: Option<&str>,
) -> Result<Option<RowWords>, StoreOpError> {
    let inventory = store.connector_inventory()?;
    let local = inventory.local.iter().map(|entry| {
        let record = &entry.record;
        (
            record.id.as_str(),
            record.kind,
            record.incarnation.as_str(),
            record.provider_ids.as_slice(),
            true,
        )
    });
    let remote = inventory.remote.iter().map(|entry| {
        let record = &entry.record.record;
        (
            record.credential_id.as_str(),
            "account",
            record.incarnation.as_str(),
            entry.record.provider_ids.as_slice(),
            false,
        )
    });
    let Some((id, kind, incarnation, provider_ids, is_local)) =
        local.chain(remote).find(|(row, ..)| *row == id)
    else {
        return Ok(None);
    };
    let provider = project_inventory_provider(
        id,
        incarnation,
        None,
        &inventory.providers,
        &inventory.gateways,
    );
    Ok(Some(words(
        id,
        kind,
        provider_ids,
        (&provider, is_local),
        tier,
    )))
}

/// The one line that names the saved key `id` as `connectors.list` shows it. Unlike
/// [`row_words`], it opens that record alone, not the whole inventory. `None` when the list
/// has no local row for `id`, or when its record cannot be opened.
pub(crate) fn saved_key_text(
    store: &EncryptedStore,
    id: &str,
) -> Result<Option<String>, StoreOpError> {
    let Some(naming) = store.connector_naming(id)? else {
        return Ok(None);
    };
    // Registered providers decide a plan's name only, and this line shows no plan.
    let provider = project_inventory_provider(id, &naming.incarnation, None, &[], &naming.gateways);
    let words = words(
        id,
        naming.kind,
        &naming.provider_ids,
        (&provider, true),
        None,
    );
    Ok(Some(crate::manage_phone::row_text(Some(&words), id)))
}

/// Name one row from its plain facts.
fn words(
    id: &str,
    kind: &str,
    provider_ids: &[String],
    (provider, is_local): (&InventoryProviderProjection, bool),
    tier: Option<&str>,
) -> RowWords {
    // A company gateway row is titled by its `gateway.name`, as `list` shows it.
    let gateway = match (is_local && kind != "token_key", provider) {
        (true, InventoryProviderProjection::Gateway(_)) => gateway_vendor_and_name(id),
        _ => None,
    };
    let name = match gateway {
        Some((_, name)) => name.to_owned(),
        None => row_name(id, kind, token_key_provider(id, kind), provider_ids).0,
    };
    let plan_name = tier.and_then(|tier| tier_name(kind, provider, provider_ids, tier));
    RowWords {
        name,
        label: row_label(id).map(str::to_owned),
        plan_name,
    }
}

fn row(
    ConnectorIdentity {
        id,
        kind,
        incarnation,
        provider_ids,
    }: ConnectorIdentity<'_>,
    groups: &[String],
    (state, reason): (&str, Option<String>),
    permissions: Vec<String>,
    extra_setup: Option<Value>,
) -> Value {
    let token_key = token_key_provider(id, kind);
    let (name, catalog_category) = row_name(id, kind, token_key, provider_ids);
    let key_kind = matches!(kind, "api_key" | "token_key");
    let status = match state {
        "active" => "ok",
        "needs_reauth" if key_kind => "key_refused",
        "needs_reauth" => "needs_sign_in",
        "retired" => "signed_out",
        _ => "damaged",
    };
    let mut primary_setup = json!({"step":if key_kind {"key"} else {"sign_in"}, "state":if status == "ok" {"done"} else {"needed"}, "where":"computer"});
    if status != "ok" {
        primary_setup["remedy"] = json!(if key_kind {
            "replace_key"
        } else {
            "sign_in_again"
        });
    }
    let mut setup = vec![primary_setup];
    setup.extend(extra_setup);
    let mut value = json!({
        "id":id, "kind":kind, "incarnation":incarnation,
        "name":name,
        "status":{"state":status}, "permissions":permissions,
        "setup":setup,
    });
    if let Some(label) = row_label(id) {
        value["label"] = json!(label);
    }
    if let Some(provider) = token_key {
        value["provider"] = json!(provider.key);
    } else if let Some(provider) = field_key_provider(id, kind) {
        value["provider"] = json!(provider.key);
    }
    // The stored vault groups, the same values `credential.list_scoped` carries as
    // `categories`. Sorted ascending so a picker can compare rows byte for byte.
    let mut sorted_groups = groups.to_vec();
    sorted_groups.sort();
    value["groups"] = json!(sorted_groups);
    if let Some(category) = category(groups, catalog_category) {
        value["category"] = json!(category);
    }
    if status != "ok" {
        if let Some(reason) = reason {
            value["status"]["reason"] = json!(reason);
        }
    }
    value
}

fn labels(
    row: &mut Value,
    identity: &RecordIdentity,
    operator_plan: Option<String>,
    detected: Option<&DetectedPlan>,
) {
    if let Some(identity) = identity
        .email
        .as_ref()
        .or(identity.org_name.as_ref())
        .filter(|identity| identity.len() <= MAX_CONNECTOR_IDENTITY_BYTES)
    {
        row["identity"] = json!(identity);
    }
    if let (Some(tier), Some(source)) = effective_plan(operator_plan, detected) {
        row["plan"] = json!({"tier":tier,"source":source});
    }
}

fn attach_condition(row: &mut Value, condition: Option<Condition>) {
    if let Some(condition) = condition {
        let mut value = json!({"reason":condition.reason, "since_ms":condition.since_ms});
        if let Some(link) = condition.action_url {
            value["action_url"] = json!(link);
        }
        row["condition"] = value;
    }
}

/// A login that went from here with its computer. `sign_in` holds what `login.start` needs to
/// bring it back under the same id. It is left out when an app can't start that sign-in.
fn lost_login(lost: &LostLogin) -> Value {
    let mut value = json!({
        "id":lost.credential_id, "home_computer":lost.home_member, "lost_at_ms":lost.lost_at_ms,
    });
    if let Some(name) = &lost.computer {
        value["home_computer_name"] = json!(name);
    }
    let provider = lost
        .adapter()
        .and_then(|adapter| crate::login_daemon::provider_to_start(&lost.credential_id, adapter));
    if let Some(provider) = provider {
        value["sign_in"] = json!({"provider":provider});
        // Only a sign-in to a server that the vault has no entry for takes an address.
        if let (mcp::GENERIC_ADAPTER_NAME, Some(resource)) = (provider, &lost.resource) {
            value["sign_in"]["resource"] = json!(resource);
        }
    }
    value
}

pub(crate) fn list(store: &EncryptedStore, now_ms: u64) -> Result<(Value, Option<u64>), ReadError> {
    list_with_holders(store, now_ms).map(|(reply, expiry, _)| (reply, expiry))
}

/// The listing reply, its next charge-basis expiry, and each listed permission's holder.
type Listing = (Value, Option<u64>, BTreeMap<String, PermissionHolder>);

/// [`list`], with the holder of each permission id the rows list.
pub(crate) fn list_with_holders(store: &EncryptedStore, now_ms: u64) -> Result<Listing, ReadError> {
    let mut inventory = store
        .connector_inventory()
        .map_err(|_| ReadError::StoreError)?;
    let holders = std::mem::take(&mut inventory.permission_holders);
    let attach_provider = |row: &mut Value,
                           id: &str,
                           incarnation: &str,
                           provider_ids: &[String],
                           local: bool| {
        // Login adapters supply receiving hosts, not the Fusiform provider id.
        let provider = project_inventory_provider(
            id,
            incarnation,
            None,
            &inventory.providers,
            &inventory.gateways,
        );
        let fusiform_id = provider.fusiform_provider_id();
        let display_provider = (row["kind"] != "token_key").then_some(&provider);
        if let (Some(_), Some(id)) = (display_provider, fusiform_id) {
            row["fusiform_provider_id"] = json!(id);
        }
        let plan_name = row["plan"]["tier"].as_str().and_then(|tier| {
            let kind = row["kind"].as_str().unwrap_or_default();
            tier_name(kind, &provider, provider_ids, tier)
        });
        if let Some(name) = plan_name {
            row["plan"]["name"] = json!(name);
        }
        if let (true, Some(InventoryProviderProjection::Gateway(gateway))) =
            (local, display_provider)
        {
            // The gateway validator matches this service to the stored provider id.
            if let Some((vendor, name)) = gateway_vendor_and_name(id) {
                let settings = &gateway.settings;
                row["gateway"] = json!({
                    "name": name,
                    "vendor": vendor,
                    "base_url": settings.base_url,
                    "auth": settings.auth,
                    "header_names": settings.headers.iter().map(|header| &header.name).collect::<Vec<_>>(),
                });
            }
        }
        fusiform_id
    };
    let mut rows = Vec::new();
    let mut next_expiry = None;
    for entry in inventory.local {
        let record = entry.record;
        let mut value = row(
            ConnectorIdentity {
                id: &record.id,
                kind: record.kind,
                incarnation: &record.incarnation,
                provider_ids: &record.provider_ids,
            },
            &record.categories,
            (record.state.as_str(), entry.auth_reason),
            entry.permissions,
            None,
        );
        if let Some(added_at_ms) = record.created_at_ms {
            value["added_at_ms"] = json!(added_at_ms);
        }
        if let Some(resource) = record.resource {
            value["resource"] = json!(resource);
        }
        if let Some(scopes) = record.scopes {
            value["scopes"] = json!(scopes);
        }
        if let Some(signed_in_at_ms) = record.signed_in_at_ms {
            value["signed_in_at_ms"] = json!(signed_in_at_ms);
        }
        labels(
            &mut value,
            &record.identity,
            record.plan_tier,
            record.detected_plan.as_ref(),
        );
        let fusiform_id = attach_provider(
            &mut value,
            &record.id,
            &record.incarnation,
            &record.provider_ids,
            true,
        );
        let gateway = inventory.gateways.get(&record.id);
        if gateway.is_none_or(|gateway| gateway.incarnation == record.incarnation) {
            let method = gateway
                .map(|_| ListAuthMethod::Gateway)
                .or(record.auth_method);
            let plan_tier = (record.state != RecordState::Corrupt)
                .then(|| value["plan"]["tier"].as_str())
                .flatten();
            if let Some(basis) = inventory.charge_basis.resolve_row(
                &record.id,
                &record.incarnation,
                fusiform_id,
                plan_tier,
                method,
                now_ms,
            ) {
                value["charge_basis"] = json!(basis.basis);
                value["charge_basis_source"] = json!(basis.source);
                if let Some(allowance) = inventory
                    .charge_basis
                    .allowance_for(&record.id, &record.incarnation)
                {
                    value["charge_allowance"] = json!(allowance);
                }
                next_expiry = next_expiry.into_iter().chain(basis.until_ms).min();
            }
        }
        if let Some(ends_at_ms) = record
            .token_ends_at_ms
            .filter(|_| record.kind != "token_key")
        {
            value["token_ends_at_ms"] = json!(ends_at_ms);
        }
        attach_condition(&mut value, entry.condition);
        if let Some(conflict) = entry.sync_conflict {
            value["sync_conflict"] = json!(conflict);
        }
        if let Some(sync) = entry.sync {
            value["sync"] = json!(sync);
        }
        // Only while the login is on its way to another computer. The row stays: this
        // vault serves the token it has until the other one has taken the login.
        if let Some(leaving) = inventory.moving.get(&record.id) {
            value["moving"] = json!({"to": leaving.to, "since_ms": leaving.since_ms});
        }
        // Only on a marked row, never `false`. The row is part of the listing's
        // `version` digest, so setting or clearing the mark wakes watchers.
        if record.this_computer_only {
            value["this_computer_only"] = json!(true);
        }
        rows.push(value);
    }
    for entry in inventory.remote {
        let record = entry.record.record;
        let mut value = row(
            ConnectorIdentity {
                id: &record.credential_id,
                kind: "account",
                incarnation: &record.incarnation,
                provider_ids: &entry.record.provider_ids,
            },
            &entry.record.categories,
            (record.last_home_state.as_str(), entry.auth_reason),
            entry.permissions,
            Some(
                json!({"step":"home", "state":match record.last_fetch_outcome.as_deref() {None => "unknown", Some("ok") => "done", Some(_) => "needed"}, "where":"computer"}),
            ),
        );
        value["added_at_ms"] = json!(record.created_at_ms);
        if let Some(resource) = record.mcp_resource() {
            value["resource"] = json!(resource);
        }
        labels(
            &mut value,
            &record.identity,
            entry.record.plan_tier,
            record.detected_plan.as_ref(),
        );
        attach_provider(
            &mut value,
            &record.credential_id,
            &record.incarnation,
            &entry.record.provider_ids,
            false,
        );
        attach_condition(&mut value, entry.condition);
        // A copy names the computer that holds the login, so the desktop can say where
        // to sign in again. Local rows are held here and carry no such field.
        value["home_computer"] = json!(record.home_member);
        rows.push(value);
    }
    rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let version: String = ring::digest::digest(
        &ring::digest::SHA256,
        &serde_json::to_vec(&rows).map_err(|_| ReadError::StoreError)?,
    )
    .as_ref()
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect();
    let mut reply = json!({"version":version,"watch":true,"rows":rows});
    if let Some(computer) = inventory.computer {
        reply["computer"] = json!(computer);
    }
    if !inventory.hidden_logins.is_empty() {
        reply["hidden_logins"] = json!(inventory.hidden_logins);
    }
    if !inventory.lost_logins.is_empty() {
        let lost: Vec<_> = inventory.lost_logins.iter().map(lost_login).collect();
        reply["lost_logins"] = json!(lost);
    }
    Ok((reply, next_expiry, holders))
}

#[cfg(test)]
pub(crate) fn project_historical_inventory(result: &mut Value) {
    use sha2::{Digest, Sha256};

    // Historical recordings predate the optional display fields. Preserve their
    // row shape and hash while still testing the real handler and unchanged fields.
    let rows = result["rows"].as_array_mut().unwrap();
    for row in rows.iter_mut() {
        let row = row.as_object_mut().unwrap();
        row.remove("label");
        row.remove("added_at_ms");
        row.remove("charge_allowance");
        if let Some(plan) = row.get_mut("plan") {
            plan.as_object_mut().unwrap().remove("name");
        }
    }
    let version = format!("{:x}", Sha256::digest(serde_json::to_vec(rows).unwrap()));
    result["version"] = json!(version);
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::catalog::{API_KEY_PROVIDERS, LOGIN_PROVIDERS, TOKEN_KEY_PROVIDERS};

    #[test]
    fn connectors_catalog_names_strip_only_the_credential_kind() {
        for provider in API_KEY_PROVIDERS {
            let expected = match provider.key {
                "openai" => "OpenAI",
                "anthropic" => "Anthropic",
                "google" => "Google AI Studio",
                "xai" => "xAI",
                _ => provider.display_name,
            };
            assert_eq!(
                catalog_connector_name(provider.display_name),
                expected,
                "{}",
                provider.key
            );
        }
        for provider in LOGIN_PROVIDERS {
            if let Some(name) = provider.connector_display_name {
                assert_eq!(catalog_connector_name(name), name, "{}", provider.key);
            }
        }
        for provider in TOKEN_KEY_PROVIDERS {
            assert_eq!(
                catalog_connector_name(provider.display_name),
                provider.display_name,
                "{}",
                provider.key
            );
        }
    }

    #[test]
    fn connectors_name_every_tier_the_vault_detects() {
        for (provider, tier, name) in [
            ("openai", "free", "Free"),
            ("openai", "go", "Go"),
            ("openai", "plus", "Plus"),
            ("openai", "pro_100", "Pro Lite"),
            ("openai", "pro_200", "Pro"),
            ("openai", "pro_500", "Pro Max"),
            ("openai", "edu", "Edu"),
            ("openai", "enterprise", "Enterprise"),
            ("anthropic", "pro", "Pro"),
            ("anthropic", "max_5x", "Max 5x"),
            ("anthropic", "max_20x", "Max 20x"),
            ("anthropic", "enterprise", "Enterprise"),
            ("xai", "free", "Free"),
            ("xai", "supergrok", "SuperGrok"),
            ("xai", "supergrok_lite", "SuperGrok Lite"),
            ("xai", "supergrok_heavy", "SuperGrok Heavy"),
            ("xai", "supergrok_plus", "SuperGrok Plus"),
            ("xai", "x_premium", "X Premium"),
            ("xai", "x_premium_plus", "X Premium+"),
        ] {
            assert_eq!(plan_name(provider, tier), Some(name), "{provider}/{tier}");
            assert!(credentials_core::plan_tier::valid_plan_tier(tier), "{tier}");
        }
    }

    #[test]
    fn connectors_plan_names_refer_to_published_providers() {
        let mut keys = std::collections::BTreeSet::new();
        for &(id, tier, _) in PLAN_NAMES {
            assert!(
                fusiform_providers()
                    .iter()
                    .any(|provider| provider.id == id),
                "{id}"
            );
            assert!(
                keys.insert((id, tier)),
                "duplicate plan name for {id}:{tier}"
            );
        }
    }
}
