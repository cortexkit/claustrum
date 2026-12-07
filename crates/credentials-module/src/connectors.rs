//! The vault's non-secret account and key connector inventory.

use std::sync::Arc;

use credentials_core::{
    catalog::{connector_metadata, CatalogKeyKind, PROVIDER_CATALOG},
    plan_detection::{effective_plan, DetectedPlan},
    record::RecordIdentity,
    store::{Condition, EncryptedStore},
};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, FrameType};
use tokio::sync::mpsc;

use crate::{
    admin_surface::{AdminSurface, ConnectorAdmission as Admission},
    read_surface::{
        project_inventory_provider, InventoryProviderProjection, ReadError, ReadSurface,
    },
    ModuleError,
};

const MAX_CONNECTOR_NAME_CHARS: usize = 80;
const MAX_CONNECTOR_IDENTITY_BYTES: usize = 254;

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
    let store = Arc::clone(surface.store());
    let reply = tokio::task::spawn_blocking(move || list(&store))
        .await
        .unwrap_or(Err(ReadError::StoreError));
    let body = match reply {
        Ok(reply) => reply,
        Err(code) => json!({"error":{"code":code,"class":code.class()}}),
    };
    crate::send_route_result(writer, header, crate::wrap_result(body)).await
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
            &[
                "llm-provider",
                "llm-gateway",
                "media-provider",
                "embedding-provider",
            ][..],
            "ai_models",
        ),
        (&["web-search"][..], "search"),
        (&["cloud-infrastructure"][..], "infrastructure"),
        (&["connector"][..], "connector"),
    ] {
        if groups.iter().any(|group| names.contains(&group.as_str())) {
            return Some(category.to_owned());
        }
    }
    catalog.map(str::to_owned)
}

fn row(
    id: &str,
    kind: &str,
    incarnation: &str,
    groups: &[String],
    (state, reason): (&str, Option<String>),
    permissions: Vec<String>,
    extra_setup: Option<Value>,
) -> Value {
    let token_key = (kind == "token_key")
        .then(|| {
            PROVIDER_CATALOG
                .inventory_provider(id, None, CatalogKeyKind::TokenKey)
                .token_key
        })
        .flatten();
    let (name, catalog_category) = if kind == "token_key" {
        (token_key.map(|provider| provider.display_name), None)
    } else {
        connector_metadata(id)
    };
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
        "name":name.unwrap_or(id).chars().take(MAX_CONNECTOR_NAME_CHARS).collect::<String>(),
        "status":{"state":status}, "permissions":permissions,
        "setup":setup,
    });
    if let Some(provider) = token_key {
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

pub(crate) fn list(store: &EncryptedStore) -> Result<Value, ReadError> {
    let inventory = store
        .connector_inventory()
        .map_err(|_| ReadError::StoreError)?;
    let attach_provider = |row: &mut Value, id: &str, incarnation: &str, local: bool| {
        // Login adapters supply receiving hosts, not the Fusiform provider id.
        let provider = project_inventory_provider(
            id,
            incarnation,
            None,
            &inventory.providers,
            &inventory.gateways,
        );
        if let Some(id) = provider.fusiform_provider_id() {
            row["fusiform_provider_id"] = json!(id);
        }
        if let (true, InventoryProviderProjection::Gateway(gateway)) = (local, provider) {
            // The gateway validator matches this service to the stored provider id.
            if let Some((vendor, name)) = id.split(':').nth(1).and_then(|s| s.split_once("-gw-")) {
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
    };
    let mut rows = Vec::new();
    for entry in inventory.local {
        let record = entry.record;
        let mut value = row(
            &record.id,
            record.kind,
            &record.incarnation,
            &record.categories,
            (record.state.as_str(), entry.auth_reason),
            entry.permissions,
            None,
        );
        if record.kind != "token_key" {
            attach_provider(&mut value, &record.id, &record.incarnation, true);
        }
        labels(
            &mut value,
            &record.identity,
            record.plan_tier,
            record.detected_plan.as_ref(),
        );
        if let Some(ends_at_ms) = record
            .token_ends_at_ms
            .filter(|_| record.kind != "token_key")
        {
            value["token_ends_at_ms"] = json!(ends_at_ms);
        }
        attach_condition(&mut value, entry.condition);
        rows.push(value);
    }
    for entry in inventory.remote {
        let record = entry.record.record;
        let mut value = row(
            &record.credential_id,
            "account",
            &record.incarnation,
            &entry.record.categories,
            (record.last_home_state.as_str(), entry.auth_reason),
            entry.permissions,
            Some(
                json!({"step":"home", "state":match record.last_fetch_outcome.as_deref() {None => "unknown", Some("ok") => "done", Some(_) => "needed"}, "where":"computer"}),
            ),
        );
        attach_provider(
            &mut value,
            &record.credential_id,
            &record.incarnation,
            false,
        );
        labels(
            &mut value,
            &record.identity,
            entry.record.plan_tier,
            record.detected_plan.as_ref(),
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
    Ok(reply)
}
