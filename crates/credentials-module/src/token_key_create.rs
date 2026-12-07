//! Desktop creation of provider-defined, multi-field token keys.

use std::{collections::BTreeMap, sync::Arc};

use credentials_core::{
    catalog::{ProviderCatalog, TokenKeyProvider, PROVIDER_CATALOG},
    store::{EncryptedStore, StoreOpError},
    validate_token_key_fields, TokenKeyError,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};

use crate::{
    admin_surface::AdminSurface,
    operator_admission::{store_refusal, OperatorBind},
    uniform_not_found, wrap_result, RouteEpochs,
};

// THRESHOLD: limit the byte length of a user-supplied credential id suffix.
const MAX_KEY_LABEL_BYTES: usize = 64;
// THRESHOLD: limit the byte length of a connection reference.
const MAX_KEY_CONNECT_REF_BYTES: usize = 128;

/// A member may be omitted, but an explicitly supplied value must have its declared type.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    provider: String,
    #[serde(default, deserialize_with = "present")]
    label: Option<String>,
    fields: Map<String, Value>,
    #[serde(default, deserialize_with = "present")]
    connect_ref: Option<String>,
    #[serde(default)]
    replace: bool,
}

struct Create<'a> {
    id: String,
    provider: &'a TokenKeyProvider,
    field_set: Vec<u8>,
    connect_ref: Option<String>,
    replace: bool,
}

impl<'a> Create<'a> {
    fn prepare(params: Value, catalog: ProviderCatalog<'a>) -> Result<Self, Value> {
        if !params.is_object() {
            return Err(permanent("invalid_params"));
        }
        let Params {
            provider,
            label,
            fields,
            connect_ref,
            replace,
        } = serde_json::from_value(params).map_err(|_| permanent("invalid_params"))?;
        if label.as_deref().is_some_and(|label| !valid_label(label))
            || connect_ref
                .as_deref()
                .is_some_and(|reference| !valid_connect_ref(reference))
            || (replace && connect_ref.is_some())
        {
            return Err(permanent("invalid_params"));
        }
        let provider = catalog
            .token_key_provider(&provider)
            .filter(|row| !row.fields.is_empty())
            .ok_or_else(|| {
                if catalog.api_key_provider(&provider).is_some()
                    || catalog.logins.iter().any(|row| row.key == provider)
                    || catalog.token_key_provider(&provider).is_some()
                {
                    permanent("wrong_provider_mode")
                } else {
                    permanent("unknown_provider")
                }
            })?;
        let id = match label {
            Some(label) => format!("{}:{label}", provider.default_id),
            None => provider.default_id.to_owned(),
        };
        Ok(Self {
            id,
            provider,
            field_set: prepare_fields(provider, fields)?,
            connect_ref,
            replace,
        })
    }

    fn write(self, store: &EncryptedStore, actor: &str) -> Result<Value, StoreOpError> {
        // The reference reaches the write handoff, but until binding is supported
        // the transaction writes only the credential and its audit row.
        let Self {
            id,
            provider,
            field_set,
            connect_ref: _connect_ref,
            replace,
        } = self;
        let providers = provider
            .default_provider_ids
            .iter()
            .map(|id| (*id).to_owned())
            .collect::<Vec<_>>();
        let categories = provider
            .categories
            .iter()
            .map(|category| category.as_str().to_owned())
            .collect::<Vec<_>>();
        let incarnation = store.store_token_key_audited(
            &id,
            field_set,
            &providers,
            &categories,
            replace,
            actor,
        )?;
        Ok(json!({"id": id, "incarnation": incarnation}))
    }
}

fn prepare_fields(
    provider: &TokenKeyProvider,
    mut fields: Map<String, Value>,
) -> Result<Vec<u8>, Value> {
    if fields.len() != provider.fields.len()
        || provider
            .fields
            .iter()
            .any(|field| !fields.contains_key(field.name))
    {
        return Err(permanent("invalid_fields"));
    }
    let fields = provider
        .fields
        .iter()
        .map(|field| match fields.remove(field.name) {
            Some(Value::String(value)) => Ok((field.name.to_owned(), value)),
            _ => Err(invalid_field(field.name)),
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    match validate_token_key_fields(provider, &fields) {
        Ok(()) => serde_json::to_vec(&fields).map_err(|_| store_error()),
        Err(TokenKeyError::InvalidField(field)) => Err(invalid_field(field)),
        Err(TokenKeyError::InvalidFields) => Err(permanent("invalid_fields")),
        Err(TokenKeyError::InvalidTime) => Err(store_error()),
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_KEY_LABEL_BYTES && label.bytes().all(label_byte)
}

fn valid_connect_ref(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= MAX_KEY_CONNECT_REF_BYTES
        && reference
            .bytes()
            .all(|byte| label_byte(byte) || byte == b':')
}

fn label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn permanent(code: &str) -> Value {
    json!({"error":{"code":code,"class":"permanent"}})
}

fn invalid_field(field: &str) -> Value {
    json!({"error":{"code":"invalid_field","class":"permanent","field":field}})
}

fn store_error() -> Value {
    json!({"error":{"code":"store_error","class":"transient"}})
}

pub(crate) fn provider_rows() -> impl Iterator<Item = Value> {
    PROVIDER_CATALOG.token_keys.iter().map(|row| {
        json!({
            "id": row.default_id,
            "provider": row.key,
            "display_name": row.display_name,
            "mode": "key",
            "device_option": false,
            "account_id": "none",
            "fields": row.fields,
        })
    })
}

pub(crate) fn uses_key_create(provider: Option<&str>, id: Option<&str>) -> bool {
    provider.is_some_and(|key| PROVIDER_CATALOG.token_key_provider(key).is_some())
        || id.is_some_and(|id| id.starts_with("tokenkey:"))
}

pub(crate) async fn create(
    params: Value,
    admin: &AdminSurface,
    routes: &RouteEpochs,
    bind: OperatorBind,
    channel: u16,
) -> Value {
    let request = match tokio::task::spawn_blocking(move || {
        Create::prepare(params, PROVIDER_CATALOG)
    })
    .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(reply)) => return wrap_result(reply),
        Err(_) => return wrap_result(store_error()),
    };
    let engine = admin.login_engine();
    let guard = engine.acquire_admin_lock(&request.id).await;
    let store = Arc::clone(engine.store());
    let Some(worker) = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            request.write(&store, &format!("conn-{channel}"))
        })
    }) else {
        return uniform_not_found();
    };
    wrap_result(match worker.await {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => store_refusal(&error),
        Err(_) => store_error(),
    })
}
