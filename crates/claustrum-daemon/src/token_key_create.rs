//! Desktop creation of provider-defined, multi-field token keys.

use std::sync::Arc;

use credentials_core::{
    admin_approval::ApprovalGuard,
    catalog::{ProviderCatalog, TokenKeyProvider, PROVIDER_CATALOG},
    settings::MediaKeysForNewKeys,
    store::{
        flow_entries::valid_connect_ref, prepare_token_key_fields, valid_sync_items,
        EncryptedStore, StoreOpError, SyncResolveCandidate, TokenKeyWriteMode,
    },
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};

use crate::{
    admin_surface::AdminSurface,
    desktop_confirm::confirm_flow_pin_carry,
    login_daemon::{advertise_media_choice, key_created_reply},
    operator_admission::{store_refusal, OperatorBind},
    secret_phone::valid_label,
    uniform_not_found, wrap_result, RouteEpochs,
};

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
    #[serde(default, deserialize_with = "present")]
    media: Option<bool>,
    #[serde(default)]
    replace: bool,
    #[serde(default, deserialize_with = "present")]
    this_computer_only: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    items: Option<Vec<SyncResolveCandidate>>,
}

struct Create<'a> {
    id: String,
    provider: &'a TokenKeyProvider,
    field_set: Vec<u8>,
    connect_ref: Option<String>,
    media: Option<bool>,
    replace: bool,
    this_computer_only: bool,
    items: Option<Vec<SyncResolveCandidate>>,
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
            media,
            replace,
            this_computer_only,
            items,
        } = serde_json::from_value(params).map_err(|_| permanent("invalid_params"))?;
        if label.as_deref().is_some_and(|label| !valid_label(label))
            || connect_ref
                .as_deref()
                .is_some_and(|reference| !valid_connect_ref(reference))
            || (replace && connect_ref.is_some())
            || this_computer_only.is_some_and(|local| {
                !local || provider != "appstoreconnect" || replace || connect_ref.is_some()
            })
            || items
                .as_deref()
                .is_some_and(|items| !replace || !valid_sync_items(items))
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
            field_set: prepare_token_key_fields(provider, fields)?,
            connect_ref,
            media,
            replace,
            this_computer_only: this_computer_only.unwrap_or(false),
            items,
        })
    }

    fn write(
        self,
        store: &EncryptedStore,
        catalog: ProviderCatalog<'_>,
        actor: &str,
        approval: ApprovalGuard<'_>,
    ) -> Result<Value, StoreOpError> {
        let Self {
            id,
            provider,
            field_set,
            connect_ref,
            media,
            replace,
            this_computer_only,
            items,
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
        let mode = match (replace, connect_ref.as_deref()) {
            (true, _) => TokenKeyWriteMode::ReplaceReviewed {
                items: items.as_deref(),
            },
            (false, Some(reference)) => TokenKeyWriteMode::Connect {
                catalog,
                reference,
                media,
            },
            (false, None) if this_computer_only => TokenKeyWriteMode::CreateLocal { media },
            (false, None) => TokenKeyWriteMode::Create { media },
        };
        let (incarnation, media_dropped, pins) = store.store_token_key_audited(
            &id,
            field_set,
            &providers,
            &categories,
            mode,
            actor,
            approval,
        )?;
        let mut reply = key_created_reply(&id, &incarnation, media_dropped);
        pins.report(&mut reply);
        Ok(reply)
    }
}

fn permanent(code: &str) -> Value {
    json!({"error":{"code":code,"class":"permanent"}})
}

fn store_error() -> Value {
    json!({"error":{"code":"store_error","class":"transient"}})
}

pub(crate) fn provider_rows(setting: MediaKeysForNewKeys) -> impl Iterator<Item = Value> {
    PROVIDER_CATALOG
        .token_keys
        .iter()
        .map(move |row| provider_row(row, setting))
}

fn provider_row(row: &TokenKeyProvider, setting: MediaKeysForNewKeys) -> Value {
    advertise_media_choice(
        json!({
                "id": row.default_id,
                "provider": row.key,
                "display_name": row.display_name,
                "mode": "key",
                "device_option": false,
                "account_id": "none",
                "fields": row.fields,
        }),
        row.categories,
        setting,
    )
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
    route: (u16, u32),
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
    let flow_pins = if request.replace {
        let store = Arc::clone(engine.store());
        let id = request.id.clone();
        let items = request.items.clone();
        let plan = match tokio::task::spawn_blocking(move || {
            store.check_credential_sync_change(&id, items.as_deref())?;
            store.plan_flow_pin_carry(&id, None)
        })
        .await
        {
            Ok(Ok(plan)) => plan,
            Ok(Err(error)) => return wrap_result(store_refusal(&error)),
            Err(_) => return wrap_result(store_error()),
        };
        confirm_flow_pin_carry(admin.desktop_confirmation(), route, "key.create", plan).await
    } else {
        None
    };
    let guard = engine.acquire_admin_lock(&request.id).await;
    let store = Arc::clone(engine.store());
    let Some(worker) = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            request.write(
                &store,
                PROVIDER_CATALOG,
                &format!("conn-{}", route.0),
                ApprovalGuard::EXEMPT.with_confirmed_flow_pins(flow_pins.as_ref()),
            )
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

#[cfg(all(test, debug_assertions, feature = "test-support"))]
mod tests {
    use super::*;
    use credentials_core::audit::{AuditCtx, AuditOp};
    use credentials_core::catalog::CredentialCategory::{Connector, MediaProvider};
    use credentials_core::settings::SafetySettings;
    use credentials_core::store::SetCategoryMode;

    #[test]
    fn media_token_keys_filter_create_and_connect_but_keep_existing_groups_on_replace() {
        let rig = crate::operator_op_tests::Rig::new(vec![]);
        rig.store
            .record_safety_raises(SafetySettings::STRICT)
            .unwrap();
        // The current token-key catalog has no media rows. Exercise the same writer
        // and provider-row projection with a provider that defaults to both groups.
        let provider = TokenKeyProvider {
            categories: &[Connector, MediaProvider],
            ..*PROVIDER_CATALOG
                .token_key_provider("appstoreconnect")
                .unwrap()
        };
        let rows = [provider];
        let catalog = ProviderCatalog {
            token_keys: &rows,
            ..PROVIDER_CATALOG
        };
        assert_eq!(
            provider_row(&provider, MediaKeysForNewKeys::Ask)["media_choice"],
            true
        );
        assert!(provider_row(&provider, MediaKeysForNewKeys::Automatic)
            .get("media_choice")
            .is_none());

        let write = |id: &str, connect_ref: Option<&str>, media, replace| {
            Create {
                id: id.into(),
                provider: &provider,
                field_set: b"fixture-fields".to_vec(),
                connect_ref: connect_ref.map(str::to_owned),
                media,
                replace,
                this_computer_only: false,
                items: None,
            }
            .write(&rig.store, catalog, "test", ApprovalGuard::EXEMPT)
            .unwrap()
        };
        for (id, connect_ref, media, dropped) in [
            ("tokenkey:appstoreconnect:declined", None, Some(false), true),
            (
                "tokenkey:appstoreconnect:connect-absent",
                Some("card-one"),
                None,
                true,
            ),
            (
                "tokenkey:appstoreconnect:connect-yes",
                Some("card-two"),
                Some(true),
                false,
            ),
        ] {
            let reply = write(id, connect_ref, media, false);
            assert_eq!(
                reply["incarnation"],
                rig.store.credential_incarnation(id).unwrap()
            );
            assert_eq!(
                reply.get("media_dropped"),
                dropped.then_some(&Value::Bool(true))
            );
            assert_eq!(
                rig.store.meta(id).unwrap().categories,
                if dropped {
                    vec!["connector"]
                } else {
                    vec!["connector", "media-provider"]
                }
            );
        }

        let id = "tokenkey:appstoreconnect:declined";
        rig.store
            .set_categories_audited(
                id,
                SetCategoryMode::Add,
                &["fixture-group".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        let before = rig.store.credential_incarnation(id).unwrap();
        let reply = write(id, None, Some(true), true);
        assert_ne!(reply["incarnation"], before);
        assert!(reply.get("media_dropped").is_none());
        assert_eq!(
            rig.store.meta(id).unwrap().categories,
            ["connector", "fixture-group"]
        );
    }
}
