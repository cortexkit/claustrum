use claustrum_providers::catalog::{
    connector_metadata, inventory_provider, AuthDescriptor, AuthScheme, CatalogKeyKind,
    ProviderCatalog, PROVIDER_CATALOG, TOKEN_KEY_PROVIDERS,
};
use serde_json::json;

#[test]
fn token_key_catalog_profile_is_exact() {
    let [profile] = TOKEN_KEY_PROVIDERS else {
        panic!("expected one token-key profile");
    };
    assert_eq!(profile.key, "appstoreconnect");
    assert_eq!(profile.display_name, "App Store Connect");
    assert_eq!(profile.default_id, "tokenkey:appstoreconnect");
    assert_eq!(profile.hosts, &["api.appstoreconnect.apple.com"]);
    assert_eq!(
        profile.auth,
        Some(AuthDescriptor {
            header: "authorization",
            scheme: AuthScheme::Bearer,
        })
    );
    // Token keys join no group by default: a category grant (such as
    // Service Connections' `connector` read) must not mint from them.
    assert!(profile.categories.is_empty());
    assert!(profile.default_provider_ids.is_empty());
    assert!(profile.serves.is_empty());
    assert_eq!(profile.fusiform_provider_id, None);
    assert_eq!(
        serde_json::to_value(profile.fields).unwrap(),
        json!([
            {"name":"issuer_id", "label":"Issuer ID", "kind":"text", "max_bytes":36},
            {"name":"key_id", "label":"Key ID", "kind":"text", "max_bytes":10},
            {"name":"private_key", "label":"Private key (.p8)", "kind":"file", "max_bytes":4096}
        ])
    );
}

#[test]
fn token_key_lookup_is_gated_in_both_directions() {
    for id in ["tokenkey:appstoreconnect", "tokenkey:appstoreconnect:work"] {
        let token_key =
            PROVIDER_CATALOG.inventory_provider(id, Some("anthropic"), CatalogKeyKind::TokenKey);
        assert!(token_key.catalogued);
        assert_eq!(token_key.token_key.unwrap().key, "appstoreconnect");
        assert!(token_key.api_key.is_none());
        assert!(token_key.login_hosts.is_none());
        assert!(token_key.login_fusiform_provider_id.is_none());

        let mismatch =
            PROVIDER_CATALOG.inventory_provider(id, Some("anthropic"), CatalogKeyKind::Legacy);
        assert!(!mismatch.catalogued);
        assert!(mismatch.token_key.is_none());
        assert!(mismatch.api_key.is_none());
        assert!(mismatch.login_hosts.is_none());
        assert!(mismatch.login_fusiform_provider_id.is_none());
        assert!(!inventory_provider(id, None).catalogued);
        assert_eq!(connector_metadata(id), (None, None));
    }
    for id in [
        "apikey:openai:work",
        "oauth:anthropic:work",
        "tokenkey:appstoreconnect-other:work",
    ] {
        let mismatch =
            PROVIDER_CATALOG.inventory_provider(id, Some("anthropic"), CatalogKeyKind::TokenKey);
        assert!(!mismatch.catalogued);
        assert!(mismatch.token_key.is_none());
        assert!(mismatch.api_key.is_none());
        assert!(mismatch.login_hosts.is_none());
        assert!(mismatch.login_fusiform_provider_id.is_none());
    }
}

#[test]
fn token_key_catalog_keeps_legacy_names_hosts_auth_and_fusiform_ids() {
    for id in ["apikey:openai", "apikey:openai:work"] {
        for projection in [
            inventory_provider(id, None),
            PROVIDER_CATALOG.inventory_provider(id, None, CatalogKeyKind::Legacy),
        ] {
            let key = projection.api_key.unwrap();
            assert!(projection.catalogued);
            assert!(projection.token_key.is_none());
            assert_eq!(key.display_name, "OpenAI (API Key)");
            assert_eq!(key.hosts, &["api.openai.com"]);
            assert_eq!(
                key.auth,
                Some(AuthDescriptor {
                    header: "authorization",
                    scheme: AuthScheme::Bearer,
                })
            );
            assert_eq!(key.fusiform_provider_id, Some("openai"));
        }
        assert_eq!(connector_metadata(id), (Some("OpenAI (API Key)"), None));
    }
    for id in ["oauth:anthropic", "oauth:anthropic:work"] {
        for projection in [
            inventory_provider(id, Some("anthropic")),
            PROVIDER_CATALOG.inventory_provider(id, Some("anthropic"), CatalogKeyKind::Legacy),
        ] {
            assert!(projection.catalogued);
            assert!(projection.api_key.is_none());
            assert!(projection.token_key.is_none());
            assert_eq!(projection.login_hosts, Some(&["api.anthropic.com"][..]));
            assert_eq!(projection.login_fusiform_provider_id, Some("anthropic"));
        }
        assert_eq!(connector_metadata(id), (Some("Claude"), Some("ai_models")));
    }
    let custom = "apikey:openai-custom:work";
    assert!(!inventory_provider(custom, None).catalogued);
    assert!(
        !PROVIDER_CATALOG
            .inventory_provider(custom, None, CatalogKeyKind::Legacy)
            .catalogued
    );
    assert_eq!(connector_metadata(custom), (None, None));
}

#[test]
fn token_key_catalog_lookup_uses_the_supplied_rows() {
    let mut profile = TOKEN_KEY_PROVIDERS[0];
    profile.auth = None;
    profile.hosts = &[];
    let catalog = ProviderCatalog {
        token_keys: &[profile],
        ..PROVIDER_CATALOG
    };
    let selected = catalog
        .inventory_provider(
            "tokenkey:appstoreconnect:work",
            None,
            CatalogKeyKind::TokenKey,
        )
        .token_key
        .unwrap();
    assert!(std::ptr::eq(
        selected,
        catalog.token_key_provider("appstoreconnect").unwrap()
    ));
    assert_eq!(selected.auth, None);
    assert!(selected.hosts.is_empty());
}
