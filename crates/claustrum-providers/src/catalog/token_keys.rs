use super::{AuthDescriptor, CredentialCategory, ModelVendor, BEARER_AUTH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKeyFieldKind {
    /// A non-secret identifier or name that may be shown while entered, never secret material.
    Text,
    File,
    /// Secret text that the form must hide while it is typed.
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct TokenKeyField {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: TokenKeyFieldKind,
    pub max_bytes: usize,
}

/// Closed set of JWT shapes; a profile selects a shape, not a claim template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKeyJwtFormat {
    /// ES256 with `alg`, `kid`, `typ` and claims `iss`, `iat`, `exp`, `aud`, optional `scope`.
    AppStoreConnectEs256,
}

#[derive(Debug, Clone, Copy)]
pub struct TokenKeyProvider {
    pub key: &'static str,
    pub display_name: &'static str,
    pub default_id: &'static str,
    pub fields: &'static [TokenKeyField],
    pub hosts: &'static [&'static str],
    pub auth: Option<AuthDescriptor>,
    pub categories: &'static [CredentialCategory],
    pub default_provider_ids: &'static [&'static str],
    pub serves: &'static [ModelVendor],
    pub fusiform_provider_id: Option<&'static str>,
    pub jwt_format: TokenKeyJwtFormat,
    pub audience: &'static str,
    pub lifetime_secs: i64,
}

pub const TOKEN_KEY_PROVIDERS: &[TokenKeyProvider] = &[TokenKeyProvider {
    key: "appstoreconnect",
    display_name: "App Store Connect",
    default_id: "tokenkey:appstoreconnect",
    fields: &[
        TokenKeyField {
            name: "issuer_id",
            label: "Issuer ID",
            kind: TokenKeyFieldKind::Text,
            max_bytes: 36,
        },
        TokenKeyField {
            name: "key_id",
            label: "Key ID",
            kind: TokenKeyFieldKind::Text,
            max_bytes: 10,
        },
        TokenKeyField {
            name: "private_key",
            label: "Private key (.p8)",
            kind: TokenKeyFieldKind::File,
            max_bytes: 4096,
        },
    ],
    hosts: &["api.appstoreconnect.apple.com"],
    auth: Some(BEARER_AUTH),
    categories: &[],
    default_provider_ids: &[],
    serves: &[],
    fusiform_provider_id: None,
    jwt_format: TokenKeyJwtFormat::AppStoreConnectEs256,
    audience: "appstoreconnect-v1",
    lifetime_secs: 1140,
}];

#[cfg(test)]
mod tests {
    use super::{TokenKeyFieldKind, TOKEN_KEY_PROVIDERS};

    #[test]
    fn text_fields_are_only_approved_identifiers() {
        let mut fields: Vec<_> = TOKEN_KEY_PROVIDERS
            .iter()
            .flat_map(|provider| {
                provider
                    .fields
                    .iter()
                    .filter(|field| field.kind == TokenKeyFieldKind::Text)
                    .map(move |field| (provider.key, field.name))
            })
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                ("appstoreconnect", "issuer_id"),
                ("appstoreconnect", "key_id")
            ]
        );
    }
}
