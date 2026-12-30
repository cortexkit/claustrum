//! One fixed GitHub Copilot quota request and the only fields it can return.

use chrono::{DateTime, NaiveDate};
use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Number;
use std::{fmt, marker::PhantomData};

use super::{authorization, HttpTransport, USER_AGENT};
use crate::http::{MAX_RESPONSE_BODY_BYTES, REQUEST_TIMEOUT};
use crate::oauth::OAuthCredential;

const USAGE_URL: &str = "https://api.github.com/copilot_internal/user";

// THRESHOLD: identifiers, dates and numeric strings are short protocol values.
const MAX_USAGE_STRING_BYTES: usize = 64;

// GitHub distinguishes a missing field from an explicitly null field. Serde's
// default Option deserialization otherwise makes these cases indistinguishable.
type Field<T> = Option<Option<T>>;

fn present<'de, D, T>(deserializer: D) -> Result<Field<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

// Serde structs also accept positional sequences unless the deserializer is
// constrained to a map. GitHub's usage objects have no positional form.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a quota object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn present_object<'de, D, T>(deserializer: D) -> Result<Field<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<Object<T>>::deserialize(deserializer).map(|field| Some(field.map(|object| object.0)))
}

#[derive(Deserialize, Serialize)]
pub struct Usage {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    access_type_sku: Field<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    token_based_billing: Field<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    quota_reset_date: Field<String>,
    #[serde(
        default,
        deserialize_with = "present_object",
        skip_serializing_if = "Option::is_none"
    )]
    monthly_quotas: Field<Quotas>,
    #[serde(
        default,
        deserialize_with = "present_object",
        skip_serializing_if = "Option::is_none"
    )]
    limited_user_quotas: Field<Quotas>,
    #[serde(
        default,
        deserialize_with = "present_object",
        skip_serializing_if = "Option::is_none"
    )]
    quota_snapshots: Field<Snapshots>,
}

#[derive(Deserialize, Serialize)]
struct Quotas {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    chat: Field<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    completions: Field<Number>,
}

#[derive(Deserialize, Serialize)]
struct Snapshots {
    #[serde(
        default,
        deserialize_with = "present_object",
        skip_serializing_if = "Option::is_none"
    )]
    premium_interactions: Field<Snapshot>,
    #[serde(
        default,
        deserialize_with = "present_object",
        skip_serializing_if = "Option::is_none"
    )]
    chat: Field<Snapshot>,
}

#[derive(Deserialize, Serialize)]
struct Snapshot {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    entitlement: Field<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    remaining: Field<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    percent_remaining: Field<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    credits_used: Field<NumberOrString>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    overage_count: Field<NumberOrString>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    quota_id: Field<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    unlimited: Field<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum NumberOrString {
    Number(Number),
    String(String),
}

fn value<T>(field: &Field<T>) -> Option<&T> {
    field.as_ref().and_then(Option::as_ref)
}

fn identifier(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn reset_date(text: &str) -> bool {
    (text.len() == "YYYY-MM-DD".len() && NaiveDate::parse_from_str(text, "%Y-%m-%d").is_ok())
        || DateTime::parse_from_rfc3339(text).is_ok()
}

fn safe_string(text: &str, cred: &OAuthCredential, valid: impl FnOnce(&str) -> bool) -> bool {
    !text.is_empty()
        && text.len() <= MAX_USAGE_STRING_BYTES
        && text.bytes().all(|byte| byte.is_ascii_graphic())
        && [cred.refresh_token.expose(), cred.access_token.expose()]
            .into_iter()
            .all(|token| token.is_empty() || !text.contains(token))
        && valid(text)
}

impl Snapshot {
    fn is_valid(&self, cred: &OAuthCredential) -> bool {
        value(&self.quota_id).is_none_or(|id| safe_string(id, cred, identifier))
            && [&self.credits_used, &self.overage_count]
                .into_iter()
                .all(|field| match value(field) {
                    Some(NumberOrString::String(text)) => safe_string(text, cred, |text| {
                        serde_json::from_str::<Number>(text).is_ok()
                    }),
                    _ => true,
                })
    }

    fn has_observation(&self) -> bool {
        value(&self.entitlement).is_some()
            || value(&self.remaining).is_some()
            || value(&self.percent_remaining).is_some()
            || value(&self.credits_used).is_some()
            || value(&self.overage_count).is_some()
            || value(&self.unlimited) == Some(&true)
    }
}

impl Usage {
    fn snapshots(&self) -> impl Iterator<Item = &Snapshot> {
        value(&self.quota_snapshots)
            .into_iter()
            .flat_map(|snapshots| {
                [
                    value(&snapshots.premium_interactions),
                    value(&snapshots.chat),
                ]
            })
            .flatten()
    }

    fn is_valid(&self, cred: &OAuthCredential) -> bool {
        value(&self.access_type_sku).is_none_or(|sku| safe_string(sku, cred, identifier))
            && value(&self.quota_reset_date).is_none_or(|date| safe_string(date, cred, reset_date))
            && self.snapshots().all(|snapshot| snapshot.is_valid(cred))
            && (value(&self.access_type_sku).is_some_and(|sku| sku == "subscription_ended")
                || self.snapshots().any(Snapshot::has_observation)
                || [&self.monthly_quotas, &self.limited_user_quotas]
                    .into_iter()
                    .filter_map(value)
                    .any(|quotas| {
                        value(&quotas.chat).is_some() || value(&quotas.completions).is_some()
                    }))
    }
}

pub struct UsageResponse {
    pub status: u16,
    pub usage: Option<Usage>,
}

/// No provider error text or raw payload may cross this boundary.
#[derive(Debug)]
pub struct UsageFailed;

pub async fn fetch(
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<UsageResponse, UsageFailed> {
    let authorization = authorization(cred);
    let headers = [
        ("Authorization", authorization.as_str()),
        ("User-Agent", USER_AGENT),
        ("Accept", "application/json"),
        ("X-GitHub-Api-Version", "2025-04-01"),
    ];
    let response = tokio::time::timeout(
        REQUEST_TIMEOUT,
        http.get_bounded(USAGE_URL, &headers, MAX_RESPONSE_BODY_BYTES),
    )
    .await
    .map_err(|_| UsageFailed)?
    .map_err(|_| UsageFailed)?;
    let body = response.body.ok_or(UsageFailed)?;
    let usage = if response.status == 200 {
        let Object(usage): Object<Usage> =
            serde_json::from_slice(&body).map_err(|_| UsageFailed)?;
        if !usage.is_valid(cred) {
            return Err(UsageFailed);
        }
        Some(usage)
    } else {
        None
    };
    Ok(UsageResponse {
        status: response.status,
        usage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;
    use serde_json::{json, Value};

    fn credential() -> OAuthCredential {
        OAuthCredential {
            access_token: "fixture-bearer".to_string().into(),
            refresh_token: "fixture-github".to_string().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        }
    }

    async fn project(body: impl Into<Vec<u8>>) -> Result<Value, UsageFailed> {
        let response = fetch(&credential(), &FixtureTransport::ok(200, body.into())).await?;
        Ok(json!(response.usage.unwrap()))
    }

    #[tokio::test]
    async fn copilot_usage_projects_null_and_numeric_strings_without_filling_missing_fields() {
        let body = br#"{
            "access_type_sku":"copilot_individual", "quota_reset_date":null,
            "monthly_quotas":{"chat":null,"completions":0,"name":"fixture-user"},
            "limited_user_quotas":null, "email":"fixture@example.test",
            "quota_snapshots":{
                "premium_interactions":{"credits_used":"1.25","overage_count":"0","remaining":null,"organization":"fixture-org"},
                "chat":null,"other":{"token":"fixture-github","unlimited":true}
            }
        }"#;
        assert_eq!(
            project(body.as_slice()).await.unwrap(),
            json!({
                "access_type_sku":"copilot_individual", "quota_reset_date":null,
                "monthly_quotas":{"chat":null,"completions":0},
                "limited_user_quotas":null,
                "quota_snapshots":{
                    "premium_interactions":{"credits_used":"1.25","overage_count":"0","remaining":null},
                    "chat":null
                }
            })
        );
        assert_eq!(
            project(br#"{"quota_snapshots":{"chat":{"unlimited":true}}}"#.as_slice())
                .await
                .unwrap(),
            json!({"quota_snapshots":{"chat":{"unlimited":true}}})
        );
    }

    #[tokio::test]
    async fn copilot_usage_refuses_non_objects_wrong_types_and_non_readings() {
        for body in [
            r#"["subscription_ended"]"#,
            r#"{"monthly_quotas":[1,2]}"#,
            r#"{"quota_snapshots":{"chat":[1]}}"#,
            r#"{"quota_snapshots":[{"remaining":1}]}"#,
            r#"{"monthly_quotas":{"chat":"1"}}"#,
            r#"{"quota_snapshots":{"chat":{"overage_count":"NaN"}}}"#,
            r#"{"quota_snapshots":{"chat":{"credits_used":{}}}}"#,
            r#"{"quota_reset_date":"2026-02-29","monthly_quotas":{"chat":1}}"#,
            r#"{"token_based_billing":1,"monthly_quotas":{"chat":1}}"#,
            r#"{"monthly_quotas":{"chat":1},"access_type_sku":"prefix-fixture-github"}"#,
            r#"{"quota_snapshots":{"chat":{"remaining":2,"quota_id":"fixture-bearer"}}}"#,
            r#"{"monthly_quotas":{"chat":1},"access_type_sku":"fixture@example.test"}"#,
            r#"{"access_type_sku":"individual"}"#,
            r#"{"quota_snapshots":{"chat":{"unlimited":false}}}"#,
            r#"{"monthly_quotas":{"chat":null}}"#,
            "{}",
            "{",
        ] {
            assert!(
                project(body).await.is_err(),
                "accepted a non-reading: {body}"
            );
        }
    }

    #[tokio::test]
    async fn copilot_usage_strings_accept_64_bytes_and_refuse_65() {
        for (len, accepted) in [(64, true), (65, false)] {
            let body = json!({"monthly_quotas":{"chat":1},"access_type_sku":"x".repeat(len)});
            assert_eq!(project(body.to_string()).await.is_ok(), accepted);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn copilot_usage_timeout_drops_a_held_request() {
        struct Held;
        #[async_trait::async_trait]
        impl HttpTransport for Held {
            async fn post(
                &self,
                _: &str,
                _: &[(&str, &str)],
                _: &str,
                _: Vec<u8>,
            ) -> Result<crate::refresh_adapters::HttpResponse, crate::refresh_adapters::RefreshError>
            {
                panic!("quota uses GET");
            }

            async fn get(
                &self,
                _: &str,
                _: &[(&str, &str)],
            ) -> Result<crate::refresh_adapters::HttpResponse, crate::refresh_adapters::RefreshError>
            {
                std::future::pending().await
            }
        }
        let start = tokio::time::Instant::now();
        assert!(fetch(&credential(), &Held).await.is_err());
        assert_eq!(start.elapsed(), REQUEST_TIMEOUT);
    }
}
