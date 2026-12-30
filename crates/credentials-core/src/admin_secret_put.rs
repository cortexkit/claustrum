use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{present_scope_value, ADMIN_OP_SCHEMA_V2, ADMIN_OP_SCHEMA_V3, ADMIN_OP_SCHEMA_V4};
use crate::agent_secret::{self, SecretMaterial, SecretPut, SecretScope, ValidationError};
use crate::secret::Secret;

#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct SecretPutBody(Box<Wire>);

#[derive(Clone, Deserialize, Serialize)]
struct Wire {
    v: u32,
    kind: String,
    name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    host: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    path_prefix: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    port: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    location: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    origin: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    rules: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    origins: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    program: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    r#use: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    targets: Option<Value>,
    material_b64url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    this_computer_only: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_scope_value"
    )]
    programs_only: Option<Value>,
}

impl<'de> Deserialize<'de> for SecretPutBody {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut wire = Wire::deserialize(deserializer)?;
        if wire.v != ADMIN_OP_SCHEMA_V4 {
            // Older puts write null for absent legacy fields. In v4 even an explicit
            // null is a supplied scope member, so only older puts normalize omission.
            for slot in [
                &mut wire.host,
                &mut wire.path_prefix,
                &mut wire.location,
                &mut wire.origin,
            ] {
                let value = slot.get_or_insert(Value::Null);
                if !value.is_null() && !value.is_string() {
                    return Err(serde::de::Error::custom(
                        "expected a string or null in the secret scope",
                    ));
                }
            }
            for (slot, valid) in [
                (&mut wire.port, wire_port as fn(&Value) -> bool),
                (&mut wire.program, Value::is_string),
                (&mut wire.r#use, Value::is_string),
            ] {
                if *slot == Some(Value::Null) {
                    *slot = None;
                }
                if slot.as_ref().is_some_and(|v| !valid(v)) {
                    return Err(serde::de::Error::custom(
                        "invalid scalar in the secret scope",
                    ));
                }
            }
        }
        Ok(Self(Box::new(wire)))
    }
}

fn wire_port(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| u16::try_from(n).is_ok())
}

impl SecretPutBody {
    pub fn legacy(v: u32, put: SecretPut, this_computer_only: Option<bool>) -> Self {
        Self(Box::new(Wire {
            v,
            kind: put.kind,
            name: put.name,
            host: Some(Value::from(put.host)),
            path_prefix: Some(Value::from(put.path_prefix)),
            port: put.port.map(Value::from),
            location: Some(Value::from(put.location)),
            origin: Some(Value::from(put.origin)),
            rules: put.rules,
            origins: put.origins,
            program: put.program.map(Value::from),
            r#use: put.r#use.map(Value::from),
            targets: put.targets,
            material_b64url: put.material_b64url,
            this_computer_only,
            programs_only: None,
        }))
    }

    pub fn programs_only(
        name: String,
        material_b64url: String,
        this_computer_only: Option<bool>,
    ) -> Self {
        Self(Box::new(Wire {
            v: ADMIN_OP_SCHEMA_V4,
            kind: "agent_api_key".into(),
            name,
            host: None,
            path_prefix: None,
            port: None,
            location: None,
            origin: None,
            rules: None,
            origins: None,
            program: None,
            r#use: None,
            targets: None,
            material_b64url,
            this_computer_only,
            programs_only: Some(Value::Bool(true)),
        }))
    }

    pub const fn version(&self) -> u32 {
        self.0.v
    }

    pub(crate) fn kind(&self) -> &str {
        &self.0.kind
    }

    pub(crate) fn name(&self) -> &str {
        &self.0.name
    }

    pub(crate) const fn this_computer_only(&self) -> Option<bool> {
        self.0.this_computer_only
    }

    pub(crate) fn erase_material(&mut self) {
        use zeroize::Zeroize;
        self.0.material_b64url.zeroize();
    }

    pub(crate) fn validate_form(&self) -> Result<(), ValidationError> {
        let wire = &self.0;
        match wire.v {
            ADMIN_OP_SCHEMA_V2 | ADMIN_OP_SCHEMA_V3 if wire.programs_only.is_some() => {
                Err(ValidationError::InvalidParams)
            }
            ADMIN_OP_SCHEMA_V4
                if wire.programs_only != Some(Value::Bool(true))
                    || wire.kind != "agent_api_key"
                    || [
                        &wire.host,
                        &wire.path_prefix,
                        &wire.port,
                        &wire.location,
                        &wire.origin,
                        &wire.rules,
                        &wire.origins,
                        &wire.program,
                        &wire.r#use,
                        &wire.targets,
                    ]
                    .into_iter()
                    .any(Option::is_some) =>
            {
                Err(ValidationError::InvalidParams)
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn scope_and_material(
        self,
    ) -> Result<(SecretScope, SecretMaterial), ValidationError> {
        self.validate_form()?;
        let wire = *self.0;
        if wire.v == ADMIN_OP_SCHEMA_V4 {
            let scope = SecretScope::ProgramsOnly;
            let bytes = URL_SAFE_NO_PAD
                .decode(wire.material_b64url.as_bytes())
                .map_err(|_| ValidationError::InvalidParams)?;
            let material =
                agent_secret::decode_deposit_plaintext(scope.kind(), &Secret::new(bytes))?;
            agent_secret::validate_material_for_scope(&scope, &material)?;
            return Ok((scope, material));
        }
        let string = |v: Option<Value>| {
            v.and_then(|v| match v {
                Value::String(s) => Some(s),
                _ => None,
            })
        };
        SecretPut {
            kind: wire.kind,
            name: wire.name,
            host: string(wire.host),
            path_prefix: string(wire.path_prefix),
            port: wire.port.and_then(|v| u16::try_from(v.as_u64()?).ok()),
            location: string(wire.location),
            origin: string(wire.origin),
            rules: wire.rules,
            origins: wire.origins,
            program: string(wire.program),
            r#use: string(wire.r#use),
            targets: wire.targets,
            material_b64url: wire.material_b64url,
        }
        .scope_and_material()
    }
}

impl std::fmt::Debug for SecretPutBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("SecretPut");
        debug
            .field("v", &self.0.v)
            .field("kind", &self.0.kind)
            .field("name", &self.0.name);
        if self.0.v != ADMIN_OP_SCHEMA_V4 {
            debug
                .field("host", &self.0.host)
                .field("path_prefix", &self.0.path_prefix)
                .field("port", &self.0.port)
                .field("location", &self.0.location)
                .field("origin", &self.0.origin)
                .field("rules", &self.0.rules)
                .field("origins", &self.0.origins);
        }
        debug
            .field("material_b64url", &"<redacted>")
            .field("this_computer_only", &self.0.this_computer_only)
            .finish()
    }
}
