use super::{SecretProgramFile, SecretProgramPlace};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Authenticated admin operation bodies, separate from synchronous/offline admin operations.
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum AdminSecretProgramOp {
    #[serde(rename = "admin.secret_program_check")]
    Check { v: u32, path: String },
    #[serde(rename = "admin.secret_program_add")]
    Add {
        v: u32,
        name: String,
        incarnation: String,
        path: String,
        file: String,
        sha256: String,
    },
    #[serde(rename = "admin.secret_program_confirm")]
    Confirm {
        v: u32,
        name: String,
        incarnation: String,
        place_id: String,
        file: String,
        sha256: String,
    },
    #[serde(rename = "admin.secret_program_remove")]
    Remove {
        v: u32,
        name: String,
        incarnation: String,
        place_id: String,
    },
}

impl AdminSecretProgramOp {
    pub fn recognizes(name: &str) -> bool {
        matches!(
            name,
            "admin.secret_program_check"
                | "admin.secret_program_add"
                | "admin.secret_program_confirm"
                | "admin.secret_program_remove"
        )
    }

    pub fn is_v1(&self) -> bool {
        match self {
            Self::Check { v, .. }
            | Self::Add { v, .. }
            | Self::Confirm { v, .. }
            | Self::Remove { v, .. } => *v == 1,
        }
    }
}

fn file_body(file: &SecretProgramFile) -> Value {
    json!({"file":file.file, "size":file.size, "sha256":file.sha256})
}

impl SecretProgramFile {
    pub fn check_body(&self, path: &str) -> Value {
        let mut reply = file_body(self);
        reply["path"] = json!(path);
        reply
    }
}

impl SecretProgramPlace {
    pub fn body(&self) -> Value {
        let mut row = self.confirmed.check_body(&self.path);
        row["place_id"] = json!(self.place_id);
        row["state"] = json!(self
            .last_reading
            .as_ref()
            .map_or("ok", |last| last.state.as_str()));
        if let Some(last) = &self.last_reading {
            if let Some(reason) = last.reading.refusal() {
                row["reason"] = json!(reason.code());
            }
            if let Some(found) = last.found() {
                row["found"] = file_body(&found);
            }
        }
        row
    }
}
