use super::ProgramInputTarget;
use crate::agent_secret::{
    validate_local_intent, AskingScope, SecretError, UseStatementMode, LOCAL_USE_STATEMENT,
    LOCAL_USE_STATEMENT_FLEET,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_statements::{Statement, StatementError};
use serde_json::{json, Value};

#[cfg(test)]
#[path = "card/tests.rs"]
mod tests;

/// Vault and asker facts for a program-input request that passed the local file checks.
#[allow(dead_code)] // Not used until the store can file and settle program-input cards.
pub(in crate::store) struct ProgramInputCardContext<'a> {
    pub request_id: &'a str,
    pub member_id: &'a str,
    pub mode: UseStatementMode,
    pub scope: &'a AskingScope,
    pub agent_id: Option<&'a str>,
    pub name: &'a str,
    pub incarnation: &'a str,
    pub expires_at_ms: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::store) enum ProgramInputCardError {
    Statement(StatementError),
    Intent(SecretError),
}

impl ProgramInputCardContext<'_> {
    /// Return the checked statement and the secret-use card payload without filing a card.
    #[allow(dead_code)] // Not used until the store can file and settle program-input cards.
    pub(in crate::store) fn build(
        &self,
        target: &ProgramInputTarget,
    ) -> Result<(Statement, Value), ProgramInputCardError> {
        let mut run = json!({
            "path": target.written,
            "sha256": target.sha256,
            "args": target.args,
        });
        if target.program != target.written {
            run["file"] = json!(target.program);
        }
        let fleet = self.mode == UseStatementMode::Fleet;
        let mut statement = json!({
            "v": if fleet { LOCAL_USE_STATEMENT_FLEET } else { LOCAL_USE_STATEMENT },
            "request_id": self.request_id,
            "member_id": self.member_id,
            "scope": {
                "owner": self.scope.owner,
                "kind": self.scope.kind,
                "ref": self.scope.scope_ref,
                "epoch": self.scope.epoch,
            },
            "agent_id": self.agent_id,
            "coverage": "scope",
            "durations": ["once"],
            "request_expires_at_ms": self.expires_at_ms,
            "program": "file",
            "use": "program_input",
            "secret": {"name": self.name, "kind": "agent_api_key", "incarnation": self.incarnation},
            "run": run,
            "workdir": target.workdir,
            "purpose": target.purpose,
            "expects": target.expects,
            "undoable": target.undoable,
        });
        if fleet {
            statement["mode"] = json!("fleet");
        }

        // The shared reader checks the exact signed bytes, including paths and arguments.
        let bytes = serde_jcs::to_vec(&statement)
            .map_err(|_| ProgramInputCardError::Statement(StatementError::NotCanonical))?;
        let statement = Statement::decode(bytes).map_err(ProgramInputCardError::Statement)?;
        validate_local_intent(&target.purpose, &target.expects, &target.undoable)
            .map_err(ProgramInputCardError::Intent)?;

        let mut card = json!({
            "kind": "secret_use",
            "secret_use": {"items": [{
                "request_id": self.request_id,
                "statement_b64url": URL_SAFE_NO_PAD.encode(statement.bytes()),
            }]},
        });
        // Code Tools files the v1 card and chooses its own deduplication key.
        if fleet {
            card["dedup_key"] = json!(self.request_id);
        }
        Ok((statement, card))
    }
}
