//! How the vault puts a question to the person at this computer: the seam between the
//! client, which sends the question over the module's own connection, and the daemon,
//! which decides what to ask.

pub use credentials_core::admin_approval::OPERATOR_CONFIRM_DEADLINE;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_protocol::{
    session::{OperatorConfirmReply, OperatorConfirmRequest},
    ErrorBody,
};

/// The route over which a program called the module that now asks the vault, numbered as on
/// that module's own connection. Only the service can tell whether it is true; an older one
/// ignores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedOver {
    pub route_channel: u16,
    pub route_epoch: u32,
}

pub enum ConfirmFailure {
    Refused(ErrorBody),
    Unavailable(&'static str),
}

#[async_trait::async_trait]
pub trait OperatorConfirmation: Send + Sync {
    async fn confirm(
        &self,
        request: OperatorConfirmRequest,
    ) -> Result<OperatorConfirmReply, ConfirmFailure>;

    /// Ask like [`confirm`](Self::confirm), for a module that a program in a terminal called.
    /// The service asks in that program's terminal if it finds `asked_over` right.
    async fn confirm_asked_over(
        &self,
        request: OperatorConfirmRequest,
        _asked_over: AskedOver,
    ) -> Result<OperatorConfirmReply, ConfirmFailure> {
        self.confirm(request).await
    }

    /// Send a question that only this computer may answer, and return the reply as it
    /// came: the daemon's own check must see a member that the protocol crate doesn't know.
    /// A service that hasn't announced [`ANSWER_AT_CAPABILITY`] must not be asked.
    async fn confirm_here(&self, _request: Value) -> Result<Value, ConfirmFailure> {
        Err(ConfirmFailure::Unavailable("unsupported_platform"))
    }
}

/// Announced by a service that keeps such a question at this computer. An older one ignores
/// the member and would ask the person's phones, too.
pub const ANSWER_AT_CAPABILITY: &str = "operator-confirm-answer-at/v1";
