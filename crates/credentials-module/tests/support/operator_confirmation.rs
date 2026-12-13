use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};

use crate::admin_surface::AdminSurface;
use crate::desktop_confirm::{ConfirmFailure, OperatorConfirmation};

pub struct StandIn {
    pub requests: Mutex<Vec<OperatorConfirmRequest>>,
    reply: Mutex<Result<Value, &'static str>>,
    during_prompt: Option<Box<dyn Fn() + Send + Sync>>,
}

impl StandIn {
    pub fn attach(
        admin: &AdminSurface,
        reply: Result<Value, &'static str>,
        during_prompt: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let stand = Arc::new(Self {
            requests: Mutex::default(),
            reply: Mutex::new(reply),
            during_prompt,
        });
        admin.attach_desktop_confirmation(Arc::clone(&stand) as Arc<dyn OperatorConfirmation>);
        stand
    }

    #[allow(dead_code)] // Some test targets use an immutable confirmation provider.
    pub fn set_reply(&self, reply: Result<Value, &'static str>) {
        *self.reply.lock().unwrap() = reply;
    }
}

#[async_trait::async_trait]
impl OperatorConfirmation for StandIn {
    async fn confirm(
        &self,
        request: OperatorConfirmRequest,
    ) -> Result<OperatorConfirmReply, ConfirmFailure> {
        self.requests.lock().unwrap().push(request);
        if let Some(hook) = &self.during_prompt {
            hook();
        }
        let configured = self.reply.lock().unwrap();
        let reply = configured
            .as_ref()
            .map_err(|reason| ConfirmFailure::Unavailable(reason))?;
        if reply.get("code").is_some() {
            return Err(ConfirmFailure::Refused(
                serde_json::from_value(reply.clone()).unwrap(),
            ));
        }
        Ok(serde_json::from_value(reply.clone()).unwrap())
    }
}

pub fn confirmed() -> Value {
    json!({"op":"operator.confirm", "outcome":"confirmed"})
}

pub fn refused(code: &str, detail: Value) -> Value {
    json!({"code":code,"message":"test refusal","detail":detail})
}
