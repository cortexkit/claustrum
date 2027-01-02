use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
use tokio::sync::{mpsc, oneshot};

use crate::admin_surface::AdminSurface;
use crate::desktop_confirm::{AskedOver, ConfirmFailure, OperatorConfirmation};

pub struct StandIn {
    pub requests: Mutex<Vec<OperatorConfirmRequest>>,
    /// The `asked_over` of each request that had one.
    pub asked_over: Mutex<Vec<AskedOver>>,
    reply: Mutex<Result<Value, &'static str>>,
    during_prompt: Option<Box<dyn Fn() + Send + Sync>>,
    held_prompts: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
}

impl StandIn {
    pub fn attach(
        admin: &AdminSurface,
        reply: Result<Value, &'static str>,
        during_prompt: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let stand = Arc::new(Self {
            requests: Mutex::default(),
            asked_over: Mutex::default(),
            reply: Mutex::new(reply),
            during_prompt,
            held_prompts: None,
        });
        admin.attach_desktop_confirmation(Arc::clone(&stand) as Arc<dyn OperatorConfirmation>);
        stand
    }

    #[allow(dead_code)] // Not every test target needs to hold a prompt open.
    pub fn hold(admin: &AdminSurface) -> (Arc<Self>, mpsc::UnboundedReceiver<oneshot::Sender<()>>) {
        let (held_prompts, receiver) = mpsc::unbounded_channel();
        let stand = Arc::new(Self {
            requests: Mutex::default(),
            asked_over: Mutex::default(),
            reply: Mutex::new(Ok(confirmed())),
            during_prompt: None,
            held_prompts: Some(held_prompts),
        });
        admin.attach_desktop_confirmation(Arc::clone(&stand) as Arc<dyn OperatorConfirmation>);
        (stand, receiver)
    }

    #[allow(dead_code)] // Some test targets use an immutable confirmation provider.
    pub fn set_reply(&self, reply: Result<Value, &'static str>) {
        *self.reply.lock().unwrap() = reply;
    }
}

#[async_trait::async_trait]
impl OperatorConfirmation for StandIn {
    async fn confirm_asked_over(
        &self,
        request: OperatorConfirmRequest,
        asked_over: AskedOver,
    ) -> Result<OperatorConfirmReply, ConfirmFailure> {
        self.asked_over.lock().unwrap().push(asked_over);
        self.confirm(request).await
    }

    async fn confirm(
        &self,
        request: OperatorConfirmRequest,
    ) -> Result<OperatorConfirmReply, ConfirmFailure> {
        self.requests.lock().unwrap().push(request);
        if let Some(hook) = &self.during_prompt {
            hook();
        }
        if let Some(held_prompts) = &self.held_prompts {
            let (answer, wait) = oneshot::channel();
            held_prompts.send(answer).unwrap();
            wait.await
                .map_err(|_| ConfirmFailure::Unavailable("provider_error"))?;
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
