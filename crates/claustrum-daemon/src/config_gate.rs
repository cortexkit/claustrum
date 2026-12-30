//! Config delivery over the module's channel-0 transport, never a file fallback.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use credentials_core::{
    login_sharing::{self, Input},
    settings::{self, SafetySettings},
    EncryptedStore, StoreOpError,
};
use subc_config::{ApplyKind, FieldChange, Layer, RecordedValue};
use subc_protocol::{config::*, Frame, FrameType};
use tokio::sync::{mpsc, oneshot, Notify};

use crate::{
    federation::{login_sharing::ConfigPoll, ADMIN_OP_BUDGET},
    ModuleError,
};

/// How long after a question without an answer the vault asks for its settings again. The
/// service tells of changes, but not of the answer that never came.
const ASK_AGAIN: Duration = Duration::from_secs(30);

type ReplySlot = Option<(u64, oneshot::Sender<Frame>)>;
type InitialDelivery = oneshot::Receiver<Result<(), ModuleError>>;

pub struct Gate {
    writer: mpsc::Sender<Frame>,
    reply: Arc<Mutex<ReplySlot>>,
    changed: Arc<Notify>,
}

impl Gate {
    pub fn start(
        poll: ConfigPoll,
        store: Arc<EncryptedStore>,
        path: std::path::PathBuf,
        writer: mpsc::Sender<Frame>,
    ) -> (Self, InitialDelivery, tokio::task::JoinHandle<()>) {
        let gate = Self {
            writer,
            reply: Arc::new(Mutex::new(None)),
            changed: Arc::new(Notify::new()),
        };
        let (ready, initialized) = oneshot::channel();
        let mut delivery = Delivery {
            writer: gate.writer.clone(),
            reply: Arc::clone(&gate.reply),
            changed: Arc::clone(&gate.changed),
            poll,
            store,
            corr: 1,
            report: None,
            has_view: false,
            checking_boot: true,
            timed_out: false,
            warned: HashSet::new(),
        };
        let task = tokio::spawn(async move {
            let declaration =
                ConfigDeclareRequest::new(settings::schema(), path.to_string_lossy(), vec![]);
            // A refused declaration still consumes this connection's one declaration.
            match delivery.call(&declaration, CONFIG_DECLARE_OP).await {
                Ok(_) => {
                    if let Err(error) = delivery.refresh(true).await {
                        drop(delivery);
                        let _ = ready.send(Err(error));
                        return;
                    }
                }
                Err(code) => delivery.warn(&code),
            }
            delivery.checking_boot = false;
            let _ = ready.send(Ok(()));
            let mut startup = delivery.timed_out;
            loop {
                let changed = delivery.changed.notified();
                if delivery.timed_out {
                    let _ = tokio::time::timeout(ASK_AGAIN, changed).await;
                } else {
                    changed.await;
                }
                delivery.timed_out = false;
                let _ = delivery.refresh(startup).await;
                startup &= delivery.timed_out;
            }
        });
        (gate, initialized, task)
    }

    pub async fn dispatch(&self, frame: &Frame) -> Result<bool, ModuleError> {
        if frame.header.channel != 0 {
            return Ok(false);
        }
        if matches!(frame.header.ty, FrameType::Response | FrameType::Error) {
            let mut slot = self.reply.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|(corr, _)| *corr == frame.header.corr)
            {
                let (_, reply) = slot.take().unwrap();
                let _ = reply.send(frame.clone());
                return Ok(true);
            }
        }
        let op = serde_json::from_slice::<serde_json::Value>(&frame.body)
            .ok()
            .and_then(|v| v["op"].as_str().map(str::to_owned));
        if frame.header.ty == FrameType::Push && op.as_deref() == Some(CONFIG_CHANGED_OP) {
            if let Ok(hint) = serde_json::from_slice::<ConfigChanged>(&frame.body) {
                // This declaration has only a user layer, never project views.
                if hint.project_id.is_none() {
                    self.changed.notify_one();
                }
            }
            return Ok(true);
        }
        if let Some(response) = review_answer(frame)? {
            crate::send(&self.writer, response).await?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// The answer to a channel-0 `config.review`, or `None` for any other frame. It needs
/// nothing but the request, so a locked vault can still check a settings change.
pub(crate) fn review_answer(frame: &Frame) -> Result<Option<Frame>, ModuleError> {
    let is_review = frame.header.channel == 0
        && frame.header.ty == FrameType::Request
        && serde_json::from_slice::<serde_json::Value>(&frame.body)
            .is_ok_and(|body| body["op"] == CONFIG_REVIEW_OP);
    if !is_review {
        return Ok(None);
    }
    let (ty, body) = match serde_json::from_slice::<ConfigReviewRequest>(&frame.body) {
        Ok(request) => (FrameType::Response, serde_json::to_vec(&review(request))),
        Err(_) => (
            FrameType::Error,
            serde_json::to_vec(&subc_protocol::ErrorBody::new(
                "invalid_request",
                "invalid config.review snapshots",
            )),
        ),
    };
    Frame::build_with_version(
        frame.header.ver,
        ty,
        crate::control_flags(),
        0,
        0,
        frame.header.corr,
        body.map_err(ModuleError::Json)?,
    )
    .map(Some)
    .map_err(|e| ModuleError::Message(e.to_string()))
}

/// Review uses the supplied immutable base, not a newly resolved old configuration.
fn review(request: ConfigReviewRequest) -> ConfigReviewReply {
    let tuple = match settings_input(&request.layers)
        .map_err(|()| "/login_sharing".to_owned())
        .and_then(|input| {
            settings::review_layers(&input.user, input.fleet).map_err(|refusal| refusal.path)
        }) {
        Ok(tuple) => tuple,
        Err(path) => {
            let reason = format!("invalid value at {path}");
            return ConfigReviewReply::new(
                vec![],
                vec![ConfigReviewRefusal::new(
                    "value_invalid",
                    vec![path],
                    vec![reason],
                )],
            );
        }
    };
    let mut fields = Vec::new();
    for member in settings::MEMBERS {
        let path = format!("/{member}");
        let old = request
            .base
            .as_ref()
            .map(|view| view.effective[member].clone())
            .unwrap_or_default();
        let old_source = request
            .base
            .as_ref()
            .and_then(|view| view.sources.get(&path))
            .copied()
            .unwrap_or(Layer::Default);
        let new = tuple.effective[member].clone();
        let new_source = tuple.sources[&path];
        if old != new || old_source != new_source {
            let mut field = FieldChange::new(
                credentials_core::MODULE_ID,
                path,
                RecordedValue::new(old),
                RecordedValue::new(new),
                ApplyKind::Live,
            );
            field.old_source = old_source;
            field.new_source = new_source;
            fields.push(field);
        }
    }
    ConfigReviewReply::new(fields, vec![])
}

struct SettingsInput<'a> {
    user: Input,
    fleet: Option<&'a [u8]>,
}

fn settings_input(layers: &[ConfigLayerSnapshot]) -> Result<SettingsInput<'_>, ()> {
    let mut user = None;
    let mut fleet = None;
    for snapshot in layers {
        if snapshot.module_id != credentials_core::MODULE_ID
            || snapshot.project_id.is_some()
            || snapshot.workspace_id.is_some()
        {
            return Err(());
        }
        match snapshot.layer {
            ConfigLayer::User if user.is_none() => user = Some(snapshot),
            ConfigLayer::Fleet
                if user.is_none()
                    && fleet.is_none()
                    && snapshot.path.is_none()
                    && snapshot.proposal_id.is_none() =>
            {
                fleet = Some(snapshot);
            }
            _ => return Err(()),
        }
    }
    Ok(SettingsInput {
        user: user
            .and_then(|snapshot| snapshot.bytes.clone())
            .map(Input::Bytes)
            .unwrap_or(Input::Missing),
        fleet: fleet.and_then(|snapshot| snapshot.bytes.as_deref()),
    })
}

struct Delivery {
    writer: mpsc::Sender<Frame>,
    reply: Arc<Mutex<ReplySlot>>,
    changed: Arc<Notify>,
    poll: ConfigPoll,
    store: Arc<EncryptedStore>,
    corr: u64,
    report: Option<ConfigAppliedRequest>,
    has_view: bool,
    checking_boot: bool,
    /// The service didn't answer the last question in time. That is no refusal.
    timed_out: bool,
    warned: HashSet<&'static str>,
}

enum ApplyFailure {
    Refusal(Vec<String>),
    Damage,
}

impl From<Vec<String>> for ApplyFailure {
    fn from(reasons: Vec<String>) -> Self {
        Self::Refusal(reasons)
    }
}

impl Delivery {
    fn store_failure(&self, error: StoreOpError, reason: &str) -> ApplyFailure {
        if self.checking_boot && error.is_damaged() {
            ApplyFailure::Damage
        } else {
            vec![reason.into()].into()
        }
    }
    fn warn(&mut self, code: &str) {
        warn_once(&mut self.warned, code);
    }

    async fn call(
        &mut self,
        request: &impl serde::Serialize,
        op: &str,
    ) -> Result<serde_json::Value, String> {
        self.corr += 1;
        let (tx, rx) = oneshot::channel();
        *self.reply.lock().unwrap() = Some((self.corr, tx));
        let frame = Frame::build(
            FrameType::Request,
            crate::control_flags(),
            0,
            0,
            self.corr,
            serde_json::to_vec(request).map_err(|_| "invalid_request")?,
        )
        .map_err(|_| "invalid_request")?;
        let result = tokio::time::timeout(ADMIN_OP_BUDGET, async {
            self.writer
                .send(frame)
                .await
                .map_err(|_| "connection_closed".to_owned())?;
            let frame = rx.await.map_err(|_| "connection_closed".to_owned())?;
            if frame.header.ty == FrameType::Error {
                return Err(
                    serde_json::from_slice::<subc_protocol::ErrorBody>(&frame.body)
                        .map(|error| error.code)
                        .unwrap_or_else(|_| "invalid_reply".into()),
                );
            }
            let body: serde_json::Value =
                serde_json::from_slice(&frame.body).map_err(|_| "invalid_reply")?;
            if body["op"].as_str() != Some(op) {
                return Err("invalid_reply".into());
            }
            Ok(body)
        })
        .await
        .unwrap_or_else(|_| {
            self.timed_out = true;
            Err("timeout".into())
        });
        self.reply.lock().unwrap().take();
        result
    }

    async fn report(&mut self) -> bool {
        let Some(report) = self.report.clone() else {
            return true;
        };
        match self.call(&report, CONFIG_APPLIED_OP).await {
            Ok(_) => {
                self.report = None;
                true
            }
            Err(code) => {
                // Only anchor_pending authorizes replay of the same delivery attempt.
                if code != "anchor_pending" {
                    self.report = None;
                }
                self.warn(&code);
                false
            }
        }
    }

    async fn apply(&mut self, view: &ConfigView, startup: bool) -> Result<(), ApplyFailure> {
        if view.project_id.is_some()
            || !matches!(
                view.status,
                ConfigStatus::Active | ConfigStatus::Pending | ConfigStatus::Unstamped
            )
        {
            return Err(vec!["invalid config view".into()].into());
        }
        let input =
            settings_input(&view.layers).map_err(|_| vec!["invalid config layers".into()])?;
        let tuple = match settings::review_layers(&input.user, input.fleet) {
            Ok(tuple) => tuple,
            Err(refusal) => {
                // An unreadable startup choice must not leave this computer sharing
                // logins. Only an initial unstamped view without a delivery attempt
                // can take this path; a rejected attempt must leave sharing alone.
                if startup
                    && view.status == ConfigStatus::Unstamped
                    && view.attempt.is_none()
                    && login_sharing::resolve(&input.user).value().is_none()
                {
                    self.poll
                        .apply_input(input.user)
                        .await
                        .map_err(|error| self.store_failure(error, "config apply failed"))?;
                }
                return Err(vec![format!("invalid value at {}", refusal.path)].into());
            }
        };
        let secrets_sync = tuple.effective[settings::SECRETS_SYNC]
            .as_bool()
            .ok_or_else(|| vec!["invalid config view".into()])?;
        let wanted = serde_json::from_value::<SafetySettings>(tuple.effective)
            .ok()
            .and_then(|merged| SafetySettings::in_force(merged, input.fleet).ok())
            .ok_or_else(|| vec!["invalid config view".into()])?;
        let store_failure = || vec!["config store write failed".into()];
        let store = Arc::clone(&self.store);
        let lowerings = tokio::task::spawn_blocking(move || store.record_safety_raises(wanted))
            .await
            .map_err(|_| store_failure())?
            .map_err(|error| self.store_failure(error, "config store write failed"))?;
        match self.poll.apply_input(input.user).await {
            Ok(true) => {}
            Ok(false) => return Err(vec!["invalid value at /login_sharing".into()].into()),
            Err(error) => return Err(self.store_failure(error, "config apply failed")),
        }
        // A committed raise survives rejection, a lost report and restart. A later
        // approved view, including the Active recovery view, can lower it here.
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            store.record_config_after_login(lowerings, secrets_sync)
        })
        .await
        .map_err(|_| store_failure())?
        .map_err(|error| self.store_failure(error, "config store write failed"))?;
        self.has_view = true;
        Ok(())
    }

    async fn refresh(&mut self, startup: bool) -> Result<(), ModuleError> {
        if !self.report().await {
            return Ok(());
        }
        let reply = match self
            .call(&ConfigGetRequest::new(), CONFIG_GET_OP)
            .await
            .and_then(|body| {
                serde_json::from_value::<ConfigGetReply>(body).map_err(|_| "invalid_reply".into())
            }) {
            Ok(reply) => reply,
            Err(code) => {
                self.warn(&code);
                return Ok(());
            }
        };
        let Some(view) = reply.pending.as_ref().or(reply.active.as_ref()) else {
            self.warn("invalid_reply");
            return Ok(());
        };
        if view.project_id.is_some()
            || reply
                .active
                .as_ref()
                .is_some_and(|v| v.project_id.is_some())
        {
            self.warn("invalid_reply");
            return Ok(());
        }
        // Establish the approved recovery view before trying a first pending delivery.
        if !self.has_view && reply.pending.is_some() {
            if let Some(active) = &reply.active {
                match active.status {
                    ConfigStatus::Active => match self.apply(active, startup).await {
                        Ok(()) => {}
                        Err(ApplyFailure::Damage) => return Err(ModuleError::DamagedStore),
                        Err(ApplyFailure::Refusal(_)) => {
                            self.warn("invalid_recovery");
                            return Ok(());
                        }
                    },
                    _ => {
                        self.warn("invalid_recovery");
                        return Ok(());
                    }
                }
            }
        }
        let pending = reply.pending.is_some();
        if pending && (view.status != ConfigStatus::Pending || view.attempt.is_none()) {
            self.warn("invalid_reply");
            return Ok(());
        }
        // While a declaration awaits approval, the daemon can assign a catch-up
        // attempt for the already approved active view on this connection.
        let attempt = view.attempt.filter(|_| {
            pending || (reply.declaration_pending.is_some() && view.status == ConfigStatus::Active)
        });
        let outcome = match self.apply(view, startup).await {
            Ok(()) => Ok(()),
            Err(ApplyFailure::Refusal(reasons)) => Err(reasons),
            Err(ApplyFailure::Damage) => return Err(ModuleError::DamagedStore),
        };
        if let Some(attempt) = attempt {
            let (result, reasons) = match outcome {
                Ok(()) => (ConfigApplyResult::Ack, vec![]),
                Err(reasons) => {
                    let store = Arc::clone(&self.store);
                    let _ =
                        tokio::task::spawn_blocking(move || store.reload_safety_settings()).await;
                    (ConfigApplyResult::Nack, reasons)
                }
            };
            self.report = Some(ConfigAppliedRequest::new(
                view.generation,
                attempt,
                result,
                reasons,
            ));
            self.report().await;
        } else if outcome.is_err() {
            self.warn("value_invalid");
        }
        Ok(())
    }
}

fn warn_once(warned: &mut HashSet<&'static str>, code: &str) {
    // Error frames carry arbitrary strings. Only fixed labels may reach durable logs.
    const LOG_CODES: &[&str] = &[
        "anchor_pending",
        "config_gated",
        "connection_closed",
        "invalid_recovery",
        "invalid_reply",
        "invalid_request",
        "not_delivery_target",
        "timeout",
        "value_invalid",
    ];
    let code = LOG_CODES
        .iter()
        .copied()
        .find(|known| *known == code)
        .unwrap_or("daemon_refused");
    if warned.insert(code) {
        tracing::warn!(target: "federation", %code, "config gate did not complete delivery");
    }
}

#[cfg(test)]
#[path = "config_gate_tests.rs"]
mod tests;
