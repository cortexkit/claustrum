//! Confirmation for saved-secret edits. Store checks run before and after the prompt.

use std::{future::Future, pin::Pin, sync::Arc};

use credentials_core::{
    admin_ops::SecretEditArgs,
    agent_secret::{joined_with_and, shown_address, SecretError, SecretScope},
    federation::{ApproverClass, ApproverPairing},
    store::{SecretEditError, SecretEditOutcome, SecretEditReply, SecretEditReview, StoreOpError},
};
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader};
use tokio::sync::watch;

use super::{
    approval_unavailable, preparation_refusal, AdminBinds, AdminOutcome, AdminPreparationFailure,
    AdminSurface, Principal, ROUTE_ADMIN_ACTOR,
};
use crate::{
    desktop_confirm::{confirm_admin, require_confirmation},
    federation::{self, ingress::PhoneCaller, Lookup},
    manage_phone::{self, Route, SECRET_EDIT},
    operator_admission::{
        live_epoch, refusal, store_refusal, valid_remove_summary, while_live, RouteEpochMap,
    },
    read_surface::confirmed_account_token::Pending,
    secret_phone::{self, DEPOSIT_OP, PHONE_OP_DEADLINE},
};

pub(super) const OP: &str = "admin.secret_edit";
const SUMMARY_LIMIT: usize = 200;

#[derive(Clone)]
struct EditRoute {
    header: EnvelopeHeader,
    epochs: Arc<RouteEpochMap>,
    cancelled: Option<watch::Receiver<bool>>,
}

impl EditRoute {
    fn live(&self) -> bool {
        while_live(&self.epochs, self.header.channel, self.header.epoch, || {
            !self
                .cancelled
                .as_ref()
                .is_some_and(|cancelled| *cancelled.borrow())
        }) == Some(true)
    }
}

#[derive(Clone)]
enum LocalEditRoute {
    Desktop(EditRoute),
    Terminal {
        binds: Arc<AdminBinds>,
        channel: u16,
        epoch: u32,
        cancelled: Option<watch::Receiver<bool>>,
    },
}

impl LocalEditRoute {
    fn live(&self) -> bool {
        match self {
            Self::Desktop(route) => route.live(),
            Self::Terminal {
                binds,
                channel,
                epoch,
                cancelled,
            } => {
                !cancelled.as_ref().is_some_and(|signal| *signal.borrow())
                    && binds.lock().get(channel).is_some_and(|bind| {
                        bind.epoch == *epoch && matches!(bind.principal, Principal::Direct)
                    })
            }
        }
    }

    fn admit(&self) -> Result<(), StoreOpError> {
        self.live().then_some(()).ok_or(StoreOpError::ApprovalStale)
    }

    fn lock_bind_changes(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        // Take this before the store transaction, in the same order as other approved
        // admin writes. The direct bind cannot be replaced between admission and commit.
        match self {
            Self::Terminal { binds, .. } => Some(binds.lock_changes()),
            Self::Desktop(_) => None,
        }
    }
}

impl AdminSurface {
    pub(crate) fn serve_phone_deposit_replacement<'a>(
        &'a self,
        phone: &'a PhoneCaller,
        header: EnvelopeHeader,
        params: &'a Value,
        epochs: &'a Arc<RouteEpochMap>,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send + 'a>> {
        Box::pin(async move {
            let route = Route {
                channel: header.channel,
                epoch: header.epoch,
                epochs,
                class: phone.class,
            };
            let deadline = tokio::time::Instant::now() + PHONE_OP_DEADLINE;
            let lookup = async {
                let reply = federation::callosum_lookup(
                    self.home.outbound(),
                    "callosum.paired_devices_read",
                    deadline,
                )
                .await;
                federation::ingress::lookup_approver_pairing(&reply, phone.device())
            };
            self.replace_secret_from_phone(phone, &route, params, lookup, deadline)
                .await
        })
    }

    pub(crate) async fn replace_secret_from_phone(
        &self,
        phone: &PhoneCaller,
        route: &Route<'_>,
        params: &Value,
        lookup: impl Future<Output = Lookup<ApproverPairing>>,
        deadline: tokio::time::Instant,
    ) -> Option<Value> {
        route.live().then_some(())?;
        if phone.class != ApproverClass::Phone {
            return Some(SecretError::NotFound.body());
        }
        if phone.peer_build.as_deref() != Some("production") {
            return Some(SecretError::PhoneNotAttested.body());
        }
        if federation::carries_bearer(params) {
            return Some(SecretError::InvalidParams.body());
        }
        let request = match secret_phone::parse_deposit_replacement(params) {
            Ok(request) => Arc::new(request),
            Err(error) => return Some(error.body()),
        };
        let pairing = match tokio::time::timeout_at(deadline, lookup).await {
            Ok(Lookup::Found(pairing)) => Arc::new(pairing),
            Ok(Lookup::Absent) => {
                return route.live().then(|| SecretError::PhoneNotRegistered.body())
            }
            Ok(Lookup::Unavailable) | Err(_) => {
                return route.live().then(|| SecretError::PairingUnavailable.body());
            }
        };
        let (channel, epoch) = (route.channel, route.epoch);
        let store = Arc::clone(self.engine.store());
        let epochs = Arc::clone(route.epochs);
        let phone = phone.clone();
        let pending = (
            Arc::clone(&store),
            Arc::clone(&request),
            Arc::clone(&pairing),
            Arc::clone(&epochs),
            phone.clone(),
        );
        let checked = tokio::task::spawn_blocking(move || {
            let (store, request, pairing, epochs, phone) = pending;
            store.review_phone_deposit_replacement(&request, phone.device(), &pairing, || {
                deposit_admission(&epochs, channel, epoch, deadline)
            })
        })
        .await
        .unwrap_or_else(|_| Err(edit_task_error()));
        let review = match checked {
            Ok(SecretEditOutcome::Complete(done)) => return route.live().then(|| success(done)),
            Ok(SecretEditOutcome::Confirm(review)) => review,
            Err(error) => return self.edit_refusal(error, || route.live()).await,
        };
        let Some(summary) = edit_summary(&review) else {
            return route.live().then(question_too_long);
        };
        if let Err(refused) = manage_phone::confirm(self, route, DEPOSIT_OP, summary).await {
            return refused;
        }
        // The confirmation has its own deadline. Give the confirmed write the same
        // admission budget as a deposit that did not have to wait for a person.
        let deadline = tokio::time::Instant::now() + PHONE_OP_DEADLINE;
        let result = tokio::task::spawn_blocking(move || {
            store.commit_phone_deposit_replacement(
                &request,
                phone.device(),
                &pairing,
                &review,
                || deposit_admission(&epochs, channel, epoch, deadline),
            )
        })
        .await
        .unwrap_or_else(|_| Err(edit_task_error()));
        match result {
            Ok(done) => route.live().then(|| success(done)),
            Err(error) => self.edit_refusal(error, || route.live()).await,
        }
    }

    pub(crate) async fn edit_secret_from_phone(
        &self,
        edit: SecretEditArgs,
        caller: String,
        route: &Route<'_>,
    ) -> Option<Value> {
        route.live().then_some(())?;
        let edit = Arc::new(edit);
        let (channel, epoch) = (route.channel, route.epoch);
        let check = || {
            let (store, epochs) = (Arc::clone(self.engine.store()), Arc::clone(route.epochs));
            let (edit, caller) = (Arc::clone(&edit), caller.clone());
            tokio::task::spawn_blocking(move || {
                store.review_secret_edit(&edit.edit(), &caller, &|_| {
                    live_epoch(&epochs, channel, epoch).ok_or(StoreOpError::ApprovalStale)
                })
            })
        };
        let checked = check().await.unwrap_or_else(|_| Err(edit_task_error()));
        let checked = if needs_port_refresh(&checked) {
            crate::secret_ports::refresh(self.engine.store(), self.home.outbound()).await;
            check().await.unwrap_or_else(|_| Err(edit_task_error()))
        } else {
            checked
        };
        let review = match checked {
            Ok(SecretEditOutcome::Complete(done)) => return route.live().then(|| success(done)),
            Ok(SecretEditOutcome::Confirm(review)) => review,
            Err(error) => return self.edit_refusal(error, || route.live()).await,
        };
        let Some(summary) = edit_summary(&review) else {
            return route.live().then(question_too_long);
        };
        if let Err(refused) = manage_phone::confirm(self, route, SECRET_EDIT, summary).await {
            return refused;
        }
        if adds_port_rule(&review) {
            crate::secret_ports::refresh(self.engine.store(), self.home.outbound()).await;
        }
        let (store, epochs) = (Arc::clone(self.engine.store()), Arc::clone(route.epochs));
        let result = tokio::task::spawn_blocking(move || {
            store.commit_secret_edit(&edit.edit(), &caller, &review, &|_| {
                live_epoch(&epochs, channel, epoch).ok_or(StoreOpError::ApprovalStale)
            })
        })
        .await
        .unwrap_or_else(|_| Err(edit_task_error()));
        match result {
            Ok(done) => route.live().then(|| success(done)),
            Err(error) => self.edit_refusal(error, || route.live()).await,
        }
    }

    pub(crate) async fn edit_secret_from_desktop(
        &self,
        edit: SecretEditArgs,
        caller: &'static str,
        header: EnvelopeHeader,
        epochs: &Arc<RouteEpochMap>,
        pending: Option<Pending>,
    ) -> Option<Value> {
        let route = LocalEditRoute::Desktop(EditRoute {
            header,
            epochs: Arc::clone(epochs),
            cancelled: pending.as_ref().map(Pending::cancellation),
        });
        match self
            .edit_secret_on_local_route(edit, caller, route, pending, |summary| {
                let request = OperatorConfirmRequest::new(summary, header.channel, header.epoch);
                require_confirmation(self.desktop_confirmation(), request, OP)
            })
            .await
        {
            Ok(reply) => reply,
            Err(refusal) => Some(refusal),
        }
    }

    pub(super) async fn edit_secret_from_terminal(
        &self,
        edit: SecretEditArgs,
        channel: u16,
        epoch: u32,
        pending: Option<Pending>,
    ) -> AdminOutcome {
        let cancelled = pending.as_ref().map(Pending::cancellation);
        let route = LocalEditRoute::Terminal {
            binds: Arc::clone(&self.binds),
            channel,
            epoch,
            cancelled: cancelled.clone(),
        };
        match self
            .edit_secret_on_local_route(edit, ROUTE_ADMIN_ACTOR, route, pending, |summary| {
                let request = OperatorConfirmRequest::new(summary, channel, epoch);
                confirm_admin(self.desktop_confirmation(), request)
            })
            .await
        {
            Ok(Some(reply)) => AdminOutcome::Ok(reply),
            Ok(None) if cancelled.as_ref().is_some_and(|signal| *signal.borrow()) => {
                approval_unavailable("caller_cancelled")
            }
            Ok(None) => approval_unavailable("route_closed"),
            Err(error) => preparation_refusal(AdminPreparationFailure::Confirmation(error), false),
        }
    }

    async fn edit_secret_on_local_route<E, F: Future<Output = Result<(), E>>>(
        &self,
        edit: SecretEditArgs,
        caller: &'static str,
        route: LocalEditRoute,
        mut pending: Option<Pending>,
        ask: impl FnOnce(String) -> F,
    ) -> Result<Option<Value>, E> {
        let edit = Arc::new(edit);
        let checked = self.review_local_edit(&edit, caller, &route).await;
        let checked = if needs_port_refresh(&checked) {
            crate::secret_ports::refresh(self.engine.store(), self.home.outbound()).await;
            self.review_local_edit(&edit, caller, &route).await
        } else {
            checked
        };
        let review = match checked {
            Ok(SecretEditOutcome::Complete(done)) => {
                return Ok(route.live().then(|| success(done)))
            }
            Ok(SecretEditOutcome::Confirm(review)) => review,
            Err(error) => return Ok(self.edit_refusal(error, || route.live()).await),
        };
        let Some(summary) = edit_summary(&review) else {
            return Ok(route.live().then(question_too_long));
        };
        if !route.live() {
            return Ok(None);
        }
        let ask = ask(summary);
        let answer = match &mut pending {
            Some(pending) => tokio::select! {
                biased;
                () = pending.cancelled() => return Ok(None),
                answer = ask => answer,
            },
            None => ask.await,
        };
        if !route.live() {
            return Ok(None);
        }
        answer?;
        if adds_port_rule(&review) {
            crate::secret_ports::refresh(self.engine.store(), self.home.outbound()).await;
        }
        let store = Arc::clone(self.engine.store());
        let admitted = route.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _bind = admitted.lock_bind_changes();
            store.commit_secret_edit(&edit.edit(), caller, &review, &|_| admitted.admit())
        })
        .await
        .unwrap_or_else(|_| Err(edit_task_error()));
        Ok(match result {
            Ok(done) => route.live().then(|| success(done)),
            Err(error) => self.edit_refusal(error, || route.live()).await,
        })
    }

    async fn review_local_edit(
        &self,
        edit: &Arc<SecretEditArgs>,
        caller: &'static str,
        route: &LocalEditRoute,
    ) -> Result<SecretEditOutcome, SecretEditError> {
        let store = Arc::clone(self.engine.store());
        let edit = Arc::clone(edit);
        let route = route.clone();
        tokio::task::spawn_blocking(move || {
            let _bind = route.lock_bind_changes();
            store.review_secret_edit(&edit.edit(), caller, &|_| route.admit())
        })
        .await
        .unwrap_or_else(|_| Err(edit_task_error()))
    }

    async fn edit_refusal(&self, error: SecretEditError, live: impl Fn() -> bool) -> Option<Value> {
        if !live() {
            return None;
        }
        let reply = match error {
            SecretEditError::Store(error) => store_refusal(&error),
            SecretEditError::Deposit(error) => error.body(),
            SecretEditError::InvalidParams => refusal("invalid_params", "permanent"),
            SecretEditError::LastWebsite => refusal("last_website", "permanent"),
            SecretEditError::LimitExceeded => refusal("limit_exceeded", "permanent"),
            SecretEditError::RowChanged { row } => {
                let mut reply = refusal("row_changed", "permanent");
                if let Some(row) = row {
                    let store = Arc::clone(self.engine.store());
                    let machine = self.fleet_machine.clone();
                    if let Ok(Ok(Some(listed))) = tokio::task::spawn_blocking(move || {
                        store.secret_edit_listed_row(&row.name, machine.as_deref())
                    })
                    .await
                    {
                        reply["error"]["row"] = listed;
                    }
                }
                reply
            }
        };
        live().then_some(reply)
    }
}

/// The question has to name every added website in full.
pub(crate) fn question_too_long() -> Value {
    let mut reply = refusal("limit_exceeded", "permanent");
    reply["error"]["reason"] = json!("question_too_long");
    reply
}

fn deposit_admission(
    epochs: &RouteEpochMap,
    channel: u16,
    epoch: u32,
    deadline: tokio::time::Instant,
) -> Result<impl Drop + '_, SecretEditError> {
    let guard = live_epoch(epochs, channel, epoch).ok_or(StoreOpError::ApprovalStale)?;
    if tokio::time::Instant::now() >= deadline {
        return Err(SecretEditError::Deposit(SecretError::PairingUnavailable));
    }
    Ok(guard)
}

fn edit_task_error() -> SecretEditError {
    StoreOpError::Store("secret edit task failed".into()).into()
}

fn success(reply: SecretEditReply) -> Value {
    json!({
        "status": if reply.already_edited { "already_edited" } else { "edited" },
        "incarnation": reply.incarnation,
        "revision": reply.revision,
    })
}

fn adds_port_rule(review: &SecretEditReview) -> bool {
    review
        .added()
        .iter()
        .any(SecretScope::names_port_or_address)
}

fn needs_port_refresh(result: &Result<SecretEditOutcome, SecretEditError>) -> bool {
    match result {
        Ok(SecretEditOutcome::Confirm(review)) => adds_port_rule(review),
        Err(SecretEditError::Store(StoreOpError::SecretPortUnsupported)) => true,
        _ => false,
    }
}

fn edit_summary(review: &SecretEditReview) -> Option<String> {
    let websites: Vec<String> = review
        .added()
        .iter()
        .flat_map(|scope| match scope {
            SecretScope::ApiKey {
                host, path_prefix, ..
            } => vec![shown_address(host, None, path_prefix.as_deref())],
            SecretScope::ApiKeyRules { rules, .. } => {
                rules.iter().map(|rule| rule.shown()).collect()
            }
            _ => scope.sites().to_vec(),
        })
        .collect();
    let mut changes = Vec::new();
    if review.replaces_value() {
        changes.push("replace the value".to_owned());
    }
    if !websites.is_empty() {
        changes.push(format!("add {}", joined_with_and(&websites)));
    }
    let removed = review.removed().len();
    match removed {
        0 => {}
        1 => changes.push("remove 1 website rule".into()),
        _ => changes.push(format!("remove {removed} website rules")),
    }
    let mut suffix = format!(": {}.", changes.join("; "));
    if review.synced() {
        suffix.push_str(" Fonsos on other computers may have to ask again.");
    }
    if review.row().unproven {
        suffix.push_str(" Fonsos have to ask again here too.");
    }
    let name_limit = SUMMARY_LIMIT.checked_sub("Edit ".len() + suffix.chars().count())?;
    let name = &review.row().name;
    let name = if name.chars().count() > name_limit {
        // Keep at least one character of the name in addition to the ellipsis.
        let keep = name_limit.checked_sub(1)?;
        if keep == 0 {
            return None;
        }
        format!("{}…", name.chars().take(keep).collect::<String>())
    } else {
        name.clone()
    };
    let summary = format!("Edit {name}{suffix}");
    valid_remove_summary(&summary).then_some(summary)
}
