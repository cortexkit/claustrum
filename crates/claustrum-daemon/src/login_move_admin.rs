//! The person's side of moving a sign-in: finding the computer they named, the question
//! at "Careful", and the operation itself. How the two vaults talk to each other is in
//! `federation::login_move`.

use super::*;
use crate::federation::login_move::{
    stop, LoginMovePlan, LoginMoveProgress, LoginMoveRefusalOrigin, LoginMoveStop, LoginMoves,
};
use crate::manage_phone::{ComputerNames, Fill, Sentence};
use credentials_core::federation::valid_member_id;
use credentials_core::refresh_adapters::{record_renewal, Renewal};
use credentials_core::store::{login_move_message, LoginMoveOut, NewLoginMove};
use serde_json::{json, Value};

/// "Let Mac Studio renew the sign-in claude-work from now on?", or "hold" for a login that
/// no vault can renew.
fn question(id: &str, computer: Option<&str>, renews: bool) -> String {
    let sentence = Sentence::default().words("Let ");
    match computer {
        Some(name) => sentence.name(Fill::Computer, name),
        None => sentence.words("another computer"),
    }
    .words(if renews {
        " renew the sign-in "
    } else {
        " hold the sign-in "
    })
    .name(Fill::Row, id.strip_prefix("oauth:").unwrap_or(id))
    .words(" from now on?")
    .fit()
}

/// The member id of the computer that the person named. A member id is taken as it is:
/// whether that computer is paired is checked later, with its own answer.
fn named_computer(to: &str, names: &ComputerNames) -> Result<String, LoginMoveStop> {
    if valid_member_id(to) {
        return Ok(to.to_owned());
    }
    if names.is_empty() {
        return Err(stop("callosum_unavailable", "transient"));
    }
    match names.members_named(to).as_slice() {
        [] => Err(stop("computer_not_found", "permanent")),
        [member] => Ok((*member).to_owned()),
        _ => Err(stop("computer_name_ambiguous", "permanent")),
    }
}

fn report(row: &LoginMoveOut, progress: &LoginMoveProgress) -> Value {
    let (state, code) = match progress {
        LoginMoveProgress::Moved => ("moved", None),
        LoginMoveProgress::Cancelled => ("cancelled", None),
        LoginMoveProgress::Replaced => ("replaced", None),
        LoginMoveProgress::Open { code } => ("moving", Some(code)),
    };
    let mut report = json!({
        "move_id": row.move_id,
        "credential_id": row.credential_id,
        "to": row.peer_member,
        "state": state,
    });
    if let Some(code) = code {
        report["code"] = json!(code);
    }
    report
}

/// A refusal for the signed admin route, whose errors are text.
pub(super) fn admin_refusal(refusal: LoginMoveStop) -> AdminOutcome {
    match refusal {
        LoginMoveStop::Store(StoreOpError::LoginMove(refusal)) => {
            let outcome = refused(refusal.code(), "permanent", None);
            match refusal.message() {
                Some(message) => outcome.with_detail(message),
                None => outcome,
            }
        }
        LoginMoveStop::Store(error) => {
            // Some of these have a code and no text of their own yet.
            match error.wire_code().zip(error.wire_class()) {
                Some((code, class)) => with_message(code, class, None, login_move_message(code)),
                None => store_err(error),
            }
        }
        LoginMoveStop::Refused {
            code,
            class,
            remedy_member,
            origin,
        } => with_message(
            &code,
            class,
            remedy_member.as_deref(),
            move_message(&code, &origin),
        ),
    }
}

fn move_message(code: &str, origin: &LoginMoveRefusalOrigin) -> Option<&'static str> {
    match (code, origin) {
        ("needs_reauth", LoginMoveRefusalOrigin::Replacement(block)) => Some(block.message()),
        ("needs_reauth", LoginMoveRefusalOrigin::Remote) => {
            Some("The other computer can't take this sign-in now.")
        }
        _ => login_move_message(code),
    }
}

fn with_message(
    code: &str,
    class: &str,
    remedy_member: Option<&str>,
    message: Option<&str>,
) -> AdminOutcome {
    let outcome = refused(code, class, remedy_member);
    match message {
        Some(message) => outcome.with_detail(message),
        None => outcome,
    }
}

/// The same refusal for the desktop app, which gets the code and the text as fields.
pub(crate) fn operator_refusal(refusal: &LoginMoveStop) -> Value {
    let (code, class) = match refusal {
        LoginMoveStop::Store(error) => match error.wire_code().zip(error.wire_class()) {
            Some(found) => found,
            None => return crate::operator_admission::store_refusal(error),
        },
        LoginMoveStop::Refused { code, class, .. } => (code.as_str(), *class),
    };
    let message = match refusal {
        LoginMoveStop::Store(StoreOpError::LoginMove(refusal)) => refusal.message(),
        LoginMoveStop::Refused { origin, .. } => move_message(code, origin),
        _ => login_move_message(code),
    };
    match message {
        Some(message) => {
            json!({ "error": { "code": code, "class": class, "message": message } })
        }
        None => crate::operator_admission::refusal(code, class),
    }
}

impl AdminSurface {
    /// This vault's moves, with the outbound client the home was given at startup.
    pub(crate) fn login_moves(&self) -> &Arc<LoginMoves> {
        if let Some(client) = self.home.outbound() {
            let _ = self.login_moves.attach_outbound(client.clone());
        }
        &self.login_moves
    }

    /// Replace the named computer by its member id and check everything that can be
    /// checked, so that the person is asked only about a move that can start. Returns the
    /// question too.
    pub(super) async fn prepare_login_move(
        &self,
        op: AdminOpBody,
    ) -> Result<(AdminOpBody, Option<String>), LoginMoveStop> {
        let AdminOpBody::LoginMove {
            v,
            credential_id,
            to,
            drop_handles,
        } = op
        else {
            return Ok((op, None));
        };
        let budget = tokio::time::Instant::now() + self.federation_budget;
        let moves = self.login_moves();
        let names = moves.computer_names(budget).await;
        let to = named_computer(&to, &names)?;
        moves.check_handles(&credential_id, drop_handles)?;
        moves.prepare(&credential_id, &to, budget).await?;
        let renews = self
            .engine
            .store()
            .get(&credential_id)
            .map_or(true, |login| {
                !matches!(
                    record_renewal(&login),
                    Some(Renewal::SignInAgainAt(_) | Renewal::UntilReported(_))
                )
            });
        let question = question(&credential_id, names.name(&to), renews);
        Ok((
            AdminOpBody::LoginMove {
                v,
                credential_id,
                to,
                drop_handles,
            },
            Some(question),
        ))
    }

    pub(super) async fn dispatch_login_move(
        &self,
        op: &AdminOpBody,
        actor: &str,
        effects: Option<&WideningEffects>,
        budget: tokio::time::Instant,
    ) -> Result<Value, LoginMoveStop> {
        let moves = self.login_moves();
        match op {
            AdminOpBody::LoginMove {
                credential_id,
                to,
                drop_handles,
                ..
            } => {
                // Checked again: the person may have taken a while to answer.
                let LoginMovePlan { move_id, .. } =
                    moves.prepare(credential_id, to, budget).await?;
                let approval = RecordingApproval {
                    binds: &self.binds,
                    effects,
                    op,
                    flow_pins: None,
                };
                let new = NewLoginMove {
                    move_id: &move_id,
                    credential_id,
                    to,
                    drop_handles: *drop_handles,
                };
                // The lock that a renewal holds, so a running one ends first.
                let begin = async {
                    let _lock = self.engine.acquire_admin_lock(credential_id).await;
                    approval.write(|guard| {
                        self.engine
                            .store()
                            .begin_login_move_with_cause(&new, actor, guard)
                    })
                };
                let row = tokio::time::timeout_at(budget, begin)
                    .await
                    .map_err(|_| stop("admin_lock_busy", "transient"))??;
                let progress = moves.attempt(&row.move_id, budget).await;
                Ok(report(&row, &progress))
            }
            AdminOpBody::LoginMoveCancel { credential_id, .. } => {
                let (row, progress) = moves.cancel(credential_id, actor, budget).await?;
                Ok(report(&row, &progress))
            }
            _ => Err(stop("invalid_params", "permanent")),
        }
    }
}

#[cfg(test)]
#[path = "login_move_admin_tests.rs"]
mod tests;
