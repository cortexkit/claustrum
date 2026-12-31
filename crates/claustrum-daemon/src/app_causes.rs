use crate::causes::{code, fact, Code};
use cortexkit_causes::{Cause, Started};
use credentials_core::recovery::lock_row::{LockVerdictReason, RecoveryLockHealth};
use credentials_core::store::AccountDifference;
use serde_json::{Map, Value};
use std::borrow::Cow;

pub(super) fn recovery_lock_finding(
    health: RecoveryLockHealth,
) -> Option<(Code, Cow<'static, str>)> {
    let (code, text) = match health.verdict? {
        LockVerdictReason::OwnKeyDiffers | LockVerdictReason::PeerDiffers => {
            let detail = "The entry for your recovery key in the cloud backup isn't yours. \
                          Somebody may control one of your computers. \
                          Check the computers in your backup, and remove any that you don't know.";
            let text = if health.own_wrap_opens {
                Cow::Owned(format!("{detail} Your 24 words still open this computer's backup."))
            } else {
                Cow::Borrowed(detail)
            };
            (code!("recovery_lock_wrong_entry"), text)
        }
        LockVerdictReason::EntryWaits => (
            code!("recovery_lock_needs_person"),
            Cow::Borrowed("Your account's recovery key doesn't open this computer's backup yet. Should it?"),
        ),
        LockVerdictReason::KnownIdOtherHalves => (
            code!("recovery_lock_needs_person"),
            Cow::Borrowed("The entry in your cloud backup doesn't match your recovery key. Nothing changes on this computer."),
        ),
    };
    Some((code, text))
}

/// Decorate an application refusal without changing the existing error fields.
pub(super) fn with_refusal_cause(mut reply: Value) -> Value {
    let Some(error) = reply.get_mut("error").and_then(Value::as_object_mut) else {
        return reply;
    };
    let Some(cause) = refusal_cause(error) else {
        return reply;
    };
    if let Some(detail) = error
        .entry("detail")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
    {
        detail
            .entry("causes")
            .or_insert_with(|| single_cause(&cause));
    }
    reply
}

fn refusal_cause(error: &Map<String, Value>) -> Option<Cause> {
    let reason = error.get("reason").and_then(Value::as_str);
    let code = match (error.get("code")?.as_str()?, reason) {
        ("secret_key_unusable", Some("too_short")) => code!("secret_key_too_short"),
        ("secret_key_unusable", Some("placeholder_text")) => code!("secret_key_placeholder"),
        ("secret_key_unusable", Some("unsendable_character")) => code!("secret_key_unsendable"),
        ("recovery_input_invalid", _) => code!("recovery_input_invalid"),
        ("recovery_file_invalid", _) => code!("recovery_file_invalid"),
        ("recovery_busy", _) => code!("recovery_busy"),
        ("sync_update_needed", _) => code!("sync_update_needed"),
        ("approval_declined", Some("person")) => code!("approval_declined"),
        ("approval_unavailable", _) => code!("approval_unavailable"),
        _ => return None,
    };
    Some(fact(code).with_started(Started::NO))
}

pub(super) fn account_changed(difference: AccountDifference) -> Value {
    let code = match difference {
        AccountDifference::SavedUnknown => code!("saved_account_unknown"),
        AccountDifference::Account
        | AccountDifference::Organization
        | AccountDifference::Workspace
        | AccountDifference::Person => code!("account_changed"),
    };
    single_cause(&fact(code).with_started(Started::YES))
}

pub(super) fn login_sync_update_needed(provider_sign_in_started: bool) -> Value {
    let started = if provider_sign_in_started {
        Started::YES
    } else {
        Started::NO
    };
    single_cause(&fact(code!("sync_update_needed")).with_started(started))
}

fn single_cause(cause: &Cause) -> Value {
    Value::Array(vec![cause.to_json_value()])
}

#[cfg(test)]
mod tests {
    use cortexkit_causes::CauseList;
    use serde_json::json;

    use super::*;

    fn assert_published(causes: &Value) {
        let cause: Cause = serde_json::from_value(causes[0].clone()).unwrap();
        CauseList::parse(include_bytes!("../../../causes-claustrum.json"))
            .unwrap()
            .allows(&cause)
            .unwrap();
    }

    #[test]
    fn application_refusals_add_only_the_published_cause_inside_error_detail() {
        for (error_code, reason, cause_code, group) in [
            (
                "secret_key_unusable",
                Some("too_short"),
                "secret_key_too_short",
                "input",
            ),
            (
                "secret_key_unusable",
                Some("placeholder_text"),
                "secret_key_placeholder",
                "input",
            ),
            (
                "secret_key_unusable",
                Some("unsendable_character"),
                "secret_key_unsendable",
                "input",
            ),
            (
                "recovery_input_invalid",
                None,
                "recovery_input_invalid",
                "input",
            ),
            (
                "recovery_file_invalid",
                None,
                "recovery_file_invalid",
                "input",
            ),
            ("recovery_busy", None, "recovery_busy", "wait"),
            ("sync_update_needed", None, "sync_update_needed", "update"),
            (
                "approval_declined",
                Some("person"),
                "approval_declined",
                "permission",
            ),
            ("approval_unavailable", None, "approval_unavailable", "wait"),
            (
                "approval_unavailable",
                Some("no_presence"),
                "approval_unavailable",
                "wait",
            ),
            (
                "approval_unavailable",
                Some("future_reason"),
                "approval_unavailable",
                "wait",
            ),
        ] {
            let mut original = json!({"error": {
                "code": error_code, "class": "fixture", "message": "unchanged text",
                "retry_after_ms": 71, "detail": {"previous_field": true}
            }});
            if let Some(reason) = reason {
                original["error"]["reason"] = json!(reason);
            }
            let decorated = with_refusal_cause(original.clone());
            let mut expected = original;
            expected["error"]["detail"]["causes"] = json!([
                {"code": cause_code, "group": group, "started": "no"}
            ]);
            assert_eq!(decorated, expected);
            assert_published(&decorated["error"]["detail"]["causes"]);
        }

        assert_eq!(
            with_refusal_cause(json!({"error":{"code":"recovery_busy","class":"transient"}})),
            json!({"error":{"code":"recovery_busy","class":"transient","detail":{"causes":[
                {"code":"recovery_busy","group":"wait","started":"no"}
            ]}}})
        );
    }

    #[test]
    fn unmatched_or_already_decorated_replies_are_unchanged() {
        for original in [
            json!({"rows":[{"error":{"code":"recovery_busy"}}]}),
            json!({"statement":{"error":{"code":"recovery_busy"}}}),
            json!({"desktop_approval":{"error":{"code":"approval_unavailable"}}}),
            json!({"error":"recovery_busy"}),
            json!({"error":{"code":"unknown","reason":"person"}}),
            json!({"error":{"code":"secret_key_unusable"}}),
            json!({"error":{"code":"secret_key_unusable","reason":"future_reason"}}),
            json!({"error":{"code":"approval_declined"}}),
            json!({"error":{"code":"approval_declined","reason":"backoff","retry_after_ms":10}}),
            json!({"error":{"code":"approval_declined","reason":"route_closed"}}),
            json!({"error":{"code":"approval_declined","detail":{"reason":"person"}}}),
            json!({"error":{"code":"recovery_busy","detail":null}}),
            json!({"error":{"code":"recovery_busy","detail":[]}}),
            json!({"error":{"code":"recovery_busy","detail":"legacy"}}),
            json!({"error":{"code":"recovery_busy","detail":{"causes":[{"code":"kept"}]}}}),
            json!({"error":{"code":"recovery_busy","detail":{"causes":null}}}),
        ] {
            assert_eq!(with_refusal_cause(original.clone()), original);
        }
    }

    #[test]
    fn login_causes_are_published_and_contain_no_account_values() {
        for (difference, code) in [
            (AccountDifference::Account, "account_changed"),
            (AccountDifference::Organization, "account_changed"),
            (AccountDifference::Workspace, "account_changed"),
            (AccountDifference::Person, "account_changed"),
            (AccountDifference::SavedUnknown, "saved_account_unknown"),
        ] {
            let causes = account_changed(difference);
            assert_eq!(
                causes,
                json!([{"code":code,"group":"sign_in","started":"yes"}])
            );
            assert_published(&causes);
        }
        for (provider_sign_in_started, started) in [(true, "yes"), (false, "no")] {
            let causes = login_sync_update_needed(provider_sign_in_started);
            assert_eq!(
                causes,
                json!([{"code":"sync_update_needed","group":"update","started":started}])
            );
            assert_published(&causes);
        }
    }
}
