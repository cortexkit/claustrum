//! Operator advice for sign-ins needing attention.

use credentials_core::catalog::login_provider;
use credentials_core::health::{token_end_date_utc, VaultHealth};
use credentials_core::oauth_login::login_id_is_valid;
use subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS;

pub(crate) fn command_id(id: &str) -> Option<&str> {
    // Operator-chosen ids must remain single, literal arguments when pasted into a shell.
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:@+-".contains(&b))
        .then_some(id)
}

/// Build the same command for the live health line and offline doctor evidence.
/// `arg` must already be a shell-safe spelling of `id` for the caller's surface.
pub(crate) fn login_command(id: &str, arg: &str) -> Option<String> {
    use credentials_core::catalog::{API_KEY_PROVIDERS, LOGIN_PROVIDERS};
    use credentials_core::health::sign_in_saves_under;
    use credentials_core::refresh_adapters::mcp;

    let provider = if id.starts_with("apikey:") {
        API_KEY_PROVIDERS
            .iter()
            .find(|row| login_id_is_valid(row.default_id, id))?
            .key
    } else {
        LOGIN_PROVIDERS
            .iter()
            .find(|row| sign_in_saves_under(row, id))?
            .key
    };
    // The terminal needs the server's address too, and this line doesn't know it.
    let resource = if provider == mcp::GENERIC_ADAPTER_NAME {
        " --resource <server-url>"
    } else {
        ""
    };
    Some(format!(
        "ck auth login --provider {provider}{resource} --id {arg} --replace"
    ))
}

pub(crate) fn summary_id(id: &str) -> String {
    // An id cannot introduce a command span, JSON delimiter or line break.
    id.replace(
        |c: char| c.is_control() || matches!(c, '`' | '{' | '[' | '\u{2028}' | '\u{2029}'),
        "�",
    )
}

pub(crate) fn fits(summary: &str) -> bool {
    summary.chars().count() <= HEALTH_SUMMARY_MAX_CHARS
}

/// Fit the token warning without shortening the existing operator advice.
pub(crate) fn with_token_end(base: &str, health: &VaultHealth) -> Option<String> {
    let end = health.earliest_token_end?;
    let date = token_end_date_utc(end.ends_at_ms);
    let when = if date.starts_with("after ") || date.starts_with("before ") {
        date
    } else {
        format!("on {date}")
    };
    let count = health.token_ends_soon;
    let sentence = match (count, end.ended) {
        (1, false) => format!("1 Claude login's token ends {when}"),
        (1, true) => format!("1 Claude login's token ended {when}"),
        (_, false) => format!("{count} Claude logins' tokens end soon, first {when}"),
        (_, true) => format!("{count} Claude logins' tokens end soon, first ended {when}"),
    };
    let ids = &health.token_ends_soon_ids;
    // Older versions of `ck` offer only the first backticked command as a runnable
    // action, so reserve it for the login that needs signing in again now.
    let reauth_has_priority = health.needs_reauth > 0;
    let remedy = ids
        .first()
        .map(|id| token_end_remedy(id, end.ended, !reauth_has_priority));
    for (shown, show_remedy) in [(ids.len(), true), (1, true), (1, false)] {
        let mut warning = sentence.clone();
        for (i, id) in ids.iter().take(shown).enumerate() {
            warning.push_str(if i == 0 { ": " } else { ", " });
            warning.push_str(&summary_id(id));
        }
        warning.push('.');
        if let Some(remedy) = remedy.as_deref().filter(|_| show_remedy) {
            warning.push(' ');
            warning.push_str(remedy);
        }
        let summary = if reauth_has_priority {
            let separator = if warning.ends_with('.') { " " } else { ". " };
            format!("{warning}{separator}{base}")
        } else if base.is_empty() {
            warning
        } else {
            format!("{base} {warning}")
        };
        if fits(&summary) {
            return Some(summary);
        }
    }
    None
}

fn token_end_remedy(id: &str, ended: bool, trailing_span: bool) -> String {
    let default_id = login_provider("anthropic")
        .expect("Anthropic is a login provider")
        .default_id;
    let safe_id = command_id(id);
    let command_arg = safe_id.unwrap_or("<id>");
    if login_id_is_valid(default_id, id) {
        let prompt = if ended {
            "Sign in again"
        } else {
            "Sign in again before then"
        };
        let command = format!("ck auth login --provider anthropic --id {command_arg} --replace");
        if trailing_span && safe_id.is_some() {
            format!("{prompt}: run `{command}`")
        } else {
            format!("{prompt}: run {command}")
        }
    } else {
        // The id doesn't say which provider it is, so no command can name one.
        format!("Sign in to a new login with ck auth login, then remove the old one with ck auth remove --id {command_arg}")
    }
}

const MAX_DOCTOR_HEALTH_IDS: usize = 3;
const HEALTH_LOGIN_TEMPLATE: &str = "ck auth login --provider <provider> --id <id> --replace";
/// Opens the record, so it can say whose login it is and how to sign in again.
const WHOSE_LOGIN: &str = "ck auth usable";

pub(crate) fn health_login_command(id: &str) -> Option<String> {
    login_command(id, command_id(id)?)
}

/// The command for a listed login, or `None` when its id doesn't tell whose login it is.
fn command_that_fits(health: &VaultHealth, id: &str) -> Option<String> {
    (!health.ids_without_provider.contains(id))
        .then(|| health_login_command(id))
        .flatten()
}

/// What the advice says when no login has a command of its own.
fn fallback_command(health: &VaultHealth, ids: &[String]) -> &'static str {
    if ids
        .iter()
        .any(|id| health.ids_without_provider.contains(id))
    {
        WHOSE_LOGIN
    } else {
        HEALTH_LOGIN_TEMPLATE
    }
}

fn append_health_ids(
    detail: &mut String,
    ids: &[String],
    shown: usize,
    total: usize,
    sanitize: fn(&str) -> String,
) {
    if shown == 0 {
        return;
    }
    detail.push_str(": ");
    for (i, id) in ids.iter().take(shown).enumerate() {
        if i > 0 {
            detail.push_str(", ");
        }
        detail.push_str(&sanitize(id));
    }
    if shown < total {
        detail.push_str(&format!(" and {} more", total - shown));
    }
}

fn health_action_count(n: usize, compact_counts: bool) -> String {
    if compact_counts && n > 9999 {
        "9999+".to_string()
    } else {
        n.to_string()
    }
}

pub(crate) fn needs_action_summary(health: &VaultHealth) -> String {
    let base = if health.needs_reauth > 0 || health.corrupt > 0 || health.token_ends_soon > 0 {
        sign_in_summary(health)
    } else {
        String::new()
    };
    with_failing_renewals(base, health)
}

/// Name the logins whose renewal has failed for more than a day. Advice that is already
/// there keeps its place at the end, with the one command that a reader can run.
fn with_failing_renewals(base: String, health: &VaultHealth) -> String {
    let Some(since) = health.renewals_failing_since_ms else {
        return base;
    };
    let since = token_end_date_utc(since);
    let (sentence, short, them) = match health.failing_renewals {
        1 => (
            format!("Renewals of 1 login have failed since {since}"),
            "1 login can't be renewed.".to_owned(),
            "it",
        ),
        count => (
            format!("Renewals of {count} logins have failed, the first since {since}"),
            format!("{count} logins can't be renewed."),
            "one",
        ),
    };
    let ids = &health.failing_renewal_ids;
    let next = if base.is_empty() {
        let command = ids.first().and_then(|id| command_that_fits(health, id));
        let command = command
            .as_deref()
            .unwrap_or_else(|| fallback_command(health, &ids[..ids.len().min(1)]));
        if command == WHOSE_LOGIN {
            format!(" If {them} stops working, see how to sign in again: run `{command}`")
        } else {
            format!(" If {them} stops working, sign in again: run `{command}`")
        }
    } else {
        format!(" {base}")
    };
    for shown in (0..=ids.len().min(MAX_DOCTOR_HEALTH_IDS)).rev() {
        let mut summary = sentence.clone();
        append_health_ids(
            &mut summary,
            ids,
            shown,
            health.failing_renewals,
            summary_id,
        );
        summary.push('.');
        summary.push_str(&next);
        if fits(&summary) {
            return summary;
        }
    }
    let summary = format!("{short}{next}");
    match (fits(&summary), base.is_empty()) {
        (true, _) => summary,
        (false, true) => format!("{sentence}."),
        (false, false) => base,
    }
}

fn sign_in_summary(health: &VaultHealth) -> String {
    let render = |login_ids, corrupt_ids, command: &str, command_count, compact_counts| {
        let mut summary = String::new();
        if health.corrupt > 0 {
            let count = health_action_count(health.corrupt, compact_counts);
            let subject = if health.corrupt == 1 {
                "credential"
            } else {
                "credentials"
            };
            summary.push_str(&format!(
                "{count} {subject} can't be read and must be added again"
            ));
            append_health_ids(
                &mut summary,
                &health.corrupt_ids,
                corrupt_ids,
                health.corrupt,
                summary_id,
            );
            summary.push('.');
        }
        if health.needs_reauth > 0 {
            if !summary.is_empty() {
                summary.push(' ');
            }
            let count = health_action_count(health.needs_reauth, compact_counts);
            let subject = if health.needs_reauth == 1 {
                "login needs"
            } else {
                "logins need"
            };
            summary.push_str(&format!("{count} {subject} signing in again"));
            append_health_ids(
                &mut summary,
                &health.needs_reauth_ids,
                login_ids,
                health.needs_reauth,
                summary_id,
            );
            if command == WHOSE_LOGIN {
                summary.push_str(&format!(". To see how, run `{command}`"));
            } else if health.needs_reauth == 1 {
                summary.push_str(&format!(
                    ". Signing in again usually fixes it: run `{command}`"
                ));
            } else {
                // Without a command of its own for any login, the one command is a pattern.
                let next = if command_count == 0 {
                    "Run this for each"
                } else if command_count < health.needs_reauth {
                    "Sign in to each (see ck doctor)"
                } else {
                    "Run these"
                };
                summary.push_str(&format!(". {next}; that usually fixes it: `{command}`"));
            }
        }
        summary
    };
    let login_ids = health.needs_reauth_ids.len().min(MAX_DOCTOR_HEALTH_IDS);
    let corrupt_ids = health.corrupt_ids.len().min(MAX_DOCTOR_HEALTH_IDS);
    let mut commands: Vec<_> = health
        .needs_reauth_ids
        .iter()
        .take(login_ids)
        .filter_map(|id| command_that_fits(health, id))
        .collect();
    let fallback = fallback_command(health, &health.needs_reauth_ids[..login_ids]);
    if health.needs_reauth > 1 {
        commands.retain(|cmd| fits(&render(0, 0, cmd, 1, false)));
        // The person first looks for which logins it is about, so the names stay before a
        // second command does. Doctor gives the command for each login.
        for named in (0..=login_ids).rev() {
            for n in (1..=commands.len()).rev() {
                let spans = commands[..n].join("`; `");
                for shown in (0..=corrupt_ids).rev() {
                    let summary = render(named, shown, spans.as_str(), n, false);
                    if fits(&summary) {
                        return with_token_end(&summary, health).unwrap_or(summary);
                    }
                }
            }
        }
    }
    let command = commands.first().map_or(fallback, String::as_str);
    if health.token_ends_soon > 0 {
        let full = render(login_ids, corrupt_ids, command, 0, false);
        if let Some(summary) = with_token_end(&full, health) {
            return summary;
        }
    }
    // Drop corrupt ids before login ids. Prefer the actual command to an id
    // list, but try the list again if a template is the only command that fits.
    let id_counts = (0..=corrupt_ids)
        .rev()
        .map(|shown| (login_ids, shown))
        .chain((0..login_ids).rev().map(|shown| (shown, 0)));
    for (login_ids, corrupt_ids) in id_counts {
        let summary = render(login_ids, corrupt_ids, command, 0, false);
        if fits(&summary) {
            return summary;
        }
    }
    if !commands.is_empty() {
        for shown in (0..=login_ids).rev() {
            let summary = render(shown, 0, HEALTH_LOGIN_TEMPLATE, 0, false);
            if fits(&summary) {
                return summary;
            }
        }
    }
    render(0, 0, fallback, 0, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health_report;
    use credentials_core::health::{EarliestTokenEnd, VaultHealthStatus};
    use serde_json::json;
    use subc_protocol::session::{HealthStatus, ModuleControlResponse};

    fn ending_health(ids: &[&str]) -> VaultHealth {
        VaultHealth {
            status: VaultHealthStatus::Degraded,
            token_ends_soon: ids.len(),
            token_ends_soon_ids: ids.iter().map(|id| (*id).into()).collect(),
            earliest_token_end: Some(EarliestTokenEnd {
                ends_at_ms: 1_924_992_000_000,
                ended: false,
            }),
            ..VaultHealth::summarize(&[], 0, false)
        }
    }

    #[test]
    fn a_renewal_failing_for_more_than_a_day_is_named_before_other_advice() {
        let mut health = VaultHealth {
            status: VaultHealthStatus::Degraded,
            failing_renewals: 1,
            failing_renewal_ids: vec!["oauth:xai:work".into()],
            renewals_failing_since_ms: Some(1_924_992_000_000),
            ..VaultHealth::summarize(&[], 0, false)
        };
        let command = "ck auth login --provider xai --id oauth:xai:work --replace";
        assert_summary(
            &health,
            &format!("Renewals of 1 login have failed since 2031-01-01: oauth:xai:work. If it stops working, sign in again: run `{command}`"),
            Some(command),
        );

        health.failing_renewals = 2;
        health.failing_renewal_ids.push("oauth:notion".into());
        health.needs_reauth = 1;
        health.needs_reauth_ids = vec!["apikey:exa".into()];
        let command = "ck auth login --provider exa --id apikey:exa --replace";
        assert_summary(
            &health,
            &format!("2 logins can't be renewed. 1 login needs signing in again: apikey:exa. Signing in again usually fixes it: run `{command}`"),
            Some(command),
        );

        // With too little room, the sign-in that is needed now stays.
        health.needs_reauth_ids = vec![format!("apikey:exa:{}", "a".repeat(40))];
        let advice = needs_action_summary(&health);
        assert!(fits(&advice));
        assert!(advice.contains("needs signing in again"), "{advice}");
    }

    fn assert_summary(health: &VaultHealth, expected: &str, span: Option<&str>) {
        let ModuleControlResponse::HealthCheck { summary, .. } = health_report(health, None) else {
            panic!("expected a health report");
        };
        let summary = summary.expect("expected operator advice");
        assert!(fits(&summary));
        assert!(!summary.contains(|c: char| c.is_control() || matches!(c, '{' | '[')));
        assert_eq!(
            summary.matches('`').count(),
            if span.is_some() { 2 } else { 0 }
        );
        if let Some(command) = span {
            assert!(summary.ends_with(&format!("`{command}`")));
        }
        assert_eq!(summary, expected);
    }

    #[test]
    fn token_end_health_reports_utc_date_and_a_single_trailing_replace_command() {
        let command = "ck auth login --provider anthropic --id oauth:anthropic:a --replace";
        let mut health = ending_health(&["oauth:anthropic:a"]);
        assert_summary(
            &health,
            &format!("1 Claude login's token ends on 2031-01-01: oauth:anthropic:a. Sign in again before then: run `{command}`"),
            Some(command),
        );
        health.earliest_token_end.as_mut().unwrap().ended = true;
        assert_summary(
            &health,
            &format!("1 Claude login's token ended on 2031-01-01: oauth:anthropic:a. Sign in again: run `{command}`"),
            Some(command),
        );
        health.earliest_token_end = Some(EarliestTokenEnd {
            ends_at_ms: i64::MAX,
            ended: false,
        });
        assert_summary(
            &health,
            &format!("1 Claude login's token ends after 9999-12-31: oauth:anthropic:a. Sign in again before then: run `{command}`"),
            Some(command),
        );
    }

    /// A Devin or DigitalOcean login that has ended is counted with the logins that need a
    /// sign-in, so it gets that sentence and is never called a Claude login.
    #[test]
    fn a_login_of_another_provider_that_has_ended_names_its_own_sign_in() {
        for (id, provider) in [
            ("oauth:devin", "devin"),
            ("oauth:digitalocean:work", "digitalocean"),
        ] {
            let health = VaultHealth {
                status: VaultHealthStatus::Degraded,
                needs_reauth: 1,
                needs_reauth_ids: vec![id.into()],
                ..VaultHealth::summarize(&[], 0, false)
            };
            let command = format!("ck auth login --provider {provider} --id {id} --replace");
            assert_summary(
                &health,
                &format!("1 login needs signing in again: {id}. Signing in again usually fixes it: run `{command}`"),
                Some(&command),
            );
        }
    }

    /// Only the vault that wrote the list knows that an id is wrong. The line then names no
    /// provider and offers nothing to replace, alone and beside a login whose id is right.
    #[test]
    fn a_login_whose_id_does_not_tell_its_provider_gets_no_sign_in_command() {
        let wrong = "oauth:digitalocean:work";
        let mut health = VaultHealth {
            status: VaultHealthStatus::Degraded,
            needs_reauth: 1,
            needs_reauth_ids: vec![wrong.into()],
            ids_without_provider: [wrong.to_owned()].into(),
            ..VaultHealth::summarize(&[], 0, false)
        };
        assert_summary(
            &health,
            &format!("1 login needs signing in again: {wrong}. To see how, run `ck auth usable`"),
            Some("ck auth usable"),
        );

        health.needs_reauth = 2;
        health.needs_reauth_ids.push("oauth:xai".into());
        let command = "ck auth login --provider xai --id oauth:xai --replace";
        assert_summary(
            &health,
            &format!("2 logins need signing in again: {wrong}, oauth:xai. Sign in to each (see ck doctor); that usually fixes it: `{command}`"),
            Some(command),
        );
        health.ids_without_provider.insert("oauth:xai".into());
        assert_summary(
            &health,
            &format!(
                "2 logins need signing in again: {wrong}, oauth:xai. To see how, run `ck auth usable`"
            ),
            Some("ck auth usable"),
        );

        let failing = VaultHealth {
            status: VaultHealthStatus::Degraded,
            failing_renewals: 1,
            failing_renewal_ids: vec![wrong.into()],
            ids_without_provider: [wrong.to_owned()].into(),
            renewals_failing_since_ms: Some(1_924_992_000_000),
            ..VaultHealth::summarize(&[], 0, false)
        };
        assert_summary(
            &failing,
            &format!("Renewals of 1 login have failed since 2031-01-01: {wrong}. If it stops working, see how to sign in again: run `ck auth usable`"),
            Some("ck auth usable"),
        );
    }

    /// The names stay as long as one command fits, and the commands stay at the end, where the
    /// first one can be pressed as a button.
    #[test]
    fn several_logins_are_named_before_their_commands() {
        let mut health = VaultHealth {
            status: VaultHealthStatus::Degraded,
            needs_reauth: 2,
            needs_reauth_ids: vec!["dsn:one".into(), "apikey:exa".into()],
            ..VaultHealth::summarize(&[], 0, false)
        };
        let command = "ck auth login --provider exa --id apikey:exa --replace";
        assert_summary(
            &health,
            &format!("2 logins need signing in again: dsn:one, apikey:exa. Sign in to each (see ck doctor); that usually fixes it: `{command}`"),
            Some(command),
        );

        // Names that leave no room for the command go, and the count stays.
        health.needs_reauth_ids[0] = format!("dsn:{}", "x".repeat(60));
        assert_summary(
            &health,
            &format!("2 logins need signing in again. Sign in to each (see ck doctor); that usually fixes it: `{command}`"),
            Some(command),
        );

        // No login has a command of its own, so the one command is a pattern for all.
        health.needs_reauth_ids = vec!["dsn:one".into(), "dsn:two".into()];
        assert_summary(
            &health,
            &format!("2 logins need signing in again: dsn:one, dsn:two. Run this for each; that usually fixes it: `{HEALTH_LOGIN_TEMPLATE}`"),
            Some(HEALTH_LOGIN_TEMPLATE),
        );
    }

    #[test]
    fn token_end_health_uses_a_labeled_create_then_remove_for_non_login_ids() {
        for (old, shown, arg) in [("old", "old", "old"), ("`", "�", "<id>")] {
            // The Anthropic default can already be occupied by a healthy login.
            let mut health = ending_health(&[old]);
            health.active = 2;
            assert_summary(
                &health,
                &format!("1 Claude login's token ends on 2031-01-01: {shown}. Sign in to a new login with ck auth login, then remove the old one with ck auth remove --id {arg}"),
                None,
            );
        }
        assert_summary(
            &ending_health(&["oauth:anthropic:unsafe;id"]),
            "1 Claude login's token ends on 2031-01-01: oauth:anthropic:unsafe;id. Sign in again before then: run ck auth login --provider anthropic --id <id> --replace",
            None,
        );
    }

    #[test]
    fn token_end_health_compacts_ids_then_remedy_then_warning_before_existing_advice() {
        let command = "ck auth login --provider anthropic --id oauth:anthropic:a --replace";
        let mut health = ending_health(&["oauth:anthropic:a", "oauth:anthropic:b"]);
        assert_summary(
            &health,
            &format!("2 Claude logins' tokens end soon, first on 2031-01-01: oauth:anthropic:a, oauth:anthropic:b. Sign in again before then: run `{command}`"),
            Some(command),
        );
        health.token_ends_soon_ids[1] = "b".repeat(150);
        assert_summary(
            &health,
            &format!("2 Claude logins' tokens end soon, first on 2031-01-01: oauth:anthropic:a. Sign in again before then: run `{command}`"),
            Some(command),
        );
        let long = format!("oauth:anthropic:{}", "a".repeat(80));
        assert_summary(
            &ending_health(&[&long]),
            &format!("1 Claude login's token ends on 2031-01-01: {long}."),
            None,
        );

        let command = "ck auth login --provider exa --id apikey:exa --replace";
        let reauth = format!("1 login needs signing in again: apikey:exa. Signing in again usually fixes it: run `{command}`");
        let mut health = ending_health(&["oauth:anthropic"]);
        health.needs_reauth = 1;
        health.needs_reauth_ids = vec!["apikey:exa".into()];
        assert_summary(
            &health,
            &format!("1 Claude login's token ends on 2031-01-01: oauth:anthropic. {reauth}"),
            Some(command),
        );
        health.token_ends_soon_ids = vec![long];
        assert_summary(&health, &reauth, Some(command));
    }

    #[test]
    fn token_end_health_reports_metrics_even_when_fenced_or_stalled() {
        let mut health = ending_health(&["oauth:anthropic:a", "oauth:anthropic:b"]);
        for (fenced, stalled) in [(false, false), (true, false), (false, true)] {
            health.fenced_out = fenced;
            if fenced {
                health.status = VaultHealthStatus::Failing;
            }
            if stalled {
                health.mark_refresher_stalled();
            }
            let ModuleControlResponse::HealthCheck {
                status, metrics, ..
            } = health_report(&health, None)
            else {
                panic!("expected a health report");
            };
            assert_eq!(
                status,
                if fenced || stalled {
                    HealthStatus::Failing
                } else {
                    HealthStatus::Degraded
                }
            );
            let metrics = metrics.unwrap();
            assert_eq!(metrics["tokenEndsSoon"], 2);
            assert_eq!(
                metrics["tokenEndsSoonIds"],
                json!(["oauth:anthropic:a", "oauth:anthropic:b"])
            );
        }
    }

    #[test]
    fn token_end_health_still_says_what_is_wrong_when_the_id_does_not_fit() {
        let id = "a".repeat(HEALTH_SUMMARY_MAX_CHARS);
        let ModuleControlResponse::HealthCheck {
            detail, summary, ..
        } = health_report(&ending_health(&[&id]), None)
        else {
            panic!("expected a health report");
        };
        assert_eq!(
            summary.as_deref(),
            Some("A Claude login ends soon. To see which one, run `ck auth status`")
        );
        assert_eq!(
            detail.as_deref(),
            Some("1 Claude login token(s) ending soon")
        );
    }
}
