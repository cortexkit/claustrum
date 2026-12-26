//! What a person is told about a login that lives on another of their computers.
//!
//! A shared login has one home: the computer whose vault renews it. Every other computer
//! holds a copy, and nobody can sign in to a copy. Whether an id is such a copy is decided in
//! `store_shared_copies.rs`; every sentence about one is made here, so the command line, the
//! apps and the store's own refusal say the same.

use crate::federation::{RemoteHomeState, RemoteRecord, RemoteRecordSource};
use crate::health::{provider_named_by, provider_of_adapter, sign_in_command};

/// How a sentence calls a computer whose name isn't known. Its id is no name.
pub const UNNAMED_COMPUTER: &str = "another of your computers";

/// A login that is held here only as a copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedCopy {
    pub credential_id: String,
    /// The `fed-computer:` id of the computer that holds the login.
    pub home_member: String,
    /// What the person calls that computer, if this vault knows it.
    pub computer: Option<String>,
    pub source: RemoteRecordSource,
    pub refresh_adapter: Option<String>,
    /// The server address of an MCP login.
    pub resource: Option<String>,
    /// The login ended on its home, and only a new sign-in there brings it back.
    pub needs_sign_in: bool,
    /// A free id for another account of the same provider on this computer. `None` when new
    /// sign-ins of this kind aren't offered, or name themselves.
    pub free_id: Option<String>,
}

impl SharedCopy {
    /// `taken` says whether an id is in use on this computer.
    pub(crate) fn new<E>(
        record: &RemoteRecord,
        computer: Option<String>,
        taken: impl FnMut(&str) -> Result<bool, E>,
    ) -> Result<Self, E> {
        let refresh_adapter = record.refresh_adapter.clone().or_else(|| {
            provider_named_by(&record.credential_id)
                .map(|provider| provider.adapter_name.to_owned())
        });
        let free_id = free_id(&record.credential_id, refresh_adapter.as_deref(), taken)?;
        Ok(Self {
            credential_id: record.credential_id.clone(),
            home_member: record.home_member.clone(),
            computer,
            source: record.source,
            resource: record.mcp_resource().map(str::to_owned),
            needs_sign_in: needs_sign_in(record),
            refresh_adapter,
            free_id,
        })
    }

    /// The computer as a sentence calls it.
    pub fn computer(&self) -> &str {
        self.computer.as_deref().unwrap_or(UNNAMED_COMPUTER)
    }

    /// Where and how to sign in to this login again.
    fn way_on(&self) -> String {
        let command = self
            .refresh_adapter
            .as_deref()
            .and_then(|adapter| {
                sign_in_command(&self.credential_id, adapter, self.resource.as_deref(), true)
            })
            .unwrap_or_else(|| "ck auth login".to_owned());
        match &self.computer {
            Some(computer) => {
                format!("To sign in to it again, run this on {computer}: {command}")
            }
            None => format!("To sign in to it again, run this there: {command}"),
        }
    }

    /// Why nothing can be saved here under this id, and what to do instead.
    pub fn refusal(&self) -> String {
        let mut text = format!(
            "The login {} lives on {}. {}",
            self.credential_id.escape_debug(),
            self.computer(),
            self.way_on()
        );
        if let Some(free_id) = &self.free_id {
            let command = self.refresh_adapter.as_deref().and_then(|adapter| {
                sign_in_command(free_id, adapter, self.resource.as_deref(), false)
            });
            text.push_str(
                "\nYou can save another account on this computer under another name, for example ",
            );
            text.push_str(free_id);
            if let Some(command) = command {
                text.push_str(": ");
                text.push_str(&command);
            }
        }
        // An automatic copy comes back by itself, and the vault refuses to remove it.
        if self.source == RemoteRecordSource::Operator {
            text.push_str(&format!(
                "\nThis copy was added by hand. If you don't want it here any more: \
                 ck auth remote remove --id {}",
                self.credential_id.escape_debug()
            ));
        }
        text
    }

    /// The line of `ck auth status` for a login that ended on its home.
    pub fn status_line(&self) -> Option<String> {
        self.needs_sign_in.then(|| {
            format!(
                "needs re-login: {} on {}. {}",
                self.credential_id.escape_debug(),
                self.computer(),
                self.way_on()
            )
        })
    }
}

/// The refusal when the store knows only that the id is a copy, but not whose.
pub(crate) fn unknown_copy_refusal() -> String {
    format!("This login lives on {UNNAMED_COMPUTER}. Sign in to it again there.")
}

/// Whether the home said that the login itself is over. Other refusals of the home, such as a
/// missing permission or a key that doesn't fit, leave the same state, and a sign-in doesn't
/// repair those.
pub fn needs_sign_in(record: &RemoteRecord) -> bool {
    let said = |code: &str| {
        record
            .last_home_error
            .as_deref()
            .is_none_or(|error| error == code)
    };
    match record.last_home_state {
        RemoteHomeState::Active => false,
        RemoteHomeState::NeedsReauth => said("needs_reauth"),
        RemoteHomeState::Corrupt => said("corrupt"),
    }
}

/// An id for another account beside `id`, in the form that a sign-in accepts:
/// `oauth:anthropic:work` beside `oauth:anthropic` or `oauth:anthropic:home`.
fn free_id<E>(
    id: &str,
    refresh_adapter: Option<&str>,
    mut taken: impl FnMut(&str) -> Result<bool, E>,
) -> Result<Option<String>, E> {
    let provider = provider_named_by(id).or_else(|| provider_of_adapter(refresh_adapter?));
    let base = match provider {
        Some(provider)
            if provider.adapter_name == crate::refresh_adapters::snowflake::ADAPTER_NAME
                || !crate::catalog::new_sign_in_offered(provider.default_id) =>
        {
            return Ok(None)
        }
        Some(provider) => provider.default_id.to_owned(),
        None => id.splitn(3, ':').take(2).collect::<Vec<_>>().join(":"),
    };
    let labels = ["work", "personal"].map(str::to_owned).into_iter();
    for label in labels.chain((2..100).map(|n| format!("account{n}"))) {
        let candidate = format!("{base}:{label}");
        if !taken(&candidate)? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, adapter: Option<&str>) -> RemoteRecord {
        RemoteRecord {
            detected_plan_tier_observed_at_ms: None,
            credential_id: id.into(),
            home_member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
            source: RemoteRecordSource::HomeWatch,
            home_pairing_id: Some("pair".into()),
            incarnation: "0".repeat(32),
            refresh_adapter: adapter.map(str::to_owned),
            detected_plan: None,
            identity: Default::default(),
            last_home_version: 1,
            last_home_state: RemoteHomeState::Active,
            last_home_error: None,
            last_fetch_outcome: None,
            last_fetch_at_ms: None,
            reported_version: None,
            created_at_ms: 0,
            updated_at_ms: 0,
            resource: None,
        }
    }

    fn copy(record: &RemoteRecord, computer: Option<&str>, taken: &[&str]) -> SharedCopy {
        SharedCopy::new(record, computer.map(str::to_owned), |id| {
            Ok::<_, std::convert::Infallible>(taken.contains(&id))
        })
        .unwrap()
    }

    #[test]
    fn the_refusal_says_where_the_login_lives_and_both_ways_on() {
        let login = record("oauth:anthropic", Some("anthropic"));
        assert_eq!(
            copy(&login, Some("Mac Studio"), &[]).refusal(),
            "The login oauth:anthropic lives on Mac Studio. To sign in to it again, run this on \
             Mac Studio: ck auth login --provider anthropic --id oauth:anthropic --replace\n\
             You can save another account on this computer under another name, for example \
             oauth:anthropic:work: ck auth login --provider anthropic --id oauth:anthropic:work"
        );
    }

    #[test]
    fn a_computer_without_a_name_is_never_called_by_its_id() {
        let mut login = record("oauth:anthropic", Some("anthropic"));
        login.last_home_state = RemoteHomeState::NeedsReauth;
        let copy = copy(&login, None, &[]);
        for text in [copy.refusal(), copy.status_line().unwrap()] {
            assert!(text.contains("on another of your computers. To sign in to it again, run this there: ck auth login "), "{text}");
            assert!(!text.contains("0123456789abcdef"), "{text}");
        }
    }

    #[test]
    fn only_a_copy_added_by_hand_is_told_to_be_removed() {
        let mut login = record("oauth:anthropic", Some("anthropic"));
        assert!(!copy(&login, None, &[]).refusal().contains("remote remove"));
        login.source = RemoteRecordSource::Operator;
        assert!(copy(&login, None, &[])
            .refusal()
            .ends_with("any more: ck auth remote remove --id oauth:anthropic"));
    }

    #[test]
    fn the_other_name_is_free_and_fits_the_provider() {
        let free = |id: &str, adapter: &str, taken: &[&str]| {
            copy(&record(id, Some(adapter)), None, taken).free_id
        };
        let work = "oauth:anthropic:work";
        assert_eq!(
            free("oauth:anthropic", "anthropic", &[]).as_deref(),
            Some(work)
        );
        assert_eq!(
            free(work, "anthropic", &[work]).as_deref(),
            Some("oauth:anthropic:personal")
        );
        assert_eq!(
            free(
                "oauth:anthropic",
                "anthropic",
                &[work, "oauth:anthropic:personal"]
            )
            .as_deref(),
            Some("oauth:anthropic:account2")
        );
        // Snowflake ids name the account, so there is no other name for one.
        assert_eq!(free("oauth:snowflake:acme", "snowflake", &[]), None);
        // Gemini CLI's login gets one only while a new sign-in with it is offered.
        assert_eq!(
            free("oauth:google", "google", &[]).is_some(),
            crate::catalog::new_sign_in_offered("oauth:google")
        );
    }

    #[test]
    fn only_an_ended_login_asks_for_a_new_sign_in() {
        let mut login = record("oauth:anthropic", Some("anthropic"));
        assert_eq!(copy(&login, None, &[]).status_line(), None);
        for (state, error, ended) in [
            (RemoteHomeState::NeedsReauth, None, true),
            (RemoteHomeState::NeedsReauth, Some("needs_reauth"), true),
            (RemoteHomeState::Corrupt, Some("corrupt"), true),
            (RemoteHomeState::NeedsReauth, Some("not_found"), false),
            (
                RemoteHomeState::NeedsReauth,
                Some("remote_seal_invalid"),
                false,
            ),
        ] {
            login.last_home_state = state;
            login.last_home_error = error.map(str::to_owned);
            assert_eq!(needs_sign_in(&login), ended, "{state:?} {error:?}");
        }
    }
}
