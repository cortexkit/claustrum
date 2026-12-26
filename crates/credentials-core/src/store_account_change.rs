//! Whether two logins belong to the same account, and what to ask a person when they don't.

use super::credentials::derived_account_id;
use super::*;
use serde::{Deserialize, Serialize};

const CLAUDE: &str = crate::refresh_adapters::anthropic::ADAPTER_NAME;
const CHATGPT: &str = "openai";

/// Whose login it is, as far as two logins can be compared by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Account {
    refresh_adapter: String,
    account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    person_id: Option<String>,
}

/// What is different about two logins that don't belong to the same account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountDifference {
    Account,
    /// The same Claude person in another organization.
    Organization,
    /// Another ChatGPT workspace, possibly of the same person.
    Workspace,
    /// Another person in the same ChatGPT workspace.
    Person,
    /// The saved login doesn't say which account it belongs to.
    SavedUnknown,
}

impl AccountDifference {
    /// How `login.watch` names it for an app.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Organization => "organization",
            Self::Workspace => "workspace",
            Self::Person => "person",
            Self::SavedUnknown => "saved_unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Compared {
    Same,
    /// One of the two doesn't say enough, for example a Claude id without its organization.
    Unsure,
    Other(AccountDifference),
}

impl Account {
    pub(super) fn new(
        refresh_adapter: Option<&str>,
        account_id: Option<&str>,
        person_id: Option<String>,
    ) -> Option<Self> {
        Some(Self {
            refresh_adapter: refresh_adapter?.to_owned(),
            account_id: account_id?.to_owned(),
            person_id,
        })
    }

    /// The account of a login in this vault. An entry without a stored account can still
    /// name it in its token.
    pub(super) fn of_record(credential_id: &str, record: &VaultRecord) -> Option<Self> {
        let account_id = record
            .identity
            .account_id
            .clone()
            .or_else(|| derived_account_id(record));
        Self::new(
            record.refresh_adapter.as_deref(),
            account_id.as_deref(),
            crate::provider_identity::person_id_for_record(credential_id, record),
        )
    }

    pub(super) fn compare(&self, other: &Self) -> Compared {
        let both =
            |adapter: &str| self.refresh_adapter == adapter && other.refresh_adapter == adapter;
        if self.account_id != other.account_id {
            if both(CHATGPT) {
                return Compared::Other(AccountDifference::Workspace);
            }
            if both(CLAUDE) {
                // The id is `<person>:<organization>`. Older logins have only the person.
                let parts = |id: &str| -> (String, Option<String>) {
                    match id.split_once(':') {
                        Some((person, org)) => (person.to_owned(), Some(org.to_owned())),
                        None => (id.to_owned(), None),
                    }
                };
                let (person, org) = parts(&self.account_id);
                let (other_person, other_org) = parts(&other.account_id);
                if person == other_person {
                    return if org.is_some() && other_org.is_some() {
                        Compared::Other(AccountDifference::Organization)
                    } else {
                        Compared::Unsure
                    };
                }
            }
            return Compared::Other(AccountDifference::Account);
        }
        if self.refresh_adapter != other.refresh_adapter {
            return Compared::Unsure;
        }
        if both(CHATGPT) {
            // The account id of a ChatGPT login is the workspace, which colleagues share.
            return match (&self.person_id, &other.person_id) {
                (Some(person), Some(other)) if person != other => {
                    Compared::Other(AccountDifference::Person)
                }
                (Some(_), Some(_)) => Compared::Same,
                _ => Compared::Unsure,
            };
        }
        Compared::Same
    }
}

/// A login that would take the place of one that belongs, or may belong, to another account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountChange {
    pub credential_id: String,
    pub difference: AccountDifference,
    /// What a person calls the saved account, if the login says it.
    pub saved: Option<String>,
    /// What a person calls the account of the new login.
    pub new: Option<String>,
    /// The new login was imported and not signed in to.
    pub imported: bool,
}

/// The name of an account for a person. An id is none: nobody recognizes it.
fn account_name(identity: &RecordIdentity, difference: AccountDifference) -> Option<String> {
    let org = identity.org_name.as_deref();
    let email = identity.email.as_deref().or_else(|| {
        identity
            .account_id
            .as_deref()
            .filter(|account| account.contains('@'))
    });
    let name = match difference {
        AccountDifference::Organization | AccountDifference::Workspace => org?.to_owned(),
        AccountDifference::Person => email?.to_owned(),
        AccountDifference::Account | AccountDifference::SavedUnknown => match (email, org) {
            (Some(email), Some(org)) => format!("{email} ({org})"),
            (Some(name), None) | (None, Some(name)) => name.to_owned(),
            (None, None) => return None,
        },
    };
    Some(name)
}

/// The change of account if `new` replaced `old`, or `None` when nothing speaks for one. A
/// new login that doesn't say whose it is can't be compared, so it isn't one either.
pub(super) fn account_change(
    credential_id: &str,
    old: &VaultRecord,
    new: &VaultRecord,
    imported: bool,
) -> Option<AccountChange> {
    let new_account = Account::of_record(credential_id, new)?;
    let difference = match Account::of_record(credential_id, old) {
        None => AccountDifference::SavedUnknown,
        Some(saved) => match saved.compare(&new_account) {
            // Workspaces rarely have a name. Two addresses say more than that they differ.
            Compared::Other(AccountDifference::Workspace) if other_address(old, new) => {
                AccountDifference::Account
            }
            Compared::Other(difference) => difference,
            Compared::Same | Compared::Unsure => return None,
        },
    };
    let saved = match difference {
        AccountDifference::SavedUnknown => None,
        difference => account_name(&old.identity, difference),
    };
    Some(AccountChange {
        credential_id: credential_id.to_owned(),
        difference,
        saved,
        new: account_name(&new.identity, difference),
        imported,
    })
}

fn other_address(old: &VaultRecord, new: &VaultRecord) -> bool {
    let (old, new) = (&old.identity.email, &new.identity.email);
    old.is_some() && new.is_some() && old != new
}

impl AccountChange {
    /// What differs, as a person is told it before the question whether to replace the login.
    pub fn text(&self) -> String {
        let id = &self.credential_id;
        let signed_in = |name: &str| match (self.imported, self.difference) {
            (true, _) => format!("the login you import belongs to {name}"),
            (false, AccountDifference::Organization | AccountDifference::Workspace) => {
                format!("you signed in for {name}")
            }
            (false, _) => format!("you signed in as {name}"),
        };
        if self.difference == AccountDifference::SavedUnknown {
            let unknown = "The saved login doesn't say which account it belongs to.";
            return match self.new.as_deref() {
                Some(name) => format!("{unknown} {}.", sentence(&signed_in(name))),
                None => unknown.to_owned(),
            };
        }
        let kind = match self.difference {
            AccountDifference::Organization => "the organization ",
            AccountDifference::Workspace => "the workspace ",
            _ => "",
        };
        if let (Some(saved), Some(new)) = (&self.saved, &self.new) {
            if saved != new {
                let same_workspace = if self.difference == AccountDifference::Person {
                    ". Both are in the same workspace"
                } else {
                    ""
                };
                return format!(
                    "'{id}' belongs to {kind}{saved}, but {}{same_workspace}.",
                    signed_in(new)
                );
            }
        }
        let than = match (self.imported, self.difference) {
            (true, _) => "the login you import",
            (false, AccountDifference::Organization | AccountDifference::Workspace) => {
                "the one you signed in for"
            }
            (false, _) => "the one you signed in with",
        };
        let mut text = match self.difference {
            AccountDifference::Organization => {
                format!("'{id}' belongs to another organization than {than}.")
            }
            AccountDifference::Workspace => {
                format!("'{id}' belongs to another workspace than {than}.")
            }
            AccountDifference::Person => {
                format!("'{id}' belongs to another person in the same workspace.")
            }
            AccountDifference::Account | AccountDifference::SavedUnknown => {
                format!("'{id}' belongs to another account than {than}.")
            }
        };
        match (&self.saved, &self.new) {
            (Some(name), Some(_)) => text.push_str(&format!(" Both have the name {name}.")),
            (Some(name), None) => {
                text.push_str(&format!(" The saved one belongs to {kind}{name}."));
            }
            (None, Some(name)) => {
                text.push_str(&format!(" {}.", sentence(&signed_in(name))));
            }
            (None, None) => {}
        }
        text
    }
}

fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

impl std::fmt::Display for AccountChange {
    /// The refusal in a terminal. `ck auth` shows only the text before " Nothing was saved."
    /// when it asks the question itself.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} Nothing was saved. Use --replace-account to replace it, or another --id to \
             keep both.",
            self.text()
        )
    }
}

#[cfg(test)]
#[path = "store_account_change_tests.rs"]
mod tests;
