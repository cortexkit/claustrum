//! Logins of the person's other computers that aren't here because their id is taken.
//!
//! Two computers can each have a login of their own under one id, most often under the
//! default name of a provider. Each vault then keeps its own and skips the other one. The
//! skipped ids are stored with each computer's login list; here they are turned into
//! something a person can be told.
//!
//! With the same account on both computers nothing is missing, so such a login isn't named.
//! To tell that, the account of a skipped login is kept in the settings table. It is no more
//! than what a copy of the login would keep, and it never leaves this module.

use super::federation_store::{
    login_sharing_conn, read_setting, remote_record_conn, write_setting_tx,
};
use super::shared_copies::{computer_names_conn, is_name};
use super::*;
use crate::federation::{RemoteHomeState, RemoteWatchRow};
use crate::shared_copy::UNNAMED_COMPUTER;
use serde::{Deserialize, Serialize};

const SKIPPED_ACCOUNTS: &str = "federation.skipped_accounts";

/// A login of another computer that isn't used here, because its id already belongs to a
/// login here. It serializes as the row that `connectors.list` and `admin.status` give.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenLogin {
    #[serde(rename = "id")]
    pub credential_id: String,
    /// The `fed-computer:` id of the computer that has the other login.
    #[serde(rename = "home_computer")]
    pub home_member: String,
    /// What the person calls that computer, if this vault knows it.
    #[serde(
        rename = "home_computer_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub computer: Option<String>,
}

/// Whose login it is, as far as two logins can be compared by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Account {
    refresh_adapter: String,
    account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    person_id: Option<String>,
}

impl Account {
    fn new(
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

    /// Whether both are surely the same account. A Claude id without its organization is
    /// compared as it is: the person may have a private and a company login.
    fn is(&self, other: &Self) -> bool {
        // The account id of a ChatGPT login is the workspace, which colleagues share.
        let same_person = self.refresh_adapter != "openai"
            || (self.person_id.is_some() && self.person_id == other.person_id);
        self.refresh_adapter == other.refresh_adapter
            && self.account_id == other.account_id
            && same_person
    }
}

/// The accounts of the skipped logins, by the computer that has them and then by id.
type SkippedAccounts = BTreeMap<String, BTreeMap<String, Account>>;

fn read_accounts(conn: &rusqlite::Connection) -> rusqlite::Result<SkippedAccounts> {
    Ok(read_setting(conn, SKIPPED_ACCOUNTS)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

/// Keep the accounts of the logins of `home_member` that were just skipped, in place of what
/// was kept for that computer before.
pub(super) fn note_skipped_accounts_tx(
    tx: &rusqlite::Transaction<'_>,
    home_member: &str,
    rows: &[RemoteWatchRow],
    skipped: &[String],
) -> rusqlite::Result<()> {
    let now: BTreeMap<String, Account> = rows
        .iter()
        .filter(|row| skipped.contains(&row.credential_id))
        .filter_map(|row| {
            let account = Account::new(
                row.refresh_adapter.as_deref(),
                row.identity.account_id.as_deref(),
                crate::federation::home_person_id(
                    row.refresh_adapter.as_deref(),
                    row.identity.person_id.as_deref(),
                ),
            )?;
            Some((row.credential_id.clone(), account))
        })
        .collect();
    let mut accounts = read_accounts(tx)?;
    if accounts.get(home_member).cloned().unwrap_or_default() == now {
        return Ok(());
    }
    if now.is_empty() {
        accounts.remove(home_member);
    } else {
        accounts.insert(home_member.to_owned(), now);
    }
    let stored = serde_json::to_string(&accounts)
        .map_err(|_| rusqlite::Error::ToSqlConversionFailure("skipped accounts".into()))?;
    write_setting_tx(tx, SKIPPED_ACCOUNTS, &stored)
}

/// Forget every kept account. Called when the person stops sharing logins; the lists that
/// come once they share again bring what is needed.
pub(super) fn forget_skipped_accounts_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    if read_accounts(tx)?.is_empty() {
        return Ok(());
    }
    write_setting_tx(tx, SKIPPED_ACCOUNTS, "{}")
}

/// The login that has an id here, seen from a computer whose login of that id was skipped.
enum Here {
    /// The id is free, or already stands for the very login of that computer.
    HidesNothing,
    /// A login that can't be used now, or whose account isn't known.
    Unknown,
    Works(Account),
}

fn login_here(
    conn: &rusqlite::Connection,
    key: Option<&MasterKey>,
    id: &str,
    home_member: &str,
) -> rusqlite::Result<Here> {
    if let Some(copy) = remote_record_conn(conn, id)? {
        if copy.home_member == home_member {
            return Ok(Here::HidesNothing);
        }
        let account = Account::new(
            copy.refresh_adapter.as_deref(),
            copy.identity.account_id.as_deref(),
            copy.identity.person_id.clone(),
        );
        return Ok(match account {
            Some(account) if copy.last_home_state == RemoteHomeState::Active => {
                Here::Works(account)
            }
            _ => Here::Unknown,
        });
    }
    let stored = conn
        .query_row(
            "SELECT state, record_version, envelope FROM credentials WHERE credential_id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    get_sql_uint(row, 1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((state, record_version, envelope)) = stored else {
        return Ok(Here::HidesNothing);
    };
    if RecordState::from_str(&state) != RecordState::Active {
        return Ok(Here::Unknown);
    }
    let binding = RecordBinding {
        credential_id: id,
        record_version,
    };
    let account = key
        .and_then(|key| open_credential_envelope(key, &envelope, &binding).ok())
        .and_then(|plaintext| VaultRecord::decode(&plaintext).ok())
        .and_then(|record| {
            Account::new(
                record.refresh_adapter.as_deref(),
                record.identity.account_id.as_deref(),
                crate::provider_identity::person_id_for_record(id, &record),
            )
        });
    Ok(account.map_or(Here::Unknown, Here::Works))
}

/// Without `key`, no login of this vault can be compared, so all of them are named.
pub(super) fn hidden_logins_conn(
    conn: &rusqlite::Connection,
    key: Option<&MasterKey>,
) -> rusqlite::Result<Vec<HiddenLogin>> {
    if read_schema_version(conn)? < HUB_ENTRIES_SCHEMA_VERSION || !login_sharing_conn(conn)? {
        return Ok(Vec::new());
    }
    let homes: Vec<_> = hub_entries::hub_login_homes_conn(conn)?
        .into_iter()
        // What was skipped is out of date after a new pairing and after sharing was off.
        .filter(|home| home.pairing_id.is_some() && !home.reapply && !home.skipped_ids.is_empty())
        .collect();
    if homes.is_empty() {
        return Ok(Vec::new());
    }
    let names = computer_names_conn(conn)?;
    let accounts = read_accounts(conn)?;
    let mut hidden = Vec::new();
    for home in homes {
        let there = accounts.get(&home.home_member);
        for id in home.skipped_ids {
            let there = there.and_then(|accounts| accounts.get(&id));
            // Nothing is opened for a login that can't be compared.
            let key = key.filter(|_| there.is_some());
            let named = match login_here(conn, key, &id, &home.home_member)? {
                Here::HidesNothing => false,
                Here::Unknown => true,
                Here::Works(here) => there.is_none_or(|there| !here.is(there)),
            };
            if named {
                hidden.push(HiddenLogin {
                    credential_id: id,
                    home_member: home.home_member.clone(),
                    computer: names.get(&home.home_member).cloned(),
                });
            }
        }
    }
    hidden.sort_by(|a, b| {
        (&a.credential_id, &a.home_member).cmp(&(&b.credential_id, &b.home_member))
    });
    Ok(hidden)
}

/// [`EncryptedStore::hidden_logins`] without the writer lease. Without the master key, a login
/// is also named when both computers have the same account.
pub fn hidden_logins_read_only(
    conn: &rusqlite::Connection,
    key: Option<&MasterKey>,
) -> Result<Vec<HiddenLogin>, StoreOpError> {
    hidden_logins_conn(conn, key).map_err(store_sql_error)
}

impl EncryptedStore {
    /// The logins of other computers that a login here hides, by id. One that is surely the
    /// same account isn't among them while the login here works.
    pub fn hidden_logins(&self) -> Result<Vec<HiddenLogin>, StoreOpError> {
        Ok(self
            .store
            .with_read(|conn| hidden_logins_conn(conn, Some(&self.key)))?)
    }
}

/// What `ck auth status` says about them, one line for each.
pub fn hidden_login_lines(hidden: &[HiddenLogin]) -> Vec<String> {
    hidden
        .iter()
        .map(|login| {
            let computer = login
                .computer
                .as_deref()
                .filter(|name| is_name(name))
                .unwrap_or(UNNAMED_COMPUTER);
            format!(
                "{}: a login of this name exists on {computer} too and isn't used here. With \
                 the same account on both, nothing is missing. To have both logins, sign in to \
                 one of them under another name.",
                login.credential_id.escape_debug()
            )
        })
        .collect()
}

#[cfg(test)]
#[path = "store_hidden_logins_tests.rs"]
mod tests;
