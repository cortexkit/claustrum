//! The one card that asks for new action groups for every bot whose live permissions lack
//! them. It shares the filing, withdrawal and settlement of the cards for repositories.

use super::*;
use crate::{
    fleet_record_guard::fleet_inventory_for,
    store::grant_revoke_barrier::fleet_grant_is_gated_in_snapshot,
};

/// GitHub permission names and levels of App installations, by App id.
pub type InstallationPermissions = BTreeMap<i64, BTreeMap<String, String>>;

/// A bot with a live permission that lacks a group the vault offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotLackingGroups {
    pub agent_id: String,
    pub app_id: i64,
    pub credential_id: String,
}

#[derive(Debug)]
pub struct BotGroupCard {
    /// The open card, or `None` when nothing is left to ask.
    pub card: Option<BotGrantProposal>,
    pub ended_grant_ids: Vec<String>,
    /// How many rows the open card has.
    pub rows: usize,
}

/// One row of the card: a bot in a repository, and only the groups it lacks. The derived
/// order is the order of the row keys that a payload sorts by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GroupRow {
    row_key: String,
    agent_id: String,
    app_id: i64,
    repo: String,
    /// Pairs of group id and digest.
    groups: BTreeSet<(String, String)>,
}

struct OpenGroupCard {
    proposal: BotGrantProposal,
    answered: bool,
    rows: BTreeSet<GroupRow>,
}

impl OpenGroupCard {
    fn asks(&self, row: &GroupRow, digest: &str) -> bool {
        self.rows.iter().any(|asked| {
            asked.row_key == row.row_key && asked.groups.iter().any(|(_, asked)| asked == digest)
        })
    }

    /// Whether the card may stay. Its order never matters. A full card also stays when more
    /// rows are waiting: they are asked on the next one.
    fn still_asks_for(&self, wanted: &BTreeSet<GroupRow>) -> bool {
        self.rows == *wanted
            || (self.rows.len() >= MAX_BOT_GRANT_REPOSITORIES && self.rows.is_subset(wanted))
    }

    fn keep(self, ended_grant_ids: Vec<String>) -> BotGroupCard {
        BotGroupCard {
            rows: self.rows.len(),
            card: Some(self.proposal),
            ended_grant_ids,
        }
    }
}

impl EncryptedStore {
    /// The bots whose App installation decides what [`Self::propose_bot_groups`] asks for,
    /// after the same admission checks.
    pub fn bots_lacking_groups(&self, now: i64) -> Result<Vec<BotLackingGroups>, Error> {
        let closed = self.grant_revoke_barrier().is_closed();
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                if let Err(error) = bot_grant_list_admitted(&tx)? {
                    return Ok(Err(error));
                }
                let rows = match self.rows_lacking_groups(&tx, now, closed)? {
                    Ok(rows) => rows,
                    Err(error) => return Ok(Err(error)),
                };
                let mut credential = tx.prepare(
                    "SELECT credential_id FROM credentials WHERE state = 'active' AND github_app_id = ?1",
                )?;
                let bots: BTreeMap<_, _> = rows
                    .into_iter()
                    .map(|row| (row.app_id, row.agent_id))
                    .collect();
                bots.into_iter()
                    .map(|(app_id, agent_id)| {
                        Ok(BotLackingGroups {
                            agent_id,
                            app_id,
                            credential_id: credential
                                .query_row([app_id.to_string()], |row| row.get(0))?,
                        })
                    })
                    .collect::<rusqlite::Result<_>>()
                    .map(Ok)
            })
            .map_err(|_| Error::StoreError)?
    }

    /// Make the one open card ask for exactly the groups that live bot permissions lack and
    /// that their installations can use: keep the card, replace it, or take it back.
    ///
    /// `installations` leaves out an App whose installation could not be read. What the open
    /// card already asks for that App stays on it, and nothing is added.
    pub fn propose_bot_groups(
        &self,
        installations: &InstallationPermissions,
        machine: Option<&str>,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<BotGroupCard, Error> {
        self.fenced_write_or_rollback(|tx| {
            if !before_deadline() {
                return Ok(Err(Error::GithubUnavailable));
            }
            if let Err(error) = bot_grant_list_admitted(tx)? {
                return Ok(Err(error));
            }
            self.propose_bot_groups_tx(tx, installations, machine, clock())
        })
        .map_err(|_| Error::StoreError)?
    }

    fn propose_bot_groups_tx(
        &self,
        tx: &Transaction<'_>,
        installations: &InstallationPermissions,
        machine: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<Result<BotGroupCard, Error>> {
        let lacking = match self.rows_lacking_groups(tx, now, false)? {
            Ok(rows) => rows,
            Err(error) => return Ok(Err(error)),
        };
        expire_bot_grant_proposals(tx, now)?;
        let open = open_group_card(tx)?;
        let mut wanted = BTreeSet::new();
        for mut row in lacking {
            let groups = std::mem::take(&mut row.groups);
            row.groups = match installations.get(&row.app_id) {
                Some(permissions) => groups
                    .into_iter()
                    .filter(|(id, digest)| {
                        DEFAULT_GITHUB_VOCABULARY
                            .find_group(id, digest)
                            .is_some_and(|group| {
                                DEFAULT_GITHUB_VOCABULARY.group_is_usable(group, permissions)
                            })
                    })
                    .collect(),
                None => groups
                    .into_iter()
                    .filter(|(_, digest)| open.as_ref().is_some_and(|open| open.asks(&row, digest)))
                    .collect(),
            };
            if !row.groups.is_empty() {
                wanted.insert(row);
            }
        }

        let mut ended = Vec::new();
        if let Some(open) = open {
            // The signed record of an answered card is on its way. Another card now would
            // ask the person the same again.
            if open.answered || open.still_asks_for(&wanted) {
                return Ok(Ok(open.keep(ended)));
            }
            ended.push(end_card(tx, open.proposal.grant_id, EndedState::Withdrawn)?);
        }
        let rows: Vec<GroupRow> = wanted
            .into_iter()
            .take(MAX_BOT_GRANT_REPOSITORIES)
            .collect();
        if rows.is_empty() {
            return Ok(Ok(BotGroupCard {
                card: None,
                ended_grant_ids: ended,
                rows: 0,
            }));
        }
        let Some(machine) = machine else {
            return Ok(Err(Error::StoreError));
        };
        let fleet = FleetRecordTransaction::for_read(tx, self).current_fleet()?;
        let inputs = rows
            .iter()
            .map(GroupRow::input)
            .collect::<rusqlite::Result<_>>()?;
        let card = insert_proposal(tx, None, inputs, fleet, machine, now)?;
        let mut insert = tx.prepare(
            "INSERT INTO bot_grant_proposal_groups (grant_id, agent_id, app_id, repo, group_id, group_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for row in &rows {
            for (id, digest) in &row.groups {
                insert.execute(params![
                    card.grant_id,
                    row.agent_id,
                    row.app_id,
                    row.repo,
                    id,
                    digest
                ])?;
            }
        }
        Ok(Ok(BotGroupCard {
            card: Some(card),
            ended_grant_ids: ended,
            rows: rows.len(),
        }))
    }

    /// Every live bot permission that lacks an offered group, with the groups it lacks
    /// except those the person said no to. Refuses while a removal of one of these
    /// permissions may be on its way: a yes to a new group would then outlive it.
    fn rows_lacking_groups(
        &self,
        tx: &Transaction<'_>,
        now: i64,
        closed: bool,
    ) -> rusqlite::Result<Result<Vec<GroupRow>, Error>> {
        let records = FleetRecordTransaction::for_read(tx, self);
        let fleet = records.current_fleet()?;
        // With nothing to ask for, the caller also takes the open card back.
        if fleet.is_empty() || records.computer_was_removed()? {
            return Ok(Ok(Vec::new()));
        }
        if records.fleet_is_paused(&fleet)? {
            return Ok(Err(Error::GrantRevocationsPending));
        }
        let mut permissions = BTreeMap::<GroupRow, BTreeSet<(String, String)>>::new();
        for pair in fleet_inventory_for(&records, &fleet, now.try_into().map_err(|_| invalid())?)? {
            if fleet_grant_is_gated_in_snapshot(
                tx,
                closed || self.grant_revoke_barrier().is_closed(),
                &pair.key,
            )? {
                return Ok(Err(Error::GrantRevocationsPending));
            }
            let actions = pair
                .row
                .actions
                .iter()
                .map(|action| (action.id.clone(), action.definition_digest.clone()));
            permissions
                .entry(GroupRow::of(&pair)?)
                .or_default()
                .extend(actions);
        }
        let declined: BTreeSet<(i64, String, String)> = tx
            .prepare("SELECT app_id, repo, group_digest FROM bot_grant_declined_groups")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut lacking = Vec::new();
        for (mut row, granted) in permissions {
            row.groups = DEFAULT_GITHUB_VOCABULARY
                .added_groups()
                .filter(|group| {
                    !group.members.iter().all(|member| {
                        granted.contains(&(member.id.to_owned(), member.definition_digest.clone()))
                    }) && !declined.contains(&(row.app_id, row.repo.clone(), group.digest.clone()))
                })
                .map(|group| (group.id.to_owned(), group.digest.clone()))
                .collect();
            if !row.groups.is_empty() {
                lacking.push(row);
            }
        }
        Ok(Ok(lacking))
    }
}

impl GroupRow {
    /// The bot and repository of a live permission, without groups yet.
    fn of(pair: &FleetInventoryPair) -> rusqlite::Result<Self> {
        let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
        let app_id = pair.row.subject["id"]
            .as_str()
            .and_then(|id| id.strip_prefix("github_app:"))
            .and_then(|id| id.parse().ok())
            .ok_or_else(invalid)?;
        let repo = pair.row.resource["key"]
            .as_str()
            .and_then(|key| key.strip_prefix("github:"))
            .ok_or_else(invalid)?
            .to_ascii_lowercase();
        Ok(Self {
            row_key: pair.row.row_key.clone(),
            agent_id: text(&pair.row.holder["agent_id"]).ok_or_else(invalid)?,
            app_id,
            repo,
            groups: BTreeSet::new(),
        })
    }

    fn input(&self) -> rusqlite::Result<RowInput> {
        let groups = self
            .groups
            .iter()
            .map(|(id, digest)| {
                DEFAULT_GITHUB_VOCABULARY
                    .find_group(id, digest)
                    .map(|group| group.grant_group())
            })
            .collect::<Option<_>>()
            .ok_or_else(invalid)?;
        Ok(card_row(&self.agent_id, self.app_id, &self.repo, groups))
    }
}

fn open_group_card(tx: &Transaction<'_>) -> rusqlite::Result<Option<OpenGroupCard>> {
    let open = tx
        .query_row(
            "SELECT proposal_id, grant_id, card_id, last_attempt_ms IS NOT NULL, card_state = 'answered'
             FROM bot_grant_proposals WHERE app_id IS NULL AND state IN ('pending', 'filed')",
            [],
            |row| Ok((proposal(row)?, row.get::<_, bool>(4)?)),
        )
        .optional()?;
    let Some((proposal, answered)) = open else {
        return Ok(None);
    };
    let asked: Vec<(String, i64, String, (String, String))> = tx
        .prepare(
            "SELECT agent_id, app_id, repo, group_id, group_digest
             FROM bot_grant_proposal_groups WHERE grant_id = ?1",
        )?
        .query_map([&proposal.grant_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                (row.get(3)?, row.get(4)?),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut rows = BTreeMap::<String, GroupRow>::new();
    for (agent_id, app_id, repo, group) in asked {
        let row_key = bot_grant_row_key(&agent_id, &app_id.to_string(), &repo);
        rows.entry(row_key.clone())
            .or_insert_with(|| GroupRow {
                row_key,
                agent_id,
                app_id,
                repo,
                groups: BTreeSet::new(),
            })
            .groups
            .insert(group);
    }
    Ok(Some(OpenGroupCard {
        proposal,
        answered,
        rows: rows.into_values().collect(),
    }))
}
