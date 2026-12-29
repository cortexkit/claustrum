use std::collections::{btree_set, BTreeMap, BTreeSet};

use cingulate_grant::{
    Action, Decision, GrantInput, GrantPayload, Group, Holder, Resource, ResourceKind, RowInput,
    Subject, SubjectKind,
};
use cortexkit_fleet_records::{self as records, Computers, Grant, Record};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::{
    fleet_records::{join, FleetRecordTransaction, GrantRow, RecordKey},
    grant_cards::{GrantCardFilingOutcome, GrantCardWithdrawal, GRANT_CARD_DELIVERY_WINDOW_MS},
    lost_cards::CardTable,
    policy_token::bot_grant_row_key,
    EncryptedStore, PolicyTokenError,
};
use crate::{
    agent_policy::github_vocabulary::DEFAULT_GITHUB_VOCABULARY,
    fleet_record_guard::{fleet_inventory_for, FleetInventoryPair, SplitPermissionGroup},
    refresh_adapters::github_app::MAX_INSTALLATION_REPOSITORIES,
};

#[path = "store_bot_group_proposals.rs"]
mod groups;
pub use groups::{BotGroupCard, BotLackingGroups, InstallationPermissions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotGrantProposalError {
    NotFound,
    AppNotInstalled,
    InstallationUnusable,
    HolderNotBound,
    FleetUnnamed,
    GithubUnavailable,
    GrantRevocationsPending,
    StoreError,
}
use BotGrantProposalError as Error;

/// A card is one signed grant, and a grant holds at most this many rows. The list that a
/// card is made from may be longer: the rest is asked on later cards.
const MAX_BOT_GRANT_REPOSITORIES: usize = 64;

#[derive(Debug)]
pub struct BotGrantProposal {
    pub proposal_id: String,
    pub grant_id: String,
    pub card_id: Option<String>,
    pub attempted: bool,
    /// Cards that this one replaced. The caller takes them back before it files this one.
    pub ended_grant_ids: Vec<String>,
}

/// Every repository a bot's App can see and has no permission for, after the caller has
/// checked the bot's identity and read the installation.
#[derive(Debug, Clone)]
pub struct BotGrantListInput {
    pub agent_id: String,
    pub app_id: i64,
    pub app_slug: String,
    /// The complete list, without two names that differ only in case, and at most
    /// [`MAX_INSTALLATION_REPOSITORIES`] of them. A repository missing here is forgotten as
    /// declined, so the list is never cut to what fits on one card. The caller's order gives
    /// priority to eligible repositories when making a new card.
    pub repos: Vec<(String, InstallationRepository)>,
    /// The GitHub permissions of the App's installation. Empty when `repos` is empty,
    /// because the installation isn't read then.
    pub installation_permissions: BTreeMap<String, String>,
}

/// What GitHub says about a requested repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationRepository {
    Usable,
    Archived,
    NotInstalled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotGrantRepositoryStatus {
    /// The open card asks for it, or it waits for a later one because that card is full or
    /// already answered.
    Pending,
    AlreadyBound,
    Declined,
    NotInstalled,
    Archived,
    /// A permission card can't name it.
    Unsupported,
    BoundToOtherAgent,
    /// Another Fonso's open card asks for it. One conflicting row makes the guard refuse
    /// a whole approved card, so it stays off this one.
    PendingOtherAgent,
}

#[derive(Debug)]
pub struct BotGrantList {
    /// The bot's open card, or `None` when nothing is left to ask.
    pub card: Option<BotGrantProposal>,
    pub ended_grant_ids: Vec<String>,
    /// One status for each requested repository, in the order of the request.
    pub repos: Vec<BotGrantRepositoryStatus>,
}

pub struct BotGrantCard {
    pub record_bytes: Vec<u8>,
    pub payload_bytes: Vec<u8>,
}

impl EncryptedStore {
    /// Read App material without quarantining a damaged record: a refused proposal
    /// must leave the credential and audit chain unchanged.
    pub fn github_app_oauth_for_bot_proposal(
        &self,
        record_id: &str,
        agent: &str,
    ) -> Result<crate::oauth::OAuthCredential, BotGrantProposalError> {
        if !record_id
            .strip_prefix("github_app:")
            .is_some_and(crate::agent_policy::valid_app_slug)
        {
            return Err(Error::AppNotInstalled);
        }
        let row = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT state, record_version, envelope, github_app_agent FROM credentials WHERE credential_id=?1",
                [record_id],
                |row| Ok((row.get::<_, String>(0)?, super::get_sql_uint::<u64>(row, 1)?, row.get::<_, Vec<u8>>(2)?, row.get::<_, Option<String>>(3)?)),
            ).optional()
        }).map_err(|_| Error::StoreError)?;
        let Some((state, version, blob, attested_agent)) = row else {
            return Err(Error::AppNotInstalled);
        };
        if attested_agent.as_deref() != Some(agent) {
            return Err(Error::HolderNotBound);
        }
        if state != super::RecordState::Active.as_str() {
            return Err(Error::InstallationUnusable);
        }
        self.open_github_app_material(record_id, version, &blob)
            .map_err(|_| Error::StoreError)?
            .ok_or(Error::InstallationUnusable)
    }

    /// Make the bot's one open card ask for the repositories of this list that still need
    /// the person: keep the card, replace it, or take it back. When they don't all fit on
    /// one card, it asks for the first eligible ones in the caller's order, and the others
    /// wait for the next card.
    pub fn propose_bot_grants(
        &self,
        input: &BotGrantListInput,
        machine: Option<&str>,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<BotGrantList, Error> {
        self.fenced_write_or_rollback(|tx| {
            if !before_deadline() {
                return Ok(Err(Error::GithubUnavailable));
            }
            if let Err(error) = bot_grant_list_admitted(tx)? {
                return Ok(Err(error));
            }
            self.propose_bot_grants_tx(tx, input, machine, clock())
        })
        .map_err(|_| Error::StoreError)?
    }

    /// Whether this vault answers bot grant lists: it holds the secrets, and approval cards
    /// give the bots their permissions.
    pub fn check_bot_grant_list_admitted(&self) -> Result<(), Error> {
        self.store
            .with_conn(bot_grant_list_admitted)
            .map_err(|_| Error::StoreError)?
    }

    fn propose_bot_grants_tx(
        &self,
        tx: &Transaction<'_>,
        input: &BotGrantListInput,
        machine: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<Result<BotGrantList, Error>> {
        let bot = Bot {
            agent_id: &input.agent_id,
            app_id: input.app_id,
            app_slug: &input.app_slug,
        };
        if !bot.is_recorded(tx)? {
            return Ok(Err(Error::HolderNotBound));
        }
        let records = FleetRecordTransaction::for_read(tx, self);
        let fleet = records.current_fleet()?;
        // Taking a card back needs no fleet; only a new grant does.
        let no_fleet = fleet.is_empty() || records.computer_was_removed()?;
        if no_fleet && !input.repos.is_empty() {
            return Ok(Err(Error::FleetUnnamed));
        }
        let names: BTreeMap<String, InstallationRepository> = input
            .repos
            .iter()
            .map(|(name, state)| (name.to_ascii_lowercase(), *state))
            .collect();
        if names.len() != input.repos.len() || names.len() > MAX_INSTALLATION_REPOSITORIES {
            return Err(invalid());
        }

        expire_bot_grant_proposals(tx, now)?;
        let declined = keep_declined(tx, bot.app_id, &names)?;
        mark_dropped(tx, bot.app_id, &names)?;
        join::note_left_out(tx, bot.app_id, |repo| names.contains_key(repo))?;
        let inventory =
            fleet_inventory_for(&records, &fleet, now.try_into().map_err(|_| invalid())?)?;
        let mut statuses = Vec::with_capacity(input.repos.len());
        let mut pending = BTreeSet::new();
        let mut ordered_pending = Vec::new();
        for (name, state) in &input.repos {
            use BotGrantRepositoryStatus as Status;
            let repo = name.to_ascii_lowercase();
            let binding = bot.binding(&inventory, &repo)?;
            let status = if binding == Binding::Covered {
                Status::AlreadyBound
            } else if declined.contains(&repo) {
                Status::Declined
            } else if *state == InstallationRepository::NotInstalled {
                Status::NotInstalled
            } else if *state == InstallationRepository::Archived {
                Status::Archived
            } else if !card_can_name(&repo) {
                Status::Unsupported
            } else if binding == Binding::OtherAgent {
                Status::BoundToOtherAgent
            } else if bot.asked_for_another(tx, &repo, now)? {
                Status::PendingOtherAgent
            } else {
                pending.insert(repo.clone());
                ordered_pending.push(repo);
                Status::Pending
            };
            statuses.push(status);
        }

        let mut ended = end_replaced_app_cards(tx, &bot)?;
        let mut list = |card, ended| {
            Ok(Ok(BotGrantList {
                card,
                ended_grant_ids: ended,
                repos: std::mem::take(&mut statuses),
            }))
        };
        // The card that asks to keep the permissions from before a join is the bot's card
        // until it is answered. It asks for other bots and keys too, so it doesn't follow
        // this list; what it doesn't ask for comes at a later look.
        if let Some(card) = join::asked_bot(tx, bot.app_id, bot.agent_id, now)? {
            return list(Some(join_proposal(card)), ended);
        }
        let groups = std::cell::LazyCell::new(|| {
            DEFAULT_GITHUB_VOCABULARY.first_card_groups(&input.installation_permissions)
        });
        if let Some(open) = open_card(tx, &bot)? {
            // The signed record of an answered card is on its way. Another card now would
            // ask the person about the same repositories again.
            if open.answered
                || same_or_full_with_waiting(
                    &open.repos,
                    &pending,
                    &open.grant_id,
                    machine,
                    now,
                    |repo| Ok(card_row(bot.agent_id, bot.app_id, repo, groups.to_vec())),
                    // The resource key and label use ASCII names that need no escaping.
                    // The key grows with the name, and shortening the label with an ellipsis
                    // never reduces its byte length. All other fields are the same for this bot.
                    |waiting| waiting.max_by_key(|repo| repo.len()),
                )?
            {
                return list(Some(open.into_proposal()), ended);
            }
            ended.push(end_card(tx, open.grant_id, EndedState::Withdrawn)?);
        }
        ordered_pending.truncate(MAX_BOT_GRANT_REPOSITORIES);
        if ordered_pending.is_empty() {
            return list(None, ended);
        }
        let Some(machine) = machine else {
            return Ok(Err(Error::StoreError));
        };
        let card = insert_card(tx, &bot, &ordered_pending, &groups, fleet, machine, now)?;
        list(Some(card), ended)
    }

    pub fn open_bot_grant_proposal(
        &self,
        grant_id: &str,
        now: i64,
    ) -> Result<Option<BotGrantProposal>, Error> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT proposal_id, grant_id, card_id, last_attempt_ms IS NOT NULL
                 FROM bot_grant_proposals WHERE grant_id = ?1 AND deliver_until_ms >= ?2
                 AND state IN ('pending', 'filed')",
                    params![grant_id, now],
                    proposal,
                )
                .optional()
            })
            .map_err(|_| Error::StoreError)
    }

    /// Persist the attempt before sending anything. A settlement may close the proposal
    /// while the request is in flight.
    pub fn claim_bot_grant_filing(
        &self,
        grant_id: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<Option<BotGrantCard>, Error> {
        self.fenced_write(|tx| {
            let now = clock();
            expire_bot_grant_proposals(tx, now)?;
            // The card of the join will ask for this bot in a moment. If it can't be made,
            // the next call after the wait files this one.
            if join::bot_awaits_join_card(tx, self, grant_id)? {
                return Ok(None);
            }
            tx.query_row(
                "UPDATE bot_grant_proposals SET last_attempt_ms = ?2
                 WHERE grant_id = ?1 AND state = 'pending' AND card_state = 'none'
                 AND CASE WHEN app_id IS NULL THEN NOT EXISTS (
                     SELECT 1 FROM bot_grant_proposal_groups AS asked
                     WHERE asked.grant_id = bot_grant_proposals.grant_id AND NOT EXISTS (
                       SELECT 1 FROM credentials WHERE state = 'active'
                       AND github_app_agent = asked.agent_id
                       AND github_app_id = CAST(asked.app_id AS TEXT)))
                   ELSE EXISTS (SELECT 1 FROM credentials WHERE state = 'active'
                     AND github_app_agent = bot_grant_proposals.agent_id
                     AND credential_id = 'github_app:' || bot_grant_proposals.app_slug
                     AND github_app_id = CAST(bot_grant_proposals.app_id AS TEXT)) END
                 RETURNING record_bytes, payload_bytes",
                params![grant_id, now],
                |row| {
                    Ok(BotGrantCard {
                        record_bytes: row.get(0)?,
                        payload_bytes: row.get(1)?,
                    })
                },
            )
            .optional()
        })
        .map_err(|_| Error::StoreError)
    }

    pub fn record_bot_grant_filing(
        &self,
        grant_id: &str,
        outcome: GrantCardFilingOutcome<'_>,
        clock: impl FnOnce() -> i64,
    ) -> Result<Option<String>, Error> {
        self.fenced_write(|tx| {
            let now = clock();
            expire_bot_grant_proposals(tx, now)?;
            // The feed may report an ended card, or the guard may accept the signed grant,
            // before the filing reply arrives.
            let (filing, card_id, state, card_state) = match outcome {
                GrantCardFilingOutcome::Filed(id) => {
                    let expired = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM grant_card_tombstones WHERE card_id = ?1
                         AND seen_at_ms >= ?2 - ?3)",
                        params![id, now, super::grant_cards::TOMBSTONE_RETENTION_MS],
                        |row| row.get::<_, bool>(0),
                    )?;
                    if expired { ("filed", Some(id), "expired", "expired") }
                    else { ("filed", Some(id), "filed", "open") }
                }
                GrantCardFilingOutcome::Unknown => ("unknown", None, "pending", "none"),
                GrantCardFilingOutcome::Failed => ("failed", None, "failed", "none"),
            };
            let changed = tx.execute(
                "UPDATE bot_grant_proposals SET filing = ?2, card_id = ?3, state = ?4, card_state = ?5
                 WHERE grant_id = ?1 AND state = 'pending' AND card_state = 'none'
                 AND last_attempt_ms IS NOT NULL",
                params![grant_id, filing, card_id, state, card_state],
            )?;
            if changed == 1 && state == "failed" {
                return Ok(Err(Error::StoreError));
            }
            if changed == 0 {
                record_ended_card_filing(tx, grant_id, filing, card_id, card_state)?;
            }
            let card = tx.query_row(
                "SELECT card_id FROM bot_grant_proposals WHERE grant_id = ?1",
                [grant_id], |row| row.get(0),
            ).optional()?.flatten();
            Ok(Ok(card))
        }).map_err(|_| Error::StoreError)?
    }

    /// Cards of bots that the vault still owes a withdrawal, until each card's own deadline.
    pub fn bot_card_withdrawals(&self, now: i64) -> Result<Vec<GrantCardWithdrawal>, Error> {
        self.store
            .with_conn(|conn| {
                conn.prepare(
                    "SELECT w.grant_id, w.card_id, w.drop_after_ms
                     FROM agent_policy_migration_withdrawals AS w
                     JOIN bot_grant_proposals AS p ON p.grant_id = w.grant_id
                     WHERE w.drop_after_ms >= ?1 ORDER BY w.drop_after_ms, w.grant_id",
                )?
                .query_map([now], |row| {
                    Ok(GrantCardWithdrawal {
                        grant_id: row.get(0)?,
                        card_id: row.get(1)?,
                        drop_after_ms: row.get(2)?,
                    })
                })?
                .collect()
            })
            .map_err(|_| Error::StoreError)
    }

    pub fn confirm_bot_card_withdrawal(&self, grant_id: &str, card_id: &str) -> Result<(), Error> {
        self.fenced_write(|tx| {
            tx.execute(
                "DELETE FROM agent_policy_migration_withdrawals WHERE grant_id = ?1 AND card_id = ?2",
                params![grant_id, card_id],
            )?;
            Ok(())
        })
        .map_err(|_| Error::StoreError)
    }

    /// The bytes of a card that must be taken back but whose filing reply was lost.
    /// Approvals answers the same request with the id of the card it already shows.
    pub fn lost_bot_card(&self, grant_id: &str, now: i64) -> Result<Option<BotGrantCard>, Error> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT p.record_bytes, p.payload_bytes FROM bot_grant_proposals AS p
                     JOIN agent_policy_migration_withdrawals AS w ON w.grant_id = p.grant_id
                     WHERE p.grant_id = ?1 AND w.card_id IS NULL AND w.drop_after_ms >= ?2
                       AND p.card_state = 'none'",
                    params![grant_id, now],
                    |row| {
                        Ok(BotGrantCard {
                            record_bytes: row.get(0)?,
                            payload_bytes: row.get(1)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(|_| Error::StoreError)
    }
}

struct Bot<'a> {
    agent_id: &'a str,
    app_id: i64,
    app_slug: &'a str,
}

#[derive(PartialEq, Eq)]
enum Binding {
    None,
    Covered,
    OtherAgent,
}

impl Bot<'_> {
    fn is_recorded(&self, conn: &Connection) -> rusqlite::Result<bool> {
        let holder = recorded_holder(conn, &self.app_id.to_string(), self.app_slug)?;
        Ok(holder.as_deref() == Some(self.agent_id))
    }

    fn binding(&self, inventory: &[FleetInventoryPair], repo: &str) -> rusqlite::Result<Binding> {
        let key = bot_grant_row_key(self.agent_id, &self.app_id.to_string(), repo);
        let resource = format!("github:{repo}");
        let mut pairs = BTreeSet::new();
        for pair in inventory {
            if pair.row.resource["key"] != resource {
                continue;
            }
            if pair.row.holder["agent_id"] != self.agent_id {
                return Ok(Binding::OtherAgent);
            }
            if pair.row.row_key == key {
                pairs.extend(
                    pair.row
                        .actions
                        .iter()
                        .map(|action| (action.id.as_str(), action.definition_digest.as_str())),
                );
            }
        }
        let mut members = DEFAULT_GITHUB_VOCABULARY
            .migration_groups()
            .flat_map(|group| &group.members)
            .peekable();
        if members.peek().is_none() {
            return Err(invalid());
        }
        let covered =
            members.all(|member| pairs.contains(&(member.id, member.definition_digest.as_str())));
        Ok(if covered {
            Binding::Covered
        } else {
            Binding::None
        })
    }

    /// Whether an open card asks for this repository for another Fonso's bot.
    fn asked_for_another(&self, conn: &Connection, repo: &str, now: i64) -> rusqlite::Result<bool> {
        if join::asked_for_another_bot(conn, self.app_id, self.agent_id, repo, now)? {
            return Ok(true);
        }
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_grant_proposals JOIN bot_grant_proposal_repos USING (grant_id)
             WHERE repo = ?1 AND state IN ('pending', 'filed') AND app_id <> ?2 AND agent_id <> ?3)",
            params![repo, self.app_id, self.agent_id],
            |row| row.get(0),
        )
    }
}

#[derive(Clone)]
struct OpenCard {
    proposal_id: String,
    grant_id: String,
    card_id: Option<String>,
    attempted: bool,
    answered: bool,
    repos: BTreeSet<String>,
}

impl OpenCard {
    fn into_proposal(self) -> BotGrantProposal {
        BotGrantProposal {
            proposal_id: self.proposal_id,
            grant_id: self.grant_id,
            card_id: self.card_id,
            attempted: self.attempted,
            ended_grant_ids: Vec::new(),
        }
    }
}

/// Group cards consider the first waiting row when checking the byte limit.
fn same_or_full<T: Ord>(
    open: &BTreeSet<T>,
    wanted: &BTreeSet<T>,
    grant_id: &str,
    machine: Option<&str>,
    now: i64,
    row: impl Fn(&T) -> rusqlite::Result<RowInput>,
) -> rusqlite::Result<bool> {
    same_or_full_with_waiting(open, wanted, grant_id, machine, now, row, |mut waiting| {
        waiting.next()
    })
}

/// A full card stays open even when a new repository would come first on a new card.
/// The byte limit can fill a card before the row limit, so try adding a waiting row too.
fn same_or_full_with_waiting<'a, T: Ord>(
    open: &'a BTreeSet<T>,
    wanted: &'a BTreeSet<T>,
    grant_id: &str,
    machine: Option<&str>,
    now: i64,
    row: impl Fn(&T) -> rusqlite::Result<RowInput>,
    extra: impl FnOnce(btree_set::Difference<'a, T>) -> Option<&'a T>,
) -> rusqlite::Result<bool> {
    if !open.is_subset(wanted) {
        return Ok(false);
    }
    if open.len() == wanted.len() || open.len() >= MAX_BOT_GRANT_REPOSITORIES {
        return Ok(true);
    }
    let rows = open
        .iter()
        .chain(extra(wanted.difference(open)))
        .map(row)
        .collect::<rusqlite::Result<_>>()?;
    Ok(encode_card(grant_id, machine.ok_or_else(invalid)?, now, rows)?.is_none())
}

/// The bot's open card. A renamed App keeps its card, because the signed record names the
/// App by id; filing checks the recorded slug, so the row follows the rename.
fn open_card(tx: &Transaction<'_>, bot: &Bot<'_>) -> rusqlite::Result<Option<OpenCard>> {
    let open = tx
        .query_row(
            "SELECT proposal_id, grant_id, card_id, last_attempt_ms IS NOT NULL,
                    card_state = 'answered', app_slug
             FROM bot_grant_proposals
             WHERE app_id = ?1 AND agent_id = ?2 AND state IN ('pending', 'filed')",
            params![bot.app_id, bot.agent_id],
            |row| {
                Ok((
                    OpenCard {
                        proposal_id: row.get(0)?,
                        grant_id: row.get(1)?,
                        card_id: row.get(2)?,
                        attempted: row.get(3)?,
                        answered: row.get(4)?,
                        repos: BTreeSet::new(),
                    },
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((mut open, slug)) = open else {
        return Ok(None);
    };
    if slug != bot.app_slug {
        tx.execute(
            "UPDATE bot_grant_proposals SET app_slug = ?2 WHERE grant_id = ?1",
            params![open.grant_id, bot.app_slug],
        )?;
    }
    open.repos = tx
        .prepare("SELECT repo FROM bot_grant_proposal_repos WHERE grant_id = ?1")?
        .query_map([&open.grant_id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(open))
}

enum EndedState {
    /// The list changed. An answer the person has already given still counts.
    Withdrawn,
    /// The App or its Fonso was replaced. A late approval is refused.
    Superseded,
}

/// Close an open card and remember to take it back if Approvals may show it, even when
/// the vault never got its card id.
fn end_card(tx: &Transaction<'_>, grant_id: String, state: EndedState) -> rusqlite::Result<String> {
    let state = match state {
        EndedState::Withdrawn => "withdrawn",
        EndedState::Superseded => "superseded",
    };
    tx.execute(
        "UPDATE bot_grant_proposals SET state = ?2 WHERE grant_id = ?1",
        [&grant_id, state],
    )?;
    tx.execute(
        "INSERT INTO agent_policy_migration_withdrawals (grant_id, card_id, drop_after_ms)
         SELECT grant_id, card_id, deliver_until_ms FROM bot_grant_proposals
         WHERE grant_id = ?1 AND last_attempt_ms IS NOT NULL AND card_state IN ('none', 'open')",
        [&grant_id],
    )?;
    Ok(grant_id)
}

/// A Fonso has one App and an App has one Fonso. The caller has checked that this pair is
/// the recorded one, so an open card with only one of the two is about a replaced pair.
fn end_replaced_app_cards(tx: &Transaction<'_>, bot: &Bot<'_>) -> rusqlite::Result<Vec<String>> {
    let stale: Vec<String> = tx
        .prepare(
            "SELECT grant_id FROM bot_grant_proposals
             WHERE state IN ('pending', 'filed') AND (agent_id = ?1) <> (app_id = ?2)
             ORDER BY grant_id",
        )?
        .query_map(params![bot.agent_id, bot.app_id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    stale
        .into_iter()
        .map(|grant_id| end_card(tx, grant_id, EndedState::Superseded))
        .collect()
}

/// Forget the declined repositories that are missing from the list, and return the others.
fn keep_declined(
    tx: &Transaction<'_>,
    app_id: i64,
    names: &BTreeMap<String, InstallationRepository>,
) -> rusqlite::Result<BTreeSet<String>> {
    let declined: Vec<String> = tx
        .prepare("SELECT repo FROM bot_grant_declined_repos WHERE app_id = ?1")?
        .query_map([app_id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let (kept, gone): (BTreeSet<_>, BTreeSet<_>) = declined
        .into_iter()
        .partition(|repo| names.contains_key(repo));
    for repo in gone {
        tx.execute(
            "DELETE FROM bot_grant_declined_repos WHERE app_id = ?1 AND repo = ?2",
            params![app_id, repo],
        )?;
    }
    Ok(kept)
}

/// Mark the repositories on this bot's unanswered cards that are missing from the list. A
/// list without a repository clears a no to it, and the person may have said no before that
/// list came, on a card whose answer the vault reads only later. Cards that the vault took
/// back are marked too, because an answer given before they disappeared still counts.
fn mark_dropped(
    tx: &Transaction<'_>,
    app_id: i64,
    names: &BTreeMap<String, InstallationRepository>,
) -> rusqlite::Result<()> {
    let asked: Vec<(String, String)> = tx
        .prepare(
            "SELECT grant_id, repo FROM bot_grant_proposals
             JOIN bot_grant_proposal_repos USING (grant_id)
             WHERE app_id = ?1 AND card_state IN ('none', 'open') AND dropped = 0",
        )?
        .query_map([app_id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut mark = tx.prepare(
        "UPDATE bot_grant_proposal_repos SET dropped = 1 WHERE grant_id = ?1 AND repo = ?2",
    )?;
    for (grant_id, repo) in asked {
        if !names.contains_key(&repo) {
            mark.execute([grant_id, repo])?;
        }
    }
    Ok(())
}

/// Whether a grant row can name this lower-case repository. One row that the grant library
/// refuses makes it refuse the whole card. The library decides, so a version that accepts
/// more names needs no change here. The holder and the bot in the key are fixed valid ones,
/// so that only the repository decides the answer.
fn card_can_name(repo: &str) -> bool {
    cingulate_grant::valid_row_key(&format!(
        "computer|bot:github_app:1|repository:github:{repo}"
    ))
}

/// A grant row's label holds 120 characters and GitHub's longest `owner/name` 140. The key
/// beside the label always names the repository in full.
fn row_label(repo: &str) -> String {
    const LABEL_LENGTH: usize = 120;
    const TAIL: usize = 40;
    if repo.len() <= LABEL_LENGTH {
        return repo.into();
    }
    // Repository names are ASCII, so every byte is a character.
    let head = LABEL_LENGTH - TAIL - 1;
    format!("{}…{}", &repo[..head], &repo[repo.len() - TAIL..])
}

/// What a card asks for a bot in one repository.
pub(crate) fn bot_grant_row(
    agent_id: &str,
    app_id: &str,
    resource: &str,
    label: &str,
    actions: Vec<Action>,
    groups: Vec<Group>,
) -> RowInput {
    RowInput {
        holder: Holder::Agent {
            agent_id: agent_id.into(),
            workers: None,
        },
        subject: Subject {
            kind: SubjectKind::Bot,
            id: format!("github_app:{app_id}"),
            destination: None,
        },
        resource: Some(Resource {
            kind: ResourceKind::Repository,
            key: resource.into(),
            label: label.into(),
        }),
        actions,
        methods: None,
        groups,
    }
}

/// The card of a join as a proposal. The vault files it by itself, and `card_id` stays
/// `None` until then.
fn join_proposal(card: join::AskedBot) -> BotGrantProposal {
    BotGrantProposal {
        proposal_id: card.card_key,
        grant_id: card.record_id,
        card_id: card.card_id,
        attempted: false,
        ended_grant_ids: Vec::new(),
    }
}

impl FleetRecordTransaction<'_, '_> {
    /// Whether this vault holds the bots' permissions, and as signed records.
    pub(crate) fn bot_grants_held(&self) -> rusqlite::Result<bool> {
        Ok(bot_grant_list_admitted(self.connection())?.is_ok())
    }

    pub(crate) fn bot_repository_declined(
        &self,
        app_id: &str,
        repo: &str,
    ) -> rusqlite::Result<bool> {
        self.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_grant_declined_repos
                WHERE app_id = CAST(?1 AS INTEGER) AND repo = lower(?2))",
            [app_id, repo],
            |row| row.get(0),
        )
    }

    /// Whether a card of the bot itself that the person has already answered, or an open card
    /// of another Fonso's bot, asks for this repository.
    pub(crate) fn bot_repository_asked_elsewhere(
        &self,
        app_id: &str,
        agent_id: &str,
        repo: &str,
    ) -> rusqlite::Result<bool> {
        self.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_grant_proposals JOIN bot_grant_proposal_repos USING (grant_id)
              WHERE repo = lower(?3) AND state IN ('pending', 'filed')
                AND CASE WHEN app_id = CAST(?1 AS INTEGER) AND agent_id = ?2
                         THEN card_state = 'answered' ELSE agent_id <> ?2 END)",
            [app_id, agent_id, repo],
            |row| row.get(0),
        )
    }

    /// End every bot card at a join. Its record names the fleet that the computer leaves, so
    /// a yes to it would no longer give a permission here.
    pub(crate) fn end_bot_cards_of_former_fleet(&self) -> rusqlite::Result<()> {
        let open: Vec<String> = self
            .transaction()
            .prepare(
                "SELECT grant_id FROM bot_grant_proposals WHERE state IN ('pending', 'filed')",
            )?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for grant_id in open {
            end_card(self.transaction(), grant_id, EndedState::Withdrawn)?;
        }
        Ok(())
    }

    /// The card of a join takes the place of the bot's own unanswered card.
    pub(crate) fn end_bot_card_for_join(
        &self,
        app_id: &str,
        agent_id: &str,
    ) -> rusqlite::Result<()> {
        let open: Vec<String> = self
            .transaction()
            .prepare(
                "SELECT grant_id FROM bot_grant_proposals WHERE app_id = CAST(?1 AS INTEGER)
                    AND agent_id = ?2 AND state IN ('pending', 'filed') AND card_state <> 'answered'",
            )?
            .query_map([app_id, agent_id], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for grant_id in open {
            end_card(self.transaction(), grant_id, EndedState::Withdrawn)?;
        }
        Ok(())
    }
}

/// One row of an ordinary card. The label shows the repository, and the key beside it always
/// names it in full.
fn card_row(agent_id: &str, app_id: i64, repo: &str, groups: Vec<Group>) -> RowInput {
    bot_grant_row(
        agent_id,
        &app_id.to_string(),
        &format!("github:{repo}"),
        &row_label(repo),
        Vec::new(),
        groups,
    )
}

/// Store the prefix that fits in one card. Only the encoder sorts the selected rows by row key.
fn insert_card(
    tx: &Transaction<'_>,
    bot: &Bot<'_>,
    repos: &[String],
    groups: &[Group],
    fleet: String,
    machine: &str,
    now: i64,
) -> rusqlite::Result<BotGrantProposal> {
    let rows = repos
        .iter()
        .map(|repo| card_row(bot.agent_id, bot.app_id, repo, groups.to_vec()))
        .collect::<Vec<_>>();
    let (card, count) = insert_proposal(tx, Some(bot), &rows, fleet, machine, now)?;
    let mut insert =
        tx.prepare("INSERT INTO bot_grant_proposal_repos (grant_id, repo) VALUES (?1, ?2)")?;
    for repo in repos.iter().take(count) {
        insert.execute([&card.grant_id, repo])?;
    }
    Ok(card)
}

/// Only an oversized payload can be split. A malformed row is an error, not
/// permission to skip it or repeatedly ask for a smaller set.
fn encode_card(
    grant_id: &str,
    machine: &str,
    now: i64,
    rows: Vec<RowInput>,
) -> rusqlite::Result<Option<GrantPayload>> {
    let input = GrantInput {
        grant_id: grant_id.to_owned(),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows,
        computers: vec![machine.into()],
        expires_at_ms: None,
        replaces: Vec::new(),
    };
    match GrantPayload::encode(input, now) {
        Ok(payload) => Ok(Some(payload)),
        Err(error) if error.code == "payload_too_large" => Ok(None),
        Err(_) => Err(invalid()),
    }
}

/// Most cards fit in one pass. Otherwise search for the longest prefix the
/// encoder accepts. No trial is persisted or submitted for approval.
fn fitting_payload(
    grant_id: &str,
    machine: &str,
    now: i64,
    rows: &[RowInput],
) -> rusqlite::Result<(GrantPayload, usize)> {
    let mut best = None;
    let mut low = 1;
    let mut high = rows.len();
    let mut count = high;
    while low <= high {
        if let Some(payload) = encode_card(grant_id, machine, now, rows[..count].to_vec())? {
            best = Some((payload, count));
            low = count + 1;
        } else {
            high = count - 1;
        }
        count = (low + high) / 2;
    }
    best.ok_or_else(invalid)
}

/// Store one open card. `bot` is `None` when one card asks for new permissions
/// for several bots. Store only the returned number of rows alongside the payload.
fn insert_proposal(
    tx: &Transaction<'_>,
    bot: Option<&Bot<'_>>,
    rows: &[RowInput],
    fleet: String,
    machine: &str,
    now: i64,
) -> rusqlite::Result<(BotGrantProposal, usize)> {
    let deliver_until_ms = now
        .checked_add(GRANT_CARD_DELIVERY_WINDOW_MS)
        .ok_or_else(invalid)?;
    let mut random = [0; 16];
    getrandom::getrandom(&mut random).map_err(|_| invalid())?;
    let grant_id = format!("{:032x}", u128::from_be_bytes(random));
    let (payload, count) = fitting_payload(&grant_id, machine, now, rows)?;
    let record_bytes = Record::Grant(Grant {
        id: grant_id.clone(),
        fleet_id: fleet,
        issuer: "claustrum".into(),
        computers: Computers::Listed(vec![machine.into()]),
        payload_digest: payload.payload_digest(),
        issued_at_ms: now.try_into().map_err(|_| invalid())?,
        deliver_until_ms: deliver_until_ms.try_into().map_err(|_| invalid())?,
    })
    .canonical_bytes()
    .map_err(|_| invalid())?;
    let proposal_id = crate::agent_secret::request_id(now).map_err(|_| invalid())?;
    tx.execute(
        "INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug,
            grant_id, record_bytes, payload_bytes, deliver_until_ms, filing, card_state, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', 'none', 'pending')",
        params![
            proposal_id,
            bot.map(|bot| bot.agent_id),
            bot.map(|bot| bot.app_id),
            bot.map(|bot| bot.app_slug),
            grant_id,
            record_bytes,
            payload.canonical_bytes(),
            deliver_until_ms
        ],
    )?;
    Ok((
        BotGrantProposal {
            proposal_id,
            grant_id,
            card_id: None,
            attempted: false,
            ended_grant_ids: Vec::new(),
        },
        count,
    ))
}

/// A filing reply that arrives after its card was ended still names the card to take back.
fn record_ended_card_filing(
    tx: &Transaction<'_>,
    grant_id: &str,
    filing: &str,
    card_id: Option<&str>,
    card_state: &str,
) -> rusqlite::Result<()> {
    let changed = tx.execute(
        "UPDATE bot_grant_proposals SET filing = ?2, card_id = ?3, card_state = ?4
         WHERE grant_id = ?1 AND state IN ('withdrawn', 'superseded') AND card_state = 'none'
         AND last_attempt_ms IS NOT NULL",
        params![grant_id, filing, card_id, card_state],
    )?;
    if changed == 0 {
        return Ok(());
    }
    if card_state == "open" {
        tx.execute(
            "UPDATE agent_policy_migration_withdrawals SET card_id = ?2 WHERE grant_id = ?1",
            params![grant_id, card_id],
        )?;
    } else if filing != "unknown" {
        tx.execute(
            "DELETE FROM agent_policy_migration_withdrawals WHERE grant_id = ?1",
            [grant_id],
        )?;
    }
    Ok(())
}

/// Whether this vault files bot approval cards. Before the switch to fleet permissions only
/// the vault that holds the secrets does, and elsewhere the operation doesn't exist. After
/// it there is no secrets home, so every vault does.
fn bot_grant_list_admitted(conn: &Connection) -> rusqlite::Result<Result<(), Error>> {
    Ok(match super::policy_token::serving_role(conn) {
        Ok(()) => Ok(()),
        Err(PolicyTokenError::NotFound) => Err(Error::NotFound),
        Err(_) => Err(Error::StoreError),
    })
}

fn recorded_holder(
    conn: &Connection,
    app_id: &str,
    slug: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT github_app_agent FROM credentials WHERE credential_id = ?1
         AND github_app_id = ?2 AND state = 'active'",
        params![format!("github_app:{slug}"), app_id],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()
    .map(Option::flatten)
}

fn invalid() -> rusqlite::Error {
    rusqlite::Error::InvalidQuery
}

fn proposal(row: &rusqlite::Row<'_>) -> rusqlite::Result<BotGrantProposal> {
    Ok(BotGrantProposal {
        proposal_id: row.get(0)?,
        grant_id: row.get(1)?,
        card_id: row.get(2)?,
        attempted: row.get(3)?,
        ended_grant_ids: Vec::new(),
    })
}

pub(super) fn expire_bot_grant_proposals(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE bot_grant_proposals SET state = 'expired', card_state = CASE
           WHEN card_state IN ('none', 'open') THEN 'expired' ELSE card_state END
         WHERE deliver_until_ms < ?1 AND state IN ('pending', 'filed')",
        [now],
    )?;
    Ok(())
}

/// The row goes back to what it was before the first attempt. Without `last_attempt_ms` a card
/// that ends before it is sent again owes no withdrawal.
pub(super) const CARDS: CardTable = CardTable {
    table: "bot_grant_proposals",
    request: "grant_id",
    card_id: "card_id",
    open: "state = 'filed' AND card_state = 'open' AND deliver_until_ms >= ?1",
    records: Some("SELECT bot_grant_proposals.grant_id"),
    set_unsent:
        "state = 'pending', card_state = 'none', filing = 'pending', last_attempt_ms = NULL",
    end: |tx, grant_id, card_id, _| {
        bot_grant_card_answer(tx, card_id, Some(grant_id), "withdrawn").map(|_| ())
    },
};

/// Record what the person did with a card. A no is remembered for each repository of the card
/// that has been in every list since the card was made.
pub(super) fn bot_grant_card_answer(
    tx: &Transaction<'_>,
    card: &str,
    grant: Option<&str>,
    card_state: &str,
) -> rusqlite::Result<usize> {
    let answered: Vec<(String, Option<i64>, String)> = tx
        .prepare(
            "UPDATE bot_grant_proposals SET card_id = COALESCE(card_id, ?1), card_state = ?3,
             filing = 'filed', state = CASE
               WHEN state NOT IN ('pending', 'filed') THEN state
               WHEN ?3 IN ('declined', 'expired') THEN ?3
               WHEN ?3 = 'withdrawn' THEN 'failed' ELSE 'filed' END
             WHERE card_state IN ('none', 'open') AND (
               (card_id = ?1 AND (?2 IS NULL OR grant_id = ?2)) OR (card_id IS NULL AND grant_id = ?2))
             RETURNING grant_id, app_id, state",
        )?
        .query_map(params![card, grant, card_state], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if card_state == "declined" {
        for (grant_id, app_id, _) in answered.iter().filter(|(_, _, s)| s != "superseded") {
            tx.execute(
                "INSERT OR IGNORE INTO bot_grant_declined_repos (app_id, repo)
                 SELECT ?1, repo FROM bot_grant_proposal_repos
                 WHERE grant_id = ?2 AND dropped = 0 AND ?1 IS NOT NULL",
                params![app_id, grant_id],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO bot_grant_declined_groups (app_id, repo, group_digest)
                 SELECT app_id, repo, group_digest FROM bot_grant_proposal_groups WHERE grant_id = ?1",
                [grant_id],
            )?;
        }
    }
    Ok(answered.len())
}

/// Removing a separate group row is a no to asking for that group again for this bot and
/// repository, like a declined card.
pub(super) fn remember_removed_group(
    tx: &Transaction<'_>,
    row: &GrantRow,
    group: SplitPermissionGroup,
) -> rusqlite::Result<()> {
    let (Some(app_id), Some(repo)) = (
        row.subject["id"]
            .as_str()
            .and_then(|id| id.strip_prefix("github_app:"))
            .and_then(|id| id.parse::<i64>().ok()),
        row.resource["key"]
            .as_str()
            .and_then(|key| key.strip_prefix("github:")),
    ) else {
        return Err(invalid());
    };
    for grant_group in row.groups.iter().filter(|given| given.id == group.id()) {
        tx.execute(
            "INSERT OR IGNORE INTO bot_grant_declined_groups (app_id, repo, group_digest)
             VALUES (?1, lower(?2), ?3)",
            params![app_id, repo, grant_group.digest],
        )?;
    }
    Ok(())
}

pub(super) fn proposal_record_superseded(
    conn: &Connection,
    grant_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM bot_grant_proposals WHERE grant_id = ?1 AND state = 'superseded')",
        [grant_id], |row| row.get(0),
    )
}

pub(super) fn settle_proposal_record(
    tx: &Transaction<'_>,
    key: &RecordKey,
    accepted: bool,
    now: i64,
) -> rusqlite::Result<()> {
    if accepted {
        let applied = tx.execute(
            "UPDATE bot_grant_proposals SET state = 'applied'
             WHERE grant_id = ?1 AND state IN ('pending', 'filed', 'withdrawn')",
            [&key.id],
        )?;
        // The approval shows that the card is answered, so nothing is left to take back.
        if applied == 1 {
            tx.execute(
                "DELETE FROM agent_policy_migration_withdrawals WHERE grant_id = ?1",
                [&key.id],
            )?;
            // A yes to a repository's own card starts anew: groups that were declined or
            // removed there may be offered again.
            tx.execute(
                "DELETE FROM bot_grant_declined_groups WHERE (app_id, repo) IN (
                     SELECT app_id, repo FROM bot_grant_proposals
                     JOIN bot_grant_proposal_repos USING (grant_id) WHERE grant_id = ?1)",
                [&key.id],
            )?;
        }
    } else {
        let expected = tx
            .query_row(
                "SELECT record_bytes FROM bot_grant_proposals
             WHERE grant_id = ?1 AND state IN ('pending', 'filed')",
                [&key.id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        // A refusal of a different body carrying the same ID cannot close the card.
        if expected.is_some_and(|body| records::fingerprint(&body) == key.digest) {
            tx.execute(
                "UPDATE bot_grant_proposals SET
                 state = CASE WHEN deliver_until_ms < ?2 THEN 'expired' ELSE 'failed' END,
                 card_state = CASE WHEN deliver_until_ms < ?2 AND card_state IN ('none', 'open')
                                   THEN 'expired' ELSE card_state END WHERE grant_id = ?1",
                params![key.id, now],
            )?;
        }
    }
    Ok(())
}
