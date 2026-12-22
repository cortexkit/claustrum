use std::collections::BTreeSet;

use cingulate_grant::{
    Decision, GrantInput, GrantPayload, Holder, Resource, ResourceKind, RowInput, Subject,
    SubjectKind,
};
use cortexkit_fleet_records::{self as records, Computers, Grant, Record};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::{
    agent_policy_migration::{MigrationFilingOutcome, MIGRATION_DELIVERY_WINDOW_MS},
    fleet_records::{FleetRecordTransaction, RecordKey},
    gh_proposals::policy_mode_refusal,
    policy_token::{authorization_mode, bot_grant_row_key, AuthorizationMode},
    store_agent_secrets::secret_home_role_conn,
    EncryptedStore, GhManifestProposalError as Error, GhManifestProposalInput, SecretHomeRole,
};
use crate::{
    agent_policy::github_vocabulary::DEFAULT_GITHUB_VOCABULARY,
    fleet_record_guard::fleet_inventory_for,
};

#[derive(Debug)]
pub enum BotGrantProposalOutcome {
    AlreadyBound,
    Pending(BotGrantProposal),
}

#[derive(Debug)]
pub struct BotGrantProposal {
    pub proposal_id: String,
    pub grant_id: String,
    pub card_id: Option<String>,
    pub attempted: bool,
    pub superseded_grant_id: Option<String>,
}

pub struct BotGrantCard {
    pub record_bytes: Vec<u8>,
    pub payload_bytes: Vec<u8>,
}

impl EncryptedStore {
    /// Insert or reuse an open proposal after the caller has checked identity and installation.
    /// A person's approved card authorizes the grant and no root signs it, so grants mode
    /// needs neither the one-tap switch nor a policy root, manifest or policy.
    pub fn propose_bot_grant(
        &self,
        input: &GhManifestProposalInput,
        machine: Option<&str>,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<BotGrantProposalOutcome, Error> {
        self.fenced_write(|tx| {
            if !before_deadline() {
                return Ok(Err(Error::GithubUnavailable));
            }
            match secret_home_role_conn(tx) {
                SecretHomeRole::Single | SecretHomeRole::Home { .. } => {}
                SecretHomeRole::Remote { .. } | SecretHomeRole::RemoteSetupIncomplete { .. } => {
                    return Ok(Err(Error::NotFound));
                }
                SecretHomeRole::StoreError => return Ok(Err(Error::StoreError)),
            }
            match authorization_mode(tx)? {
                Some(AuthorizationMode::Grants) => {}
                // The caller saw grants mode earlier. Give policy mode's own refusals;
                // if none applies, a retry starts over on the policy-mode path.
                Some(AuthorizationMode::Policy) => {
                    return Ok(Err(policy_mode_refusal(tx)?.unwrap_or(Error::StoreError)));
                }
                None => return Ok(Err(Error::StoreError)),
            }
            self.propose_bot_grant_tx(tx, input, machine, clock())
        })
        .map_err(|_| Error::StoreError)?
    }

    fn propose_bot_grant_tx(
        &self,
        tx: &Transaction<'_>,
        input: &GhManifestProposalInput,
        machine: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<Result<BotGrantProposalOutcome, Error>> {
        let app_id = input.app_id.to_string();
        if recorded_holder(tx, &app_id, &input.app_slug)?.as_deref() != Some(&input.agent_id) {
            return Ok(Err(Error::HolderNotBound));
        }
        let records = FleetRecordTransaction::for_read(tx, self);
        let fleet = records.current_fleet()?;
        if fleet.is_empty() {
            return Ok(Err(Error::FleetUnnamed));
        }
        let repo = input.repo.to_ascii_lowercase();
        let key = bot_grant_row_key(&input.agent_id, &app_id, &repo);
        let resource = format!("github:{repo}");
        let inventory =
            fleet_inventory_for(&records, &fleet, now.try_into().map_err(|_| invalid())?)?;
        let mut pairs = BTreeSet::new();
        for pair in &inventory {
            if pair.row.resource["key"] != resource {
                continue;
            }
            if pair.row.holder["agent_id"] != input.agent_id {
                return Ok(Err(Error::BoundToOtherAgent));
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
        let groups: Vec<_> = DEFAULT_GITHUB_VOCABULARY.migration_groups().collect();
        if groups.is_empty() {
            return Err(invalid());
        }
        if groups
            .iter()
            .flat_map(|group| &group.members)
            .all(|member| pairs.contains(&(member.id, member.definition_digest.as_str())))
        {
            return Ok(Ok(BotGrantProposalOutcome::AlreadyBound));
        }

        expire_bot_grant_proposals(tx, now)?;
        let open = tx.query_row(
            "SELECT proposal_id, grant_id, card_id, last_attempt_ms IS NOT NULL, agent_id, app_id, app_slug
             FROM bot_grant_proposals WHERE repo = ?1 AND state IN ('pending', 'filed')",
            [&repo],
            |row| Ok((proposal(row)?, row.get::<_, String>(4)?, row.get::<_, i64>(5)?, row.get::<_, String>(6)?)),
        ).optional()?;
        let superseded_grant_id = if let Some((pending, agent, id, slug)) = open {
            if agent != input.agent_id {
                return Ok(Err(Error::RepositoryPendingOtherAgent));
            }
            if id == input.app_id && slug == input.app_slug {
                return Ok(Ok(BotGrantProposalOutcome::Pending(pending)));
            }
            if recorded_holder(tx, &id.to_string(), &slug)?.as_deref() == Some(&agent) {
                return Ok(Err(Error::StaleBase));
            }
            Some(pending.grant_id)
        } else {
            None
        };

        let Some(machine) = machine else {
            return Ok(Err(Error::StoreError));
        };
        let deliver_until_ms = now
            .checked_add(MIGRATION_DELIVERY_WINDOW_MS)
            .ok_or_else(invalid)?;
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| invalid())?;
        let grant_id = format!("{:032x}", u128::from_be_bytes(random));
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: grant_id.clone(),
                issuer: "claustrum".into(),
                decision: Decision::Use,
                rows: vec![RowInput {
                    holder: Holder::Agent {
                        agent_id: input.agent_id.clone(),
                        workers: None,
                    },
                    subject: Subject {
                        kind: SubjectKind::Bot,
                        id: format!("github_app:{app_id}"),
                        destination: None,
                    },
                    resource: Some(Resource {
                        kind: ResourceKind::Repository,
                        key: resource,
                        label: repo.clone(),
                    }),
                    actions: Vec::new(),
                    methods: None,
                    groups: groups
                        .into_iter()
                        .map(|group| group.grant_group())
                        .collect(),
                }],
                computers: vec![machine.into()],
                expires_at_ms: None,
                replaces: Vec::new(),
            },
            now,
        )
        .map_err(|_| invalid())?;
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
        if let Some(old) = &superseded_grant_id {
            tx.execute(
                "UPDATE bot_grant_proposals SET state = 'superseded' WHERE grant_id = ?1",
                [old],
            )?;
            tx.execute(
                "INSERT INTO agent_policy_migration_withdrawals (grant_id, card_id, drop_after_ms)
                 SELECT grant_id, card_id, deliver_until_ms FROM bot_grant_proposals
                 WHERE grant_id = ?1 AND card_id IS NOT NULL AND card_state = 'open'",
                [old],
            )?;
        }
        tx.execute(
            "INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug, repo,
                grant_id, record_bytes, payload_bytes, deliver_until_ms, filing, card_state, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', 'none', 'pending')",
            params![
                proposal_id,
                input.agent_id,
                input.app_id,
                input.app_slug,
                repo,
                grant_id,
                record_bytes,
                payload.canonical_bytes(),
                deliver_until_ms
            ],
        )?;
        Ok(Ok(BotGrantProposalOutcome::Pending(BotGrantProposal {
            proposal_id,
            grant_id,
            card_id: None,
            attempted: false,
            superseded_grant_id,
        })))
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
            tx.query_row(
                "UPDATE bot_grant_proposals SET last_attempt_ms = ?2
                 WHERE grant_id = ?1 AND state = 'pending' AND card_state = 'none'
                 AND EXISTS (SELECT 1 FROM credentials WHERE state = 'active'
                   AND github_app_agent = bot_grant_proposals.agent_id
                   AND credential_id = 'github_app:' || bot_grant_proposals.app_slug
                   AND github_app_id = CAST(bot_grant_proposals.app_id AS TEXT))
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
        outcome: MigrationFilingOutcome<'_>,
        clock: impl FnOnce() -> i64,
    ) -> Result<Option<String>, Error> {
        self.fenced_write(|tx| {
            let now = clock();
            expire_bot_grant_proposals(tx, now)?;
            // The feed may report an ended card, or the guard may accept the signed grant,
            // before the filing reply arrives.
            let (filing, card_id, state, card_state) = match outcome {
                MigrationFilingOutcome::Filed(id) => {
                    let expired = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM grant_card_tombstones WHERE card_id = ?1
                         AND seen_at_ms >= ?2 - ?3)",
                        params![id, now, super::agent_policy_migration::TOMBSTONE_RETENTION_MS],
                        |row| row.get::<_, bool>(0),
                    )?;
                    if expired { ("filed", Some(id), "expired", "expired") }
                    else { ("filed", Some(id), "filed", "open") }
                }
                MigrationFilingOutcome::Unknown => ("unknown", None, "pending", "none"),
                MigrationFilingOutcome::Failed => ("failed", None, "failed", "none"),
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
            let card = tx.query_row(
                "SELECT card_id FROM bot_grant_proposals WHERE grant_id = ?1",
                [grant_id], |row| row.get(0),
            ).optional()?.flatten();
            Ok(Ok(card))
        }).map_err(|_| Error::StoreError)?
    }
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
        superseded_grant_id: None,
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

pub(super) fn bot_grant_card_answer(
    tx: &Transaction<'_>,
    card: &str,
    grant: Option<&str>,
    card_state: &str,
) -> rusqlite::Result<usize> {
    tx.execute(
        "UPDATE bot_grant_proposals SET card_id = COALESCE(card_id, ?1), card_state = ?3,
         filing = 'filed', state = CASE
           WHEN state NOT IN ('pending', 'filed') THEN state
           WHEN ?3 IN ('declined', 'expired') THEN ?3
           WHEN ?3 = 'withdrawn' THEN 'failed' ELSE 'filed' END
         WHERE card_state IN ('none', 'open') AND (
           (card_id = ?1 AND (?2 IS NULL OR grant_id = ?2)) OR (card_id IS NULL AND grant_id = ?2))",
        params![card, grant, card_state],
    )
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
        tx.execute(
            "UPDATE bot_grant_proposals SET state = 'applied'
             WHERE grant_id = ?1 AND state IN ('pending', 'filed')",
            [&key.id],
        )?;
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
