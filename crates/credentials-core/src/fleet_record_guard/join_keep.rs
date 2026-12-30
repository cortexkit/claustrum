//! After a join, ask on one card to keep the permissions of the former fleet.
//!
//! [`note_join`] writes down what is in effect at the moment of the join. Later
//! [`FleetRecordGuard::make_join_card`] looks at each row of that list again and builds new
//! records, signed for the new fleet, for the rows that still fit. A row can only leave the
//! list, so nothing gets on the card that wasn't in effect at the join.

use std::collections::{BTreeMap, BTreeSet};

use cingulate_grant::{Action, Decision, Effect, GrantInput, GrantPayload, RowInput};
use cortexkit_fleet_records::{fingerprint, Computers, Grant, Record};
use rusqlite::Transaction;

use super::{
    effect, fixed_ids,
    flow_bindings::{applied_flow_binding, other_binding_holds_selector},
    inventory::{inventory_with_vocabulary, FleetInventoryPair},
    secret_switch::{
        card_request, MAX_SWITCH_CARD_PAYLOAD_BYTES, MAX_SWITCH_CARD_RECORDS, MAX_SWITCH_CARD_ROWS,
    },
    AgentPermissionDuration, BuiltSecretPermission, FleetRecordGuard, FleetSecretUse,
    SecretPermissionInput, Vocabulary, DEFAULT_GITHUB_VOCABULARY, SECRET_GRANT_DELIVER_WINDOW_MS,
};
use crate::store::{
    bot_grant_row,
    fleet_records::{
        flow_bindings::holder_flow,
        join::{JoinCounts, KeptKind, KeptRow, NewJoinCard},
        secret_switch::SwitchPlan,
        secrets::{SecretPin, SubjectStatus},
        FleetRecordTransaction, StoredAction, VerifiedHead,
    },
    flow_entries::FlowProvider,
};
use crate::{EncryptedStore, StoreOpError};

type RowId = (String, String);

/// What counts on this computer under one fleet.
struct InEffect {
    bots: Vec<FleetInventoryPair>,
    keys: Vec<FleetSecretUse>,
}

/// The bots' permissions as `bot_grants.active` shows them and the keys as a release finds
/// them, each only on a vault that holds that kind in fleet records. Nothing on a computer
/// that was removed from the person's account.
fn in_effect(
    guard: Option<&FleetRecordGuard>,
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    now: u64,
) -> rusqlite::Result<InEffect> {
    let vocabulary = guard.map_or(&*DEFAULT_GITHUB_VOCABULARY, |guard| guard.vocabulary);
    let mut bots = Vec::new();
    if tx.computer_was_removed()? {
        return Ok(InEffect {
            bots,
            keys: Vec::new(),
        });
    }
    if tx.bot_grants_held()? {
        bots = inventory_with_vocabulary(tx, fleet, now, vocabulary)?;
        bots.retain(|pair| pair.row.subject["kind"] == "bot");
    }
    let mut keys = Vec::new();
    if let Some(guard) = guard {
        for key in guard.fleet_secret_use_candidates_in(tx, fleet, now, |_, _| true)? {
            let subject = tx.subject_status(&key.binding(), guard.secret_catalog(), true)?;
            if subject == SubjectStatus::Current {
                keys.push(key);
            }
        }
    }
    Ok(InEffect { bots, keys })
}

fn pairs(actions: &[StoredAction]) -> BTreeSet<(String, String)> {
    actions
        .iter()
        .map(|action| (action.id.clone(), action.definition_digest.clone()))
        .collect()
}

/// Write down, in the transaction that moves the vault from `former` to `new_fleet`, which
/// permissions are in effect, and end the bots' cards that ask for the former fleet. Call it
/// before the change.
pub(crate) fn note_join(
    store: &EncryptedStore,
    write: &Transaction<'_>,
    machine: Option<&str>,
    former: &str,
    new_fleet: &str,
    now: u64,
) -> rusqlite::Result<JoinCounts> {
    let tx = FleetRecordTransaction::for_read(write, store);
    if !tx.join_tables_present()? {
        return Ok(JoinCounts::default());
    }
    // A computer that comes back to its account is marked as returned before it joins. One
    // that joins while still marked as removed belongs to another account now, whose owner
    // must not be asked to keep the former owner's permissions.
    if tx.computer_was_removed()? {
        tx.forget_previous_owner_permissions()?;
    }
    let guard = machine.map(|machine| FleetRecordGuard::new(machine.into()));
    let InEffect { bots, keys } = in_effect(guard.as_ref(), &tx, former, now)?;
    let mut rows: Vec<KeptRow> = bots
        .into_iter()
        .map(|pair| KeptRow {
            actions: pairs(&pair.row.actions),
            grant_id: pair.key.id,
            row_key: pair.row.row_key,
            fleet_id: former.into(),
            kind: KeptKind::Bot,
            refused: false,
        })
        .collect();
    // This list offers to keep permissions; it does not authorize use of the former fleet.
    if !keys.is_empty() && store.former_fleet_list_allowed_in(write, former)? {
        rows.extend(keys.into_iter().map(|key| KeptRow {
            actions: BTreeSet::new(),
            grant_id: key.key.id,
            row_key: key.row.row_key,
            fleet_id: former.into(),
            kind: KeptKind::Secret,
            refused: false,
        }));
    }
    tx.end_bot_cards_of_former_fleet()?;
    tx.restart_join(new_fleet, &rows, signed(now)?)
}

fn signed(now: u64) -> rusqlite::Result<i64> {
    i64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)
}

/// Whether the new fleet, or the owner of the permission since the join, has said no to this
/// row. Every kind of refusal that a new fleet can hold belongs here.
fn refused_since_the_join(
    tx: &FleetRecordTransaction<'_, '_>,
    row: &KeptRow,
    bot: Option<&FleetInventoryPair>,
) -> rusqlite::Result<bool> {
    if row.refused {
        return Ok(true);
    }
    match bot {
        Some(pair) => tx.bot_repository_declined(app(pair)?, repository(pair)?),
        None => Ok(false),
    }
}

fn app(pair: &FleetInventoryPair) -> rusqlite::Result<&str> {
    effect::bot_app_id(&pair.row).ok_or(rusqlite::Error::InvalidQuery)
}

fn repository(pair: &FleetInventoryPair) -> rusqlite::Result<&str> {
    effect::repository(&pair.row)?
        .strip_prefix("github:")
        .ok_or(rusqlite::Error::InvalidQuery)
}

/// What becomes of a row when a card is made.
enum Fit<T> {
    Ask(T),
    /// Another card already asks for it. Look again later.
    Later,
    Drop,
}

struct BotAsk {
    rows: Vec<KeptRow>,
    row_key: String,
    actions: BTreeSet<(String, String)>,
    ends_at_ms: Option<u64>,
    /// Usually one row. A row holds only so many single actions, so what is left of a former
    /// group can need several, each in a record of its own.
    inputs: Vec<RowInput>,
}

struct KeyAsk {
    rows: Vec<KeptRow>,
    key: FleetSecretUse,
    plan: SwitchPlan,
}

struct NewRecord {
    id: String,
    digest: String,
    record: Vec<u8>,
    payload: Vec<u8>,
    deliver_until_ms: i64,
    rows: Vec<KeptRow>,
}

/// What Approvals still takes on one card.
struct Room {
    records: usize,
    rows: usize,
    bytes: usize,
}

impl Room {
    fn whole_card() -> Self {
        Self {
            records: MAX_SWITCH_CARD_RECORDS,
            rows: MAX_SWITCH_CARD_ROWS,
            bytes: MAX_SWITCH_CARD_PAYLOAD_BYTES,
        }
    }

    fn is_full(&self) -> bool {
        self.records == 0 || self.rows == 0
    }

    fn take(&mut self, rows: usize, payload: &[u8]) -> bool {
        let Some(bytes) = self.bytes.checked_sub(payload.len()) else {
            return false;
        };
        self.bytes = bytes;
        self.records -= 1;
        self.rows -= rows;
        true
    }
}

/// The most single actions and groups that the decoder of grant payloads takes in one row.
const ROW_ACTIONS: usize = 32;
const ROW_GROUPS: usize = 8;

/// Put `item` into the first list that has room and nothing with the same id.
fn place<T>(lists: &mut Vec<Vec<T>>, item: T, room: usize, same_id: impl Fn(&T, &T) -> bool) {
    let fits = |list: &Vec<T>| list.len() < room && !list.iter().any(|other| same_id(other, &item));
    match lists.iter().position(fits) {
        Some(index) => lists[index].push(item),
        None => lists.push(vec![item]),
    }
}

/// The groups of the former row that still count completely, and every other action that
/// counts one by one, so that the new rows together allow exactly `actions`.
fn bot_inputs(
    pair: &FleetInventoryPair,
    actions: &BTreeSet<(String, String)>,
    vocabulary: &Vocabulary,
) -> Option<Vec<RowInput>> {
    let counts = |id: &str, digest: &str| actions.contains(&(id.to_owned(), digest.to_owned()));
    let mut covered = BTreeSet::new();
    let mut groups = Vec::new();
    for group in &pair.row.groups {
        let Some(group) = vocabulary.find_group(&group.id, &group.digest) else {
            continue;
        };
        let mut members = group.members.iter();
        if members.all(|member| counts(member.id, &member.definition_digest)) {
            covered.extend(
                group
                    .members
                    .iter()
                    .map(|member| (member.id.to_owned(), member.definition_digest.clone())),
            );
            place(&mut groups, group.grant_group(), ROW_GROUPS, |a, b| {
                a.id == b.id
            });
        }
    }
    let mut single = Vec::new();
    for action in &pair.row.actions {
        let id = (action.id.clone(), action.definition_digest.clone());
        if !actions.contains(&id) || covered.contains(&id) {
            continue;
        }
        let action = Action {
            id: id.0,
            definition_digest: id.1,
            label: action.label.clone(),
            effect: match action.effect.as_str() {
                "read" => Effect::Read,
                "change" => Effect::Change,
                "send" => Effect::Send,
                _ => return None,
            },
        };
        place(&mut single, action, ROW_ACTIONS, |a, b| a.id == b.id);
    }
    let (mut single, mut groups) = (single.into_iter(), groups.into_iter());
    let agent = effect::agent_holder(&pair.row)?;
    let app = effect::bot_app_id(&pair.row)?;
    let resource = pair.row.resource["key"].as_str()?;
    let label = pair.row.resource["label"].as_str()?;
    let mut inputs = Vec::new();
    loop {
        let (actions, groups) = (single.next(), groups.next());
        if actions.is_none() && groups.is_none() {
            return Some(inputs);
        }
        inputs.push(bot_grant_row(
            agent,
            app,
            resource,
            label,
            actions.unwrap_or_default(),
            groups.unwrap_or_default(),
        ));
    }
}

impl FleetRecordGuard {
    /// Make the next card of a join, if one may be made now. `heads` are the Fonsos that
    /// Agents and Projects lists as live. Rows that don't fit any more leave the list, and
    /// rows that find no room stay for the next card. Returns whether there is a card.
    ///
    /// `sign_in` says that Approvals and every app of the person can show a permission that
    /// also covers pressing a website's sign-in button. Without it, such a permission is
    /// asked for like any other, and the browser asks again before it presses the button.
    pub fn make_join_card(
        &self,
        store: &EncryptedStore,
        now: i64,
        heads: &[VerifiedHead],
        sign_in: bool,
    ) -> Result<bool, StoreOpError> {
        let now_unsigned =
            u64::try_from(now).map_err(|_| StoreOpError::Store("card time is negative".into()))?;
        store.with_fleet_record_transaction_at(
            || now_unsigned,
            |tx, now| {
                if !tx.join_tables_present()? || store.grant_revoke_barrier().is_closed() {
                    return Ok(false);
                }
                let fleet = tx.current_fleet()?;
                if !tx.join_card_due(&fleet, signed(now)?)? {
                    return Ok(false);
                }
                let made = self.make_join_card_in(tx, &fleet, now, heads, sign_in)?;
                tx.sweep_join(signed(now)?)?;
                Ok(made)
            },
        )
    }

    fn make_join_card_in(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        now: u64,
        heads: &[VerifiedHead],
        sign_in: bool,
    ) -> rusqlite::Result<bool> {
        let heads: BTreeSet<&str> = heads.iter().map(|head| head.agent_id.as_str()).collect();
        let waiting = tx.waiting_join_rows()?;
        let mut former_bots = BTreeMap::<RowId, FleetInventoryPair>::new();
        let mut former_keys = BTreeMap::<RowId, FleetSecretUse>::new();
        let fleets: BTreeSet<&str> = waiting.iter().map(|row| row.fleet_id.as_str()).collect();
        for former in fleets {
            let InEffect { bots, keys } = in_effect(Some(self), tx, former, now)?;
            former_bots.extend(
                bots.into_iter()
                    .map(|pair| ((pair.key.id.clone(), pair.row.row_key.clone()), pair)),
            );
            former_keys.extend(
                keys.into_iter()
                    .map(|key| ((key.key.id.clone(), key.row.row_key.clone()), key)),
            );
        }
        let here = in_effect(Some(self), tx, fleet, now)?;
        let mut bots = Vec::new();
        let mut keys = Vec::new();
        for row in waiting {
            let id = (row.grant_id.clone(), row.row_key.clone());
            let fit = match row.kind {
                KeptKind::Bot => match former_bots.get(&id) {
                    Some(pair) => self
                        .bot_fits(tx, &here, &heads, pair, &row, now)?
                        .map(|ask| bots.push(ask)),
                    // This vault doesn't hold the bots' permissions now, but may again.
                    None if !tx.bot_grants_held()? => Fit::Later,
                    None => Fit::Drop,
                },
                KeptKind::Secret => match former_keys.remove(&id) {
                    Some(key) => self
                        .key_fits(tx, &here, &heads, key, &row, now)?
                        .map(|ask| keys.push(ask)),
                    None => Fit::Drop,
                },
            };
            if matches!(fit, Fit::Drop) {
                tx.drop_join_row(&row)?;
            }
        }
        let mut room = Room::whole_card();
        // The bots first: they can't write until the yes.
        let mut records = self.bot_records(tx, fleet, now, one_ask_each(bots), &mut room)?;
        let on_card = records.iter().flat_map(|record| &record.rows);
        let bots_on_card: BTreeSet<(&str, &str)> = on_card
            .filter_map(|row| former_bots.get(&(row.grant_id.clone(), row.row_key.clone())))
            .map(|pair| {
                let agent = effect::agent_holder(&pair.row).ok_or(rusqlite::Error::InvalidQuery)?;
                Ok((app(pair)?, agent))
            })
            .collect::<rusqlite::Result<_>>()?;
        for (app_id, agent_id) in bots_on_card {
            tx.end_bot_card_for_join(app_id, agent_id)?;
        }
        for key in best_of_each(keys) {
            if room.is_full() {
                break;
            }
            let ends_at_ms = key.key.expires_at_ms.map(signed).transpose()?;
            let issued_at_ms = signed(now)?;
            let with_sign_in = if sign_in {
                self.kept_with_sign_in(fleet, issued_at_ms, &key, ends_at_ms)
            } else {
                None
            };
            let built = match with_sign_in {
                Some(built) => Ok(built),
                None => self.build_switch_record(fleet, issued_at_ms, &key.plan, ends_at_ms),
            };
            let built = match built {
                Ok(built) => built,
                Err(_) => {
                    for row in &key.rows {
                        tx.drop_join_row(row)?;
                    }
                    continue;
                }
            };
            if !room.take(1, &built.payload_bytes) {
                break;
            }
            if let SwitchPlan::Agent {
                name,
                agent_id,
                incarnation,
                ..
            } = &key.plan
            {
                tx.close_agent_card(self.machine_id(), agent_id, name, incarnation)?;
            }
            self.save_switch_preparation(tx, &key.plan, &built)?;
            records.push(NewRecord {
                id: built.record_id,
                digest: built.record_digest,
                record: built.record_bytes,
                payload: built.payload_bytes,
                deliver_until_ms: built.deliver_until_ms,
                rows: key.rows,
            });
        }
        let Some(deliver_until_ms) = records.iter().map(|record| record.deliver_until_ms).min()
        else {
            return Ok(false);
        };
        let card_key = fixed_ids::request_id(signed(now)?).ok_or(rusqlite::Error::InvalidQuery)?;
        let request = card_request(
            &card_key,
            records
                .iter()
                .map(|record| (record.record.as_slice(), record.payload.as_slice())),
        )
        .ok_or(rusqlite::Error::InvalidQuery)?;
        tx.insert_join_card(&NewJoinCard {
            card_key: &card_key,
            fleet_id: fleet,
            request: &request,
            deliver_until_ms,
            counts: JoinCounts::of(records.iter().flat_map(|record| &record.rows)),
            records: records
                .iter()
                .map(|record| (record.id.as_str(), record.digest.as_str()))
                .collect(),
        })?;
        for record in &records {
            for row in &record.rows {
                tx.ask_join_row(row, &record.id)?;
            }
        }
        Ok(true)
    }

    /// The record that asks to keep a permission together with signing in, or `None` for one
    /// that doesn't cover signing in. A permission that covers only the use of its secret is
    /// never asked for with more than that.
    fn kept_with_sign_in(
        &self,
        fleet: &str,
        now: i64,
        ask: &KeyAsk,
        ends_at_ms: Option<i64>,
    ) -> Option<BuiltSecretPermission> {
        let SwitchPlan::Agent {
            name,
            agent_id,
            workers,
            scope,
            ..
        } = &ask.plan
        else {
            return None;
        };
        if !ask.key.signs_in() {
            return None;
        }
        let input = SecretPermissionInput::Agent {
            name,
            agent_id,
            duration: AgentPermissionDuration::Permanent { workers: *workers },
            destination: scope,
            sign_in: true,
        };
        self.build_kept_secret_permission(fleet, now, ends_at_ms, input)
            .ok()
    }

    fn bot_fits(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        here: &InEffect,
        heads: &BTreeSet<&str>,
        pair: &FleetInventoryPair,
        row: &KeptRow,
        now: u64,
    ) -> rusqlite::Result<Fit<BotAsk>> {
        let agent = effect::agent_holder(&pair.row).ok_or(rusqlite::Error::InvalidQuery)?;
        let resource = &pair.row.resource["key"];
        let actions: BTreeSet<_> = pairs(&pair.row.actions)
            .intersection(&row.actions)
            .cloned()
            .collect();
        let allowed: BTreeSet<_> = here
            .bots
            .iter()
            .filter(|other| other.row.row_key == pair.row.row_key)
            .flat_map(|other| pairs(&other.row.actions))
            .collect();
        if refused_since_the_join(tx, row, Some(pair))?
            || !heads.contains(agent)
            || ends_soon(pair.expires_at_ms, now)
            || actions.is_subset(&allowed)
            || here.bots.iter().any(|other| {
                other.row.resource["key"] == *resource
                    && effect::agent_holder(&other.row) != Some(agent)
            })
        {
            return Ok(Fit::Drop);
        }
        if tx.bot_repository_asked_elsewhere(app(pair)?, agent, repository(pair)?)? {
            return Ok(Fit::Later);
        }
        let Some(inputs) = bot_inputs(pair, &actions, self.vocabulary) else {
            return Ok(Fit::Drop);
        };
        Ok(Fit::Ask(BotAsk {
            rows: vec![row.clone()],
            row_key: pair.row.row_key.clone(),
            actions,
            ends_at_ms: pair.expires_at_ms,
            inputs,
        }))
    }

    fn key_fits(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        here: &InEffect,
        heads: &BTreeSet<&str>,
        key: FleetSecretUse,
        row: &KeptRow,
        now: u64,
    ) -> rusqlite::Result<Fit<KeyAsk>> {
        if refused_since_the_join(tx, row, None)? || ends_soon(key.expires_at_ms, now) {
            return Ok(Fit::Drop);
        }
        let covered = tx.join_secret_covered(row)?;
        let Some(plan) = self.key_plan(tx, &key, covered)? else {
            return Ok(Fit::Drop);
        };
        match &plan {
            SwitchPlan::Agent {
                name,
                agent_id,
                incarnation,
                ..
            } => {
                if !heads.contains(agent_id.as_str())
                    || here.keys.iter().any(|other| {
                        same_agent_key(other, &key) && coverage(other) >= coverage(&key)
                    })
                {
                    return Ok(Fit::Drop);
                }
                if tx.agent_card_answered(self.machine_id(), agent_id, name, incarnation)? {
                    return Ok(Fit::Later);
                }
            }
            SwitchPlan::FlowSecret { flow, .. } | SwitchPlan::FlowCredential { flow, .. } => {
                let machine = Some(self.machine_id());
                let name = &key.binding_name;
                let provider = key.resolved_provider.as_deref();
                let holds_other_binding = match provider {
                    Some(provider) => {
                        other_binding_holds_selector(tx, machine, flow, name, provider, now)?
                    }
                    None => false,
                };
                if applied_flow_binding(tx, machine, &flow.install_id, name, now)?.is_some()
                    || tx.connection_holds_fence(flow, name, provider, None)?
                {
                    return Ok(Fit::Drop);
                }
                if holds_other_binding
                    || tx
                        .active_flow_preparations(Some(&flow.install_id), now)?
                        .iter()
                        .any(|asked| asked.binding_name == *name)
                {
                    return Ok(Fit::Later);
                }
            }
        }
        Ok(Fit::Ask(KeyAsk {
            rows: vec![row.clone()],
            key,
            plan,
        }))
    }

    /// The former permission as the secrets switch would ask to keep it.
    fn key_plan(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        key: &FleetSecretUse,
        covered: Option<String>,
    ) -> rusqlite::Result<Option<SwitchPlan>> {
        let holder = &key.row.holder;
        let name = key.binding_name.clone();
        Ok(match (&key.pin, holder_flow(holder)) {
            (SecretPin::Secret(incarnation), flow) => {
                let Some((current, scope)) = tx.current_secret_scope(&name)? else {
                    return Ok(None);
                };
                let Some(reviewed) =
                    super::signed_scope(&key.destination).filter(|_| current == *incarnation)
                else {
                    return Ok(None);
                };
                let Some(scope) = tx.effective_secret_scope(
                    incarnation,
                    &scope,
                    Some(&reviewed),
                    covered.as_deref(),
                )?
                else {
                    return Ok(None);
                };
                let incarnation = incarnation.clone();
                match flow {
                    Some(flow) => Some(SwitchPlan::FlowSecret {
                        name,
                        flow,
                        incarnation,
                        scope,
                        methods: key.methods.clone(),
                        covered,
                    }),
                    None => holder["agent_id"]
                        .as_str()
                        .map(|agent_id| SwitchPlan::Agent {
                            name,
                            agent_id: agent_id.into(),
                            workers: holder["workers"] == true,
                            incarnation,
                            scope,
                            covered,
                        }),
                }
            }
            (SecretPin::Credential(pin), Some(flow)) => {
                let provider = key
                    .resolved_provider
                    .as_deref()
                    .and_then(|provider| FlowProvider::by_key(self.secret_catalog(), provider));
                let target = &key.destination.r#use;
                let text = |field: &str| target[field].as_str().map(str::to_owned);
                match (
                    provider,
                    text("host"),
                    text("path_prefix"),
                    text("location"),
                    &key.methods,
                ) {
                    (
                        Some(provider),
                        Some(host),
                        Some(path_prefix),
                        Some(location),
                        Some(methods),
                    ) => Some(SwitchPlan::FlowCredential {
                        name,
                        flow,
                        pin: pin.clone(),
                        provider: provider.key,
                        host,
                        path_prefix,
                        location,
                        methods: methods.clone(),
                    }),
                    _ => None,
                }
            }
            (SecretPin::Credential(_), None) => None,
        })
    }

    /// Records for as many of these rows as the card has room for. A record holds each
    /// repository once and has one end for all its rows. The first record of a row carries
    /// its place on the list.
    fn bot_records(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        now: u64,
        mut left: Vec<BotAsk>,
        room: &mut Room,
    ) -> rusqlite::Result<Vec<NewRecord>> {
        let mut records = Vec::new();
        while !room.is_full() && !left.is_empty() {
            let ends_at_ms = left[0].ends_at_ms;
            let mut seen = BTreeSet::new();
            let mut rows = 0;
            let (mut chunk, rest): (Vec<_>, Vec<_>) = left.into_iter().partition(|ask| {
                let taken = ask.ends_at_ms == ends_at_ms
                    && rows + ask.inputs.len() <= room.rows
                    && ask.inputs.len() <= room.records
                    && seen.insert(ask.row_key.clone());
                rows += if taken { ask.inputs.len() } else { 0 };
                taken
            });
            left = rest;
            if chunk.is_empty() {
                break;
            }
            while !chunk.is_empty() {
                let layers = chunk.iter().map(|ask| ask.inputs.len()).max().unwrap_or(0);
                let built: Option<Vec<_>> = (0..layers)
                    .map(|layer| {
                        let rows: Vec<_> = chunk
                            .iter()
                            .filter_map(|ask| ask.inputs.get(layer).cloned())
                            .collect();
                        let count = rows.len();
                        self.bot_record(fleet, now, ends_at_ms, rows)
                            .map(|record| (count, record))
                    })
                    .collect();
                match built {
                    Some(built) => {
                        let bytes = built.iter().map(|(_, record)| record.payload.len()).sum();
                        if room.bytes < bytes {
                            return Ok(records);
                        }
                        for (rows, record) in built {
                            room.take(rows, &record.payload);
                            records.push(record);
                        }
                        let first = records.len() - layers;
                        records[first].rows = chunk.drain(..).flat_map(|ask| ask.rows).collect();
                    }
                    // A payload has a size limit of its own. Single actions take much room.
                    None if chunk.len() > 1 => {
                        let half = chunk.split_off(chunk.len() / 2);
                        left.splice(0..0, half);
                    }
                    None => {
                        for row in chunk.drain(..).flat_map(|ask| ask.rows) {
                            tx.drop_join_row(&row)?;
                        }
                    }
                }
            }
        }
        Ok(records)
    }

    fn bot_record(
        &self,
        fleet: &str,
        now: u64,
        ends_at_ms: Option<u64>,
        rows: Vec<RowInput>,
    ) -> Option<NewRecord> {
        let id = fixed_ids::record_id().ok()?;
        let issued_at_ms = i64::try_from(now).ok()?;
        let deliver_until_ms = issued_at_ms.checked_add(SECRET_GRANT_DELIVER_WINDOW_MS)?;
        let computers = vec![self.machine_id().to_owned()];
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: id.clone(),
                issuer: "claustrum".into(),
                decision: Decision::KeepExisting,
                rows,
                computers: computers.clone(),
                expires_at_ms: ends_at_ms.map(i64::try_from).transpose().ok()?,
                replaces: Vec::new(),
            },
            issued_at_ms,
        )
        .ok()?;
        let record = Record::Grant(Grant {
            id: id.clone(),
            fleet_id: fleet.into(),
            issuer: "claustrum".into(),
            computers: Computers::Listed(computers),
            payload_digest: payload.payload_digest(),
            issued_at_ms: now,
            deliver_until_ms: deliver_until_ms.try_into().ok()?,
        })
        .canonical_bytes()
        .ok()?;
        Some(NewRecord {
            id,
            digest: fingerprint(&record),
            record,
            payload: payload.canonical_bytes().to_vec(),
            deliver_until_ms,
            rows: Vec::new(),
        })
    }

    /// Take back an open card that asks for something that has ended since: a permission
    /// removed on this computer, a deleted key, an uninstalled automation. The next card
    /// asks for the rest. A card whose answer has already arrived stays. On a computer that
    /// was removed from the person's account every open card goes, because a yes wouldn't
    /// count; its rows stay on the list.
    pub fn end_outdated_join_card(
        &self,
        store: &EncryptedStore,
        now: i64,
    ) -> Result<bool, StoreOpError> {
        let now_unsigned =
            u64::try_from(now).map_err(|_| StoreOpError::Store("card time is negative".into()))?;
        let outdated = |tx: &FleetRecordTransaction<'_, '_>| -> rusqlite::Result<Option<String>> {
            if !tx.join_tables_present()? {
                return Ok(None);
            }
            let Some((card, rows)) = tx.open_join_card()? else {
                return Ok(None);
            };
            if tx.join_card_accepted(&card)? {
                return Ok(None);
            }
            Ok((!self.all_in_effect(tx, &rows, now_unsigned)?).then_some(card))
        };
        if store.with_fleet_record_read(outdated)?.is_none() {
            return Ok(false);
        }
        store.with_fleet_record_transaction_at(
            || now_unsigned,
            |tx, _| {
                let Some(card) = outdated(tx)? else {
                    return Ok(false);
                };
                tx.end_join_card(&card, now)?;
                Ok(true)
            },
        )
    }

    fn all_in_effect(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        rows: &[KeptRow],
        now: u64,
    ) -> rusqlite::Result<bool> {
        let fleets: BTreeSet<&str> = rows.iter().map(|row| row.fleet_id.as_str()).collect();
        let mut found = BTreeMap::<RowId, BTreeSet<(String, String)>>::new();
        for fleet in fleets {
            let InEffect { bots, keys } = in_effect(Some(self), tx, fleet, now)?;
            found.extend(bots.into_iter().map(|pair| {
                let actions = pairs(&pair.row.actions);
                ((pair.key.id, pair.row.row_key), actions)
            }));
            found.extend(
                keys.into_iter()
                    .map(|key| ((key.key.id, key.row.row_key), BTreeSet::new())),
            );
        }
        Ok(rows.iter().all(|row| {
            !row.refused
                && found
                    .get(&(row.grant_id.clone(), row.row_key.clone()))
                    .is_some_and(|actions| row.actions.is_subset(actions))
        }))
    }
}

impl<T> Fit<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Fit<U> {
        match self {
            Self::Ask(ask) => Fit::Ask(f(ask)),
            Self::Later => Fit::Later,
            Self::Drop => Fit::Drop,
        }
    }
}

/// Whether a permission ends while its card may still be open. Approvals refuses the whole
/// card once one permission on it has ended, so such a permission is asked for at its next
/// use instead.
fn ends_soon(ends_at_ms: Option<u64>, now: u64) -> bool {
    ends_at_ms
        .is_some_and(|end| end <= now.saturating_add(SECRET_GRANT_DELIVER_WINDOW_MS.unsigned_abs()))
}

/// Leave out a bot's row when longer-lasting rows for the same repository allow the same.
/// Its list row goes with the first of them.
fn one_ask_each(mut asks: Vec<BotAsk>) -> Vec<BotAsk> {
    let end = |ask: &BotAsk| ask.ends_at_ms.unwrap_or(u64::MAX);
    asks.sort_by(|a, b| {
        end(b)
            .cmp(&end(a))
            .then_with(|| a.row_key.cmp(&b.row_key))
            .then_with(|| b.actions.len().cmp(&a.actions.len()))
    });
    let mut kept: Vec<BotAsk> = Vec::new();
    for ask in asks {
        let allowed: BTreeSet<_> = kept
            .iter()
            .filter(|other| other.row_key == ask.row_key)
            .flat_map(|other| other.actions.iter().cloned())
            .collect();
        match kept.iter_mut().find(|other| other.row_key == ask.row_key) {
            Some(other) if ask.actions.is_subset(&allowed) => other.rows.extend(ask.rows),
            _ => kept.push(ask),
        }
    }
    kept
}

fn same_agent_key(a: &FleetSecretUse, b: &FleetSecretUse) -> bool {
    a.row.holder["kind"] == "agent"
        && a.row.holder["agent_id"] == b.row.holder["agent_id"]
        && a.binding_name == b.binding_name
}

/// How much an agent's permission for one key allows: with its workers, and for how long.
/// A permission with workers never ends.
fn coverage(key: &FleetSecretUse) -> (bool, u64) {
    (
        key.row.holder["workers"] == true,
        key.expires_at_ms.unwrap_or(u64::MAX),
    )
}

/// One ask for each agent and key, the one that allows the most, and one for each entry of
/// an automation, its newest version. Rows that the chosen one covers go with it. Between two
/// that last equally long, the one that also covers signing in is chosen.
fn best_of_each(mut asks: Vec<KeyAsk>) -> Vec<KeyAsk> {
    let version = |ask: &KeyAsk| ask.key.row.holder["version"].as_u64().unwrap_or_default();
    asks.sort_by(|a, b| {
        coverage(&b.key)
            .cmp(&coverage(&a.key))
            .then_with(|| b.key.signs_in().cmp(&a.key.signs_in()))
            .then_with(|| version(b).cmp(&version(a)))
    });
    let mut kept: Vec<KeyAsk> = Vec::new();
    for ask in asks {
        let install = &ask.key.row.holder["install_id"];
        if let Some(other) = kept
            .iter_mut()
            .find(|other| same_agent_key(&other.key, &ask.key))
        {
            other.rows.extend(ask.rows);
        } else if install.is_null()
            || !kept.iter().any(|other| {
                other.key.row.holder["install_id"] == *install
                    && other.key.binding_name == ask.key.binding_name
            })
        {
            kept.push(ask);
        }
    }
    // The Fonsos, then the automations, each with its keys together.
    kept.sort_by_cached_key(|ask| {
        let text = |field: &str| ask.key.row.holder[field].as_str().map(str::to_owned);
        (
            text("flow_id"),
            text("agent_id"),
            text("install_id"),
            ask.key.binding_name.clone(),
        )
    });
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_takes_256_kib_of_payloads_and_not_one_byte_more() {
        let mut room = Room::whole_card();
        assert!(room.take(1, &vec![0; MAX_SWITCH_CARD_PAYLOAD_BYTES - 1]));
        assert!(!room.take(1, &[0; 2]));
        assert!(room.take(1, &[0]));
        assert!(!room.take(1, &[0]));
    }
}
