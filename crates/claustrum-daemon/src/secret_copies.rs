//! A short-lived, caller-bound snapshot of what one paired computer reported.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use credentials_core::{
    agent_secret::SecretError,
    federation::{is_lower_hex_16_bytes, ApproverClass, ApproverPairing},
    store::{CopiesEvidence, CopiesItem, CopiesListAccess, CopiesListCaller},
    EncryptedStore,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use tokio::time::Instant;

use crate::{
    federation::{
        self,
        hub_binding::{HubBindings, HubMember},
        ingress::PhoneCaller,
        Lookup, OutboundClient,
    },
    secret_phone::{answer, wall_now_ms, PhoneAnswer, PHONE_OP_DEADLINE},
};

pub(crate) const CHECK_OP: &str = "secret.copies_check";
pub(crate) const COPIES_OP: &str = "secret.copies";
pub(crate) const CAPABILITY: &str = "secret-copies/v1";
// THRESHOLD: bound the number of pending check snapshots held by one vault.
const MAX_CHECKS: usize = 8;
// THRESHOLD: limit the life of a check on both wall time and running time.
const CHECK_LIFETIME_LIMIT_MS: i64 = 3_600_000;
// THRESHOLD: bound the size of one checklist reply.
const MAX_ITEMS: usize = 200;

pub(crate) fn is_op(method: &str) -> bool {
    matches!(method, CHECK_OP | COPIES_OP)
}

pub(crate) enum Request {
    Check(String),
    Copies(String),
}

impl Request {
    pub(crate) fn parse(method: &str, params: &Value) -> Result<Self, SecretError> {
        let (key, make): (&str, fn(String) -> Request) = match method {
            CHECK_OP => ("fingerprint", Self::Check),
            COPIES_OP => ("check_id", Self::Copies),
            _ => return Err(SecretError::NotFound),
        };
        params
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get(key))
            .and_then(Value::as_str)
            .filter(|value| is_lower_hex_16_bytes(value))
            .map(|value| make(value.to_owned()))
            .ok_or(SecretError::InvalidParams)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Caller {
    Desktop,
    Terminal,
    Phone {
        class: ApproverClass,
        fingerprint: String,
        pairing_id: String,
    },
}

struct Check {
    id: String,
    caller: Caller,
    expires_at_ms: i64,
    expires_running: Instant,
    evidence: Arc<CopiesEvidence>,
    expiry_task: Option<tokio::task::AbortHandle>,
}

impl Drop for Check {
    fn drop(&mut self) {
        if let Some(task) = &self.expiry_task {
            task.abort();
        }
    }
}

#[derive(Default)]
pub(crate) struct Checks(Mutex<VecDeque<Check>>);

impl Checks {
    fn save(&self, caller: Caller, evidence: CopiesEvidence, wall: i64, running: Instant) -> Value {
        let mut bytes = [0; 16];
        if SystemRandom::new().fill(&mut bytes).is_err() {
            return unavailable("unknown");
        }
        let id = format!("{:032x}", u128::from_be_bytes(bytes));
        let expires_at_ms = wall.saturating_add(CHECK_LIFETIME_LIMIT_MS);
        let mut checks = self.0.lock().unwrap_or_else(|error| error.into_inner());
        discard_expired(&mut checks, wall, running);
        if checks.iter().any(|entry| entry.id == id) {
            return unavailable("unknown");
        }
        if checks.len() == MAX_CHECKS {
            checks.pop_front();
        }
        checks.push_back(Check {
            id: id.clone(),
            caller,
            expires_at_ms,
            expires_running: running + Duration::from_millis(CHECK_LIFETIME_LIMIT_MS as u64),
            evidence: Arc::new(evidence),
            expiry_task: None,
        });
        taken(&id, expires_at_ms)
    }

    fn schedule_expiry(self: &Arc<Self>, id: &str) {
        let mut checks = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let Some(entry) = checks.iter_mut().find(|entry| entry.id == id) else {
            return;
        };
        let weak = Arc::downgrade(self);
        let id = id.to_owned();
        let wall = entry.expires_at_ms;
        let running = entry.expires_running;
        let task = tokio::spawn(async move {
            tokio::select! {
                () = tokio::time::sleep_until(running) => {},
                () = crate::wall_deadline::reached(Some(wall as u64), || wall_now_ms() as u64) => {},
            }
            if let Some(checks) = weak.upgrade() {
                checks
                    .0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .retain(|entry| entry.id != id || entry.expires_running != running);
            }
        });
        entry.expiry_task = Some(task.abort_handle());
    }

    fn get(
        &self,
        caller: &Caller,
        id: &str,
        wall: i64,
        running: Instant,
    ) -> Option<Arc<CopiesEvidence>> {
        let mut checks = self.0.lock().unwrap_or_else(|error| error.into_inner());
        discard_expired(&mut checks, wall, running);
        checks
            .iter()
            .find(|entry| entry.id == id && &entry.caller == caller)
            .map(|entry| Arc::clone(&entry.evidence))
    }
}

fn discard_expired(checks: &mut VecDeque<Check>, wall: i64, running: Instant) {
    checks.retain(|entry| wall < entry.expires_at_ms && running < entry.expires_running);
}

fn taken(id: &str, expires_at_ms: i64) -> Value {
    json!({"check_id": id, "expires_at_ms": expires_at_ms})
}

fn unavailable(reason: &str) -> Value {
    json!({"check_id": null, "reason": reason})
}

fn check_unknown() -> Value {
    json!({"error":{"code":"check_unknown","class":"permanent"}})
}

enum Source {
    Peer {
        fingerprint: String,
        stream: String,
        box_id: String,
    },
    Unavailable(&'static str),
}

async fn roster(
    outbound: Option<&OutboundClient>,
    deadline: Instant,
) -> Result<Value, federation::OutboundError> {
    federation::callosum_lookup(outbound, "callosum.paired_devices_read", deadline).await
}

async fn source(
    outbound: Option<&OutboundClient>,
    deadline: Instant,
    roster: Value,
    fingerprint: String,
    machine: Option<&str>,
) -> Source {
    use federation::sharing::decode_snapshot;
    if roster.get("error").is_some() || roster.get("code").is_some() {
        return Source::Unavailable("unknown");
    }
    let members = roster.get("devices").and_then(Value::as_array);
    if members.is_some_and(|members| {
        members
            .iter()
            .filter(|row| row["fingerprint"] == fingerprint)
            .count()
            > 1
    }) {
        return Source::Unavailable("not_paired");
    }
    let Some(snapshot) = decode_snapshot(&roster) else {
        return Source::Unavailable("unknown");
    };
    if snapshot.own_fingerprint == fingerprint
        || !snapshot.computers.iter().any(|(fp, _)| fp == &fingerprint)
    {
        return Source::Unavailable("not_paired");
    }
    let Some(machine) = machine else {
        return Source::Unavailable("no_list");
    };
    let Ok(peers) =
        federation::callosum_lookup(outbound, "callosum.peer_keys_read", deadline).await
    else {
        return Source::Unavailable("no_list");
    };
    let Some(bindings) = HubBindings::join(machine, &snapshot, &peers) else {
        return Source::Unavailable("no_list");
    };
    let HubMember::Bound(binding) = bindings.member(&format!("fed-computer:{fingerprint}")) else {
        return Source::Unavailable("no_list");
    };
    let Some(key) = binding.fleet_record_ed25519 else {
        return Source::Unavailable("no_list");
    };
    Source::Peer {
        fingerprint,
        stream: key.iter().map(|byte| format!("{byte:02x}")).collect(),
        box_id: binding.box_id.clone(),
    }
}

enum Work {
    Check(Source),
    Copies {
        id: String,
        names: crate::manage_phone::ComputerNames,
    },
}

pub(crate) struct Prepared {
    work: Work,
    caller: Caller,
    pairing: Option<ApproverPairing>,
    phone_deadline: Option<Instant>,
    has_machine: bool,
}

impl Prepared {
    pub(crate) async fn new(
        request: Request,
        caller: Caller,
        phone: Option<&PhoneCaller>,
        outbound: Option<&OutboundClient>,
        machine: Option<&str>,
        budget: Duration,
    ) -> Result<Self, Value> {
        let deadline = Instant::now()
            + if phone.is_some() {
                PHONE_OP_DEADLINE
            } else {
                budget
            };
        let mut current_roster = None;
        let (caller, pairing) = if let Some(phone) = phone {
            let reply = roster(outbound, deadline).await;
            let pairing = match federation::ingress::lookup_approver_pairing(&reply, phone.device())
            {
                Lookup::Found(pairing) => pairing,
                Lookup::Absent => return Err(SecretError::PhoneNotRegistered.body()),
                Lookup::Unavailable => return Err(SecretError::PairingUnavailable.body()),
            };
            current_roster = reply.ok();
            (
                Caller::Phone {
                    class: phone.class,
                    fingerprint: phone.fingerprint.clone(),
                    pairing_id: pairing.id.clone(),
                },
                Some(pairing),
            )
        } else {
            (caller, None)
        };

        let work = match request {
            Request::Check(fingerprint) => {
                let roster = match current_roster {
                    Some(reply) => Some(reply),
                    None => roster(outbound, deadline).await.ok(),
                };
                Work::Check(match roster {
                    Some(reply) => source(outbound, deadline, reply, fingerprint, machine).await,
                    None => Source::Unavailable("unknown"),
                })
            }
            Request::Copies(id) => Work::Copies {
                id,
                names: crate::manage_phone::read_computer_names(outbound, deadline).await,
            },
        };
        Ok(Self {
            work,
            caller,
            pairing,
            phone_deadline: phone.map(|_| deadline),
            has_machine: machine.is_some(),
        })
    }

    pub(crate) fn run(self, store: &EncryptedStore, checks: &Arc<Checks>) -> Value {
        let caller = match &self.caller {
            Caller::Desktop => CopiesListCaller::Desktop,
            Caller::Terminal => CopiesListCaller::Terminal,
            Caller::Phone {
                class, fingerprint, ..
            } => CopiesListCaller::Phone(
                credentials_core::federation::ApproverDevice {
                    class: *class,
                    fingerprint,
                },
                self.pairing.as_ref(),
            ),
        };
        let access = CopiesListAccess {
            caller,
            has_machine: self.has_machine,
            before_deadline: &|| self.phone_deadline.is_none_or(|end| Instant::now() < end),
        };
        let wall = wall_now_ms();
        let running = Instant::now();
        match self.work {
            Work::Check(Source::Unavailable(reason)) => store
                .copies_list_admission(&access)
                .map_or_else(|error| error, |()| unavailable(reason)),
            Work::Check(Source::Peer {
                fingerprint,
                stream,
                box_id,
            }) => match store.capture_copies_evidence(&fingerprint, &stream, &box_id, &access) {
                Ok(Ok(Some(evidence))) => {
                    let reply = checks.save(self.caller, evidence, wall, running);
                    if let Some(id) = reply["check_id"].as_str() {
                        checks.schedule_expiry(id);
                    }
                    reply
                }
                Ok(Ok(None)) => unavailable("no_list"),
                Ok(Err(refusal)) => refusal,
                Err(_) => unavailable("unknown"),
            },
            Work::Copies { id, names } => {
                let Some(evidence) = checks.get(&self.caller, &id, wall, running) else {
                    return store
                        .copies_list_admission(&access)
                        .map_or_else(|error| error, |()| check_unknown());
                };
                let terminal = self.caller == Caller::Terminal;
                let items = match store.list_copies_evidence(&evidence, &access) {
                    Ok(Ok(items)) => items,
                    Ok(Err(refusal)) => return refusal,
                    Err(_) => return SecretError::StoreError.body(),
                };
                let saved_names = store.computer_names().unwrap_or_default();
                project(items, terminal, &names, &saved_names)
            }
        }
    }
}

/// `ck account relay connect` writes these two. They sync, so a lost computer can have a copy.
/// Only the terminal lists entries of their kind.
fn github_connection(id: &str) -> Option<&'static str> {
    match id {
        "relay:github" => Some("GitHub connection of your CortexKit account"),
        "relay:github-apps" => Some("GitHub connection of your Fonsos' own bots"),
        _ => None,
    }
}

/// What a person calls this credential. The terminal's `name` is the id, because its commands take
/// that one. `None` if nothing better than the id is known.
fn terminal_label(
    id: &str,
    kind: &str,
    has_gateway: bool,
    provider_ids: &[String],
) -> Option<String> {
    use crate::connectors::{gateway_vendor_and_name, row_name, token_key_provider};
    if let Some(name) = github_connection(id) {
        return Some(name.into());
    }
    if let Some((vendor, name)) = has_gateway.then(|| gateway_vendor_and_name(id)).flatten() {
        let vendor = row_name(&format!("apikey:{vendor}"), kind, None, &[vendor.into()]).0;
        let vendor = vendor.strip_prefix("apikey:").unwrap_or(&vendor);
        return Some(format!("{vendor} gateway {name}"));
    }
    let label = row_name(id, kind, token_key_provider(id, kind), provider_ids).0;
    (!id.starts_with(&label)).then_some(label)
}

fn project(
    items: Vec<CopiesItem>,
    terminal: bool,
    names: &crate::manage_phone::ComputerNames,
    saved_names: &std::collections::BTreeMap<String, String>,
) -> Value {
    use crate::connectors::{gateway_vendor_and_name, row_name, token_key_provider};
    let mut rows: Vec<_> = items
        .into_iter()
        .map(|item| match item {
            CopiesItem::Credential {
                id,
                kind,
                provider_ids,
                has_gateway,
                provider,
            } => {
                let token = token_key_provider(&id, kind);
                let name = if terminal {
                    id.clone()
                } else if let Some((_, name)) =
                    has_gateway.then(|| gateway_vendor_and_name(&id)).flatten()
                {
                    name.to_owned()
                } else {
                    row_name(&id, kind, token, &provider_ids).0
                };
                let mut row = json!({"domain":"credential", "id": id, "name": name, "kind": kind});
                if terminal {
                    if let Some(label) = terminal_label(&id, kind, has_gateway, &provider_ids) {
                        row["label"] = json!(label);
                    }
                }
                if let Some(provider) = provider
                    .as_deref()
                    .or_else(|| (!terminal).then(|| token.map(|p| p.key)).flatten())
                {
                    row["provider"] = json!(provider);
                }
                row
            }
            CopiesItem::Secret {
                name,
                kind,
                computer,
                here,
            } => {
                let mut row = json!({"domain":"secret", "name": name, "kind": kind});
                if let Some(computer) = computer {
                    let name = if here {
                        names.own_name().unwrap_or("this computer")
                    } else if terminal {
                        saved_names
                            .get(&computer)
                            .map_or("that computer", String::as_str)
                    } else {
                        names
                            .name(&computer)
                            .or_else(|| saved_names.get(&computer).map(String::as_str))
                            .unwrap_or("another computer")
                    };
                    row["computer"] = json!(name);
                }
                row
            }
        })
        .collect();
    fn key(row: &Value) -> (&str, &str, &str, &str) {
        let [domain, name, id, computer] = ["domain", "name", "id", "computer"]
            .map(|field| row[field].as_str().unwrap_or_default());
        (domain, name, id, computer)
    }
    rows.sort_by(|a, b| key(a).cmp(&key(b)));
    let more = rows.len() > MAX_ITEMS;
    rows.truncate(MAX_ITEMS);
    json!({"items": rows, "more": more})
}

pub(crate) async fn serve(
    store: Arc<EncryptedStore>,
    checks: Arc<Checks>,
    phone: Option<&PhoneCaller>,
    outbound: Option<&OutboundClient>,
    machine: Option<&str>,
    method: &str,
    params: &Value,
) -> PhoneAnswer {
    let request = match Request::parse(method, params) {
        Ok(request) => request,
        Err(error) => return answer(Err(error)),
    };
    let prepared = match Prepared::new(
        request,
        Caller::Desktop,
        phone,
        outbound,
        machine,
        PHONE_OP_DEADLINE,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return PhoneAnswer::Reply(error),
    };
    match tokio::task::spawn_blocking(move || prepared.run(&store, &checks)).await {
        Ok(reply) => PhoneAnswer::Reply(reply),
        Err(_) => answer(Err(SecretError::StoreError)),
    }
}

#[cfg(test)]
#[path = "secret_copies_tests.rs"]
mod tests;
