use std::{collections::BTreeMap, net::Ipv6Addr};

use serde::{Deserialize, Serialize};

use super::{Decision, Effect, GrantPayload, Holder, SecretDestination, SecretKind, SubjectKind};

/// The ID of the ability to use the built-in browser.
pub(super) const BROWSER: &str = "browser";

/// Authority-supplied names, keyed by the raw IDs in the payload.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct Names {
    pub computers: BTreeMap<String, Name>,
    pub agents: BTreeMap<String, Name>,
    pub projects: BTreeMap<String, Name>,
    pub packages: BTreeMap<String, Name>,
    pub subjects: BTreeMap<String, Name>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Name {
    pub name: String,
    pub source: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GrantCard {
    pub title: &'static str,
    pub decision: Decision,
    pub rows: Vec<CardRow>,
    pub computers: Vec<CardComputer>,
    pub expires_at_ms: Option<i64>,
    pub replaces: Vec<String>,
    pub expert: CardExpert,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardRow {
    pub holder: NamedId,
    pub subject: NamedId,
    pub resource: Option<CardResource>,
    pub reads: Vec<String>,
    pub changes: Vec<String>,
    pub sends: Vec<String>,
    pub row_key: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<CardGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardGroup {
    pub label: String,
    pub effect: Effect,
}

impl CardRow {
    fn push_label(&mut self, effect: Effect, label: &str) {
        match effect {
            Effect::Read => &mut self.reads,
            Effect::Change => &mut self.changes,
            Effect::Send => &mut self.sends,
        }
        .push(label.into());
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NamedId {
    pub id: String,
    pub name: String,
    pub name_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workers: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<CardFlow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<SecretDestination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_computer: Option<CardComputerName>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardFlow {
    pub machine_id: String,
    pub computer: CardComputerName,
    pub flow_id: String,
    pub install_id: String,
    pub version: i64,
    pub code_hash_short: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardComputerName {
    pub name: String,
    pub name_source: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardResource {
    pub key: String,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardComputer {
    pub machine_id: String,
    pub short_id: String,
    pub name: String,
    pub name_source: String,
    pub clash: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CardExpert {
    pub issuer: String,
    pub grant_id: String,
    pub rows: Vec<ExpertRow>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExpertRow {
    pub row_key: String,
    pub actions: Vec<ExpertAction>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<ExpertGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExpertAction {
    pub id: String,
    pub definition_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExpertGroup {
    pub id: String,
    pub digest: String,
}

/// Render structured card facts without applying policy or formatting dates.
pub fn render(payload: &GrantPayload, names: &Names) -> GrantCard {
    let title = match payload.decision() {
        Decision::Install => "Install this?",
        Decision::Use => "Allow this access?",
        Decision::InstallAndUse => "Install and allow this access?",
        Decision::KeepExisting
            if payload
                .rows()
                .iter()
                .all(|row| row.subject().kind == SubjectKind::Bot) =>
        {
            "Keep what your bots can do today?"
        }
        Decision::KeepExisting => "Keep these permissions?",
    };

    let mut machine_ids = payload.computers().to_vec();
    for row in payload.rows() {
        if let Holder::Flow { machine_id, .. } = row.holder() {
            machine_ids.push(machine_id.clone());
        }
        if let Some(machine_id) = row
            .subject()
            .destination
            .as_ref()
            .and_then(|d| d.machine_id.as_ref())
        {
            machine_ids.push(machine_id.clone());
        }
    }
    machine_ids.sort();
    machine_ids.dedup();

    let mut rows = Vec::with_capacity(payload.rows().len());
    let mut expert_rows = Vec::with_capacity(payload.rows().len());
    for row in payload.rows() {
        let holder = match row.holder() {
            Holder::Agent { agent_id, workers } => NamedId {
                workers: *workers,
                ..named(agent_id, &names.agents)
            },
            Holder::Project { project_root } => named(project_root, &names.projects),
            Holder::Package { name } => named(name, &names.packages),
            Holder::Computer => fixed("computer", "This computer"),
            Holder::Flow {
                machine_id,
                flow_id,
                install_id,
                version,
                code_hash,
            } => NamedId {
                id: flow_id.clone(),
                name: flow_id.clone(),
                name_source: "payload".into(),
                workers: None,
                flow: Some(CardFlow {
                    machine_id: machine_id.clone(),
                    computer: computer_name(machine_id, short_id(machine_id, &machine_ids), names),
                    flow_id: flow_id.clone(),
                    install_id: install_id.clone(),
                    version: *version,
                    code_hash_short: code_hash[..12].into(),
                }),
                destination: None,
                destination_line: None,
                destination_computer: None,
            },
        };
        let subject = row.subject();
        let mut card_subject = subject_name(subject.kind, &subject.id, names);
        // A secret and a credential show their signed destination the same way.
        if let Some(destination) = &subject.destination {
            let destination_computer = destination
                .machine_id
                .as_deref()
                .map(|id| computer_name(id, short_id(id, &machine_ids), names));
            card_subject.destination_line =
                Some(destination_line(destination, destination_computer.as_ref()));
            card_subject.destination = Some(destination.clone());
            card_subject.destination_computer = destination_computer;
        }
        let subject = card_subject;
        let mut card_row = CardRow {
            holder,
            subject,
            resource: row.resource().map(|resource| CardResource {
                key: resource.key.clone(),
                label: resource.label.clone(),
            }),
            reads: Vec::new(),
            changes: Vec::new(),
            sends: Vec::new(),
            row_key: row.row_key().into(),
            groups: Vec::with_capacity(row.groups().len()),
            methods: row.methods().map(<[_]>::to_vec),
        };
        let mut expert_row = ExpertRow {
            row_key: row.row_key().into(),
            actions: Vec::with_capacity(row.actions().len()),
            groups: Vec::with_capacity(row.groups().len()),
        };
        for group in row.groups() {
            card_row.push_label(group.effect, &group.label);
            card_row.groups.push(CardGroup {
                label: group.label.clone(),
                effect: group.effect,
            });
            expert_row.groups.push(ExpertGroup {
                id: group.id.clone(),
                digest: group.digest.clone(),
            });
        }
        for action in row.actions() {
            card_row.push_label(action.effect, &action.label);
            expert_row.actions.push(ExpertAction {
                id: action.id.clone(),
                definition_digest: action.definition_digest.clone(),
            });
        }
        rows.push(card_row);
        expert_rows.push(expert_row);
    }

    GrantCard {
        title,
        decision: payload.decision(),
        rows,
        computers: computers_among(payload.computers(), &machine_ids, names),
        expires_at_ms: payload.expires_at_ms(),
        replaces: payload.replaces().to_vec(),
        expert: CardExpert {
            issuer: payload.issuer().into(),
            grant_id: payload.grant_id().into(),
            rows: expert_rows,
        },
    }
}

/// A secret is named by the payload, and the built-in browser has a fixed name
/// that no catalog can change. Everything else, also a credential, has the name
/// that its authority serves.
pub(super) fn subject_name(kind: SubjectKind, id: &str, names: &Names) -> NamedId {
    match kind {
        SubjectKind::Secret => NamedId {
            name: format!("Secret {id}"),
            name_source: "payload".into(),
            ..named(id, &BTreeMap::new())
        },
        SubjectKind::Ability if id == BROWSER => fixed(BROWSER, "Browser"),
        _ => named(id, &names.subjects),
    }
}

pub(super) fn fixed(id: &str, name: &str) -> NamedId {
    NamedId {
        name: name.into(),
        name_source: "fixed".into(),
        ..named(id, &BTreeMap::new())
    }
}

pub(super) fn named(id: &str, names: &BTreeMap<String, Name>) -> NamedId {
    let (name, name_source) = names.get(id).map_or_else(
        || (id.into(), "unknown".into()),
        |name| (name.name.clone(), name.source.clone()),
    );
    NamedId {
        id: id.into(),
        name,
        name_source,
        workers: None,
        flow: None,
        destination: None,
        destination_line: None,
        destination_computer: None,
    }
}

/// How a card names one rule of an API key: `<host>[:<port>]<path_prefix>`, with
/// an IPv6 address always in brackets. `port` is the rule's own member, so `None`
/// stands for 443 and is not shown.
///
/// Other apps compare this text byte for byte with their own.
pub fn rule_text(host: &str, port: Option<u16>, path_prefix: &str) -> String {
    let port = port.map_or_else(String::new, |port| format!(":{port}"));
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]{port}{path_prefix}")
    } else {
        format!("{host}{port}{path_prefix}")
    }
}

fn destination_line(
    destination: &SecretDestination,
    computer: Option<&CardComputerName>,
) -> String {
    let (verb, targets) = destination_parts(destination, computer);
    format!("{verb}{}", targets.join(", "))
}

/// The beginning of the destination line and the targets that follow it.
pub(super) fn destination_parts(
    destination: &SecretDestination,
    computer: Option<&CardComputerName>,
) -> (&'static str, Vec<String>) {
    let value = &destination.r#use;
    // The decoder ensures all of these fields have their required shape.
    match destination.kind {
        SecretKind::AgentApiKey => {
            let rule = |value: &serde_json::Value| {
                rule_text(
                    value["host"].as_str().unwrap(),
                    value
                        .get("port")
                        .map(|port| port.as_u64().unwrap().try_into().unwrap()),
                    value["path_prefix"].as_str().unwrap(),
                )
            };
            let targets = value["rules"].as_array().map_or_else(
                || vec![rule(value)],
                |rules| rules.iter().map(rule).collect(),
            );
            ("Sent only to ", targets)
        }
        SecretKind::SiteLogin => {
            let origin = |value: &serde_json::Value| value.as_str().unwrap().into();
            let targets = value["origins"].as_array().map_or_else(
                || vec![origin(&value["origin"])],
                |origins| origins.iter().map(origin).collect(),
            );
            ("Sent only to ", targets)
        }
        SecretKind::LocalProgram => ("Used by sudo on ", vec![computer.unwrap().name.clone()]),
    }
}

/// The short form of `id` to show beside a name: the shortest prefix of at
/// least 8 characters that no other entry of `ids` starts with, or the full ID
/// when no shorter prefix is unique. Entries equal to `id` are ignored.
///
/// This is for display only. It never changes signed data: use the full ID
/// wherever an ID is compared, stored or signed.
pub fn short_id<'a>(id: &'a str, ids: &[String]) -> &'a str {
    // Card IDs are distinct, fixed-length ASCII hex, so the full ID is always
    // unique. Skipping non-boundary lengths keeps other input from panicking.
    (8..id.len())
        .filter(|&len| id.is_char_boundary(len))
        .map(|len| &id[..len])
        .find(|prefix| {
            ids.iter()
                .all(|other| other == id || !other.starts_with(prefix))
        })
        .unwrap_or(id)
}

fn computer_name(id: &str, short_id: &str, names: &Names) -> CardComputerName {
    let (name, name_source) = names.computers.get(id).map_or_else(
        || (format!("Unknown computer ‹{short_id}›"), "unknown".into()),
        |name| (name.name.clone(), name.source.clone()),
    );
    CardComputerName { name, name_source }
}

/// Render distinct, fixed-length machine IDs from a validated list.
pub fn render_computers(ids: &[String], names: &Names) -> Vec<CardComputer> {
    computers_among(ids, ids, names)
}

/// Renders `ids`, deriving short IDs from `short_id_set` so that a machine
/// shows the same short ID in the computer list as in holder and destination
/// names on the same card.
fn computers_among(ids: &[String], short_id_set: &[String], names: &Names) -> Vec<CardComputer> {
    let mut computers: Vec<_> = ids
        .iter()
        .map(|id| {
            let short_id = short_id(id, short_id_set);
            let CardComputerName { name, name_source } = computer_name(id, short_id, names);
            CardComputer {
                machine_id: id.clone(),
                short_id: short_id.into(),
                name,
                name_source,
                clash: false,
            }
        })
        .collect();
    let mut counts = BTreeMap::new();
    for computer in &computers {
        *counts.entry(computer.name.clone()).or_insert(0) += 1;
    }
    for computer in &mut computers {
        computer.clash = counts[&computer.name] > 1;
    }
    computers
}
