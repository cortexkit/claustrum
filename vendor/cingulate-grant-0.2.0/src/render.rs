use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Decision, Effect, GrantPayload, Holder};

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
        Decision::KeepExisting => "Keep what your bots can do today?",
    };

    let mut rows = Vec::with_capacity(payload.rows().len());
    let mut expert_rows = Vec::with_capacity(payload.rows().len());
    for row in payload.rows() {
        let holder = match row.holder() {
            Holder::Agent { agent_id } => named(agent_id, &names.agents),
            Holder::Project { project_root } => named(project_root, &names.projects),
            Holder::Package { name } => named(name, &names.packages),
            Holder::Computer => NamedId {
                id: "computer".into(),
                name: "This computer".into(),
                name_source: "fixed".into(),
            },
        };
        let mut card_row = CardRow {
            holder,
            subject: named(&row.subject().id, &names.subjects),
            resource: row.resource().map(|resource| CardResource {
                key: resource.key.clone(),
                label: resource.label.clone(),
            }),
            reads: Vec::new(),
            changes: Vec::new(),
            sends: Vec::new(),
            row_key: row.row_key().into(),
            groups: Vec::with_capacity(row.groups().len()),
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
        computers: render_computers(payload.computers(), names),
        expires_at_ms: payload.expires_at_ms(),
        replaces: payload.replaces().to_vec(),
        expert: CardExpert {
            issuer: payload.issuer().into(),
            grant_id: payload.grant_id().into(),
            rows: expert_rows,
        },
    }
}

fn named(id: &str, names: &BTreeMap<String, Name>) -> NamedId {
    let (name, name_source) = names.get(id).map_or_else(
        || (id.into(), "unknown".into()),
        |name| (name.name.clone(), name.source.clone()),
    );
    NamedId {
        id: id.into(),
        name,
        name_source,
    }
}

/// Render distinct, fixed-length machine IDs from a validated list.
pub fn render_computers(ids: &[String], names: &Names) -> Vec<CardComputer> {
    let mut computers: Vec<_> = ids
        .iter()
        .map(|id| {
            // IDs are distinct, fixed-length ASCII hex. The full ID is always unique.
            let short_id = (8..id.len())
                .map(|len| &id[..len])
                .find(|prefix| {
                    ids.iter()
                        .all(|other| other == id || !other.starts_with(prefix))
                })
                .unwrap_or(id);
            let (name, name_source) = names.computers.get(id).map_or_else(
                || (format!("Unknown computer ‹{short_id}›"), "unknown".into()),
                |name| (name.name.clone(), name.source.clone()),
            );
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
