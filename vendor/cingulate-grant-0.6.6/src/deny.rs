//! What a person doesn't allow: the payload of a refusal, its card, and the
//! question whether it stands against a request.

use serde::{Serialize, Serializer};

use super::{
    decode::{
        action_id, action_label, computer_ids, forbid, holder_agent, holder_project, lower_hex,
        module_id, ordered, ordered_list, resource, resource_key, same_computers, subject_id,
        verified_value, Node,
    },
    digest, escape, join_row_key,
    lines::refusal_line,
    paths, place,
    render::{fixed, named, render_computers, subject_name},
    CardComputer, CardResource, NamedId, Names, Refusal, Resource, ResourceKind, SubjectKind,
};

/// The `kind` of a refusal's payload.
pub const DENY_PAYLOAD_KIND: &str = "deny-payload/v1";

/// The computers that a refusal counts on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DenyComputers {
    Listed(Vec<String>),
    /// Every computer of the person, also those that are added later.
    Fleet,
}

impl Serialize for DenyComputers {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Listed(ids) => ids.serialize(serializer),
            Self::Fleet => serializer.serialize_str("fleet"),
        }
    }
}

/// Facts from the verified carrying record, not from the payload.
#[derive(Clone, Copy, Debug)]
pub struct DenyRecordFacts<'a> {
    pub id: &'a str,
    pub issuer: &'a str,
    pub computers: &'a DenyComputers,
    pub payload_digest: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DenyHolder {
    /// The agent and its workers.
    Agent { agent_id: String },
    /// Every agent and worker in the project.
    Project { project_root: String },
    /// Every agent and its workers, also those that don't exist yet.
    EveryAgent,
}

/// A secret is named without a destination, because a refusal has to go on
/// counting when the destination changes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DenySubject {
    pub kind: SubjectKind,
    pub id: String,
}

/// An action has no definition digest here, because a refusal has to go on
/// counting when the definition changes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DenyAction {
    pub id: String,
    pub label: String,
}

/// One row to mint. The row key is derived rather than supplied by the guard.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DenyRowInput {
    pub holder: DenyHolder,
    pub subject: DenySubject,
    /// `None` refuses everything of the subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<Resource>,
    /// `None` refuses every action. An empty list is an error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<DenyAction>>,
}

/// Inputs to [`DenyPayload::encode`], before sorting and validation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DenyInput {
    pub deny_id: String,
    pub issuer: String,
    pub computers: DenyComputers,
    pub rows: Vec<DenyRowInput>,
}

/// A validated row of a refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DenyRow {
    input: DenyRowInput,
    row_key: String,
}

impl DenyRow {
    pub fn holder(&self) -> &DenyHolder {
        &self.input.holder
    }
    pub fn subject(&self) -> &DenySubject {
        &self.input.subject
    }
    pub fn resource(&self) -> Option<&Resource> {
        self.input.resource.as_ref()
    }
    pub fn actions(&self) -> Option<&[DenyAction]> {
        self.input.actions.as_deref()
    }
    pub fn row_key(&self) -> &str {
        &self.row_key
    }
}

/// Verified payload bytes of a refusal and the fields decoded from them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DenyPayload {
    canonical_bytes: Vec<u8>,
    deny_id: String,
    issuer: String,
    computers: DenyComputers,
    rows: Vec<DenyRow>,
}

impl DenyPayload {
    /// Mint a canonical payload. Arrays are sorted without dropping duplicates;
    /// the decoder then applies the same checks as for an incoming payload.
    pub fn encode(mut input: DenyInput) -> Result<Self, Refusal> {
        for row in &mut input.rows {
            if let Some(actions) = &mut row.actions {
                actions.sort_by(|a, b| a.id.cmp(&b.id));
            }
        }
        input.rows.sort_by_cached_key(row_key);
        if let DenyComputers::Listed(ids) = &mut input.computers {
            ids.sort();
        }

        #[derive(Serialize)]
        struct Wire<'a> {
            kind: &'static str,
            #[serde(flatten)]
            input: &'a DenyInput,
        }
        let bytes = serde_jcs::to_vec(&Wire {
            kind: DENY_PAYLOAD_KIND,
            input: &input,
        })
        .map_err(|_| Refusal::invalid("$"))?;
        Self::decode(
            &bytes,
            DenyRecordFacts {
                id: &input.deny_id,
                issuer: &input.issuer,
                computers: &input.computers,
                payload_digest: &digest(&bytes),
            },
        )
    }

    /// Decode bytes only if they are canonical and match the carrying record.
    pub fn decode(bytes: &[u8], record: DenyRecordFacts<'_>) -> Result<Self, Refusal> {
        let (canonical_bytes, value) = verified_value(bytes, record.payload_digest)?;
        let root = Node::root(&value).object()?;
        let deny_id = root.member("deny_id")?;
        if deny_id.string()? != record.id {
            return Err(Refusal::new("deny_id_mismatch", "deny_id"));
        }
        let issuer = root.member("issuer")?;
        if issuer.string()? != record.issuer {
            return Err(Refusal::new("issuer_mismatch", "issuer"));
        }
        let computers = root.member("computers")?;
        let fleet = computers.value == "fleet";
        match record.computers {
            DenyComputers::Fleet if fleet => {}
            DenyComputers::Listed(_) if fleet => {
                return Err(Refusal::new("computers_mismatch", "computers"));
            }
            DenyComputers::Fleet => same_computers(&computers, None)?,
            DenyComputers::Listed(ids) => same_computers(&computers, Some(ids))?,
        }

        root.closed(&["kind", "deny_id", "issuer", "computers", "rows"])?;
        root.member("kind")?
            .checked_string(|kind| kind == DENY_PAYLOAD_KIND)?;
        let deny_id = deny_id.checked_string(|id| lower_hex(id, 32))?.into();
        let issuer = issuer.checked_string(module_id)?.into();
        let rows = root.member("rows")?.list(1, 64, row)?;
        let computers = if fleet {
            DenyComputers::Fleet
        } else {
            let ids = computer_ids(&computers)?;
            ordered(&ids, String::as_str, |index| format!("computers[{index}]"))?;
            DenyComputers::Listed(ids)
        };
        ordered(&rows, DenyRow::row_key, |index| format!("rows[{index}]"))?;
        Ok(Self {
            canonical_bytes,
            deny_id,
            issuer,
            computers,
            rows,
        })
    }

    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
    pub fn payload_digest(&self) -> String {
        digest(self.canonical_bytes())
    }
    pub fn deny_id(&self) -> &str {
        &self.deny_id
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn computers(&self) -> &DenyComputers {
        &self.computers
    }
    pub fn rows(&self) -> &[DenyRow] {
        &self.rows
    }
}

fn row_key(row: &DenyRowInput) -> String {
    let holder = match &row.holder {
        DenyHolder::Agent { agent_id } => format!("agent:{}", escape(agent_id, false)),
        DenyHolder::Project { project_root } => {
            format!("project:{}", escape(project_root, false))
        }
        DenyHolder::EveryAgent => "every_agent".into(),
    };
    join_row_key(
        &holder,
        row.subject.kind,
        &row.subject.id,
        row.resource.as_ref(),
    )
}

fn row(node: Node<'_>) -> Result<DenyRow, Refusal> {
    let object = node.object()?;
    object.closed(&["holder", "subject", "resource", "actions"])?;
    let holder = holder(object.member("holder")?)?;
    let subject = subject(object.member("subject")?)?;
    if subject.kind == SubjectKind::Secret {
        // A permission for a secret has no resource either.
        forbid(&object, "resource")?;
    }
    let resource = object.optional("resource").map(resource).transpose()?;
    let actions = match object.optional("actions") {
        Some(node) => Some(ordered_list(Some(node), 32, action, |action| &action.id)?),
        None => None,
    };
    let input = DenyRowInput {
        holder,
        subject,
        resource,
        actions,
    };
    Ok(DenyRow {
        row_key: row_key(&input),
        input,
    })
}

fn holder(node: Node<'_>) -> Result<DenyHolder, Refusal> {
    let object = node.object()?;
    let kind = object.member("kind")?;
    Ok(match kind.string()? {
        "agent" => {
            object.closed(&["kind", "agent_id"])?;
            DenyHolder::Agent {
                agent_id: holder_agent(&object)?,
            }
        }
        "project" => {
            object.closed(&["kind", "project_root"])?;
            DenyHolder::Project {
                project_root: holder_project(&object)?,
            }
        }
        "every_agent" => {
            object.closed(&["kind"])?;
            DenyHolder::EveryAgent
        }
        _ => return Err(kind.invalid()),
    })
}

fn subject(node: Node<'_>) -> Result<DenySubject, Refusal> {
    let object = node.object()?;
    let kind = object.member("kind")?.parse(SubjectKind::parse)?;
    object.closed(&["kind", "id"])?;
    let id = object
        .member("id")?
        .checked_string(|id| subject_id(kind, id))?
        .into();
    Ok(DenySubject { kind, id })
}

fn action(node: Node<'_>) -> Result<DenyAction, Refusal> {
    let object = node.object()?;
    object.closed(&["id", "label"])?;
    Ok(DenyAction {
        id: action_id(&object)?,
        label: action_label(&object)?,
    })
}

/// What an agent is about to do, for one target. Ask once for each target if
/// there are several: one [`Covers::Yes`] refuses the whole request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AccessRequest<'a> {
    /// The agent. For a worker, the agent it works for.
    pub agent_id: &'a str,
    /// The folder of the project that the agent works in. A refusal for a `/`
    /// project compares it byte for byte; a refusal for a Windows project
    /// ignores case, also in a small drive letter. Without it, or when it is
    /// not a plain absolute folder, a refusal for a project gives
    /// [`Covers::CannotTell`] instead of [`Covers::No`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_root: Option<&'a str>,
    pub subject: RequestedSubject<'a>,
    /// Leave it out if the target is unknown or no [`ResourceKind`] fits it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<RequestedResource<'a>>,
    pub action_id: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RequestedSubject<'a> {
    pub kind: SubjectKind,
    pub id: &'a str,
}

/// The one target of a request. The key has the form of a permission's: one
/// address (`exact:anna@example.com`) or one site (`site:https://example.com`)
/// for `email` and `website`. Give it as the person or the agent wrote it:
/// [`covers`] compares spellings, so nothing needs to be repaired first.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RequestedResource<'a> {
    pub kind: ResourceKind,
    pub key: &'a str,
}

/// Whether a refusal stands against a request. **Treat `CannotTell` like `Yes`:
/// don't do it.** Only `No` leaves the decision to the permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[must_use]
pub enum Covers {
    Yes,
    No,
    /// The refusal could mean this request, but the facts don't settle it.
    CannotTell,
}

impl Covers {
    pub(crate) fn certain(covered: bool) -> Self {
        if covered {
            Self::Yes
        } else {
            Self::No
        }
    }

    /// Of several parts that all have to match.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::CannotTell, _) | (_, Self::CannotTell) => Self::CannotTell,
            _ => Self::Yes,
        }
    }

    /// Of several rows, where one match is enough.
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::CannotTell, _) | (_, Self::CannotTell) => Self::CannotTell,
            _ => Self::No,
        }
    }
}

/// Whether `deny` stands against `request`.
///
/// **Every caller has to treat [`Covers::CannotTell`] as a no to the request**,
/// exactly like [`Covers::Yes`]. Otherwise something gets through that the
/// person may have forbidden.
///
/// - Ask for every refusal that counts on this computer. The function doesn't
///   look at [`DenyPayload::computers`].
/// - Compare a refusal with the request, never with a permission. After "always
///   allow example.com" and a no to mail.example.com, www.example.com is allowed.
/// - Compare a project's folder with the request's folder byte for byte when
///   they use `/`, and ignoring case when both are plain Windows folders
///   (`C:\Src\App` covers `c:\src\app`, never `c:\src\app\sub`). When the
///   request's folder can't be read as one plain folder, answer `CannotTell`.
/// - Ask once for each target of a request. One `Yes` or `CannotTell` refuses the
///   whole request.
///
/// It never panics, whatever the request contains.
pub fn covers(deny: &DenyPayload, request: &AccessRequest<'_>) -> Covers {
    deny.rows()
        .iter()
        .map(|row| row_covers(row, request))
        .fold(Covers::No, Covers::or)
}

fn row_covers(row: &DenyRow, request: &AccessRequest<'_>) -> Covers {
    let holder = match row.holder() {
        DenyHolder::EveryAgent => Covers::Yes,
        DenyHolder::Agent { agent_id } => Covers::certain(agent_id == request.agent_id),
        DenyHolder::Project { project_root } => {
            request.project_root.map_or(Covers::CannotTell, |root| {
                if paths::is_request_folder(root) {
                    Covers::certain(paths::same_place(project_root, root))
                } else {
                    // A folder that no payload could carry may still be another
                    // spelling of the refused one. Never say `No` on a guess.
                    Covers::CannotTell
                }
            })
        }
    };
    let subject = Covers::certain(
        row.subject().kind == request.subject.kind && row.subject().id == request.subject.id,
    );
    let action = Covers::certain(
        row.actions()
            .is_none_or(|actions| actions.iter().any(|action| action.id == request.action_id)),
    );
    let resource = match (row.resource(), request.resource) {
        (None, _) => Covers::Yes,
        (Some(refused), Some(requested)) if refused.kind == requested.kind => {
            resource_covers(refused.kind, &refused.key, requested.key)
        }
        (Some(_), Some(_)) => Covers::CannotTell,
        (Some(_), None) => Covers::CannotTell,
    };
    holder.and(subject).and(action).and(resource)
}

/// What [`covers`] says about the resource alone: whether the refused `refused_key`
/// contains the requested `requested_key`, both of the same `kind`. A guard can use it
/// to read refusals that it keeps for itself exactly like shared ones.
///
/// [`Covers::CannotTell`] is a no to the request here, too. An `email` or `website`
/// key that no payload could hold gives it for every request, so check a refused key
/// with [`resource_label`](crate::resource_label) before you keep it.
pub fn resource_covers(kind: ResourceKind, refused_key: &str, requested_key: &str) -> Covers {
    match kind {
        ResourceKind::Email | ResourceKind::Website => place::parse(kind, refused_key)
            .map_or(Covers::CannotTell, |place| {
                place::covers(place, requested_key)
            }),
        _ if refused_key == requested_key => Covers::Yes,
        // Two keys that are written correctly name two things. A key that no
        // permission could have may be another spelling of the refused one.
        ResourceKind::Repository | ResourceKind::Account if resource_key(kind, requested_key) => {
            Covers::No
        }
        _ => Covers::CannotTell,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DenyCard {
    pub rows: Vec<DenyCardRow>,
    pub computers: DenyCardComputers,
}

/// `"fleet"` or the listed computers, as on the card of a permission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DenyCardComputers {
    Listed(Vec<CardComputer>),
    Fleet,
}

impl Serialize for DenyCardComputers {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Listed(computers) => computers.serialize(serializer),
            Self::Fleet => serializer.serialize_str("fleet"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DenyCardRow {
    pub holder: NamedId,
    pub subject: NamedId,
    pub resource: Option<CardResource>,
    /// The labels of the refused actions, or `None` for every action.
    pub actions: Option<Vec<String>>,
    pub row_key: String,
    /// The whole row in one sentence, in at most 400 characters.
    pub line: String,
}

/// Render a refusal like the card of a permission, with one sentence for each
/// row, such as "No Fonso may send email with Gmail to press@example.com." To
/// people, an agent is called a Fonso.
pub fn render_deny(payload: &DenyPayload, names: &Names) -> DenyCard {
    let rows = payload
        .rows()
        .iter()
        .map(|row| {
            let holder = match row.holder() {
                DenyHolder::Agent { agent_id } => named(agent_id, &names.agents),
                DenyHolder::Project { project_root } => named(project_root, &names.projects),
                DenyHolder::EveryAgent => fixed("every_agent", "Every Fonso"),
            };
            let subject = subject_name(row.subject().kind, &row.subject().id, names);
            DenyCardRow {
                line: refusal_line(row, &holder, &subject),
                holder,
                subject,
                resource: row.resource().map(|resource| CardResource {
                    key: resource.key.clone(),
                    label: resource.label.clone(),
                }),
                actions: row
                    .actions()
                    .map(|actions| actions.iter().map(|action| action.label.clone()).collect()),
                row_key: row.row_key().into(),
            }
        })
        .collect();
    let computers = match payload.computers() {
        DenyComputers::Listed(ids) => DenyCardComputers::Listed(render_computers(ids, names)),
        DenyComputers::Fleet => DenyCardComputers::Fleet,
    };
    DenyCard { rows, computers }
}
