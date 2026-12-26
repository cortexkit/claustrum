use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use super::{
    check_worker_expiry, derive_row_key, digest, place, secret_use, valid_flow_version, Action,
    Decision, Effect, GrantPayload, Group, Holder, PayloadKind, RecordFacts, Refusal, Resource,
    ResourceKind, Row, RowInput, SecretDestination, SecretKind, Subject, SubjectKind, MAX_BYTES,
    MAX_SAFE_INTEGER,
};

const MAX_LOCAL_PROGRAM_TARGETS: usize = 16;
const MAX_LOCAL_USER_BYTES: usize = 64;

impl GrantPayload {
    /// Decode bytes only if they are canonical and match the carrying record.
    pub fn decode(bytes: &[u8], record: RecordFacts<'_>) -> Result<Self, Refusal> {
        let (canonical_bytes, value) = verified_value(bytes, record.payload_digest)?;
        let root = Node::root(&value).object()?;
        let grant_id = root.member("grant_id")?.string()?;
        if grant_id != record.id {
            return Err(Refusal::new("grant_id_mismatch", "grant_id"));
        }
        let computers = root.member("computers")?;
        same_computers(&computers, Some(record.computers))?;

        root.closed(&[
            "kind",
            "grant_id",
            "issuer",
            "decision",
            "rows",
            "computers",
            "expires_at_ms",
            "replaces",
        ])?;
        let kind = root.member("kind")?.parse(PayloadKind::parse)?;
        root.member("grant_id")?
            .checked_string(|id| lower_hex(id, 32))?;
        let issuer = root.member("issuer")?.checked_string(module_id)?.into();
        let decision = root.member("decision")?.parse(Decision::parse)?;
        let rows = root.member("rows")?.list(1, 64, |node| row(node, kind))?;
        let expires_at_ms = root.member("expires_at_ms")?;
        check_worker_expiry(rows.iter().map(Row::holder), !expires_at_ms.value.is_null())?;
        let expires_at_ms = expires_at_ms.expiration(record.issued_at_ms)?;
        let computers = computer_ids(&computers)?;
        let replaces = root.member("replaces")?.list(0, 16, |node| {
            node.checked_string(|id| lower_hex(id, 32))
                .map(str::to_owned)
        })?;
        let mut agent_secret_coverage = BTreeMap::new();
        for (index, row) in rows.iter().enumerate() {
            if let Holder::Agent {
                agent_id,
                workers: Some(workers),
            } = row.holder()
            {
                let key = (agent_id, &row.subject().id);
                if agent_secret_coverage
                    .insert(key, workers)
                    .is_some_and(|earlier| earlier != workers)
                {
                    return Err(Refusal::invalid(format!("rows[{index}].holder.workers")));
                }
            }
        }
        ordered(&rows, Row::row_key, |index| format!("rows[{index}]"))?;
        ordered(&computers, String::as_str, |index| {
            format!("computers[{index}]")
        })?;
        ordered(&replaces, String::as_str, |index| {
            format!("replaces[{index}]")
        })?;

        Ok(Self {
            canonical_bytes,
            kind,
            grant_id: grant_id.into(),
            issuer,
            decision,
            rows,
            computers,
            expires_at_ms,
            replaces,
        })
    }
}

/// Check a detached payload's size, its canonical form and the digest that the
/// record carries, in this order. Returns the canonical bytes and their value.
pub(super) fn verified_value(
    bytes: &[u8],
    payload_digest: &str,
) -> Result<(Vec<u8>, Value), Refusal> {
    if bytes.len() > MAX_BYTES {
        return Err(Refusal::new("payload_too_large", "$"));
    }
    let canonical_bytes = super::canonicalize(bytes)?;
    // Canonicalization already validated the bytes as JSON, so this parse
    // cannot fail; keep the invalid JSON mapping for safety.
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| Refusal::new("invalid_json", "$"))?;
    // Parsing into Value collapses duplicate object keys. Reserializing can
    // never reproduce such input, so it too fails this byte comparison.
    if canonical_bytes != bytes {
        return Err(Refusal::new("payload_not_canonical", "$"));
    }
    if digest(bytes) != payload_digest {
        return Err(Refusal::new("payload_digest_mismatch", "payload_digest"));
    }
    Ok((canonical_bytes, value))
}

/// Compare a payload's list of computers with the record's. `None` means that
/// the record has no list, so that any well-formed one differs.
pub(super) fn same_computers(node: &Node<'_>, record: Option<&[String]>) -> Result<(), Refusal> {
    let computers = node.array()?;
    if record.is_some_and(|record| {
        computers
            .iter()
            .map(Value::as_str)
            .eq(record.iter().map(|id| Some(id.as_str())))
    }) {
        return Ok(());
    }
    // Report the field of a malformed element rather than treating it
    // as a different machine ID.
    for (index, value) in computers.iter().enumerate() {
        node.element(value, index).string()?;
    }
    Err(Refusal::new("computers_mismatch", "computers"))
}

/// Read the machine IDs of a payload. The caller checks their order.
pub(super) fn computer_ids(node: &Node<'_>) -> Result<Vec<String>, Refusal> {
    node.list(1, 64, |node| {
        node.checked_string(|id| lower_hex(id, 32))
            .map(str::to_owned)
    })
}

pub(super) struct Node<'a> {
    pub(super) value: &'a Value,
    pub(super) path: String,
}

impl<'a> Node<'a> {
    pub(super) fn root(value: &'a Value) -> Self {
        Self {
            value,
            path: String::new(),
        }
    }

    pub(super) fn invalid(&self) -> Refusal {
        Refusal::invalid(if self.path.is_empty() {
            "$"
        } else {
            &self.path
        })
    }

    pub(super) fn object(self) -> Result<Object<'a>, Refusal> {
        let map = self.value.as_object().ok_or_else(|| self.invalid())?;
        Ok(Object {
            map,
            path: self.path,
        })
    }

    pub(super) fn string(&self) -> Result<&'a str, Refusal> {
        self.value.as_str().ok_or_else(|| self.invalid())
    }

    pub(super) fn checked_string(
        &self,
        check: impl FnOnce(&str) -> bool,
    ) -> Result<&'a str, Refusal> {
        let value = self.string()?;
        if check(value) {
            Ok(value)
        } else {
            Err(self.invalid())
        }
    }

    pub(super) fn parse<T>(&self, parse: impl FnOnce(&str) -> Option<T>) -> Result<T, Refusal> {
        parse(self.string()?).ok_or_else(|| self.invalid())
    }

    pub(super) fn array(&self) -> Result<&'a [Value], Refusal> {
        self.value
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| self.invalid())
    }

    fn element(&self, value: &'a Value, index: usize) -> Node<'a> {
        Node {
            value,
            path: format!("{}[{index}]", self.path),
        }
    }

    pub(super) fn list<T>(
        &self,
        min: usize,
        max: usize,
        parse: impl Fn(Node<'a>) -> Result<T, Refusal>,
    ) -> Result<Vec<T>, Refusal> {
        let list = self.array()?;
        if !(min..=max).contains(&list.len()) {
            return Err(self.invalid());
        }
        list.iter()
            .enumerate()
            .map(|(index, item)| parse(self.element(item, index)))
            .collect()
    }

    fn expiration(&self, issued_at_ms: i64) -> Result<Option<i64>, Refusal> {
        if self.value.is_null() {
            return Ok(None);
        }
        self.value
            .as_i64()
            .filter(|&ms| (0..=MAX_SAFE_INTEGER).contains(&ms) && ms > issued_at_ms)
            .map(Some)
            .ok_or_else(|| self.invalid())
    }
}

pub(super) struct Object<'a> {
    pub(super) map: &'a Map<String, Value>,
    path: String,
}

impl<'a> Object<'a> {
    pub(super) fn path(&self, key: &str) -> String {
        if key
            .as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            if self.path.is_empty() {
                key.into()
            } else {
                format!("{}.{key}", self.path)
            }
        } else {
            format!("{}[{}]", self.path, Value::String(key.into()))
        }
    }

    pub(super) fn closed(&self, allowed: &[&str]) -> Result<(), Refusal> {
        if let Some(key) = self
            .map
            .keys()
            .filter(|key| !allowed.contains(&key.as_str()))
            .min()
        {
            return Err(Refusal::invalid(self.path(key)));
        }
        Ok(())
    }

    pub(super) fn optional(&self, key: &str) -> Option<Node<'a>> {
        self.map.get(key).map(|value| Node {
            value,
            path: self.path(key),
        })
    }

    pub(super) fn member(&self, key: &str) -> Result<Node<'a>, Refusal> {
        self.optional(key)
            .ok_or_else(|| Refusal::invalid(self.path(key)))
    }
}

fn row(node: Node<'_>, kind: PayloadKind) -> Result<Row, Refusal> {
    let object = node.object()?;
    match kind {
        PayloadKind::V1 => object.closed(&["holder", "subject", "resource", "actions"]),
        PayloadKind::V2 => object.closed(&[
            "holder", "subject", "resource", "actions", "groups", "methods",
        ]),
    }?;
    let secret = kind == PayloadKind::V2
        && object
            .optional("subject")
            .and_then(|node| node.value.get("kind"))
            .and_then(Value::as_str)
            == Some("secret");
    let holder = holder(object.member("holder")?, kind, secret)?;
    let flow = matches!(holder, Holder::Flow { .. });
    let subject = subject(object.member("subject")?, kind, flow)?;
    let needs_methods = flow
        && (subject.kind == SubjectKind::Credential
            || subject
                .destination
                .as_ref()
                .is_some_and(|d| d.kind == SecretKind::AgentApiKey));
    let methods = if needs_methods {
        let node = object.member("methods")?;
        let methods = node.list(1, 5, |node| {
            node.checked_string(secret_use::valid_method)
                .map(str::to_owned)
        })?;
        ordered(&methods, String::as_str, |i| format!("{}[{i}]", node.path))?;
        Some(methods)
    } else {
        forbid(&object, "methods")?;
        None
    };
    if subject.kind == SubjectKind::Secret {
        if !matches!(
            holder,
            Holder::Agent { .. } | Holder::Package { .. } | Holder::Flow { .. }
        ) {
            return Err(Refusal::invalid(format!("{}.holder.kind", object.path)));
        }
        forbid(&object, "resource")?;
        forbid(&object, "groups")?;
        let actions = object.member("actions")?;
        let one = |id: &str, label: &str, digest: &str| {
            *actions.value
                == json!([{"id": id, "effect": "send", "label": label, "definition_digest": digest}])
        };
        // An automation has nobody who signs in, and only a login has a page to do it on.
        let login = !flow
            && subject
                .destination
                .as_ref()
                .is_some_and(|d| d.kind == SecretKind::SiteLogin);
        if !one(
            "use",
            "Use this secret",
            "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe",
        ) && !(login
            && one(
                secret_use::SIGN_IN,
                "Sign in with this login",
                "18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630",
            ))
        {
            return Err(actions.invalid());
        }
    }
    if kind == PayloadKind::V1 {
        object.member("actions")?;
    }
    let input = RowInput {
        methods,
        ..uses(&object, holder, subject)?
    };
    let row_key = derive_row_key(&input);
    Ok(Row { input, row_key })
}

/// What a row allows and where: its resource, actions and groups.
fn uses(object: &Object<'_>, holder: Holder, subject: Subject) -> Result<RowInput, Refusal> {
    let resource = object.optional("resource").map(resource).transpose()?;
    let actions = object.optional("actions");
    let groups = object.optional("groups");
    if actions.is_none() && groups.is_none() {
        return Err(Refusal::invalid(object.path.clone()));
    }
    Ok(RowInput {
        holder,
        subject,
        resource,
        actions: ordered_list(actions, 32, action, |action| &action.id)?,
        groups: ordered_list(groups, 8, group, |group| &group.id)?,
        methods: None,
    })
}

/// A row without its holder, for which the whole computer stands in.
pub(super) fn access(node: Node<'_>) -> Result<RowInput, Refusal> {
    let object = node.object()?;
    object.closed(&["subject", "resource", "actions", "groups"])?;
    let subject = subject(object.member("subject")?, PayloadKind::V1, false)?;
    uses(&object, Holder::Computer, subject)
}

/// A holder other than an automation, for a subject other than a secret.
pub(super) fn plain_holder(node: Node<'_>) -> Result<Holder, Refusal> {
    holder(node, PayloadKind::V1, false)
}

pub(super) fn forbid(object: &Object<'_>, key: &str) -> Result<(), Refusal> {
    object
        .optional(key)
        .map_or(Ok(()), |node| Err(node.invalid()))
}

pub(super) fn ordered_list<T>(
    node: Option<Node<'_>>,
    max: usize,
    parse: impl Fn(Node<'_>) -> Result<T, Refusal>,
    key: impl Fn(&T) -> &str,
) -> Result<Vec<T>, Refusal> {
    let Some(node) = node else {
        return Ok(Vec::new());
    };
    let entries = node.list(1, max, parse)?;
    ordered(&entries, key, |index| format!("{}[{index}].id", node.path))?;
    Ok(entries)
}

fn holder(node: Node<'_>, payload_kind: PayloadKind, secret: bool) -> Result<Holder, Refusal> {
    let object = node.object()?;
    let kind = object.member("kind")?;
    Ok(match kind.string()? {
        "agent" => {
            object.closed(if secret {
                &["kind", "agent_id", "workers"]
            } else {
                &["kind", "agent_id"]
            })?;
            let agent_id = holder_agent(&object)?;
            let workers = if secret {
                let node = object.member("workers")?;
                Some(node.value.as_bool().ok_or_else(|| node.invalid())?)
            } else {
                None
            };
            Holder::Agent { agent_id, workers }
        }
        "project" => {
            object.closed(&["kind", "project_root"])?;
            Holder::Project {
                project_root: holder_project(&object)?,
            }
        }
        "package" => {
            object.closed(&["kind", "name"])?;
            let name = object.member("name")?.checked_string(stable_id)?.into();
            Holder::Package { name }
        }
        "computer" => {
            object.closed(&["kind"])?;
            Holder::Computer
        }
        "flow" if payload_kind == PayloadKind::V2 => {
            object.closed(&[
                "kind",
                "machine_id",
                "flow_id",
                "install_id",
                "version",
                "code_hash",
            ])?;
            let version = object.member("version")?;
            Holder::Flow {
                machine_id: object
                    .member("machine_id")?
                    .checked_string(|id| lower_hex(id, 32))?
                    .into(),
                flow_id: object.member("flow_id")?.checked_string(flow_id)?.into(),
                install_id: object.member("install_id")?.checked_string(flow_id)?.into(),
                version: version
                    .value
                    .as_i64()
                    .filter(|&v| valid_flow_version(v))
                    .ok_or_else(|| version.invalid())?,
                code_hash: object
                    .member("code_hash")?
                    .checked_string(|hash| lower_hex(hash, 64))?
                    .into(),
            }
        }
        _ => return Err(kind.invalid()),
    })
}

pub(super) fn holder_agent(holder: &Object<'_>) -> Result<String, Refusal> {
    holder
        .member("agent_id")?
        .checked_string(stable_id)
        .map(str::to_owned)
}

pub(super) fn holder_project(holder: &Object<'_>) -> Result<String, Refusal> {
    holder
        .member("project_root")?
        .checked_string(project_root)
        .map(str::to_owned)
}

/// `flow` says whether the row's holder is an automation. Only a flow-held
/// credential carries a destination; a credential held by anything else has
/// the plain `{kind, id}` shape it had before destinations existed.
fn subject(node: Node<'_>, payload_kind: PayloadKind, flow: bool) -> Result<Subject, Refusal> {
    let object = node.object()?;
    let kind = object.member("kind")?.parse(|kind| {
        SubjectKind::parse(kind)
            .filter(|kind| *kind != SubjectKind::Secret || payload_kind == PayloadKind::V2)
    })?;
    // A flow holder only exists in version 2, so a flow-held credential
    // never appears in a version 1 payload.
    let flow_credential = flow && kind == SubjectKind::Credential;
    let id_node = || object.member("id");
    let destination = if kind == SubjectKind::Secret {
        object.closed(&["kind", "id", "destination"])?;
        Some(destination(object.member("destination")?, false)?)
    } else if flow_credential {
        object.closed(&["kind", "id", "destination"])?;
        // Check the ID first so that an automation naming a credential
        // category is refused at the ID, whether or not it has a destination.
        let id = id_node()?;
        if id
            .checked_string(|id| subject_id(kind, id))?
            .starts_with("category:")
        {
            return Err(id.invalid());
        }
        Some(destination(object.member("destination")?, true)?)
    } else {
        object.closed(&["kind", "id"])?;
        None
    };
    let id = id_node()?.checked_string(|id| subject_id(kind, id))?.into();
    Ok(Subject {
        kind,
        id,
        destination,
    })
}

/// Decode a subject's destination. `api_key_only` limits it to the
/// `agent_api_key` kind, which is the only destination a credential can have.
fn destination(node: Node<'_>, api_key_only: bool) -> Result<SecretDestination, Refusal> {
    let object = node.object()?;
    let kind = object.member("kind")?.parse(|kind| {
        SecretKind::parse(kind).filter(|kind| !api_key_only || *kind == SecretKind::AgentApiKey)
    })?;
    let machine_id = if kind == SecretKind::LocalProgram {
        object.closed(&["kind", "use", "machine_id"])?;
        Some(
            object
                .member("machine_id")?
                .checked_string(|id| lower_hex(id, 32))?
                .into(),
        )
    } else {
        object.closed(&["kind", "use"])?;
        None
    };
    let use_node = object.member("use")?;
    let value = use_node.value;
    let fields = use_node.object()?;
    let scope = match kind {
        SecretKind::AgentApiKey if fields.optional("rules").is_some() => {
            fields.closed(&["rules", "location"])?;
            let rules = fields.member("rules")?.list(1, usize::MAX, |rule| {
                let rule = rule.object()?;
                rule.closed(&["host", "path_prefix", "port"])?;
                statement_rule(&rule)
            })?;
            secret_use::extended_api_key(&rules, fields.member("location")?.string()?)
        }
        SecretKind::AgentApiKey => {
            fields.closed(&["host", "path_prefix", "port", "location"])?;
            secret_use::flat_api_key(
                &statement_rule(&fields)?,
                fields.member("location")?.string()?,
            )
        }
        SecretKind::SiteLogin if fields.optional("origins").is_some() => {
            fields.closed(&["origins"])?;
            let origins = fields
                .member("origins")?
                .list(1, usize::MAX, |node| node.string().map(str::to_owned))?;
            secret_use::origins(&origins)
        }
        SecretKind::SiteLogin => {
            fields.closed(&["origin"])?;
            secret_use::origin(fields.member("origin")?.string()?)
        }
        SecretKind::LocalProgram => {
            fields.closed(&["program", "use", "targets"])?;
            fields
                .member("program")?
                .checked_string(|value| value == "sudo")?;
            fields
                .member("use")?
                .checked_string(|value| value == "sudo_password")?;
            let targets = fields.member("targets")?;
            let entries = targets.array()?;
            // The vault emits 1–16 sudo targets in strictly ascending username byte order.
            if !(1..=MAX_LOCAL_PROGRAM_TARGETS).contains(&entries.len()) {
                return Err(targets.invalid());
            }
            let mut previous = None;
            for (index, entry) in entries.iter().enumerate() {
                let target = targets.element(entry, index).object()?;
                target.closed(&["user"])?;
                let user = target.member("user")?.checked_string(|user| {
                    (1..=MAX_LOCAL_USER_BYTES).contains(&user.len())
                        && !user.starts_with('-')
                        && user
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                })?;
                if previous.is_some_and(|prev| prev >= user.as_bytes()) {
                    return Err(Refusal::invalid(target.path));
                }
                previous = Some(user.as_bytes());
            }
            Ok(())
        }
    };
    scope.map_err(|error| Refusal::invalid(format!("{}.{}", fields.path, error.field)))?;
    Ok(SecretDestination {
        kind,
        r#use: value.clone(),
        machine_id,
    })
}

fn statement_rule(object: &Object<'_>) -> Result<secret_use::StatementRule, Refusal> {
    let port = |node: Node<'_>| {
        node.value
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| node.invalid())
    };
    Ok(secret_use::StatementRule {
        host: object.member("host")?.string()?.into(),
        path_prefix: object.member("path_prefix")?.string()?.into(),
        port: object.optional("port").map(port).transpose()?,
    })
}

pub(super) fn resource(node: Node<'_>) -> Result<Resource, Refusal> {
    let object = node.object()?;
    object.closed(&["kind", "key", "label"])?;
    let kind = object.member("kind")?.parse(ResourceKind::parse)?;
    let key = object
        .member("key")?
        .checked_string(|key| resource_key(kind, key))?;
    let label = object
        .member("label")?
        .checked_string(|text| match place::resource_label(kind, key) {
            Some(expected) => text == expected,
            None => label(text),
        })?
        .into();
    Ok(Resource {
        kind,
        key: key.into(),
        label,
    })
}

pub(super) fn subject_id(kind: SubjectKind, id: &str) -> bool {
    stable_id(id)
        && match kind {
            SubjectKind::Bot => id.strip_prefix("github_app:").is_some_and(|id| {
                id.as_bytes()
                    .first()
                    .is_some_and(|c| matches!(c, b'1'..=b'9'))
                    && id.len() <= 20
                    && id.bytes().all(|c| c.is_ascii_digit())
            }),
            SubjectKind::Credential => ["credential:", "category:"].iter().any(|prefix| {
                id.strip_prefix(prefix)
                    .is_some_and(|suffix| !suffix.is_empty())
            }),
            SubjectKind::Secret => {
                id.len() <= 64
                    && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            }
            _ => true,
        }
}

pub(super) fn resource_key(kind: ResourceKind, key: &str) -> bool {
    match kind {
        // An address or a domain can be longer than a stable string may be.
        ResourceKind::Email | ResourceKind::Website => place::parse(kind, key).is_some(),
        ResourceKind::Repository => repository_key(key),
        _ => stable_id(key),
    }
}

/// A project folder in a signed payload, at most 1,024 UTF-8 bytes.
///
/// A path with `/` keeps the rule it always had: it starts with `/` and has no
/// NUL. A Windows path must already have its one spelling (`paths::is_absolute`):
/// a small drive letter, `/` separators or `..` are refused rather than
/// repaired, because the text is signed.
fn project_root(path: &str) -> bool {
    path.len() <= 1024 && crate::paths::is_absolute(path)
}

/// Check the syntax of a derived row key without needing the grant payload.
pub fn valid_row_key(key: &str) -> bool {
    fn unescape(escaped: &str, flow: bool) -> Option<String> {
        let mut decoded = String::new();
        let mut chunks = escaped.split('%');
        let first = chunks.next()?;
        if first.contains('*') {
            return None;
        }
        decoded.push_str(first);
        for chunk in chunks {
            if chunk.contains('*') {
                return None;
            }
            let (escape, rest) = chunk.split_at_checked(2)?;
            decoded.push(match escape {
                "25" => '%',
                "7C" => '|',
                "2A" => '*',
                "3A" if flow => ':',
                _ => return None,
            });
            decoded.push_str(rest);
        }
        Some(decoded)
    }
    fn component(part: &str) -> Option<(&str, String)> {
        let (kind, escaped) = part.split_once(':')?;
        Some((kind, unescape(escaped, false)?))
    }
    fn valid_flow(key: &str) -> bool {
        let parts: Vec<_> = key.split(':').collect();
        let ["flow", machine, flow, install, version, hash] = parts.as_slice() else {
            return false;
        };
        lower_hex(machine, 32)
            && lower_hex(hash, 64)
            && unescape(flow, true).is_some_and(|id| flow_id(&id))
            && unescape(install, true).is_some_and(|id| flow_id(&id))
            && !version.starts_with('0')
            && version.bytes().all(|c| c.is_ascii_digit())
            && version.parse().is_ok_and(valid_flow_version)
    }

    if key.len() > 5_000 {
        return false;
    }
    let mut parts = key.split('|');
    let (Some(holder), Some(subject), Some(resource), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    (holder == "computer"
        || valid_flow(holder)
        || component(holder).is_some_and(|(kind, id)| match kind {
            "agent" | "package" => stable_id(&id),
            "agent+workers" => subject.starts_with("secret:") && resource == "*" && stable_id(&id),
            "project" => project_root(&id),
            _ => false,
        }))
        && component(subject).is_some_and(|(kind, id)| {
            SubjectKind::parse(kind).is_some_and(|kind| subject_id(kind, &id))
        })
        && (resource == "*"
            || component(resource).is_some_and(|(kind, key)| {
                ResourceKind::parse(kind).is_some_and(|kind| resource_key(kind, &key))
            }))
}

fn flow_id(id: &str) -> bool {
    (1..=256).contains(&id.len()) && id.bytes().all(|c| (b' '..=b'~').contains(&c))
}

pub(super) fn action_id(action: &Object<'_>) -> Result<String, Refusal> {
    action
        .member("id")?
        .checked_string(|id| (1..=128).contains(&id.len()))
        .map(str::to_owned)
}

pub(super) fn action_label(action: &Object<'_>) -> Result<String, Refusal> {
    action
        .member("label")?
        .checked_string(label)
        .map(str::to_owned)
}

fn action(node: Node<'_>) -> Result<Action, Refusal> {
    let object = node.object()?;
    object.closed(&["id", "definition_digest", "label", "effect"])?;
    let id = action_id(&object)?;
    let definition_digest = object
        .member("definition_digest")?
        .checked_string(|value| lower_hex(value, 64))?
        .into();
    let label = action_label(&object)?;
    let effect = object.member("effect")?.parse(Effect::parse)?;
    Ok(Action {
        id,
        definition_digest,
        label,
        effect,
    })
}

fn group(node: Node<'_>) -> Result<Group, Refusal> {
    let object = node.object()?;
    object.closed(&["id", "digest", "label", "effect"])?;
    Ok(Group {
        id: object
            .member("id")?
            .checked_string(|id| id.len() <= 128 && stable_id(id))?
            .into(),
        digest: object
            .member("digest")?
            .checked_string(|value| lower_hex(value, 64))?
            .into(),
        label: object.member("label")?.checked_string(label)?.into(),
        effect: object.member("effect")?.parse(Effect::parse)?,
    })
}

pub(super) fn ordered<T>(
    items: &[T],
    key: impl Fn(&T) -> &str,
    path: impl Fn(usize) -> String,
) -> Result<(), Refusal> {
    for (index, pair) in items.windows(2).enumerate() {
        if key(&pair[0]) >= key(&pair[1]) {
            return Err(Refusal::invalid(path(index + 1)));
        }
    }
    Ok(())
}

pub(super) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn lower_alnum(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

pub(super) fn module_id(value: &str) -> bool {
    value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value.len() <= 64
        && value.bytes().all(|c| lower_alnum(c) || c == b'-')
}

fn repository_key(key: &str) -> bool {
    let Some((owner, name)) = key
        .strip_prefix("github:")
        .and_then(|path| path.split_once('/'))
    else {
        return false;
    };
    repository_owner(owner)
        && (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|c| lower_alnum(c) || matches!(c, b'.' | b'_' | b'-'))
}

fn repository_owner(owner: &str) -> bool {
    if owner.len() > 39 {
        return false;
    }
    // GitHub Enterprise Managed User logins append `_` and the company's 3–8
    // character short code to the account name. Splitting once means any second
    // `_` lands in the code and is rejected by its lowercase-alphanumeric check.
    let base = match owner.split_once('_') {
        Some((base, code)) => {
            if !(3..=8).contains(&code.len()) || !code.bytes().all(lower_alnum) {
                return false;
            }
            base
        }
        None => owner,
    };
    base.as_bytes().first().copied().is_some_and(lower_alnum)
        && base.bytes().all(|c| lower_alnum(c) || c == b'-')
}

fn stable_id(text: &str) -> bool {
    (1..=256).contains(&text.len()) && clean_text(text)
}

fn label(text: &str) -> bool {
    (1..=120).contains(&text.chars().count()) && clean_text(text)
}

fn clean_text(text: &str) -> bool {
    text.chars().all(clean_char)
}

pub(super) fn clean_char(c: char) -> bool {
    !c.is_control() && !bidi(c) && !matches!(c, '\u{2028}' | '\u{2029}')
}

// Keep this bidi-control set in sync with cingulate-decode's sandbox_escape validator.
fn bidi(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
