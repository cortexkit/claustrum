use serde_json::{Map, Value};

use super::{
    derive_row_key, digest, Action, Decision, Effect, GrantPayload, Group, Holder, PayloadKind,
    RecordFacts, Refusal, Resource, ResourceKind, Row, RowInput, Subject, SubjectKind, MAX_BYTES,
    MAX_SAFE_INTEGER,
};

impl GrantPayload {
    /// Decode bytes only if they are canonical and match the carrying record.
    pub fn decode(bytes: &[u8], record: RecordFacts<'_>) -> Result<Self, Refusal> {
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
        if digest(bytes) != record.payload_digest {
            return Err(Refusal::new("payload_digest_mismatch", "payload_digest"));
        }

        let root = Node {
            value: &value,
            path: String::new(),
        }
        .object()?;
        let grant_id = root.member("grant_id")?.string()?;
        if grant_id != record.id {
            return Err(Refusal::new("grant_id_mismatch", "grant_id"));
        }
        let computers = root.member("computers")?;
        if !computers
            .array()?
            .iter()
            .map(Value::as_str)
            .eq(record.computers.iter().map(|id| Some(id.as_str())))
        {
            // Report the field of a malformed element rather than treating it
            // as a different machine ID.
            for (index, value) in computers.array()?.iter().enumerate() {
                computers.element(value, index).string()?;
            }
            return Err(Refusal::new("computers_mismatch", "computers"));
        }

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
        let expires_at_ms = root
            .member("expires_at_ms")?
            .expiration(record.issued_at_ms)?;
        let computers = computers.list(1, 64, |node| {
            node.checked_string(|id| lower_hex(id, 32))
                .map(str::to_owned)
        })?;
        let replaces = root.member("replaces")?.list(0, 16, |node| {
            node.checked_string(|id| lower_hex(id, 32))
                .map(str::to_owned)
        })?;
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

struct Node<'a> {
    value: &'a Value,
    path: String,
}

impl<'a> Node<'a> {
    fn invalid(&self) -> Refusal {
        Refusal::invalid(if self.path.is_empty() {
            "$"
        } else {
            &self.path
        })
    }

    fn object(self) -> Result<Object<'a>, Refusal> {
        let map = self.value.as_object().ok_or_else(|| self.invalid())?;
        Ok(Object {
            map,
            path: self.path,
        })
    }

    fn string(&self) -> Result<&'a str, Refusal> {
        self.value.as_str().ok_or_else(|| self.invalid())
    }

    fn checked_string(&self, check: impl FnOnce(&str) -> bool) -> Result<&'a str, Refusal> {
        let value = self.string()?;
        if check(value) {
            Ok(value)
        } else {
            Err(self.invalid())
        }
    }

    fn parse<T>(&self, parse: impl FnOnce(&str) -> Option<T>) -> Result<T, Refusal> {
        parse(self.string()?).ok_or_else(|| self.invalid())
    }

    fn array(&self) -> Result<&'a [Value], Refusal> {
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

    fn list<T>(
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

struct Object<'a> {
    map: &'a Map<String, Value>,
    path: String,
}

impl<'a> Object<'a> {
    fn path(&self, key: &str) -> String {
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

    fn closed(&self, allowed: &[&str]) -> Result<(), Refusal> {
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

    fn optional(&self, key: &str) -> Option<Node<'a>> {
        self.map.get(key).map(|value| Node {
            value,
            path: self.path(key),
        })
    }

    fn member(&self, key: &str) -> Result<Node<'a>, Refusal> {
        self.optional(key)
            .ok_or_else(|| Refusal::invalid(self.path(key)))
    }
}

fn row(node: Node<'_>, kind: PayloadKind) -> Result<Row, Refusal> {
    let object = node.object()?;
    match kind {
        PayloadKind::V1 => object.closed(&["holder", "subject", "resource", "actions"]),
        PayloadKind::V2 => object.closed(&["holder", "subject", "resource", "actions", "groups"]),
    }?;
    let holder = holder(object.member("holder")?)?;
    let subject = subject(object.member("subject")?)?;
    let resource = object.optional("resource").map(resource).transpose()?;
    let actions = match kind {
        PayloadKind::V1 => Some(object.member("actions")?),
        PayloadKind::V2 => object.optional("actions"),
    };
    let groups = object.optional("groups");
    if actions.is_none() && groups.is_none() {
        return Err(Refusal::invalid(object.path));
    }
    let actions = ordered_list(actions, 32, action, |action| &action.id)?;
    let groups = ordered_list(groups, 8, group, |group| &group.id)?;
    let input = RowInput {
        holder,
        subject,
        resource,
        actions,
        groups,
    };
    let row_key = derive_row_key(&input);
    Ok(Row { input, row_key })
}

fn ordered_list<T>(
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

fn holder(node: Node<'_>) -> Result<Holder, Refusal> {
    let object = node.object()?;
    let kind = object.member("kind")?;
    Ok(match kind.string()? {
        "agent" => {
            object.closed(&["kind", "agent_id"])?;
            let agent_id = object.member("agent_id")?.checked_string(stable_id)?.into();
            Holder::Agent { agent_id }
        }
        "project" => {
            object.closed(&["kind", "project_root"])?;
            let project_root = object
                .member("project_root")?
                .checked_string(project_root)?
                .into();
            Holder::Project { project_root }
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
        _ => return Err(kind.invalid()),
    })
}

fn subject(node: Node<'_>) -> Result<Subject, Refusal> {
    let object = node.object()?;
    object.closed(&["kind", "id"])?;
    let kind = object.member("kind")?.parse(SubjectKind::parse)?;
    let id = object
        .member("id")?
        .checked_string(|id| subject_id(kind, id))?
        .into();
    Ok(Subject { kind, id })
}

fn resource(node: Node<'_>) -> Result<Resource, Refusal> {
    let object = node.object()?;
    object.closed(&["kind", "key", "label"])?;
    let kind = object.member("kind")?.parse(ResourceKind::parse)?;
    let key = object
        .member("key")?
        .checked_string(|key| resource_key(kind, key))?
        .into();
    let label = object.member("label")?.checked_string(label)?.into();
    Ok(Resource { kind, key, label })
}

fn subject_id(kind: SubjectKind, id: &str) -> bool {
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
            _ => true,
        }
}

fn resource_key(kind: ResourceKind, key: &str) -> bool {
    stable_id(key) && (kind != ResourceKind::Repository || repository_key(key))
}

fn project_root(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 1024 && !path.contains('\0')
}

/// Check the syntax of a derived row key without needing the grant payload.
pub fn valid_row_key(key: &str) -> bool {
    fn component(part: &str) -> Option<(&str, String)> {
        let (kind, escaped) = part.split_once(':')?;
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
                _ => return None,
            });
            decoded.push_str(rest);
        }
        Some((kind, decoded))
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
        || component(holder).is_some_and(|(kind, id)| match kind {
            "agent" | "package" => stable_id(&id),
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

fn action(node: Node<'_>) -> Result<Action, Refusal> {
    let object = node.object()?;
    object.closed(&["id", "definition_digest", "label", "effect"])?;
    let id = object
        .member("id")?
        .checked_string(|id| (1..=128).contains(&id.len()))?
        .into();
    let definition_digest = object
        .member("definition_digest")?
        .checked_string(|value| lower_hex(value, 64))?
        .into();
    let label = object.member("label")?.checked_string(label)?.into();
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

fn ordered<T>(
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

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn lower_alnum(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn module_id(value: &str) -> bool {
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
    owner.as_bytes().first().copied().is_some_and(lower_alnum)
        && owner.len() <= 39
        && owner.bytes().all(|c| lower_alnum(c) || c == b'-')
        && (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|c| lower_alnum(c) || matches!(c, b'.' | b'_' | b'-'))
}

fn stable_id(text: &str) -> bool {
    (1..=256).contains(&text.len()) && clean_text(text)
}

fn label(text: &str) -> bool {
    (1..=120).contains(&text.chars().count()) && clean_text(text)
}

fn clean_text(text: &str) -> bool {
    text.chars()
        .all(|c| !c.is_control() && !bidi(c) && !matches!(c, '\u{2028}' | '\u{2029}'))
}

// Keep this bidi-control set in sync with cingulate-decode's sandbox_escape validator.
fn bidi(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
