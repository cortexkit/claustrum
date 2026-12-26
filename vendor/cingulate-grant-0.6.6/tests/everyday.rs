use cingulate_grant::{
    allowed_on_ordinary_cards, everyday, resource_label, Action, Decision, Effect, GrantInput,
    GrantPayload, Holder, Resource, ResourceKind, RowInput, SecretDestination, SecretKind, Subject,
    SubjectKind,
};
use serde_json::json;

const COMPUTER: &str = "123456789012345678901234567890aa";

fn agent() -> Holder {
    Holder::Agent {
        agent_id: "agent-cedar".into(),
        workers: None,
    }
}

fn project() -> Holder {
    Holder::Project {
        project_root: "/work/garden".into(),
    }
}

fn row(
    holder: Holder,
    kind: SubjectKind,
    id: &str,
    place: Option<(ResourceKind, &str)>,
) -> RowInput {
    RowInput {
        holder,
        subject: Subject {
            kind,
            id: id.into(),
            destination: None,
        },
        resource: place.map(|(kind, key)| Resource {
            kind,
            key: key.into(),
            label: resource_label(kind, key).unwrap_or_else(|| "A place".into()),
        }),
        actions: vec![Action {
            id: "use".into(),
            definition_digest: "de".repeat(32),
            label: "Use it".into(),
            effect: Effect::Change,
        }],
        groups: vec![],
        methods: None,
    }
}

fn payload(decision: Decision, rows: Vec<RowInput>) -> GrantPayload {
    let input = GrantInput {
        grant_id: "00112233445566778899aabbccddeeff".into(),
        issuer: "example-guard".into(),
        decision,
        rows,
        computers: vec![COMPUTER.into()],
        expires_at_ms: None,
        replaces: vec![],
    };
    GrantPayload::encode(input, 1000).unwrap()
}

fn everyday_rows() -> Vec<RowInput> {
    use ResourceKind::{Account, Target, Website};
    use SubjectKind::{Ability, Connection, Package};
    [agent(), project()]
        .into_iter()
        .flat_map(|holder| {
            [
                (Package, "@example/plugin-notes", None),
                (Connection, "notes-1", None),
                (Connection, "notes-1", Some((Account, "workspace-1"))),
                (Connection, "chat-1", Some((Target, "channel-garden"))),
                (
                    Ability,
                    "browser",
                    Some((Website, "site:https://www.example.com")),
                ),
                (Ability, "browser", Some((Website, "domain:example.com"))),
                (Ability, "browser", Some((Website, "public"))),
            ]
            .map(|(kind, id, place)| row(holder.clone(), kind, id, place))
        })
        .collect()
}

fn rows_with_a_check() -> Vec<(&'static str, RowInput)> {
    use ResourceKind::{Email, Folder, Host, MailDomain, Repository, Website};
    use SubjectKind::{Ability, Bot, Connection, Credential, Package, Secret};
    let mut rows: Vec<_> = [
        (
            "an address",
            Connection,
            "mail-1",
            Some((Email, "exact:anna@example.com")),
        ),
        (
            "a mail domain",
            Connection,
            "mail-1",
            Some((Email, "domain:example.com")),
        ),
        ("anyone", Connection, "mail-1", Some((Email, "anyone"))),
        (
            "a mail domain, the older kind",
            Connection,
            "mail-1",
            Some((MailDomain, "example.com")),
        ),
        (
            "a repository",
            Connection,
            "code-1",
            Some((Repository, "github:example-org/demo")),
        ),
        (
            "a host",
            Connection,
            "code-1",
            Some((Host, "nas.home.example")),
        ),
        (
            "a folder",
            Connection,
            "files-1",
            Some((Folder, "/work/garden")),
        ),
        (
            "a website outside the browser",
            Connection,
            "files-1",
            Some((Website, "domain:example.com")),
        ),
        (
            "all public websites outside the browser",
            Ability,
            "screen",
            Some((Website, "public")),
        ),
        ("the browser without a place", Ability, "browser", None),
        (
            "the browser with another place",
            Ability,
            "browser",
            Some((Host, "example.com")),
        ),
        ("another ability", Ability, "screen", None),
        (
            "another ability on a website",
            Ability,
            "screen",
            Some((Website, "domain:example.com")),
        ),
        (
            "a plugin in one place",
            Package,
            "@example/plugin-notes",
            Some((Folder, "/work/garden")),
        ),
        (
            "a bot",
            Bot,
            "github_app:1",
            Some((Repository, "github:example-org/demo")),
        ),
        ("a saved key", Credential, "credential:example-key", None),
    ]
    .into_iter()
    .map(|(what, kind, id, place)| (what, row(agent(), kind, id, place)))
    .collect();
    for (what, holder) in [
        ("held by the computer", Holder::Computer),
        (
            "held by a plugin",
            Holder::Package {
                name: "@example/plugin-notes".into(),
            },
        ),
    ] {
        rows.push((what, row(holder, Connection, "notes-1", None)));
    }
    let mut secret = row(
        Holder::Agent {
            agent_id: "agent-cedar".into(),
            workers: Some(false),
        },
        Secret,
        "weather-key",
        None,
    );
    secret.subject.destination = Some(SecretDestination {
        kind: SecretKind::AgentApiKey,
        r#use: json!({"host":"api.example.com","path_prefix":"/v1","location":"authorization_bearer"}),
        machine_id: None,
    });
    // A secret has this one action.
    secret.actions[0] = Action {
        id: "use".into(),
        definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
            .into(),
        label: "Use this secret".into(),
        effect: Effect::Send,
    };
    rows.push(("a secret", secret));
    rows
}

#[test]
fn a_tap_is_enough_for_plugins_their_accounts_and_websites() {
    for row in everyday_rows() {
        let payload = payload(Decision::Use, vec![row]);
        assert!(everyday(&payload), "{}", payload.rows()[0].row_key());
    }
}

#[test]
fn everything_else_needs_the_check() {
    for (what, row) in rows_with_a_check() {
        assert!(!everyday(&payload(Decision::Use, vec![row])), "{what}");
    }
}

/// One row that needs the check can't hide between others.
#[test]
fn every_row_has_to_be_an_everyday_one() {
    let rows = everyday_rows();
    assert!(everyday(&payload(Decision::Use, rows.clone())));
    for (what, other) in rows_with_a_check() {
        let mut mixed = rows.clone();
        mixed.push(other);
        assert!(!everyday(&payload(Decision::Use, mixed)), "{what}");
    }
}

#[test]
fn only_a_permission_to_use_something_is_everyday() {
    for decision in [
        Decision::Install,
        Decision::InstallAndUse,
        Decision::KeepExisting,
    ] {
        let rows = vec![everyday_rows().remove(0)];
        assert!(!everyday(&payload(decision, rows)), "{decision:?}");
    }
}

/// Secrets, saved keys, bots and permissions of a plugin have cards of their own.
#[test]
fn an_ordinary_card_gives_no_secret_key_or_bot() {
    let every_row = everyday_rows().into_iter().map(|row| ("everyday", row));
    for (what, row) in every_row.chain(rows_with_a_check()) {
        let payload = payload(Decision::Use, vec![row]);
        let answer = allowed_on_ordinary_cards(&payload.rows()[0]);
        let refused = match what {
            "a bot" | "a saved key" | "a secret" => Some("invalid_field at subject.kind"),
            "held by a plugin" => Some("invalid_field at holder.kind"),
            _ => None,
        };
        assert_eq!(
            answer.map_err(|refusal| refusal.to_string()),
            refused.map_or(Ok(()), |text| Err(text.into())),
            "{what}: {}",
            payload.rows()[0].row_key()
        );
    }
}
