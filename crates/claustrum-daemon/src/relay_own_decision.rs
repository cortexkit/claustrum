//! Reconciliation choices, independent of HTTP, SQLite and timers.

use credentials_core::store::RelayCredentialIds;
use serde::{Deserialize, Serialize};

pub(super) const DAY_MS: i64 = 86_400_000;
const SHARED_GRACE_MIN_MS: i64 = 14 * DAY_MS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Intent {
    #[default]
    Background,
    Ensure,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Reason {
    NoAccount,
    NotDeclared,
    NotConnected,
    Limit,
    Unreachable,
    Refused,
    Waiting,
}

#[derive(Clone, Copy)]
pub(super) enum Machine<'a> {
    SignedOut,
    Unreadable,
    SignedIn { account: &'a str, key_id: &'a str },
}

#[derive(Clone, Debug)]
pub(super) struct Credential {
    pub id: String,
    pub parent_key_id: Option<String>,
    pub request_id: Option<String>,
    pub created_ms: i64,
}

#[derive(Clone, Debug)]
pub(super) struct RelayStatus {
    pub disconnected: bool,
    pub connected: bool,
    pub credentials: Vec<Credential>,
}

#[derive(Debug)]
pub(super) struct MachineKey {
    pub id: String,
    pub revoked_ms: Option<i64>,
}

pub(super) struct Look<'a> {
    pub machine: Machine<'a>,
    pub own: Option<(u64, Option<&'a RelayCredentialIds>)>,
    pub shared: Option<&'a RelayCredentialIds>,
    pub declared: bool,
    pub intent: Intent,
    pub status: Option<&'a RelayStatus>,
    pub machine_keys: Option<&'a [MachineKey]>,
    pub journal: Option<&'a str>,
    pub off_since_ms: Option<i64>,
    pub reported_version: Option<u64>,
    pub now_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Decision<'a> {
    DropOwn,
    Stop(Reason),
    ReadStatus,
    Off,
    BackOn { owns_entry: bool },
    RecoverLost(Option<&'a str>),
    Mint { retire_own: Option<&'a str> },
    Ready { own: &'a str, shared: Shared<'a> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Shared<'a> {
    None,
    Keep,
    ReadKeys,
    DropEntry,
    Retire(&'a str),
}

pub(super) fn decide<'a>(input: &Look<'a>) -> Decision<'a> {
    let (account, key_id) = match input.machine {
        Machine::Unreadable => return Decision::Stop(Reason::Unreachable),
        Machine::SignedOut if input.own.is_some() => return Decision::DropOwn,
        Machine::SignedOut => return Decision::Stop(Reason::NoAccount),
        Machine::SignedIn { account, key_id } => (account, key_id),
    };
    if input
        .own
        .and_then(|(_, ids)| ids)
        .is_some_and(|ids| ids.account != account)
    {
        return Decision::DropOwn;
    }
    if !input.declared {
        return Decision::Stop(Reason::NotDeclared);
    }
    let Some(status) = input.status else {
        return Decision::ReadStatus;
    };
    if status.disconnected {
        return Decision::Off;
    }
    let own_live = input.own.and_then(|(_, ids)| ids).and_then(|own| {
        status
            .credentials
            .iter()
            .find(|row| row.id == own.credential_id && row.parent_key_id.as_deref() == Some(key_id))
    });
    if input.off_since_ms.is_some() {
        return Decision::BackOn {
            owns_entry: own_live.is_some(),
        };
    }
    if let Some(request) = input.journal {
        let lost = status.credentials.iter().find(|row| {
            row.request_id.as_deref() == Some(request)
                && row.parent_key_id.as_deref() == Some(key_id)
        });
        return Decision::RecoverLost(lost.map(|row| row.id.as_str()));
    }
    let good = own_live.filter(|_| {
        input.intent != Intent::Replace
            && input.own.map(|(version, _)| version) != input.reported_version
    });
    if let Some(own) = good {
        let shared = input
            .shared
            .filter(|ids| ids.account == account)
            .map(|ids| {
                if ids.credential_id == own.id {
                    return Shared::Keep;
                }
                shared_decision(
                    status,
                    &ids.credential_id,
                    key_id,
                    input.machine_keys,
                    input.now_ms,
                )
            })
            .unwrap_or(Shared::None);
        return Decision::Ready {
            own: &own.id,
            shared,
        };
    }
    if !status.connected {
        return Decision::Stop(Reason::NotConnected);
    }
    if status.credentials.is_empty() && input.intent == Intent::Background {
        return Decision::Stop(Reason::Waiting);
    }
    // If the same credential is also the shared one, `shared_decision` says when it ends.
    let distinct = own_live.filter(|row| {
        !input
            .shared
            .is_some_and(|shared| shared.account == account && shared.credential_id == row.id)
    });
    Decision::Mint {
        retire_own: distinct.map(|row| row.id.as_str()),
    }
}

fn shared_decision<'a>(
    status: &'a RelayStatus,
    shared_id: &str,
    self_key: &str,
    keys: Option<&[MachineKey]>,
    now_ms: i64,
) -> Shared<'a> {
    let Some(shared) = status.credentials.iter().find(|row| row.id == shared_id) else {
        return Shared::DropEntry;
    };
    if shared
        .parent_key_id
        .as_deref()
        .is_some_and(|parent| parent != self_key)
    {
        return Shared::Keep;
    }
    let Some(keys) = keys else {
        return Shared::ReadKeys;
    };
    // An empty or mismatched account roster is not proof that everybody has a key.
    if !keys
        .iter()
        .any(|key| key.revoked_ms.is_none() && key.id == self_key)
    {
        return Shared::Keep;
    }
    let mut newest = 0;
    for key in keys.iter().filter(|key| key.revoked_ms.is_none()) {
        let Some(created) = status
            .credentials
            .iter()
            .filter(|row| row.parent_key_id.as_deref() == Some(key.id.as_str()))
            .map(|row| row.created_ms)
            .max()
        else {
            return Shared::Keep;
        };
        newest = newest.max(created);
    }
    let removed = keys
        .iter()
        .any(|key| key.revoked_ms.is_some_and(|when| when > shared.created_ms));
    if removed || now_ms.saturating_sub(newest) >= SHARED_GRACE_MIN_MS {
        Shared::Retire(&shared.id)
    } else {
        Shared::Keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(account: &str, credential_id: &str) -> RelayCredentialIds {
        RelayCredentialIds {
            account: account.into(),
            credential_id: credential_id.into(),
        }
    }

    fn credential(id: &str, parent: Option<&str>, created_ms: i64) -> Credential {
        Credential {
            id: id.into(),
            parent_key_id: parent.map(str::to_owned),
            request_id: None,
            created_ms,
        }
    }

    fn key(id: &str, revoked_ms: Option<i64>) -> MachineKey {
        MachineKey {
            id: id.into(),
            revoked_ms,
        }
    }

    fn look<'a>(status: &'a RelayStatus) -> Look<'a> {
        Look {
            machine: Machine::SignedIn {
                account: "here",
                key_id: "me",
            },
            declared: true,
            status: Some(status),
            own: None,
            shared: None,
            intent: Intent::Background,
            machine_keys: None,
            journal: None,
            off_since_ms: None,
            reported_version: None,
            now_ms: 60 * DAY_MS,
        }
    }

    #[test]
    fn relay_own_decision_does_not_mint_without_declaration_connection_or_a_live_key_unless_asked()
    {
        let empty = RelayStatus {
            disconnected: false,
            connected: true,
            credentials: vec![],
        };
        let dead = RelayStatus {
            connected: false,
            ..empty.clone()
        };
        let off = RelayStatus {
            disconnected: true,
            ..empty.clone()
        };
        for (status, declared, intent, expected) in [
            (
                &empty,
                false,
                Intent::Ensure,
                Decision::Stop(Reason::NotDeclared),
            ),
            (
                &empty,
                true,
                Intent::Background,
                Decision::Stop(Reason::Waiting),
            ),
            (
                &empty,
                true,
                Intent::Ensure,
                Decision::Mint { retire_own: None },
            ),
            (
                &dead,
                true,
                Intent::Ensure,
                Decision::Stop(Reason::NotConnected),
            ),
            (&off, true, Intent::Replace, Decision::Off),
        ] {
            let mut input = look(status);
            input.declared = declared;
            input.intent = intent;
            assert_eq!(decide(&input), expected);
        }
    }

    #[test]
    fn relay_own_decision_uses_current_version_account_and_parent() {
        let mut status = RelayStatus {
            disconnected: false,
            connected: true,
            credentials: vec![credential("own", Some("me"), 1)],
        };
        let mine = ids("here", "own");
        let foreign = ids("away", "own");
        let mut input = look(&status);
        input.own = Some((2, Some(&mine)));
        input.reported_version = Some(1);
        assert_eq!(
            decide(&input),
            Decision::Ready {
                own: "own",
                shared: Shared::None
            }
        );
        input.reported_version = Some(2);
        assert_eq!(
            decide(&input),
            Decision::Mint {
                retire_own: Some("own")
            }
        );
        input.own = Some((2, Some(&foreign)));
        assert_eq!(decide(&input), Decision::DropOwn);
        input.machine = Machine::Unreadable;
        assert_eq!(decide(&input), Decision::Stop(Reason::Unreachable));

        status.credentials[0].parent_key_id = Some("earlier".into());
        let mut input = look(&status);
        input.own = Some((2, Some(&mine)));
        assert_eq!(decide(&input), Decision::Mint { retire_own: None });
    }

    #[test]
    fn relay_own_replace_leaves_a_shared_alias_to_normal_retirement() {
        let alias = ids("here", "alias");
        let status = RelayStatus {
            disconnected: false,
            connected: true,
            credentials: vec![credential("alias", Some("me"), 0)],
        };
        let mut input = look(&status);
        input.own = Some((1, Some(&alias)));
        input.shared = Some(&alias);
        input.intent = Intent::Replace;
        assert_eq!(decide(&input), Decision::Mint { retire_own: None });
    }

    #[test]
    fn relay_own_recovery_matches_both_request_and_our_machine() {
        let mut other = credential("other", Some("other-key"), 1);
        other.request_id = Some("journal".into());
        let mut lost = credential("lost", Some("me"), 1);
        lost.request_id.clone_from(&other.request_id);
        let status = RelayStatus {
            disconnected: false,
            connected: true,
            credentials: vec![other, lost],
        };
        let mut input = look(&status);
        input.journal = Some("journal");
        assert_eq!(decide(&input), Decision::RecoverLost(Some("lost")));
        input.journal = Some("unknown");
        assert_eq!(decide(&input), Decision::RecoverLost(None));
    }

    #[test]
    fn relay_own_shared_waits_for_each_active_computers_nonshared_key_and_14_days_or_removal() {
        let keys = [key("me", None), key("peer", None)];
        let shared = ids("here", "shared");
        let own = ids("here", "own");
        let mut status = RelayStatus {
            disconnected: false,
            connected: true,
            credentials: vec![
                credential("shared", Some("me"), 100),
                credential("own", Some("me"), 120),
            ],
        };
        let ready = |shared| Decision::Ready { own: "own", shared };
        let shared_step = |status: &RelayStatus, machine_keys: &[MachineKey], now_ms| {
            let mut input = look(status);
            input.own = Some((1, Some(&own)));
            input.shared = Some(&shared);
            input.machine_keys = Some(machine_keys);
            input.now_ms = now_ms;
            assert!(matches!(decide(&input), Decision::Ready { .. }));
            match decide(&input) {
                Decision::Ready {
                    shared: Shared::Retire(_),
                    ..
                } => ready(Shared::Retire("shared")),
                Decision::Ready {
                    shared: Shared::Keep,
                    ..
                } => ready(Shared::Keep),
                other => panic!("unexpected decision: {other:?}"),
            }
        };
        assert_eq!(
            shared_step(&status, &keys, 60 * DAY_MS),
            ready(Shared::Keep)
        );
        // The peer has no spare: it only has the shared credential itself.
        status.credentials[0].parent_key_id = Some("peer".into());
        assert_eq!(
            shared_step(&status, &keys, 60 * DAY_MS),
            ready(Shared::Keep)
        );
        status.credentials[0].parent_key_id = None;
        status
            .credentials
            .push(credential("peer-own", Some("peer"), 200));
        assert_eq!(
            shared_step(&status, &keys, SHARED_GRACE_MIN_MS + 199),
            ready(Shared::Keep)
        );
        assert_eq!(
            shared_step(&status, &keys, SHARED_GRACE_MIN_MS + 200),
            ready(Shared::Retire("shared"))
        );
        let removal = [
            key("me", None),
            key("peer", None),
            key("removed", Some(101)),
        ];
        assert_eq!(
            shared_step(&status, &removal, 200),
            ready(Shared::Retire("shared"))
        );
        let removed_before = [key("me", None), key("peer", None), key("removed", Some(99))];
        assert_eq!(
            shared_step(&status, &removed_before, 200),
            ready(Shared::Keep),
            "the shared key was made after that removal, so the removed computer never had it"
        );
        for without_me in [
            vec![key("peer", None)],
            vec![key("me", Some(1)), key("peer", None)],
        ] {
            assert_eq!(
                shared_step(&status, &without_me, 60 * DAY_MS),
                ready(Shared::Keep),
                "a list without this computer doesn't describe this account"
            );
        }
        status.credentials[0].parent_key_id = Some("peer".into());
        assert_eq!(
            shared_step(&status, &removal, 60 * DAY_MS),
            ready(Shared::Keep)
        );
    }

    #[test]
    fn relay_own_absent_foreign_shared_is_not_a_tombstone_candidate() {
        let own = ids("here", "own");
        let foreign = ids("away", "shared");
        let status = RelayStatus {
            disconnected: false,
            connected: true,
            credentials: vec![credential("own", Some("me"), 1)],
        };
        let mut input = look(&status);
        input.own = Some((1, Some(&own)));
        input.shared = Some(&foreign);
        assert_eq!(
            decide(&input),
            Decision::Ready {
                own: "own",
                shared: Shared::None
            }
        );
    }
}
