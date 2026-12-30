//! Request identity for one run. Preparing a use neither files a card nor releases a value.

use super::{fleet_records, sql_i64, EncryptedStore};
use crate::agent_secret::{self, AskingScope, SecretError, SecretMaterial};
use crate::federation::is_lower_hex_16_bytes;
use crate::program_place_reading::{unreadable_program_card_character, valid_program_path};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// THRESHOLD: number of arguments that fit on a program card.
const MAX_PROGRAM_INPUT_ARGS: usize = 64;
/// THRESHOLD: combined UTF-8 bytes of the arguments, not counting their JSON framing.
const MAX_PROGRAM_INPUT_ARG_BYTES: usize = 2048;
/// THRESHOLD: a spent start stays for 30 days after its original request deadline.
const SPENT_PROGRAM_START_RETENTION_LIMIT_MS: i64 = 30 * 86_400_000;

#[derive(Deserialize, Serialize)]
enum ProgramInputUse {
    #[serde(rename = "program_input")]
    ProgramInput,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramInputTarget {
    #[serde(rename = "use")]
    use_kind: ProgramInputUse,
    pub program: String,
    pub written: String,
    pub sha256: String,
    pub args: Vec<String>,
    pub workdir: String,
    pub start_id: String,
    pub purpose: String,
    pub expects: String,
    pub undoable: String,
}

impl ProgramInputTarget {
    pub fn valid_start_id(&self) -> bool {
        is_lower_hex_16_bytes(&self.start_id)
    }

    pub fn validate_card_members(&self) -> Result<(), SecretError> {
        if ![&self.program, &self.written, &self.workdir]
            .into_iter()
            .all(|path| valid_program_path(path))
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SecretError::InvalidParams);
        }
        if self.args.len() > MAX_PROGRAM_INPUT_ARGS
            || self.args.iter().map(String::len).sum::<usize>() > MAX_PROGRAM_INPUT_ARG_BYTES
        {
            return Err(SecretError::LimitExceeded);
        }
        if self
            .args
            .iter()
            .any(|arg| arg.chars().any(unreadable_program_card_character))
        {
            return Err(SecretError::InvalidParams);
        }
        agent_secret::validate_local_intent(&self.purpose, &self.expects, &self.undoable)
    }

    /// Compare only what the caller sent. A new value or confirmation ends
    /// the request; it doesn't make a retry of the same call a different command.
    pub fn call_digest(&self, name: &str) -> [u8; 32] {
        versioned_digest(1, (name, self))
    }

    /// The release transaction additionally binds the value and the chosen confirmation.
    pub fn binding_digest(
        &self,
        name: &str,
        incarnation: &str,
        value_revision: u64,
        place_id: &str,
        confirmation_id: &str,
    ) -> [u8; 32] {
        versioned_digest(
            1,
            (
                name,
                self,
                incarnation,
                value_revision,
                place_id,
                confirmation_id,
            ),
        )
    }
}

fn versioned_digest(version: u8, fields: impl Serialize) -> [u8; 32] {
    // Both encodings are ordered tuples of scalars and the fixed-field target, not JSON maps.
    let mut sha = Sha256::new();
    sha.update([version]);
    sha.update(serde_json::to_vec(&fields).expect("program start fields serialize"));
    sha.finalize().into()
}

pub fn spent_program_start_forget_at_ms(request_expires_at_ms: i64) -> i64 {
    request_expires_at_ms.saturating_add(SPENT_PROGRAM_START_RETENTION_LIMIT_MS)
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProgramStart {
    Unknown,
    Matching { request_id: String },
    Used,
}

impl EncryptedStore {
    /// Check the named API key before exposing anything about a start or this computer's id.
    pub fn preflight_program_start(
        &self,
        name: &str,
        machine: Option<&str>,
        asker: &AskingScope,
        target: &ProgramInputTarget,
        now_ms: i64,
    ) -> Result<ProgramStart, SecretError> {
        self.fenced_write(|tx| {
            let Some((incarnation, scope)) = fleet_records::secrets::secret_scope(tx, name)? else {
                return Ok(Err(SecretError::NotFound));
            };
            if scope.kind() != "agent_api_key" {
                return Ok(Err(SecretError::NotFound));
            }
            let blob: Vec<u8> = tx.query_row(
                "SELECT envelope FROM agent_secrets WHERE name=?1 AND incarnation=?2",
                params![name, incarnation],
                |row| row.get(0),
            )?;
            if !matches!(
                agent_secret::open(&self.key, &incarnation, name, &scope, &blob),
                Ok(SecretMaterial::ApiKey(_))
            ) {
                return Ok(Err(SecretError::NotFound));
            }
            if machine.is_none_or(str::is_empty) {
                return Ok(Err(SecretError::SecretSetupIncomplete));
            }
            Ok(Ok(check_start(
                tx,
                asker,
                &target.start_id,
                target.call_digest(name),
                now_ms,
            )?))
        })
        .map_err(|_| SecretError::StoreError)?
    }
}

fn check_start(
    tx: &rusqlite::Transaction<'_>,
    asker: &AskingScope,
    start_id: &str,
    digest: [u8; 32],
    now_ms: i64,
) -> rusqlite::Result<ProgramStart> {
    // The spent ledger has its own clock and does not depend on either card cleanup path.
    tx.execute(
        "DELETE FROM secret_program_spent_starts WHERE forget_at_ms <= ?1",
        [now_ms],
    )?;
    let key = params![
        asker.owner,
        asker.kind,
        asker.scope_ref,
        sql_i64(asker.epoch)?,
        start_id
    ];
    let spent: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM secret_program_spent_starts WHERE asking_owner=?1
         AND asking_kind=?2 AND asking_ref=?3 AND asking_epoch=?4 AND start_id=?5)",
        key,
        |row| row.get(0),
    )?;
    if spent {
        return Ok(ProgramStart::Used);
    }
    let open: Option<(String, Vec<u8>, i64)> = tx.query_row(
        "SELECT b.request_id,b.call_digest,f.request_expires_at_ms FROM secret_program_open_starts b
         JOIN secret_filed_requests f USING(request_id)
         WHERE b.asking_owner=?1 AND b.asking_kind=?2 AND b.asking_ref=?3
           AND b.asking_epoch=?4 AND b.start_id=?5",
        key,
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional()?;
    match open {
        Some((request_id, _, deadline)) if deadline <= now_ms => {
            tx.execute(
                "DELETE FROM secret_program_open_starts WHERE request_id=?1",
                [&request_id],
            )?;
            Ok(ProgramStart::Unknown)
        }
        Some((request_id, saved, _)) if saved == digest => {
            Ok(ProgramStart::Matching { request_id })
        }
        Some(_) => Ok(ProgramStart::Used),
        None => Ok(ProgramStart::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        secret::Secret,
        store::taxonomy_tests::{reopen, rig},
    };
    use serde_json::{json, Value};

    const START: &str = "0123456789abcdef0123456789abcdef";
    const DEADLINE: i64 = 601_000;

    fn members() -> Value {
        json!({
            "use": "program_input", "program": "/opt/tools/archiver", "written": "/bin/archiver",
            "sha256": "a".repeat(64), "args": ["", "a b\"c"], "workdir": "/work/example",
            "start_id": START, "purpose": "save an archive", "expects": "an archive", "undoable": "no"
        })
    }

    fn target() -> ProgramInputTarget {
        serde_json::from_value(members()).unwrap()
    }

    fn scope() -> AskingScope {
        AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "h-1".into(),
            epoch: 7,
        }
    }

    fn file_test_request(tx: &rusqlite::Transaction<'_>, mode: &str) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO secret_filed_requests(request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode)
             VALUES ('request',x'00','digest',?1,?2)", params![DEADLINE, mode],
        )?;
        let scope = scope();
        let target = target();
        tx.execute(
            "INSERT INTO secret_program_open_starts VALUES (?1,?2,?3,?4,?5,'request',?6,?7)",
            params![
                scope.owner,
                scope.kind,
                scope.scope_ref,
                sql_i64(scope.epoch)?,
                START,
                target.call_digest("key").as_slice(),
                target
                    .binding_digest("key", "incarnation", 1, "place", "confirmed")
                    .as_slice()
            ],
        )?;
        Ok(())
    }

    fn save_program_key(store: &EncryptedStore) {
        let incarnation = "ed85172015ae4c53bef5c40dbfa859c9";
        let blob = agent_secret::seal(
            &store.key,
            incarnation,
            "key",
            &agent_secret::SecretScope::ProgramsOnly,
            &SecretMaterial::ApiKey(Secret::new(b"example-program-key".to_vec())),
        )
        .unwrap();
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO agent_secrets(name,kind,incarnation,state,scope_json,record_version,key_id,envelope,created_at_ms)
             VALUES ('key','agent_api_key',?1,'active','{\"rules\":[]}',1,?2,?3,0)",
            params![incarnation, store.key_id.to_hex(), blob],
        )).unwrap();
    }

    #[test]
    fn program_input_args_accept_64_and_refuse_65() {
        let mut target = target();
        assert_eq!(
            target.validate_card_members(),
            Ok(()),
            "empty, spaces and quotes are displayable"
        );
        target.args = vec![String::new(); 64];
        assert_eq!(target.validate_card_members(), Ok(()));
        target.args.push(String::new());
        assert_eq!(
            target.validate_card_members(),
            Err(SecretError::LimitExceeded)
        );
    }

    #[test]
    fn program_input_args_accept_2048_utf8_bytes_and_refuse_2049() {
        let mut target = target();
        target.args = vec!["é".repeat(512), "a".repeat(1024)];
        assert_eq!(target.validate_card_members(), Ok(()));
        target.args[1].push('x');
        assert_eq!(
            target.validate_card_members(),
            Err(SecretError::LimitExceeded)
        );
    }

    #[test]
    fn program_input_open_binding_checks_every_member_and_keeps_the_first_request() {
        for mode in ["forwarded", "fleet"] {
            let (_root, store) = rig(&format!("program-open-{mode}"), 94);
            store
                .fenced_write(|tx| {
                    file_test_request(tx, mode)?;
                    let check = |scope: &AskingScope, name, target: &ProgramInputTarget, now| {
                        check_start(tx, scope, &target.start_id, target.call_digest(name), now)
                            .unwrap()
                    };
                    let scope = scope();
                    let original = target();
                    let matching = ProgramStart::Matching {
                        request_id: "request".into(),
                    };
                    assert_eq!(check(&scope, "key", &original, DEADLINE - 1), matching);
                    assert_eq!(
                        check(&scope, "other", &original, DEADLINE - 1),
                        ProgramStart::Used
                    );
                    for (member, different) in [
                        ("program", json!("/bin/another")),
                        ("written", json!("/bin/another")),
                        ("sha256", json!("b".repeat(64))),
                        ("args", json!(["a b\"c", ""])),
                        ("workdir", json!("/other")),
                        ("purpose", json!("another purpose")),
                        ("expects", json!("another result")),
                        ("undoable", json!("yes")),
                    ] {
                        let mut changed = members();
                        changed[member] = different;
                        let changed = serde_json::from_value(changed).unwrap();
                        assert_eq!(
                            check(&scope, "key", &changed, DEADLINE - 1),
                            ProgramStart::Used,
                            "{member}"
                        );
                    }
                    let mut other_scope = scope.clone();
                    other_scope.epoch += 1;
                    assert_eq!(
                        check(&other_scope, "key", &original, DEADLINE - 1),
                        ProgramStart::Unknown
                    );
                    assert_eq!(check(&scope, "key", &original, DEADLINE - 1), matching);
                    assert_eq!(
                        check(&scope, "key", &original, DEADLINE),
                        ProgramStart::Unknown
                    );
                    assert_eq!(
                        tx.query_row::<i64, _, _>(
                            "SELECT count(*) FROM secret_program_open_starts",
                            [],
                            |r| r.get(0)
                        )?,
                        0
                    );
                    assert_eq!(
                        tx.query_row::<i64, _, _>(
                            "SELECT count(*) FROM secret_filed_requests",
                            [],
                            |r| r.get(0)
                        )?,
                        1
                    );
                    Ok(())
                })
                .unwrap();
        }
    }

    #[test]
    fn program_input_spent_start_survives_request_cleanup_until_day_30() {
        for mode in ["forwarded", "fleet"] {
            let (root, store) = rig(&format!("program-spent-{mode}"), 95);
            save_program_key(&store);
            let scope = scope();
            let target = target();
            let stop = DEADLINE + 2_592_000_000;
            store
                .fenced_write(|tx| {
                    file_test_request(tx, mode)?;
                    let forget_at = spent_program_start_forget_at_ms(DEADLINE);
                    let mark_spent = || {
                        tx.execute(
                            "INSERT INTO secret_program_spent_starts VALUES (?1,?2,?3,?4,?5,?6)",
                            params![
                                scope.owner,
                                scope.kind,
                                scope.scope_ref,
                                sql_i64(scope.epoch)?,
                                START,
                                forget_at
                            ],
                        )
                    };
                    assert!(
                        mark_spent().is_err(),
                        "one start cannot be open and spent at once"
                    );
                    tx.execute(
                        "DELETE FROM secret_program_open_starts WHERE request_id='request'",
                        [],
                    )?;
                    mark_spent()?;
                    tx.execute(
                        "DELETE FROM secret_filed_requests WHERE request_id='request'",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
            drop(store);
            let store = reopen(&root, 95);
            let machine = Some("machine");
            let look =
                |scope, now| store.preflight_program_start("key", machine, scope, &target, now);
            let mut other_scope = scope.clone();
            other_scope.scope_ref = "h-2".into();
            assert_eq!(look(&other_scope, stop - 1), Ok(ProgramStart::Unknown));
            assert_eq!(
                store.preflight_program_start("another-key", None, &scope, &target, stop - 1),
                Err(SecretError::NotFound)
            );
            assert_eq!(
                store.preflight_program_start("key", None, &scope, &target, stop - 1),
                Err(SecretError::SecretSetupIncomplete)
            );
            assert_eq!(look(&scope, stop - 1), Ok(ProgramStart::Used));
            assert_eq!(look(&scope, stop), Ok(ProgramStart::Unknown));
            let remaining: i64 = store
                .store
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT count(*) FROM secret_program_spent_starts",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            assert_eq!(remaining, 0);
        }
    }
}
