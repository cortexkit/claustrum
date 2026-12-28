use super::{placed, placed_from_totals, would_place};
use cortexkit_causes::Value as CauseValue;
use cortexkit_restore::{
    answer::{read_lines, Answer, AnswerResult, CountRow},
    call::Call,
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    record::{CredentialKind, VaultRecord},
    recovery::{
        read_wrap_file,
        restore_context::{
            RestoreDocumentDigest, RestoreMachineId, RestoreModulePrefixes, RestorePlanDigest,
            RestoreRunContext, RestoreRunId,
        },
        restore_summary::RestoreTotals,
        write_wrap_file, RecoveryKey, WrapRead,
    },
    store::{EncryptedStore, RestoreMode, RestoreReport},
    test_support::{open_ready_sqlite, TestTempDir},
    MasterKey,
};
use serde_json::{json, Value};
use std::path::Path;

const FOLDER: &str = "prepared/synthetic-folder";
const RUN: &str = "synthetic-run";
const ITEM: &str = "opaque:synthetic-restored-item";

#[test]
fn zero_counts_still_produce_one_credentials_row_and_no_tasks() {
    let fixture = SummaryFixture::new(0, false);
    let summary = fixture.run(RestoreMode::Apply).summary;

    let (answer, wire) = round_trip(&would_place(&summary, 0), true, 0);
    assert_success(&answer, &wire, AnswerResult::WouldPlace, 0, Some(0));
    assert_eq!(
        answer.sentence,
        "The restore would bring back 0 credentials."
    );
    assert!(answer.todo.is_empty());
    assert!(wire.get("todo").is_none());

    let (answer, wire) = round_trip(&placed(&summary).unwrap(), false, 0);
    assert_success(&answer, &wire, AnswerResult::Placed, 0, None);
    assert_eq!(answer.sentence, "The restore brought back 0 credentials.");
    assert!(answer.todo.is_empty());
    assert!(wire.get("todo").is_none());
}

#[test]
fn check_names_one_damaged_item_in_the_sentence_only() {
    let fixture = SummaryFixture::new(1, false);
    let summary = fixture.run(RestoreMode::Check).summary;
    let (answer, wire) = round_trip(&would_place(&summary, 37), true, 0);
    assert_success(&answer, &wire, AnswerResult::WouldPlace, 0, Some(37));
    assert_eq!(
        answer.sentence,
        "The restore would bring back 0 credentials. The backup contains 1 damaged item."
    );
    assert!(answer.todo.is_empty());
    assert!(wire.get("todo").is_none());
}

#[test]
fn bounded_entries_do_not_truncate_check_place_or_replay_counts() {
    let fixture = SummaryFixture::new(267, true);
    let check = fixture.run(RestoreMode::Check);
    assert!(!check.replay);
    assert_eq!(check.summary.entries().len(), 256);
    assert_eq!(check.summary.omitted(), 12);
    let (answer, wire) = round_trip(&would_place(&check.summary, u64::MAX), true, 0);
    assert_success(&answer, &wire, AnswerResult::WouldPlace, 1, Some(u64::MAX));
    assert_eq!(
        answer.sentence,
        "The restore would bring back 1 credential. The backup contains 267 damaged items."
    );
    assert!(answer.todo.is_empty());
    assert!(wire.get("todo").is_none());

    let report = fixture.run(RestoreMode::Apply);
    assert!(!report.replay);
    let placed_answer = placed(&report.summary).unwrap();
    let (answer, wire) = round_trip(&placed_answer, false, 0);
    assert_success(&answer, &wire, AnswerResult::Placed, 1, None);
    assert_eq!(answer.sentence, "The restore brought back 1 credential.");
    assert_tasks(&answer, &wire, &[("restore_unreadable", "disk", 267)]);

    let replay = fixture
        .destination
        .replay_restore_receipt(&fixture.context)
        .unwrap()
        .unwrap();
    assert_eq!(placed(&replay).unwrap(), placed_answer);
}

#[test]
fn place_writes_the_four_count_only_tasks_in_order() {
    let restored = u64::MAX - 1000;
    let placed_answer = placed_from_totals(RestoreTotals {
        restored,
        sign_in_again: 300,
        chat_key_conflict: 17,
        unreadable: 27,
        not_accepted: 42,
    })
    .unwrap();
    let (answer, wire) = round_trip(&placed_answer, false, 0);
    assert_success(&answer, &wire, AnswerResult::Placed, restored, None);
    assert_tasks(
        &answer,
        &wire,
        &[
            ("restore_sign_in_again", "sign_in", 300),
            ("restore_chat_key_conflict", "other", 17),
            ("restore_unreadable", "disk", 27),
            ("restore_not_accepted", "other", 42),
        ],
    );
}

#[test]
fn an_unrepresentable_later_task_refuses_without_leaking_earlier_tasks() {
    const LIMIT: u64 = (1 << 53) - 1;
    let totals = |not_accepted| RestoreTotals {
        sign_in_again: 3,
        not_accepted,
        ..RestoreTotals::default()
    };

    let placed_answer = placed_from_totals(totals(LIMIT)).unwrap();
    let (answer, wire) = round_trip(&placed_answer, false, 0);
    assert_tasks(
        &answer,
        &wire,
        &[
            ("restore_sign_in_again", "sign_in", 3),
            ("restore_not_accepted", "other", LIMIT),
        ],
    );

    let refusal = placed_from_totals(totals(LIMIT + 1)).unwrap_err();
    assert!(!format!("{refusal:?}").contains("integer"));
    let (answer, wire) = round_trip(&refusal.into_answer(), false, 1);
    assert_eq!(answer.result, AnswerResult::Refused);
    assert_eq!(answer.code, "here_unreadable");
    assert_eq!(
        answer.sentence,
        "The current vault could not be read or updated."
    );
    assert!(answer.todo.is_empty());
    assert!(wire.get("todo").is_none());
}

fn round_trip(answer: &Answer, check: bool, exit_code: i32) -> (Answer, Value) {
    let args = if check {
        &[FOLDER, "--check", "--run", RUN, "--json"][..]
    } else {
        &[FOLDER, "--run", RUN, "--json"][..]
    };
    let call = Call::parse(args.iter().copied()).unwrap();
    assert_eq!(answer.exit_code(), exit_code);
    let mut line = Vec::new();
    assert_eq!(answer.write_to(&mut line).unwrap(), exit_code);
    let output = std::str::from_utf8(&line).unwrap();
    assert_eq!(output.lines().count(), 1);
    for private in [
        FOLDER,
        RUN,
        ITEM,
        "claustrum",
        "synthetic-damaged",
        "synthetic-private-value",
        "synthetic-old-machine",
        "synthetic-new-machine",
    ] {
        assert!(!output.contains(private));
        assert!(!format!("{answer:?}").contains(private));
    }
    let wire = serde_json::from_slice(&line).unwrap();
    let read = read_lines(line.as_slice(), &call, exit_code).unwrap();
    assert!(read.progress.is_empty());
    (read.answer, wire)
}

fn assert_success(
    answer: &Answer,
    wire: &Value,
    result: AnswerResult,
    restored: u64,
    needs_bytes: Option<u64>,
) {
    assert_eq!(answer.result, result);
    assert_eq!(answer.code, result.as_str());
    assert_eq!(answer.comes_back, [CountRow::new("credentials", restored)]);
    assert!(answer.here_now.is_empty());
    assert!(answer.undo.is_none());
    assert_eq!(answer.needs_bytes, needs_bytes);
    assert_eq!(
        wire["comes_back"],
        json!([{"what": "credentials", "count": restored}])
    );
    assert!(wire.get("lost_here").is_none());
    assert_eq!(
        wire.get("needs_bytes"),
        needs_bytes.map(Value::from).as_ref()
    );
}

fn assert_tasks(answer: &Answer, wire: &Value, expected: &[(&str, &str, u64)]) {
    assert_eq!(answer.todo.len(), expected.len());
    let rows = wire["todo"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for ((task, row), &(code, group, count)) in answer.todo.iter().zip(rows).zip(expected) {
        assert_eq!(task.code, code);
        assert_eq!(task.group_for_reader(), group);
        assert_eq!(task.values.get("count"), Some(&CauseValue::count(count)));
        assert_eq!(
            row,
            &json!({"code": code, "group": group, "values": {"count": count}})
        );
    }
}

struct SummaryFixture {
    destination: EncryptedStore,
    source: StorageDescriptor,
    context: RestoreRunContext,
    key: RecoveryKey,
    wrap: WrapRead,
    _root: TestTempDir,
}

impl SummaryFixture {
    fn new(damaged: u32, with_restored_item: bool) -> Self {
        let root = TestTempDir::new(format!("restore-answer-{}-{damaged}", std::process::id()));
        let source_root = root.join("disposable-source");
        let destination_root = root.join("disposable-destination");
        std::fs::create_dir(&source_root).unwrap();
        std::fs::create_dir(&destination_root).unwrap();
        let source_path = source_root.join("store.db");
        let source = descriptor(&source_path);
        let master = MasterKey::from_bytes([32; 32]);
        let source_vault = open_vault(&source, MasterKey::from_bytes([32; 32]));
        if with_restored_item {
            let record = VaultRecord::new_static(
                CredentialKind::Opaque,
                "synthetic-provenance",
                b"synthetic-private-value".to_vec(),
                None,
            );
            source_vault.create(ITEM, &record).unwrap();
        }
        let key = RecoveryKey::new([45; 32]);
        write_wrap_file(&source_root, &key, &master).unwrap();
        let wrap = read_wrap_file(&source_root, master.key_id()).unwrap();
        drop(source_vault);

        // Use the real restore visitor to produce both full counts and a bounded list.
        // These synthetic corrupt rows have no payload to open.
        if damaged > 0 {
            let db = rusqlite::Connection::open(&source_path).unwrap();
            db.execute(
                "WITH RECURSIVE items(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM items WHERE n < ?1)
                 INSERT INTO credentials (credential_id, record_version, key_id, state, envelope,
                                          updated_at_ms, created_at_ms)
                 SELECT 'opaque:synthetic-damaged-' || n, 1, ?2, 'corrupt', x'', 1, 1 FROM items",
                rusqlite::params![damaged, master.key_id().to_hex()],
            )
            .unwrap();
        }

        let destination = open_vault(
            &descriptor(&destination_root.join("store.db")),
            MasterKey::from_bytes([34; 32]),
        );
        let context = RestoreRunContext::new(
            RestoreRunId::new(RUN).unwrap(),
            RestorePlanDigest::from_hex(&"11".repeat(32)).unwrap(),
            RestoreDocumentDigest::from_hex(&"22".repeat(32)).unwrap(),
            Some(RestoreMachineId::new("synthetic-old-machine").unwrap()),
            RestoreMachineId::new("synthetic-new-machine").unwrap(),
            RestoreModulePrefixes::new(Default::default()).unwrap(),
        )
        .unwrap();
        Self {
            destination,
            source,
            context,
            key,
            wrap,
            _root: root,
        }
    }

    fn run(&self, mode: RestoreMode) -> RestoreReport {
        self.destination
            .restore_running_vault(&self.source, &self.wrap, &self.key, &self.context, mode)
            .unwrap()
    }
}

fn descriptor(db: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_str().unwrap().into(),
        },
    }
}

fn open_vault(descriptor: &StorageDescriptor, key: MasterKey) -> EncryptedStore {
    let sqlite = open_ready_sqlite(descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    EncryptedStore::open(sqlite, key).unwrap()
}
