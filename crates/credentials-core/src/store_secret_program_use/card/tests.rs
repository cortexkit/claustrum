use super::*;
use cingulate_statements::{Body, Duration, LocalProgram};

const FIXTURES: &str = "tests/fixtures/cingulate/secret-program-input-v1";
const SUMS_SHA256: &str = "9d1494b7b2e29418829b2b764e1090f4817472f7cded48915aaae29ac6cd724d";

fn pinned_fixture(name: &str) -> Value {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    assert_eq!(
        crate::store::sha256_hex_of_bytes(sums.as_bytes()),
        SUMS_SHA256
    );
    let digest = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find_map(|(digest, file)| (file == name).then_some(digest))
        .unwrap();
    let bytes = std::fs::read(dir.join(name)).unwrap();
    assert_eq!(crate::store::sha256_hex_of_bytes(&bytes), digest, "{name}");
    serde_json::from_slice(&bytes).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

#[test]
fn both_program_statement_versions_and_card_payloads_match_approvals_recordings() {
    let fixtures = pinned_fixture("statements.json");
    let cases = fixtures.as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let name = text(case, "case");
        let recorded = &case["statement"];
        let run = &recorded["run"];
        let scope = AskingScope {
            owner: text(&recorded["scope"], "owner").into(),
            kind: text(&recorded["scope"], "kind").into(),
            scope_ref: text(&recorded["scope"], "ref").into(),
            epoch: recorded["scope"]["epoch"].as_u64().unwrap(),
        };
        let context = ProgramInputCardContext {
            request_id: text(recorded, "request_id"),
            member_id: text(recorded, "member_id"),
            mode: match text(recorded, "v") {
                LOCAL_USE_STATEMENT => UseStatementMode::Forwarded,
                LOCAL_USE_STATEMENT_FLEET => UseStatementMode::Fleet,
                other => panic!("unexpected statement version {other}"),
            },
            scope: &scope,
            agent_id: recorded["agent_id"].as_str(),
            name: text(&recorded["secret"], "name"),
            incarnation: text(&recorded["secret"], "incarnation"),
            expires_at_ms: recorded["request_expires_at_ms"].as_i64().unwrap(),
        };
        let target = serde_json::from_value(json!({
            "use": "program_input",
            "program": run["file"].as_str().unwrap_or_else(|| text(run, "path")),
            "written": run["path"],
            "sha256": run["sha256"],
            "args": run["args"],
            "workdir": recorded["workdir"],
            "start_id": "0123456789abcdef0123456789abcdef",
            "purpose": recorded["purpose"],
            "expects": recorded["expects"],
            "undoable": recorded["undoable"],
        }))
        .unwrap();
        let (statement, card) = context
            .build(&target)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let bytes = URL_SAFE_NO_PAD.decode(text(case, "b64url")).unwrap();
        assert_eq!(statement.bytes(), bytes, "{name}");
        assert_eq!(case["filing"]["method"], "consent.request", "{name}");
        assert_eq!(card, case["filing"]["params"], "{name}");

        let encoded = card["secret_use"]["items"][0]["statement_b64url"]
            .as_str()
            .unwrap();
        let reader = Statement::decode_b64url(encoded).unwrap();
        let Body::LocalProgram(body) = reader.body() else {
            panic!("{name}: expected a local program");
        };
        let LocalProgram::File { run: decoded, .. } = &body.program else {
            panic!("{name}: expected a file");
        };
        assert_eq!(reader.durations(), [Duration::Once], "{name}");
        assert_eq!(decoded.path, text(run, "path"), "{name}");
        assert_eq!(decoded.file.as_deref(), run["file"].as_str(), "{name}");
        assert_eq!(
            json!(decoded.argument_lines()),
            case["argumentLines"],
            "{name}"
        );
    }
}

#[test]
fn the_shared_reader_refuses_each_recorded_bad_statement() {
    let fixtures = pinned_fixture("refusals.json");
    let cases = fixtures.as_array().unwrap();
    assert_eq!(cases.len(), 27);
    for case in cases {
        let name = text(case, "case");
        let item = &case["filing"]["params"]["secret_use"]["items"][0];
        let bytes = URL_SAFE_NO_PAD
            .decode(text(item, "statement_b64url"))
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            case["statement"],
            "{name}"
        );
        let error = Statement::decode(bytes).expect_err(name);
        assert_eq!(error.name(), text(case, "readerError"), "{name}");
    }
}

fn scope() -> AskingScope {
    AskingScope {
        owner: "example".into(),
        kind: "head".into(),
        scope_ref: "cedar".into(),
        epoch: 7,
    }
}

fn context(scope: &AskingScope) -> ProgramInputCardContext<'_> {
    ProgramInputCardContext {
        request_id: "01HF7YAT000000000000000001",
        member_id: "fed-computer:22222222222222222222222222222222",
        mode: UseStatementMode::Fleet,
        scope,
        agent_id: Some("cedar"),
        name: "restic-repo",
        incarnation: "000000000000000000000000000000ab",
        expires_at_ms: 1_700_000_600_000,
    }
}

fn target() -> ProgramInputTarget {
    serde_json::from_value(json!({
        "use": "program_input",
        "program": "/opt/restic/bin/restic",
        "written": "/bin/restic",
        "sha256": "ab".repeat(32),
        "args": ["", "hello \"friend\""],
        "workdir": "/home/cedar",
        "start_id": "0123456789abcdef0123456789abcdef",
        "purpose": "Back up the notebook.",
        "expects": "A snapshot.",
        "undoable": "unknown",
    }))
    .unwrap()
}

#[test]
fn the_builder_refuses_invisible_paths_and_arguments() {
    let scope = scope();
    let context = context(&scope);
    for invisible in ['\u{2800}', '\u{3164}', '\u{fe0f}'] {
        let mut call = target();
        call.args[0].push(invisible);
        for (call, member) in [
            (call, "run.args"),
            (
                {
                    let mut call = target();
                    call.written.push(invisible);
                    call
                },
                "run.path",
            ),
            (
                {
                    let mut call = target();
                    call.program.push(invisible);
                    call
                },
                "run.file",
            ),
            (
                {
                    let mut call = target();
                    call.workdir.push(invisible);
                    call
                },
                "workdir",
            ),
        ] {
            assert_eq!(
                context.build(&call).unwrap_err(),
                ProgramInputCardError::Statement(StatementError::ProgramHidden(member))
            );
        }
    }
}

#[test]
fn the_builder_uses_the_sudo_intent_grammar() {
    let scope = scope();
    let context = context(&scope);
    let mut call = target();
    call.purpose = "Back up the notebook ✏️.".into();
    call.expects = "A snapshot ✔️.".into();
    assert!(context.build(&call).is_ok());

    let expects = std::mem::take(&mut call.expects);
    assert!(context.build(&call).is_ok(), "no result was named");
    call.expects = expects;

    let purpose = std::mem::take(&mut call.purpose);
    assert_eq!(
        context.build(&call).unwrap_err(),
        ProgramInputCardError::Statement(StatementError::ProgramMember("purpose"))
    );
    call.purpose = purpose;

    call.expects.push('\u{202e}');
    assert_eq!(
        context.build(&call).unwrap_err(),
        ProgramInputCardError::Intent(SecretError::InvalidParams)
    );
}
