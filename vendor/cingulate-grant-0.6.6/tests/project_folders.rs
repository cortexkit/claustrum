//! Project holders in permissions and refusals: folder spellings, row keys and
//! what a refusal covers.

use cingulate_grant::{
    covers, paths, valid_row_key, AccessRequest, Covers, Decision, DenyAction, DenyComputers,
    DenyHolder, DenyInput, DenyPayload, DenyRecordFacts, DenyRowInput, DenySubject, Effect,
    GrantInput, GrantPayload, Holder, RecordFacts, Refusal, RequestedSubject, RowInput, Subject,
    SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GRANT_ID: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const DENY_ID: &str = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";
const ISSUER: &str = "example-guard";
const COMPUTER: &str = "10000000000000000000000000000000";
const ISSUED: i64 = 1_799_999_999_000;
const FIELD: &str = "rows[0].holder.project_root";

fn grant_value(root: &str) -> Value {
    json!({
        "kind": "grant-payload/v1",
        "grant_id": GRANT_ID,
        "issuer": ISSUER,
        "decision": "use",
        "rows": [{
            "holder": {"kind": "project", "project_root": root},
            "subject": {"kind": "ability", "id": "browser"},
            "actions": [{
                "id": "browser.browse",
                "definition_digest": "de".repeat(32),
                "label": "Browse",
                "effect": "change",
            }],
        }],
        "computers": [COMPUTER],
        "expires_at_ms": null,
        "replaces": [],
    })
}

fn deny_value(root: &str) -> Value {
    json!({
        "kind": "deny-payload/v1",
        "deny_id": DENY_ID,
        "issuer": ISSUER,
        "computers": "fleet",
        "rows": [{
            "holder": {"kind": "project", "project_root": root},
            "subject": {"kind": "ability", "id": "browser"},
            "actions": [{"id": "browser.browse", "label": "Browse"}],
        }],
    })
}

fn decode_grant(value: &Value) -> Result<GrantPayload, Refusal> {
    let bytes = serde_jcs::to_vec(value).unwrap();
    GrantPayload::decode(
        &bytes,
        RecordFacts {
            id: GRANT_ID,
            computers: &[COMPUTER.into()],
            payload_digest: &format!("{:x}", Sha256::digest(&bytes)),
            issued_at_ms: ISSUED,
        },
    )
}

fn decode_deny(value: &Value) -> Result<DenyPayload, Refusal> {
    let bytes = serde_jcs::to_vec(value).unwrap();
    DenyPayload::decode(
        &bytes,
        DenyRecordFacts {
            id: DENY_ID,
            issuer: ISSUER,
            computers: &DenyComputers::Fleet,
            payload_digest: &format!("{:x}", Sha256::digest(&bytes)),
        },
    )
}

fn assert_both_accept(root: &str) {
    let grant = decode_grant(&grant_value(root)).unwrap_or_else(|e| panic!("grant {root:?}: {e}"));
    assert_eq!(
        grant.rows()[0].holder(),
        &Holder::Project {
            project_root: root.into()
        }
    );
    let deny = decode_deny(&deny_value(root)).unwrap_or_else(|e| panic!("deny {root:?}: {e}"));
    assert_eq!(
        deny.rows()[0].holder(),
        &DenyHolder::Project {
            project_root: root.into()
        }
    );
    assert_eq!(grant.rows()[0].row_key(), deny.rows()[0].row_key());
    assert!(valid_row_key(grant.rows()[0].row_key()));
}

fn assert_both_refuse(root: &str, case: &str) {
    for error in [
        decode_grant(&grant_value(root)).expect_err(case),
        decode_deny(&deny_value(root)).expect_err(case),
    ] {
        assert_eq!(
            (error.code, error.field.as_str()),
            ("invalid_field", FIELD),
            "{case}: {root:?}"
        );
    }
    // The encoders refuse the same holder rather than minting bytes the decoder
    // would refuse.
    let grant_input = GrantInput {
        grant_id: GRANT_ID.into(),
        issuer: ISSUER.into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Project {
                project_root: root.into(),
            },
            subject: Subject {
                kind: SubjectKind::Ability,
                id: "browser".into(),
                destination: None,
            },
            resource: None,
            actions: vec![cingulate_grant::Action {
                id: "browser.browse".into(),
                definition_digest: "de".repeat(32),
                label: "Browse".into(),
                effect: Effect::Change,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER.into()],
        expires_at_ms: None,
        replaces: vec![],
    };
    let error = GrantPayload::encode(grant_input, ISSUED).expect_err(case);
    assert_eq!((error.code, error.field.as_str()), ("invalid_field", FIELD));
    let deny_input = DenyInput {
        deny_id: DENY_ID.into(),
        issuer: ISSUER.into(),
        computers: DenyComputers::Fleet,
        rows: vec![DenyRowInput {
            holder: DenyHolder::Project {
                project_root: root.into(),
            },
            subject: DenySubject {
                kind: SubjectKind::Ability,
                id: "browser".into(),
            },
            resource: None,
            actions: Some(vec![DenyAction {
                id: "browser.browse".into(),
                label: "Browse".into(),
            }]),
        }],
    };
    let error = DenyPayload::encode(deny_input).expect_err(case);
    assert_eq!((error.code, error.field.as_str()), ("invalid_field", FIELD));
}

#[test]
fn canonical_windows_project_folders_decode_in_grants_and_denies() {
    for root in [
        r"C:\Users\zoe\demo",
        r"C:\",
        r"\\server\share\demo",
        r"\\server\share",
        r"C:\Users\zoe\Größe demo",
        r"\\10.0.0.7\C$\zoe demo",
    ] {
        assert_both_accept(root);
    }
    let long = format!(r"C:\{}", "a".repeat(1021));
    assert_eq!(long.len(), 1024);
    assert_both_accept(&long);
}

#[test]
fn slash_project_roots_keep_their_exact_old_rule() {
    for root in [
        "/",
        "/work/demo",
        r"/home/zoe/a\b:c",
        "/home//zoe/../report.txt/",
        &format!("/{}", "a".repeat(1023)),
    ] {
        assert_both_accept(root);
    }
    assert_both_refuse(&format!("/{}", "a".repeat(1024)), "slash-path-1025-bytes");
    assert_both_refuse("/work/\0demo", "slash-path-with-nul");
}

#[test]
fn a_small_drive_letter_is_refused_in_a_payload() {
    // A program may report `c:\…` for a folder, and `covers` reads it, but a
    // signed text has one spelling and the decoder repairs nothing.
    for root in [r"c:\demo", r"c:\Users\zoe\demo", r"c:\", r"z:\Users\zoe"] {
        assert_both_refuse(root, "small-drive-letter");
        assert!(!valid_row_key(&format!("project:{root}|ability:browser|*")));
    }
}

#[test]
fn dot_dot_is_refused_in_a_windows_project_root() {
    for root in [
        r"C:\a\..\b",
        r"C:\a\..",
        r"C:\..\a",
        r"\\server\share\..\demo",
        r"C:\a\.\b",
        r"C:\.\demo",
    ] {
        assert_both_refuse(root, "dot-part");
        assert!(!valid_row_key(&format!("project:{root}|ability:browser|*")));
    }
}

#[test]
fn noncanonical_windows_project_roots_are_refused_at_the_same_field() {
    for root in [
        "C:/demo",
        r"c:\demo",
        "C:demo",
        r"C:\demo\",
        r"C:\a\..\b",
        r"\\?\C:\demo",
        r"\\server",
        r"C:\demo\a:b",
        r"C:\demo:1",
        r"\\server\share\a:b",
        "C:",
        r"\\",
        r"\\.\PhysicalDrive0",
        r"\\server\share\",
        r"Users\zoe\demo",
        "",
        "C:\\a\0b",
        &format!(r"C:\{}", "a".repeat(1022)),
    ] {
        assert_both_refuse(root, root);
        assert!(
            !valid_row_key(&format!("project:{root}|ability:browser|*")),
            "{root:?}"
        );
    }
}

#[test]
fn a_project_row_key_keeps_the_backslash_and_drive_colon() {
    for (root, expected_key) in [
        (
            r"C:\Users\zoe\demo",
            r"project:C:\Users\zoe\demo|ability:browser|*",
        ),
        (r"C:\", r"project:C:\|ability:browser|*"),
        (
            r"\\server\share\demo",
            r"project:\\server\share\demo|ability:browser|*",
        ),
        // `|`, `%` and `*` still escape in one pass; `\` and `:` never do.
        (
            r"C:\Users\zoe\100%|*",
            r"project:C:\Users\zoe\100%25%7C%2A|ability:browser|*",
        ),
        (
            r"C:\Users\zoe\Größe demo",
            r"project:C:\Users\zoe\Größe demo|ability:browser|*",
        ),
        (
            r"/home/zoe/a\b:c",
            r"project:/home/zoe/a\b:c|ability:browser|*",
        ),
        ("/work/demo", "project:/work/demo|ability:browser|*"),
    ] {
        assert_both_accept(root);
        let grant = decode_grant(&grant_value(root)).unwrap();
        let deny = decode_deny(&deny_value(root)).unwrap();
        assert_eq!(grant.rows()[0].row_key(), expected_key, "{root}");
        assert_eq!(deny.rows()[0].row_key(), expected_key, "{root}");
        assert!(valid_row_key(expected_key), "{expected_key}");
    }
}

#[test]
fn two_case_spellings_of_one_windows_project_have_different_row_keys() {
    for (first, second) in [
        (r"C:\Src\App", r"C:\src\app"),
        (r"\\Server\share", r"\\server\SHARE"),
    ] {
        assert!(paths::same_place(first, second));
        let first_key = decode_grant(&grant_value(first)).unwrap().rows()[0]
            .row_key()
            .to_owned();
        let second_key = decode_grant(&grant_value(second)).unwrap().rows()[0]
            .row_key()
            .to_owned();
        assert_ne!(first_key, second_key);
        assert!(valid_row_key(&first_key) && valid_row_key(&second_key));
    }
}

fn project_deny(root: &str) -> DenyPayload {
    decode_deny(&deny_value(root)).unwrap()
}

fn covers_root(deny: &DenyPayload, root: Option<&str>) -> Covers {
    covers(
        deny,
        &AccessRequest {
            agent_id: "agent-cedar",
            project_root: root,
            subject: RequestedSubject {
                kind: SubjectKind::Ability,
                id: "browser",
            },
            resource: None,
            action_id: "browser.browse",
        },
    )
}

#[test]
fn a_refusal_covers_another_case_spelling_of_a_windows_project() {
    for (refused, requested) in [
        (r"C:\Src\App", r"c:\src\app"),
        (r"C:\Src\App", r"C:\src\APP"),
        (r"C:\Src\App", r"c:\SRC\App"),
        (r"\\Server\share\Demo", r"\\server\SHARE\demo"),
        (r"C:\", r"c:\"),
    ] {
        let deny = project_deny(refused);
        assert_eq!(
            covers_root(&deny, Some(requested)),
            Covers::Yes,
            "{refused} / {requested}"
        );
    }
}

#[test]
fn a_slash_refusal_compares_project_folders_byte_for_byte() {
    let deny = project_deny("/Src/App");
    assert_eq!(covers_root(&deny, Some("/Src/App")), Covers::Yes);
    for other in ["/src/app", "/SRC/APP", "/Src/app", "/Src/App/"] {
        assert_eq!(
            covers_root(&deny, Some(other)),
            Covers::No,
            "/Src/App / {other}"
        );
    }
    assert_eq!(
        covers_root(&project_deny("/work/garden"), Some("/work/../work/garden")),
        Covers::No
    );
}

#[test]
fn a_windows_refusal_covers_only_the_one_folder() {
    let deny = project_deny(r"C:\Src\App");
    for other in [
        r"C:\Src\App\sub",
        r"c:\src\app\sub",
        r"C:\Src\Other",
        r"c:\src\other",
        r"D:\Src\App",
        r"C:\Src\App-2",
    ] {
        assert_eq!(
            covers_root(&deny, Some(other)),
            Covers::No,
            r"C:\Src\App / {other}"
        );
    }
    assert_eq!(
        covers_root(&project_deny(r"C:\"), Some(r"C:\demo")),
        Covers::No
    );
    assert_eq!(
        covers_root(&deny, Some("/Src/App")),
        Covers::No,
        "a slash path and a drive path name two different places"
    );
    assert_eq!(
        covers_root(&project_deny("/Src/App"), Some(r"C:\Src\App")),
        Covers::No
    );
}

#[test]
fn a_refusal_never_says_no_to_a_folder_it_cannot_read() {
    for refused in [r"C:\Src\App", "/Src/App"] {
        let deny = project_deny(refused);
        assert_eq!(covers_root(&deny, None), Covers::CannotTell);
        for root in [
            "",
            "garden",
            "C:",
            "C:src",
            r"c:src\app",
            r"c:\src\..\app",
            r"C:\Src\App\",
            r"C:\Src\..\App",
            "C:/Src/App",
            "c:/src/app",
            r"\\server",
            r"\\?\C:\Src\App",
            r"\\.\PhysicalDrive0",
            r"C:\Src\App:notes",
            "/Src/\0App",
            r"C:\Src\App\sub\..\..",
        ] {
            assert_eq!(
                covers_root(&deny, Some(root)),
                Covers::CannotTell,
                "{refused} / {root:?}"
            );
        }
        // A certain mismatch in another part still decides the row.
        let request = AccessRequest {
            agent_id: "agent-cedar",
            project_root: Some("not a folder"),
            subject: RequestedSubject {
                kind: SubjectKind::Bot,
                id: "github_app:20418",
            },
            resource: None,
            action_id: "browser.browse",
        };
        assert_eq!(covers(&deny, &request), Covers::No);
    }
}
