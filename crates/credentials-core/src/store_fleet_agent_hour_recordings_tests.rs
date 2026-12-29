use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{hour_grant, GrantPayload, RecordFacts};
use cortexkit_fleet_records::{self as records, Computers, DeviceKey, Grant, KeyBook, Record};
use serde_json::{json, Value};

use crate::store::sha256_hex_of_bytes;

macro_rules! recording {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../credentials-module/tests/fixtures/cingulate/grant-hour-v1/",
            $name
        ))
    };
}

const KEY_CARD: &[u8] = recording!("key-card.json");
const LOGIN_CARD: &[u8] = recording!("login-card-in-its-last-hour.json");
const OTHER_CHOICES: &[u8] = recording!("key-card-other-choices.json");

// The public keys of the synthetic Approvals v0.92.0 signers, stored as uncompressed
// P-256 points in SEC1 format.
const PAIRED_SIGNER: &str =
    "BB4YUy_UdUwC8wQdnHXOszuD_9gax85P6ILMscmLxYlupGwxHE4v9A3ZajZT5uRURdMt_khuztdcepDGoYiBwKM";
const LOCAL_SIGNER: &str =
    "BDrasV1mJWvxXNcWA1s_BBRE5RL-0d1k1Lp1WX0g42bxVG0skKg-uroBWVCZ5fP_u9M4THSU3mdZ_dXmXvrpzGc";
const ROUTES: [(&str, &str); 3] = [
    ("local-desktop", LOCAL_SIGNER),
    ("paired-desktop", PAIRED_SIGNER),
    ("paired-phone", PAIRED_SIGNER),
];

#[test]
fn grant_hour_recordings_match_the_published_checksums() {
    let sums = recording!("SHA256SUMS");
    assert_eq!(
        sha256_hex_of_bytes(sums),
        "ed236949b7c948897ce0ec26c871ddacc173a178188320494b480265e9ada983"
    );
    let files: [(&str, &[u8]); 8] = [
        ("README.md", recording!("README.md")),
        ("answer-refusals.json", recording!("answer-refusals.json")),
        (
            "app-without-the-feature.json",
            recording!("app-without-the-feature.json"),
        ),
        ("filing-refusals.json", recording!("filing-refusals.json")),
        ("key-card-other-choices.json", OTHER_CHOICES),
        ("key-card.json", KEY_CARD),
        ("login-card-in-its-last-hour.json", LOGIN_CARD),
        ("time-refusals.json", recording!("time-refusals.json")),
    ];
    let computed = files.map(|(name, bytes)| format!("{}  {name}\n", sha256_hex_of_bytes(bytes)));
    assert_eq!(std::str::from_utf8(sums).unwrap(), computed.concat());
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn decode(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text(value)).unwrap()
}

fn requester_result(case: &Value) -> &Value {
    &case["requester_get"]["reply"]["result"]
}

fn as_grant(record: &Record) -> &Grant {
    let Record::Grant(grant) = record else {
        panic!("expected a fleet grant")
    };
    grant
}

fn grant_choice(id: &str) -> String {
    format!("grant:{id}")
}

struct RecordedSigner(DeviceKey);

impl KeyBook for RecordedSigner {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        (records::fingerprint(&self.0.public_key) == fingerprint).then(|| self.0.clone())
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

fn verify_container(result: &Value, signer: &str, case: &str) -> (Record, Vec<u8>) {
    let bytes = decode(&result["grant_container_b64url"]);
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    let record = &wire["record"];
    let keys = RecordedSigner(DeviceKey {
        public_key: URL_SAFE_NO_PAD.decode(signer).unwrap(),
        registered_at_ms: 0,
        removed_after: None,
    });
    // The verifier derives the signing input from the actual container, not the
    // unsigned filing, the app projection or the recorded builder output.
    let verified = records::verify(
        &bytes,
        &records::Context {
            expected_kinds: &[records::Kind::Grant],
            fleet_id: text(&record["fleet_id"]),
            machine_id: text(&record["computers"][0]),
            now_ms: record["issued_at_ms"].as_u64().unwrap(),
            keys: &keys,
            first_apply: true,
        },
    )
    .unwrap_or_else(|error| panic!("{case}: signature verification failed: {error:?}"));
    (verified.record, verified.payload.unwrap())
}

fn alternatives(grant: &Value) -> [(Record, &Value); 2] {
    let [first, second] = grant["alternatives"].as_array().unwrap().as_slice() else {
        panic!("expected exactly two permanent alternatives")
    };
    [first, second].map(|entry| {
        (
            Record::decode(&decode(&entry["record_b64url"])).unwrap(),
            entry,
        )
    })
}

fn assert_choices(
    case: &Value,
    filing: &Value,
    hour: &str,
    base: &str,
    workers: &str,
    label: &str,
) {
    let fonso_only = "Covers only this Fonso, not its workers.";
    let includes_workers = "Covers the Fonso and all its workers.";
    let signed = |id, duration, name, workers, detail| {
        json!({
            "id": grant_choice(id), "label": name, "detail": detail, "effect": "grant",
            "grant_id": id, "duration": duration, "workers": workers
        })
    };
    let options = json!([
        {"id": "once", "label": "Once", "detail": fonso_only, "effect": "grant"},
        {"id": "session", "label": "For a day", "detail": fonso_only, "effect": "grant"},
        signed(hour, "hour", "For an hour", false, fonso_only),
        signed(base, "lasting", "Until you revoke it", false, fonso_only),
        signed(workers, "lasting", "Until you revoke it", true, includes_workers),
        {"id": "decline", "label": "Decline", "effect": "decline"}
    ]);
    assert_eq!(
        filing["local_choices"],
        json!(["once", "session"]),
        "{label}"
    );
    let app = &case["get"]["reply"]["result"];
    let requester = requester_result(case);
    assert_eq!(app["options"], options, "{label}: app choices");
    assert_eq!(requester["options"], options, "{label}: requester choices");
    assert_eq!(&requester["grant"], filing, "{label}: requester grant");

    let mut projection = app["grant"].clone();
    for entry in projection["alternatives"].as_array_mut().unwrap() {
        let card = entry.as_object_mut().unwrap().remove("card").unwrap();
        assert!(card.is_object(), "{label}: display card");
    }
    assert_eq!(
        &projection, filing,
        "{label}: app grant without display cards"
    );
}

#[test]
fn recorded_hour_grants_rebuild_both_canonical_byte_strings_on_all_routes() {
    for (name, bytes) in [("key", KEY_CARD), ("login", LOGIN_CARD)] {
        let cards: Value = serde_json::from_slice(bytes).unwrap();
        for (route, signer) in ROUTES {
            let label = format!("{name}/{route}");
            let case = &cards[route];
            let filing = &case["file"]["params"]["grant"];
            let hour_id = text(&filing["hour"]["grant_id"]);
            let from = text(&filing["hour"]["from"]);
            let options = alternatives(filing);
            let (base, entry) = options
                .iter()
                .find(|(record, _)| as_grant(record).id == from)
                .unwrap();
            let base = as_grant(base);
            let workers = options
                .iter()
                .map(|(record, _)| as_grant(record))
                .find(|grant| grant.id != from)
                .unwrap();
            assert_ne!(hour_id, base.id, "{label}");
            assert_ne!(hour_id, workers.id, "{label}");
            assert_choices(case, filing, hour_id, from, &workers.id, &label);

            let requester = requester_result(case);
            let answer = &case["answer"]["params"];
            assert_eq!(requester["state"], "answered", "{label}");
            assert_eq!(answer["choiceId"], grant_choice(hour_id), "{label}");
            assert_eq!(
                requester["answered_choice_id"], answer["choiceId"],
                "{label}"
            );
            let (delivered, delivered_payload) = verify_container(requester, signer, &label);
            let issued_at_ms = as_grant(&delivered).issued_at_ms.try_into().unwrap();
            assert_eq!(
                answer["issuedAtMs"].as_i64().unwrap(),
                issued_at_ms,
                "{label}"
            );

            let Computers::Listed(computers) = &base.computers else {
                panic!("{label}: the source grant must name its computer");
            };
            let payload = GrantPayload::decode(
                &decode(&entry["payload_b64url"]),
                RecordFacts {
                    id: &base.id,
                    computers,
                    payload_digest: &base.payload_digest,
                    issued_at_ms: base.issued_at_ms.try_into().unwrap(),
                },
            )
            .unwrap();
            let (rebuilt, rebuilt_payload) = hour_grant(base, &payload, hour_id, issued_at_ms)
                .unwrap_or_else(|error| panic!("{label}: hour_grant: {error:?}"));
            let built = &case["built"];
            let expected_record = decode(&built["record_b64url"]);
            let expected_payload = decode(&built["payload_b64url"]);
            assert_eq!(
                Record::Grant(rebuilt).canonical_bytes().unwrap(),
                expected_record,
                "{label}: rebuilt record"
            );
            assert_eq!(
                rebuilt_payload.canonical_bytes(),
                expected_payload,
                "{label}: rebuilt payload"
            );
            assert_eq!(
                delivered.canonical_bytes().unwrap(),
                expected_record,
                "{label}: delivered record"
            );
            assert_eq!(
                delivered_payload, expected_payload,
                "{label}: delivered payload"
            );
        }
    }
}

#[test]
fn recorded_other_choices_keep_their_choice_ids_and_permanent_signatures() {
    let cases: Value = serde_json::from_slice(OTHER_CHOICES).unwrap();
    let key_cards: Value = serde_json::from_slice(KEY_CARD).unwrap();
    for (route, signer) in ROUTES {
        let filing = &key_cards[route]["file"]["params"]["grant"];
        let from = text(&filing["hour"]["from"]);
        for choice in ["once", "session", "decline"] {
            let case = &cases[route][choice];
            let result = requester_result(case);
            assert_eq!(&result["grant"], filing, "{route}/{choice}");
            assert_eq!(
                case["answer"]["params"]["choiceId"], choice,
                "{route}/{choice}"
            );
            assert_eq!(result["answered_choice_id"], choice, "{route}/{choice}");
            assert!(
                result.get("grant_container_b64url").is_none(),
                "{route}/{choice}"
            );
        }
        for (record, entry) in alternatives(filing) {
            let id = &as_grant(&record).id;
            let choice = if id == from {
                "until-you-revoke-it"
            } else {
                "until-you-revoke-it-with-workers"
            };
            let label = format!("{route}/{choice}");
            let case = &cases[route][choice];
            let result = requester_result(case);
            assert_eq!(&result["grant"], filing, "{label}");
            assert_eq!(result["state"], "answered", "{label}");
            assert_eq!(
                case["answer"]["params"]["choiceId"],
                grant_choice(id),
                "{label}"
            );
            assert_eq!(result["answered_choice_id"], grant_choice(id), "{label}");
            let (delivered, delivered_payload) = verify_container(result, signer, &label);
            assert_eq!(
                delivered.canonical_bytes().unwrap(),
                decode(&entry["record_b64url"]),
                "{label}: delivered record"
            );
            assert_eq!(
                delivered_payload,
                decode(&entry["payload_b64url"]),
                "{label}: delivered payload"
            );
        }
    }
}
