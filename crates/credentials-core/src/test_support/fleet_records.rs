//! Signed fleet-record fixtures for tests in the vault and its carrier.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
pub use cingulate_grant::Decision;
use cingulate_grant::{
    hour_grant, Action, Effect, GrantInput, GrantPayload, Holder, RecordFacts, Resource,
    ResourceKind, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_records::{self as records, Cancel, Computers, KeyBook, Record, Signer};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use ring::signature::Ed25519KeyPair;
use serde_json::Value;

use crate::store::fleet_records::RecordKey;

pub fn device_history(book: &impl KeyBook, fingerprint: &str) -> Option<(u64, Option<u64>)> {
    book.device(fingerprint)
        .map(|key| (key.registered_at_ms, key.removed_after))
}

/// Sign the reserved hour from the permanent option covering the requesting agent without workers.
pub fn signed_filed_hour(
    record: &[u8],
    payload: &[u8],
    reserved_id: &str,
    issued_at_ms: i64,
    key: &SigningKey,
) -> Vec<u8> {
    let Record::Grant(base) = Record::decode(record).unwrap() else {
        panic!("expected a grant record");
    };
    let Computers::Listed(computers) = &base.computers else {
        panic!("expected a grant naming the requesting computer");
    };
    let payload = GrantPayload::decode(
        payload,
        RecordFacts {
            id: &base.id,
            computers,
            payload_digest: &base.payload_digest,
            issued_at_ms: i64::try_from(base.issued_at_ms).unwrap(),
        },
    )
    .unwrap();
    let (hour, payload) = hour_grant(&base, &payload, reserved_id, issued_at_ms).unwrap();
    sign_filed_grant(
        &Record::Grant(hour).canonical_bytes().unwrap(),
        payload.canonical_bytes(),
        key,
    )
}

pub fn action(id: &str, version: &str) -> Action {
    let bytes: &[u8] = match version {
        "v1" => {
            include_bytes!("../../../../test-vectors/github-vocabulary-v1/github-vocabulary.json")
        }
        "v1.3" => {
            include_bytes!("../../../../test-vectors/github-vocabulary-v1.3/github-vocabulary.json")
        }
        _ => {
            include_bytes!("../../../../test-vectors/github-vocabulary-v1.1/github-vocabulary.json")
        }
    };
    let document: Value = serde_json::from_slice(bytes).unwrap();
    let action = document["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == id)
        .unwrap();
    Action {
        id: id.into(),
        definition_digest: action["definition_digest"].as_str().unwrap().into(),
        label: action["label"].as_str().unwrap().into(),
        effect: match action["effect"].as_str().unwrap() {
            "read" => Effect::Read,
            "change" => Effect::Change,
            "send" => Effect::Send,
            _ => panic!(),
        },
    }
}

/// A bot row as the vault's own grant cards carry it: every action group on one repository.
pub fn bot_row(agent_id: &str, app_id: &str, repository: &str) -> RowInput {
    RowInput {
        holder: Holder::Agent {
            agent_id: agent_id.into(),
            workers: None,
        },
        subject: Subject {
            kind: SubjectKind::Bot,
            id: format!("github_app:{app_id}"),
            destination: None,
        },
        resource: Some(Resource {
            kind: ResourceKind::Repository,
            key: format!("github:{repository}"),
            label: repository.into(),
        }),
        actions: Vec::new(),
        methods: None,
        groups: crate::agent_policy::github_vocabulary::DEFAULT_GITHUB_VOCABULARY
            .migration_groups()
            .map(|group| group.grant_group())
            .collect(),
    }
}

pub fn grant_input(grant_id: String, machine: &str) -> GrantInput {
    GrantInput {
        grant_id,
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent_example_a".into(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Bot,
                id: "github_app:20418".into(),
                destination: None,
            },
            resource: Some(Resource {
                kind: ResourceKind::Repository,
                key: "github:example-org/demo".into(),
                label: "example-org/demo".into(),
            }),
            actions: vec![action("github.actions.job_log", "v1")],
            methods: None,
            groups: Vec::new(),
        }],
        computers: vec![machine.into()],
        expires_at_ms: None,
        replaces: Vec::new(),
    }
}

pub fn grant(input: GrantInput, fleet_id: &str, issued: u64, until: u64) -> (Record, Vec<u8>) {
    let payload = GrantPayload::encode(input.clone(), issued as i64).unwrap();
    (
        Record::Grant(records::Grant {
            id: input.grant_id,
            fleet_id: fleet_id.into(),
            issuer: input.issuer,
            computers: Computers::Listed(input.computers),
            payload_digest: payload.payload_digest(),
            issued_at_ms: issued,
            deliver_until_ms: until,
        }),
        payload.canonical_bytes().to_vec(),
    )
}

pub fn signed(
    record: &Record,
    payload: Option<&[u8]>,
    signer: &Signer,
    key: &SigningKey,
) -> Vec<u8> {
    let signature: Signature = key.sign(&records::signing_input(record, signer));
    records::encode_container(record, signer, signature.to_der().as_bytes(), payload).unwrap()
}

/// Put the grants in these containers under one signature by `key`, as a device does for a
/// card with several signed things. `documents` are the digests of what else it signs with
/// them. Every other member of a container stays as it is.
pub fn sign_as_list(containers: &[&[u8]], documents: &[String], key: &SigningKey) -> Vec<Vec<u8>> {
    let signer = Signer::Device {
        fingerprint: records::fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let grants: Vec<(Record, Vec<u8>)> = containers
        .iter()
        .map(|container| {
            let container: Value = serde_json::from_slice(container).unwrap();
            (
                serde_json::from_value(container["record"].clone()).unwrap(),
                URL_SAFE_NO_PAD
                    .decode(container["payload"].as_str().unwrap())
                    .unwrap(),
            )
        })
        .collect();
    let mut digests = documents.to_vec();
    digests.extend(
        grants
            .iter()
            .map(|(record, _)| record.canonical_digest().unwrap()),
    );
    digests.sort();
    let signature: Signature = key.sign(&records::list_signing_input(&digests, &signer).unwrap());
    grants
        .iter()
        .map(|(record, payload)| {
            records::encode_list_container(
                record,
                &signer,
                &digests,
                signature.to_der().as_bytes(),
                Some(payload),
            )
            .unwrap()
        })
        .collect()
}

/// Sign the exact unsigned record and payload stored for a filed grant card.
pub fn sign_filed_grant(record_bytes: &[u8], payload: &[u8], key: &SigningKey) -> Vec<u8> {
    let record = Record::decode(record_bytes).unwrap();
    assert!(matches!(record, Record::Grant(_)));
    let signer = Signer::Device {
        fingerprint: records::fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    signed(&record, Some(payload), &signer, key)
}

pub fn device_grant(
    input: GrantInput,
    fleet: &str,
    issued: u64,
    until: u64,
    key: &SigningKey,
) -> (RecordKey, Vec<u8>) {
    let id = input.grant_id.clone();
    let (record, payload) = grant(input, fleet, issued, until);
    let signer = Signer::Device {
        fingerprint: records::fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let bytes = signed(&record, Some(&payload), &signer, key);
    let digest = records::fingerprint(&record.canonical_bytes().unwrap());
    (RecordKey { id, digest }, bytes)
}

pub fn device_revoke(
    id: String,
    fleet: &str,
    grant_id: String,
    issued_at_ms: u64,
    key: &SigningKey,
) -> Vec<u8> {
    device_revoke_in_scope(id, fleet, grant_id, issued_at_ms, Computers::Fleet, key).1
}

/// Canonical record and signed container for a test intent that targets one computer.
pub fn device_revoke_for_computer(
    id: String,
    fleet: &str,
    grant_id: String,
    issued_at_ms: u64,
    computer: &str,
    key: &SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    device_revoke_in_scope(
        id,
        fleet,
        grant_id,
        issued_at_ms,
        Computers::Listed(vec![computer.into()]),
        key,
    )
}

fn device_revoke_in_scope(
    id: String,
    fleet: &str,
    grant_id: String,
    issued_at_ms: u64,
    computers: Computers,
    key: &SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let record = Record::Revoke(records::Revoke {
        id,
        fleet_id: fleet.into(),
        issuer: "claustrum".into(),
        computers,
        issued_at_ms,
        cancels: vec![Cancel::Grant {
            grant_id,
            row_key: None,
            action_id: None,
        }],
    });
    let signer = Signer::Device {
        fingerprint: records::fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    (
        record.canonical_bytes().unwrap(),
        signed(&record, None, &signer, key),
    )
}

pub fn signed_peer_revoke(
    id: String,
    fleet_id: &str,
    box_id: &str,
    grant_id: String,
    issued_at_ms: u64,
    pair: &Ed25519KeyPair,
) -> (RecordKey, Vec<u8>) {
    let record = Record::Revoke(records::Revoke {
        id: id.clone(),
        fleet_id: fleet_id.into(),
        issuer: "claustrum".into(),
        computers: Computers::Fleet,
        issued_at_ms,
        cancels: vec![Cancel::Grant {
            grant_id,
            row_key: None,
            action_id: None,
        }],
    });
    let signer = Signer::Computer {
        box_id: box_id.into(),
    };
    let signature = pair.sign(&records::signing_input(&record, &signer));
    let bytes = records::encode_container(&record, &signer, signature.as_ref(), None).unwrap();
    let digest = records::fingerprint(&record.canonical_bytes().unwrap());
    (RecordKey { id, digest }, bytes)
}
