//! Review and apply a phone's authenticated replacement envelope as a value-only edit.

use super::{
    agent_secret, params, payload_fingerprint, phone, rusqlite_err, Checked, Connection, EditInput,
    EditReceipt, EditTarget, EncryptedStore, SecretEditError, SecretEditOutcome, SecretEditReply,
    SecretEditReview, SecretError, SecretMaterial, SecretScope, StoreOpError, SyncResolveCandidate,
    Transaction,
};
use crate::{
    federation::{ApproverClass, ApproverDevice, ApproverPairing},
    store::{
        hex32, present_sync_items,
        store_agent_secrets::{deposit_tombstone, SECRET_REPLACEMENT_TARGET},
        valid_sync_items, PhoneDeposit,
    },
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepositReplaces {
    pub incarnation: String,
    pub revision: u64,
    #[serde(default, deserialize_with = "present_sync_items")]
    pub items: Option<Vec<SyncResolveCandidate>>,
}

pub struct PhoneDepositReplacement {
    deposit: PhoneDeposit,
    replaces: DepositReplaces,
    aad: Vec<u8>,
}

impl PhoneDepositReplacement {
    pub fn prepare(
        deposit: PhoneDeposit,
        mut replaces: DepositReplaces,
    ) -> Result<Self, SecretError> {
        if !crate::valid_ulid(&deposit.deposit_id) {
            return Err(SecretError::InvalidParams);
        }
        if let Some(items) = &mut replaces.items {
            if !SyncResolveCandidate::valid_count(items.len()) {
                return Err(SecretError::InvalidParams);
            }
            items.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
            if !valid_sync_items(items) {
                return Err(SecretError::InvalidParams);
            }
        }
        let aad = agent_secret::deposit_replace_aad(
            &deposit.deposit_id,
            &deposit.member_id,
            &deposit.name,
            &deposit.scope,
            &replaces.incarnation,
            replaces.revision,
            replaces
                .items
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|item| (item.item_id.as_str(), item.version)),
        )?;
        Ok(Self {
            deposit,
            replaces,
            aad,
        })
    }

    fn target(&self) -> EditTarget<'_> {
        EditTarget {
            name: &self.deposit.name,
            incarnation: &self.replaces.incarnation,
            revision: self.replaces.revision,
            items: self.replaces.items.as_deref(),
        }
    }

    fn receipt<'a>(&'a self, caller: &'a str, key: &[u8; 32]) -> EditReceipt<'a> {
        let envelope = agent_secret::deposit_digest(
            &self.deposit.deposit_id,
            &self.deposit.enc,
            &self.deposit.ciphertext,
            &self.aad,
        );
        EditReceipt {
            caller,
            edit_id: &self.deposit.deposit_id,
            request_mac: payload_fingerprint(key, &envelope),
        }
    }
}

#[cfg(test)]
#[test]
fn secret_edit_replacement_aad_sample() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde_json::{json, Value};

    let rows = [
        json!({"incarnation":"0123456789abcdef0123456789abcdef","revision":7}),
        json!({"incarnation":"0123456789abcdef0123456789abcdef","revision":7,"items":[
            {"item_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":19},
            {"item_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":3},
        ]}),
    ].map(|replaces| {
        let scope = json!({"host":"x.test","path_prefix":"/reports"});
        let deposit = PhoneDeposit {
            deposit_id: "01HF7YAT000000000000000001".into(),
            member_id: "fed-computer:22222222222222222222222222222222".into(),
            name: "reports-key".into(),
            scope: SecretScope::from_input("agent_api_key", &scope, Some("authorization_bearer")).unwrap(),
            enc: Vec::new(),
            ciphertext: Vec::new(),
        };
        let params = json!({"deposit_id":deposit.deposit_id,"member_id":deposit.member_id,
            "name":deposit.name,"kind":"agent_api_key","host":scope["host"],
            "path_prefix":scope["path_prefix"],"location":"authorization_bearer","replaces":replaces});
        let request = PhoneDepositReplacement::prepare(deposit, serde_json::from_value(replaces).unwrap()).unwrap();
        let mut bytes = &request.aad[..];
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            let (len, rest) = bytes.split_at(8);
            let size = usize::try_from(u64::from_le_bytes(len.try_into().unwrap())).unwrap();
            let (field, rest) = rest.split_at(size);
            fields.push(std::str::from_utf8(field).unwrap());
            bytes = rest;
        }
        json!({"params":params,"aad_b64url":URL_SAFE_NO_PAD.encode(&request.aad),"fields":fields})
    });
    let tail = |row: &Value, offset| {
        row["fields"]
            .as_array()
            .unwrap()
            .iter()
            .skip(offset)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(tail(&rows[0], 11), [json!("0")]);
    assert_eq!(
        tail(&rows[1], 11),
        [
            json!("2"),
            json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            json!("3"),
            json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            json!("19")
        ]
    );
    crate::test_support::secret_page::record_secret_edit_sample("deposit-aad.json", json!(rows));
}

pub(super) struct DepositValue<'a> {
    request: &'a PhoneDepositReplacement,
    sender: Vec<u8>,
    pub(super) scope: SecretScope,
}

impl DepositValue<'_> {
    pub(super) fn open(
        &self,
        store: &EncryptedStore,
        conn: &Connection,
    ) -> Result<SecretMaterial, SecretEditError> {
        store
            .open_replacement_material(conn, &self.sender, &self.request.deposit, &self.request.aad)
            .map_err(SecretEditError::Deposit)
    }
}

impl EncryptedStore {
    /// Check the envelope in a read snapshot. Only the edit review crosses the prompt.
    pub fn review_phone_deposit_replacement<G>(
        &self,
        request: &PhoneDepositReplacement,
        device: ApproverDevice<'_>,
        pairing: &ApproverPairing,
        admit: impl FnOnce() -> Result<G, SecretEditError>,
    ) -> Result<SecretEditOutcome, SecretEditError> {
        let checked = self
            .store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let _guard = match admit() {
                    Ok(guard) => guard,
                    Err(error) => return Ok(Err(error)),
                };
                self.check_phone_deposit_replacement(&read, request, device, pairing, None)
            })
            .map_err(StoreOpError::from)??;
        Ok(match checked {
            Checked::Complete(reply) => SecretEditOutcome::Complete(reply),
            Checked::Pending(checked) => SecretEditOutcome::Confirm(Box::new(checked.review)),
        })
    }

    /// Recheck admission and reserve the deposit ID in the same commit as the edit receipt.
    pub fn commit_phone_deposit_replacement<G>(
        &self,
        request: &PhoneDepositReplacement,
        device: ApproverDevice<'_>,
        pairing: &ApproverPairing,
        review: &SecretEditReview,
        admit: impl FnOnce() -> Result<G, SecretEditError>,
    ) -> Result<SecretEditReply, SecretEditError> {
        let mut admission_guard = None;
        self.fenced_write_or_rollback(|tx: &Transaction<'_>| {
            admission_guard = Some(match admit() {
                Ok(guard) => guard,
                Err(error) => return Ok(Err(error)),
            });
            let checked = self.check_phone_deposit_replacement(tx, request, device, pairing, Some(review))?;
            match checked {
                Err(error) => Ok(Err(error)),
                Ok(Checked::Complete(reply)) => Ok(Ok(reply)),
                Ok(Checked::Pending(checked)) => {
                    let digest = hex32(&checked.review.request_mac);
                    let reply = self.write_secret_edit(tx, &request.target(), *checked)?;
                    if let Ok(reply) = &reply {
                        tx.execute(
                            "INSERT INTO secret_deposit_tombstones (deposit_id,digest,member_id,incarnation,target)
                             VALUES (?1,?2,?3,?4,?5)",
                            params![request.deposit.deposit_id, digest, request.deposit.member_id, reply.incarnation, SECRET_REPLACEMENT_TARGET],
                        )?;
                    }
                    Ok(reply)
                }
            }
        }).map_err(StoreOpError::from)?
    }

    fn check_phone_deposit_replacement(
        &self,
        conn: &Connection,
        request: &PhoneDepositReplacement,
        device: ApproverDevice<'_>,
        pairing: &ApproverPairing,
        review: Option<&SecretEditReview>,
    ) -> rusqlite::Result<Result<Checked, SecretEditError>> {
        if device.class != ApproverClass::Phone {
            return Ok(Err(SecretEditError::Deposit(SecretError::NotFound)));
        }
        if !crate::store::secret_edit_init::initialized(conn)? {
            return Err(rusqlite_err("secret edit metadata is not initialized"));
        }
        let caller = device.route_id();
        let receipt = request.receipt(&caller, &self.audit_key);
        let member = match phone::self_member(conn) {
            Ok(member) => member,
            Err(error) => return Ok(Err(SecretEditError::Deposit(error))),
        };
        let Some((sender, _)) = phone::stored_keys(conn, device.fingerprint, &pairing.id)? else {
            return Ok(Err(SecretEditError::Deposit(
                SecretError::PhoneNotRegistered,
            )));
        };
        let existing = receipt.existing(conn)?;
        if let Some(tombstone) = deposit_tombstone(conn, receipt.edit_id)? {
            return Ok(match existing {
                Some((true, reply))
                    if tombstone.target == SECRET_REPLACEMENT_TARGET
                        && tombstone.member == member
                        && tombstone.incarnation == reply.incarnation
                        && tombstone.digest == hex32(&receipt.request_mac) =>
                {
                    Ok(Checked::Complete(reply))
                }
                _ => Err(SecretEditError::Deposit(SecretError::DepositConflict)),
            });
        }
        if existing.is_some() {
            return Ok(Err(SecretEditError::InvalidParams));
        }
        if request.deposit.member_id != member {
            return Ok(Err(SecretEditError::Deposit(SecretError::NotFound)));
        }
        let scope = match request.deposit.scope.canonicalized() {
            Ok(scope) => scope,
            Err(error) => return Ok(Err(error.into())),
        };
        self.check_secret_edit_row(
            conn,
            &request.target(),
            EditInput::Deposit(DepositValue {
                request,
                sender,
                scope,
            }),
            receipt,
            review,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_deposit_orders_the_reviewed_items_and_rejects_duplicates() {
        let deposit = PhoneDeposit {
            deposit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(),
            member_id: "fed-computer:11111111111111111111111111111111".into(),
            name: "reports-key".into(),
            scope: SecretScope::ProgramsOnly,
            enc: vec![],
            ciphertext: vec![],
        };
        let first = SyncResolveCandidate {
            item_id: "a".repeat(32),
            version: 5,
        };
        let second = SyncResolveCandidate {
            item_id: "b".repeat(32),
            version: 13,
        };
        let replaces = |items| DepositReplaces {
            incarnation: "1".repeat(32),
            revision: 1,
            items: Some(items),
        };
        let reversed = PhoneDepositReplacement::prepare(
            deposit.clone(),
            replaces(vec![second.clone(), first.clone()]),
        )
        .unwrap();
        let sorted = PhoneDepositReplacement::prepare(
            deposit.clone(),
            replaces(vec![first.clone(), second.clone()]),
        )
        .unwrap();
        assert_eq!(reversed.aad, sorted.aad);
        assert_eq!(reversed.replaces.items.unwrap(), [first.clone(), second]);
        assert!(matches!(
            PhoneDepositReplacement::prepare(deposit, replaces(vec![first.clone(), first])),
            Err(SecretError::InvalidParams)
        ));
    }
}
