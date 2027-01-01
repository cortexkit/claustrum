//! Phone deposits share the agent-secret replay namespace but never its envelope or record type.

use super::*;
use crate::agent_secret::SecretError;
use crate::catalog::{
    field_key_provider, ApiKeyProvider, CredentialCategory, FieldKeyProvider, ProviderCatalog,
    TokenKeyProvider,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

const KEY_DEPOSIT_INFO: &[u8] = b"ck-key-deposit/v1";

pub struct KeyDepositEnvelope {
    pub deposit_id: String,
    pub member_id: String,
    pub provider: String,
    pub label: Option<String>,
    pub connect_ref: Option<String>,
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

enum KeyProvider {
    Token(&'static TokenKeyProvider),
    Field(&'static FieldKeyProvider),
    Static(&'static ApiKeyProvider),
}

/// A grammar-checked envelope whose provider was resolved before phone admission.
pub struct KeyDeposit {
    envelope: KeyDepositEnvelope,
    provider: KeyProvider,
    catalog: ProviderCatalog<'static>,
}

impl KeyDeposit {
    pub fn prepare(
        envelope: KeyDepositEnvelope,
        catalog: ProviderCatalog<'static>,
    ) -> Result<Self, Value> {
        let key = &envelope.provider;
        let provider = if let Some(row) = catalog.token_key_provider(key) {
            KeyProvider::Token(row)
        } else if let Some(row) = field_key_provider(key) {
            if envelope.connect_ref.is_some() {
                return Err(permanent("invalid_params"));
            }
            KeyProvider::Field(row)
        } else if let Some(row) = catalog.api_key_provider(key) {
            if row.account_id_prompt.is_some() {
                return Err(permanent("account_id_required"));
            }
            KeyProvider::Static(row)
        } else if catalog.logins.iter().any(|row| row.key == key) {
            return Err(permanent("wrong_provider_mode"));
        } else {
            return Err(permanent("unknown_provider"));
        };
        Ok(Self {
            envelope,
            provider,
            catalog,
        })
    }
}

impl KeyDepositEnvelope {
    fn aad(&self) -> Vec<u8> {
        let mut fields = BTreeMap::from([
            ("deposit_id", self.deposit_id.as_str()),
            ("member_id", self.member_id.as_str()),
            ("provider", self.provider.as_str()),
        ]);
        if let Some(reference) = self.connect_ref.as_deref() {
            fields.insert("connect_ref", reference);
        }
        if let Some(label) = self.label.as_deref() {
            fields.insert("label", label);
        }
        serde_json::to_vec(&fields).expect("a string map always serializes")
    }
}

pub(in crate::store) struct DepositTombstone {
    pub digest: String,
    pub member: String,
    pub incarnation: String,
    pub target: String,
}

pub(in crate::store) const SECRET_REPLACEMENT_TARGET: &str = "agent_secret_replacement";

pub(in crate::store) fn deposit_tombstone(
    conn: &rusqlite::Connection,
    deposit_id: &str,
) -> rusqlite::Result<Option<DepositTombstone>> {
    conn.query_row(
        "SELECT digest, member_id, incarnation, target FROM secret_deposit_tombstones WHERE deposit_id=?1",
        [deposit_id],
        |r| Ok(DepositTombstone { digest: r.get(0)?, member: r.get(1)?, incarnation: r.get(2)?, target: r.get(3)? }),
    ).optional()
}

fn permanent(code: &str) -> Value {
    json!({"error":{"code":code,"class":"permanent"}})
}

fn invalid_field(field: &str) -> Value {
    json!({"error":{"code":"invalid_field","class":"permanent","field":field}})
}

pub fn prepare_token_key_fields(
    provider: &TokenKeyProvider,
    mut fields: Map<String, Value>,
) -> Result<Vec<u8>, Value> {
    if fields.len() != provider.fields.len()
        || provider
            .fields
            .iter()
            .any(|field| !fields.contains_key(field.name))
    {
        return Err(permanent("invalid_fields"));
    }
    let fields = provider
        .fields
        .iter()
        .map(|field| match fields.remove(field.name) {
            Some(Value::String(value)) => Ok((field.name.to_owned(), value)),
            _ => Err(invalid_field(field.name)),
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    match crate::validate_token_key_fields(provider, &fields) {
        Ok(()) => serde_json::to_vec(&fields).map_err(|_| SecretError::StoreError.body()),
        Err(crate::TokenKeyError::InvalidField(field)) => Err(invalid_field(field)),
        Err(crate::TokenKeyError::InvalidFields) => Err(permanent("invalid_fields")),
        Err(crate::TokenKeyError::InvalidTime) => Err(SecretError::StoreError.body()),
    }
}

pub fn prepare_field_key_fields(
    provider: &FieldKeyProvider,
    fields: Map<String, Value>,
) -> Result<Vec<u8>, Value> {
    if fields.len() != provider.fields.len()
        || provider
            .fields
            .iter()
            .any(|field| !fields.contains_key(field.name))
    {
        return Err(permanent("invalid_fields"));
    }
    let values = provider
        .fields
        .iter()
        .map(|field| {
            let value = fields[field.name]
                .as_str()
                .map(str::trim)
                .filter(|value| provider.valid_field(field, value))
                .ok_or_else(|| invalid_field(field.name))?;
            Ok((field.name, value))
        })
        .collect::<Result<BTreeMap<_, _>, Value>>()?;
    // The form order is for display; the payload orders keys by their bytes.
    serde_json::to_vec(&values).map_err(|_| SecretError::StoreError.body())
}

fn decode_fields(plaintext: &[u8]) -> Result<Map<String, Value>, Value> {
    match serde_json::from_slice(plaintext) {
        Ok(Value::Object(fields)) => Ok(fields),
        _ => Err(permanent("invalid_fields")),
    }
}

fn single_key(provider: &ApiKeyProvider, mut fields: Map<String, Value>) -> Result<Vec<u8>, Value> {
    if fields.len() != 1 || !fields.contains_key("key") {
        return Err(permanent("invalid_fields"));
    }
    let Some(Value::String(key)) = fields.remove("key") else {
        return Err(invalid_field("key"));
    };
    let key = provider
        .key_for_storage(&key)
        .map_err(|_| invalid_field("key"))?;
    if key.is_empty() {
        return Err(invalid_field("key"));
    }
    Ok(key.as_bytes().to_vec())
}

impl KeyProvider {
    fn metadata(&self) -> (&str, &[&str], &[CredentialCategory]) {
        match self {
            Self::Token(row) => (row.default_id, row.default_provider_ids, row.categories),
            Self::Field(row) => (row.default_id, &[], row.categories),
            Self::Static(row) => (row.default_id, row.default_provider_ids, row.categories),
        }
    }

    fn record(&self, plaintext: &[u8]) -> Result<VaultRecord, Value> {
        let fields = decode_fields(plaintext)?;
        match self {
            Self::Token(row) => Ok(VaultRecord::new_static(
                CredentialKind::TokenKey,
                "token_key",
                prepare_token_key_fields(row, fields)?,
                None,
            )),
            Self::Field(row) => Ok(VaultRecord::new_static(
                CredentialKind::ApiKey,
                "api_key",
                prepare_field_key_fields(row, fields)?,
                None,
            )),
            Self::Static(row) => {
                let record = VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "api_key",
                    single_key(row, fields)?,
                    None,
                );
                // This is a local format check, not a provider probe inside the writer.
                credentials::refuse_short_term_bedrock_key(&record)
                    .map_err(|_| invalid_field("key"))?;
                Ok(record)
            }
        }
    }
}

impl EncryptedStore {
    pub(super) fn key_deposit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        fingerprint: &str,
        sender: &[u8],
        request: &KeyDeposit,
        now: i64,
        key_created: Option<&mut bool>,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        let d = &request.envelope;
        let member = match phone::self_member(tx) {
            Ok(member) => member,
            Err(error) => return Ok(Err(error)),
        };
        let aad = d.aad();
        let digest = phone::hex(&agent_secret::deposit_digest(
            &d.deposit_id,
            &d.enc,
            &d.ciphertext,
            &aad,
        ));
        if let Some(tombstone) = deposit_tombstone(tx, &d.deposit_id)? {
            if matches!(
                tombstone.target.as_str(),
                "agent_secret" | SECRET_REPLACEMENT_TARGET
            ) || tombstone.digest != digest
                || tombstone.member != member
            {
                return Ok(Err(SecretError::DepositConflict));
            }
            let live: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id=?1 AND incarnation=?2)",
                rusqlite::params![tombstone.target, tombstone.incarnation],
                |r| r.get(0),
            )?;
            if !live {
                return Ok(Err(SecretError::DepositConflict));
            }
            return Ok(Ok(
                json!({"id":tombstone.target,"incarnation":tombstone.incarnation}),
            ));
        }
        if d.member_id != member {
            return Ok(Err(SecretError::NotFound));
        }
        let deposit_key = match self.secret_deposit_record_conn(tx) {
            Ok(record) => record,
            Err(error) => return Ok(Err(phone::deposit_key_error(error))),
        };
        let Ok(pem) = std::str::from_utf8(deposit_key.payload.expose()) else {
            return Ok(Err(SecretError::SecretSetupIncomplete));
        };
        if crate::kem::parse_pkcs8_pem(pem).is_err() {
            return Ok(Err(SecretError::SecretSetupIncomplete));
        }
        let plaintext =
            match crate::kem::open_auth(pem, sender, &d.enc, &d.ciphertext, KEY_DEPOSIT_INFO, &aad)
            {
                Ok(bytes) => crate::secret::Secret::new(bytes),
                Err(_) => return Ok(Err(SecretError::NotFound)),
            };
        let record = match request.provider.record(plaintext.expose()) {
            Ok(record) => record,
            Err(refusal) => return Ok(Ok(refusal)),
        };
        let (default_id, provider_ids, categories) = request.provider.metadata();
        let id = match &d.label {
            Some(label) => format!("{default_id}:{label}"),
            None => default_id.to_owned(),
        };
        if let Some(reference) = d.connect_ref.as_deref() {
            if self.new_flow_key_connect_ref_bound(
                tx,
                request.catalog,
                &id,
                record.kind,
                reference,
            )? {
                return Ok(Ok(permanent("connect_ref_bound")));
            }
        }
        let mut categories = categories
            .iter()
            .map(|category| category.as_str().to_owned())
            .collect::<Vec<_>>();
        categories.sort_unstable();
        categories.dedup();
        // `connect.describe` told the phone beforehand whether the voice-and-media group stays out.
        crate::settings::MediaKeysForNewKeys::filter_defaults(tx, &mut categories, None)?;
        match self.insert_prepared_record_in_tx(tx, &id, &record, now, Some(&categories))? {
            Ok(()) => {}
            Err(StoreOpError::AlreadyExists) => return Ok(Ok(permanent("exists"))),
            Err(_) => return Err(rusqlite_err("catalog key deposit insert failed")),
        }
        for provider_id in provider_ids {
            tx.execute(
                "INSERT INTO credential_provider_ids (credential_id, provider_id) VALUES (?1, ?2)",
                rusqlite::params![id, provider_id],
            )?;
        }
        if let (Some(label), true) = (&d.label, sync::sync_schema_present(tx)?) {
            tx.execute(
                "INSERT INTO sync_credential_labels (credential_id, label) VALUES (?1, ?2)",
                rusqlite::params![id, label],
            )?;
        }
        self.sync_local_create_tx(tx, SyncName::Credential(&id))?;
        let incarnation: String = tx.query_row(
            "SELECT incarnation FROM credentials WHERE credential_id=?1",
            [&id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO secret_deposit_tombstones (deposit_id,digest,member_id,incarnation,target) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![d.deposit_id, digest, member, incarnation, id],
        )?;
        let actor = format!("fed-phone:{fingerprint}");
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::Put,
                credential_id: Some(id.clone()),
                payload_hash: Some(hex32(&audit::payload_fingerprint(
                    &self.audit_key,
                    record.payload.expose(),
                ))),
                actor: actor.clone(),
                alarm: None,
            },
        )?;
        if let Some(reference) = d.connect_ref.as_deref() {
            self.bind_created_flow_entry_in_tx(tx, request.catalog, &id, reference, &actor)?;
        }
        if let Some(created) = key_created {
            *created = matches!(request.provider, KeyProvider::Field(_));
        }
        Ok(Ok(json!({"id":id,"incarnation":incarnation})))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_phone_deposit_stores_the_basic_pair_encoded() {
        let provider = KeyProvider::Static(
            crate::catalog::PROVIDER_CATALOG
                .api_key_provider("d-id")
                .unwrap(),
        );
        let record = provider
            .record(br#"{"key":"  example:fixture  "}"#)
            .unwrap();
        assert!(record.payload.expose() == b"ZXhhbXBsZTpmaXh0dXJl");
        assert_eq!(
            provider.record(br#"{"key":"example:"}"#).err(),
            Some(invalid_field("key"))
        );
    }

    #[test]
    fn media_phone_deposit_uses_the_recorded_choice() {
        use crate::settings::{MediaKeysForNewKeys, SafetySettings};
        use crate::store::sync_local::tests::{count, item_meta, item_value, stop_audit};
        const FINGERPRINT: &str = "00000000000000000000000000000011";
        const MEMBER: &str = "fed-computer:00000000000000000000000000000011";
        let (_root, store) = crate::store::taxonomy_tests::rig("phone-media-choice", 57);
        store.ensure_secret_deposit_key().unwrap();
        store
            .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
        let sender = crate::kem::generate_key().unwrap();
        let (sender_pub, _) = crate::kem::public_half(&sender).unwrap();
        let vault_pub = store.secret_deposit_public_key().unwrap().public_key;
        for (setting, label, deposit_id, expected) in [
            (
                MediaKeysForNewKeys::Automatic,
                "auto",
                "01ARZ3NDEKTSV4RRFFQ69G5FAW",
                &["media-provider"][..],
            ),
            (
                MediaKeysForNewKeys::Ask,
                "ask",
                "01ARZ3NDEKTSV4RRFFQ69G5FAX",
                &[][..],
            ),
        ] {
            store
                .record_safety_raises(SafetySettings {
                    media_keys_for_new_keys: setting,
                    ..SafetySettings::default()
                })
                .unwrap();
            let mut envelope = KeyDepositEnvelope {
                deposit_id: deposit_id.into(),
                member_id: MEMBER.into(),
                provider: "elevenlabs".into(),
                label: Some(label.into()),
                connect_ref: None,
                enc: vec![],
                ciphertext: vec![],
            };
            let (enc, ciphertext) = crate::kem::seal_auth(
                &sender,
                &vault_pub,
                br#"{"key":"fixture-key"}"#,
                KEY_DEPOSIT_INFO,
                &envelope.aad(),
            )
            .unwrap();
            envelope.enc = enc;
            envelope.ciphertext = ciphertext;
            let request = KeyDeposit::prepare(envelope, crate::catalog::PROVIDER_CATALOG).unwrap();
            let id = format!("apikey:elevenlabs:{label}");
            let name = SyncName::Credential(&id);
            let write = || {
                store.fenced_write(|tx| {
                    store.key_deposit_tx(tx, FINGERPRINT, &sender_pub, &request, 1000, None)
                })
            };
            stop_audit(&store, true);
            assert!(write().is_err());
            assert!(matches!(store.get(&id), Err(StoreOpError::NotFound)));
            assert!(item_meta(&store, name).is_none());
            assert_eq!(count(&store, "sync_credential_labels"), 0);
            stop_audit(&store, false);
            let reply = write().unwrap().unwrap();
            // The released iPhone app takes exactly these two members.
            let stored = json!({"id":id,"incarnation":store.credential_incarnation(&id).unwrap()});
            assert_eq!(reply, stored);
            // The phone sends the same deposit again when the answer got lost.
            assert_eq!(write().unwrap().unwrap(), stored);
            assert_eq!(store.categories(&id).unwrap(), expected);
            assert_eq!(item_meta(&store, name).unwrap().1, 1);
            let value = item_value(&store, name);
            assert!(value["categories"] == json!(expected));
            assert!(value["provider_ids"] == json!(store.provider_ids(&id).unwrap()));
            assert!(value["label"] == label);
            store
                .with_raw_writer_mut(|conn| conn.execute_batch("PRAGMA foreign_keys = OFF"))
                .unwrap();
            store
                .remove_audited(&id, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
            assert_eq!(count(&store, "sync_credential_labels"), 0);
            store
                .with_raw_writer_mut(|conn| conn.execute_batch("PRAGMA foreign_keys = ON"))
                .unwrap();
        }
    }

    #[test]
    fn key_deposit_info_aad_and_plaintext_match_independent_hex_vectors() {
        assert_eq!(
            phone::hex(KEY_DEPOSIT_INFO),
            "636b2d6b65792d6465706f7369742f7631"
        );
        let mut envelope = KeyDepositEnvelope {
            deposit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAW".into(),
            member_id: "fed-computer:00000000000000000000000000000011".into(),
            provider: "openai".into(),
            label: None,
            connect_ref: None,
            enc: vec![],
            ciphertext: vec![],
        };
        assert_eq!(phone::hex(&envelope.aad()), concat!(
            "7b226465706f7369745f6964223a22303141525a334e44454b54535634525246465136394735464157222c",
            "226d656d6265725f6964223a226665642d636f6d70757465723a3030303030303030303030303030303030303030303030303030303030303131222c",
            "2270726f7669646572223a226f70656e6169227d",
        ));
        envelope.provider = "appstoreconnect".into();
        envelope.label = Some("work".into());
        envelope.connect_ref = Some("install-card:01".into());
        assert_eq!(phone::hex(&envelope.aad()), concat!(
            "7b22636f6e6e6563745f726566223a22696e7374616c6c2d636172643a3031222c",
            "226465706f7369745f6964223a22303141525a334e44454b54535634525246465136394735464157222c",
            "226c6162656c223a22776f726b222c",
            "226d656d6265725f6964223a226665642d636f6d70757465723a3030303030303030303030303030303030303030303030303030303030303131222c",
            "2270726f7669646572223a2261707073746f7265636f6e6e656374227d",
        ));
        let (pairs, remainder) = b"7b226b6579223a2220203c6b65793e2020227d".as_chunks::<2>();
        assert!(remainder.is_empty());
        let plaintext = pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let openai = crate::catalog::PROVIDER_CATALOG
            .api_key_provider("openai")
            .unwrap();
        let key = single_key(openai, decode_fields(&plaintext).unwrap()).unwrap();
        assert!(key == b"<key>");
    }
}
