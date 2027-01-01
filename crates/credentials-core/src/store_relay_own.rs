//! Names and storage rules for relay credentials owned by this computer.

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, Connection, Transaction};

#[path = "store_relay_own_visibility.rs"]
mod visibility;
pub use visibility::RelayKnowledge;

const OWN_PREFIX: &str = "relay-own:";

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelaySource {
    Github,
    GithubApps,
}

impl RelaySource {
    pub const ALL: [Self; 2] = [Self::Github, Self::GithubApps];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::GithubApps => "github-apps",
        }
    }

    pub const fn own_id(self) -> &'static str {
        match self {
            Self::Github => "relay-own:github",
            Self::GithubApps => "relay-own:github-apps",
        }
    }

    pub const fn shared_id(self) -> &'static str {
        match self {
            Self::Github => "relay:github",
            Self::GithubApps => "relay:github-apps",
        }
    }

    pub fn from_entry_id(id: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|source| id == source.own_id() || id == source.shared_id())
    }
}

pub fn is_relay_own_id(id: &str) -> bool {
    id.starts_with(OWN_PREFIX)
}

pub fn check_relay_own_mutation(id: &str) -> Result<(), StoreOpError> {
    if is_relay_own_id(id) {
        // Never echo an arbitrary suffix supplied as part of a reserved name.
        return Err(StoreOpError::RelayOwnKeyProtected(
            if id == RelaySource::GithubApps.own_id() {
                RelaySource::GithubApps
            } else {
                RelaySource::Github
            },
        ));
    }
    Ok(())
}

/// Identifiers copied from a well-formed relay credential, never its MAC or secret.
#[derive(Clone, Eq, PartialEq)]
pub struct RelayCredentialIds {
    pub account: String,
    pub credential_id: String,
}

impl std::fmt::Debug for RelayCredentialIds {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RelayCredentialIds")
            .field("credential_id", &self.credential_id)
            .finish()
    }
}

impl RelayCredentialIds {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let value = std::str::from_utf8(payload).ok()?.strip_prefix("ckwr_")?;
        let mut parts = value.split('.');
        let (account, credential_id, key, mac, secret) = (
            parts.next()?,
            parts.next()?,
            parts.next()?,
            parts.next()?,
            parts.next()?,
        );
        if parts.next().is_some()
            || !Self::canonical_id(account)
            || !Self::canonical_id(credential_id)
            || !(1..=32).contains(&key.len())
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return None;
        }
        let mut decoded = Zeroizing::new([0u8; 33]);
        for field in [mac, secret] {
            if field.len() != 43
                || URL_SAFE_NO_PAD.decode_slice(field, &mut decoded[..]).ok()? != 32
            {
                return None;
            }
        }
        Some(Self {
            account: account.into(),
            credential_id: credential_id.into(),
        })
    }

    pub fn canonical_id(value: &str) -> bool {
        value.len() == 26
            && matches!(value.as_bytes()[0], b'0'..=b'7')
            && value
                .bytes()
                .all(|byte| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&byte))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayEntry {
    pub version: u64,
    incarnation: String,
    pub ids: Option<RelayCredentialIds>,
}

fn read_entry(
    conn: &Connection,
    key: &MasterKey,
    id: &str,
) -> rusqlite::Result<Option<RelayEntry>> {
    conn.query_row(
        "SELECT record_version, incarnation, state, envelope FROM credentials WHERE credential_id = ?1",
        [id],
        |row| {
            let version = get_sql_uint(row, 0)?;
            let state: String = row.get(2)?;
            let envelope: Vec<u8> = row.get(3)?;
            let ids = (state == "active")
                .then(|| credentials::open_credential_read_only(key, id, sql_i64(version).ok()?, &envelope).ok())
                .flatten()
                .and_then(|bytes| VaultRecord::decode(&bytes).ok())
                .filter(|record| record.kind == CredentialKind::Opaque)
                .and_then(|record| RelayCredentialIds::parse(record.payload.expose()));
            Ok(RelayEntry { version, incarnation: row.get(1)?, ids })
        },
    ).optional()
}

fn unchanged(conn: &Connection, id: &str, expected: Option<&RelayEntry>) -> rusqlite::Result<bool> {
    let current = conn
        .query_row(
            "SELECT record_version, incarnation FROM credentials WHERE credential_id = ?1",
            [id],
            |row| Ok((get_sql_uint::<u64>(row, 0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    Ok(current
        .as_ref()
        .map(|(version, incarnation)| (*version, incarnation.as_str()))
        == expected.map(|entry| (entry.version, entry.incarnation.as_str())))
}

const ACTOR: &str = "relay-key-worker";

impl EncryptedStore {
    pub fn relay_entries(
        &self,
        source: RelaySource,
    ) -> Result<[Option<RelayEntry>; 2], StoreOpError> {
        self.store
            .with_read(|conn| {
                Ok([
                    read_entry(conn, &self.key, source.own_id())?,
                    read_entry(conn, &self.key, source.shared_id())?,
                ])
            })
            .map_err(StoreOpError::from)
    }

    pub fn relay_declared(&self, source: RelaySource) -> Result<bool, StoreOpError> {
        Ok(self.list_declared_grant_sets()?.covers(
            "plexus",
            SelectorKind::Exact,
            source.own_id(),
            GrantOperation::Read,
        ))
    }

    pub fn relay_entry_unchanged(
        &self,
        source: RelaySource,
        own: bool,
        expected: Option<&RelayEntry>,
    ) -> Result<bool, StoreOpError> {
        let id = if own {
            source.own_id()
        } else {
            source.shared_id()
        };
        self.store
            .with_read(|conn| unchanged(conn, id, expected))
            .map_err(StoreOpError::from)
    }

    pub fn relay_journal(&self, source: RelaySource) -> Result<Option<String>, StoreOpError> {
        self.store
            .with_read(|conn| journal(conn, source))
            .map_err(StoreOpError::from)
    }

    pub fn relay_set_journal(
        &self,
        source: RelaySource,
        expected: Option<&RelayEntry>,
        old_request: Option<&str>,
        new_request: Option<&str>,
        retired: Option<&str>,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            if !unchanged(tx, source.own_id(), expected)?
                || journal(tx, source)?.as_deref() != old_request
            {
                return Ok(Err(StoreOpError::RowChanged));
            }
            if let Some(id) = retired {
                audit_remote_end(tx, &self.audit_key, id)?;
            }
            federation_store::write_setting_tx(
                tx,
                &journal_name(source),
                new_request.unwrap_or_default(),
            )?;
            Ok(Ok(()))
        })
    }

    pub fn relay_remove_entry(
        &self,
        source: RelaySource,
        own: bool,
        expected: &RelayEntry,
    ) -> Result<(), StoreOpError> {
        let id = if own {
            source.own_id()
        } else {
            source.shared_id()
        };
        self.fenced_write_or_refuse(|tx| {
            if !unchanged(tx, id, Some(expected))? {
                return Ok(Err(StoreOpError::RowChanged));
            }
            let sync = self.sync_local_before_tx(tx, SyncName::Credential(id))?;
            credentials::remove_credential_rows_tx(self, tx, id)?;
            self.sync_local_finish_tx(tx, sync)?;
            audit_remote_end(
                tx,
                &self.audit_key,
                expected.ids.as_ref().map_or(id, |ids| &ids.credential_id),
            )?;
            if own {
                let mut knowledge = visibility::read_knowledge(tx, source)?;
                knowledge.reported_version = None;
                knowledge.clear_verification();
                visibility::write_knowledge(tx, source, &knowledge)?;
            }
            Ok(Ok(()))
        })
    }

    /// Only the relay worker uses this writer. The source determines the storage name.
    /// A vault from before these keys doesn't know that name, and somebody can go back to it
    /// with `ck upgrade --undo`. The this-computer-only mark, set in the same transaction,
    /// keeps its key sync from sending the secret to other computers.
    pub fn relay_write_own(
        &self,
        source: RelaySource,
        expected: Option<&RelayEntry>,
        payload: Vec<u8>,
    ) -> Result<u64, StoreOpError> {
        self.relay_commit_own(source, expected, payload, None)
    }

    /// Store the new credential and clear the note about its request in the same commit, so
    /// the next look cannot take it for a lost one and revoke it.
    pub fn relay_finish_mint(
        &self,
        source: RelaySource,
        expected: Option<&RelayEntry>,
        payload: Vec<u8>,
        account: &str,
        key_id: &str,
        request_id: &str,
    ) -> Result<u64, StoreOpError> {
        self.relay_commit_own(
            source,
            expected,
            payload,
            Some((account, key_id, request_id)),
        )
    }

    fn relay_commit_own(
        &self,
        source: RelaySource,
        expected: Option<&RelayEntry>,
        payload: Vec<u8>,
        mint: Option<(&str, &str, &str)>,
    ) -> Result<u64, StoreOpError> {
        let record = VaultRecord::new_static(CredentialKind::Opaque, ACTOR, payload, None);
        let ids = RelayCredentialIds::parse(record.payload.expose())
            .ok_or_else(|| StoreOpError::Encode("malformed relay credential".into()))?;
        let id = source.own_id();
        self.fenced_write_or_refuse(|tx| {
            if !unchanged(tx, id, expected)? {
                return Ok(Err(StoreOpError::RowChanged));
            }
            if let Some((account, _, request)) = mint {
                if account != ids.account || journal(tx, source)?.as_deref() != Some(request) {
                    return Ok(Err(StoreOpError::RowChanged));
                }
            }
            let op = if expected.is_some() {
                AuditOp::Overwrite
            } else {
                AuditOp::Put
            };
            let version = match self.write_relay_own_tx(tx, source, expected, record, op)? {
                Ok(version) => version,
                Err(error) => return Ok(Err(error)),
            };
            credentials::audit_invalidation_tx(
                tx,
                &ids.credential_id,
                &self.audit_key,
                AuditCtx::route_admin(op, ACTOR),
            )?;
            if let Some((account, key_id, _)) = mint {
                visibility::verified(tx, source, account, key_id, version)?;
                federation_store::write_setting_tx(tx, &journal_name(source), "")?;
            }
            Ok(Ok(version))
        })
    }

    fn write_relay_own_tx(
        &self,
        tx: &Transaction<'_>,
        source: RelaySource,
        expected: Option<&RelayEntry>,
        mut record: VaultRecord,
        op: AuditOp,
    ) -> rusqlite::Result<Result<u64, StoreOpError>> {
        let id = source.own_id();
        // A consumer reports authentication failure by record version. A recreated key
        // must never reuse the version of a key that a consumer can still report.
        let name = format!("{id}.version");
        let floor = federation_store::read_setting(tx, &name)?
            .map(|value| {
                value
                    .parse::<u64>()
                    .map_err(|_| rusqlite_err("invalid relay record version"))
            })
            .transpose()?
            .unwrap_or(0);
        let version = floor
            .max(expected.map_or(0, |row| row.version))
            .checked_add(1)
            .ok_or_else(|| rusqlite_err("relay record version exhausted"))?;
        record.record_version = version;
        let version_sql = sql_i64(version)?;
        if expected.is_some() {
            let envelope = match self.seal_record(id, &record) {
                Ok(envelope) => envelope,
                Err(error) => return Ok(Err(error)),
            };
            tx.execute(
                "UPDATE credentials SET record_version = ?2, envelope = ?3, state = 'active', updated_at_ms = ?4 WHERE credential_id = ?1",
                params![id, version_sql, envelope, now_ms()],
            )?;
            clear_intent_tx(tx, id)?;
            delete_local_condition_tx(tx, id)?;
            write_token_end_tx(tx, id, &record)?;
        } else if let Err(error) =
            self.insert_prepared_record_in_tx(tx, id, &record, now_ms(), Some(&[]))?
        {
            return Ok(Err(error));
        }
        self.mark_written_credential_tx(tx, id, AuditCtx::route_admin(op, ACTOR))?;
        federation_store::write_setting_tx(tx, &name, &version.to_string())?;
        Ok(Ok(version))
    }
}

fn journal_name(source: RelaySource) -> String {
    format!("{}.journal", source.own_id())
}

fn journal(conn: &Connection, source: RelaySource) -> rusqlite::Result<Option<String>> {
    let value = federation_store::read_setting(conn, &journal_name(source))?
        .filter(|value| !value.is_empty());
    if value.as_ref().is_some_and(|id| !crate::valid_ulid(id)) {
        return Err(rusqlite_err("invalid relay request journal"));
    }
    Ok(value)
}

fn audit_remote_end(tx: &Transaction<'_>, audit_key: &[u8; 32], id: &str) -> rusqlite::Result<()> {
    credentials::audit_invalidation_tx(
        tx,
        id,
        audit_key,
        AuditCtx::route_admin(AuditOp::Remove, ACTOR),
    )
}
