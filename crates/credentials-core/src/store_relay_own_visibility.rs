//! Persist the relay facts that govern scoped serving, without saving any bearer.

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct RelayKnowledge {
    pub off_since_ms: Option<i64>,
    pub reported_version: Option<u64>,
    verified: Option<VerifiedEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
struct VerifiedEntry {
    account: String,
    key_id: String,
    version: u64,
    incarnation: String,
}

impl RelayKnowledge {
    pub(super) fn clear_verification(&mut self) {
        self.verified = None;
    }

    pub fn own_visible(
        &self,
        machine: Option<(&str, &str)>,
        version: u64,
        incarnation: &str,
    ) -> bool {
        self.off_since_ms.is_none()
            && self.verified.as_ref().is_some_and(|verified| {
                machine == Some((verified.account.as_str(), verified.key_id.as_str()))
                    && version == verified.version
                    && incarnation == verified.incarnation
            })
    }
}

pub(super) fn read_knowledge(
    conn: &Connection,
    source: RelaySource,
) -> rusqlite::Result<RelayKnowledge> {
    federation_store::read_setting(conn, &format!("{}.knowledge", source.own_id()))?
        .map(|value| {
            serde_json::from_str(&value).map_err(|_| rusqlite_err("invalid relay key knowledge"))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(super) fn write_knowledge(
    tx: &Transaction<'_>,
    source: RelaySource,
    knowledge: &RelayKnowledge,
) -> rusqlite::Result<()> {
    let value = serde_json::to_string(knowledge)
        .map_err(|_| rusqlite_err("cannot encode relay key knowledge"))?;
    federation_store::write_setting_tx(tx, &format!("{}.knowledge", source.own_id()), &value)
}

pub(super) fn verified(
    tx: &Transaction<'_>,
    source: RelaySource,
    account: &str,
    key_id: &str,
    version: u64,
) -> rusqlite::Result<()> {
    let incarnation = tx.query_row(
        "SELECT incarnation FROM credentials WHERE credential_id = ?1",
        [source.own_id()],
        |row| row.get(0),
    )?;
    let mut knowledge = read_knowledge(tx, source)?;
    let next = VerifiedEntry {
        account: account.into(),
        key_id: key_id.into(),
        version,
        incarnation,
    };
    if knowledge.verified.as_ref() != Some(&next) {
        knowledge.verified = Some(next);
        write_knowledge(tx, source, &knowledge)?;
    }
    Ok(())
}

impl EncryptedStore {
    pub fn relay_knowledge(&self, source: RelaySource) -> Result<RelayKnowledge, StoreOpError> {
        self.store
            .with_read(|conn| read_knowledge(conn, source))
            .map_err(StoreOpError::from)
    }

    pub fn relay_scoped_visible(
        &self,
        source: RelaySource,
        own: bool,
        machine: Option<(&str, &str)>,
        served: Option<(u64, &str)>,
    ) -> Result<bool, StoreOpError> {
        self.store.with_read(|conn| {
            let knowledge = read_knowledge(conn, source)?;
            if !own {
                return Ok(knowledge.off_since_ms.is_none());
            }
            let current = conn.query_row(
                "SELECT record_version, incarnation FROM credentials WHERE credential_id = ?1 AND state = 'active'",
                [source.own_id()],
                |row| Ok((get_sql_uint::<u64>(row, 0)?, row.get::<_, String>(1)?)),
            ).optional()?;
            Ok(current.is_some_and(|(version, incarnation)| {
                served.is_none_or(|value| value == (version, incarnation.as_str()))
                    && knowledge.own_visible(machine, version, &incarnation)
            }))
        }).map_err(StoreOpError::from)
    }

    pub fn relay_report_own(
        &self,
        source: RelaySource,
        version: u64,
        incarnation: &str,
    ) -> Result<bool, StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let current: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 AND record_version = ?2 AND incarnation = ?3 AND state = 'active')",
                params![source.own_id(), sql_i64(version)?, incarnation],
                |row| row.get(0),
            )?;
            if current {
                let mut knowledge = read_knowledge(tx, source)?;
                if knowledge.reported_version != Some(version) {
                    knowledge.reported_version = Some(version);
                    write_knowledge(tx, source, &knowledge)?;
                }
            }
            Ok(Ok(current))
        })
    }

    /// Applying a status is one transaction: watchers never see the source turn on
    /// with the record version that was visible before the disconnect.
    pub fn relay_observe_switch(
        &self,
        source: RelaySource,
        expected: Option<&RelayEntry>,
        disconnected: bool,
        owns_entry: bool,
        now: i64,
    ) -> Result<bool, StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let id = source.own_id();
            if !unchanged(tx, id, expected)? {
                return Ok(Err(StoreOpError::RowChanged));
            }
            let mut knowledge = read_knowledge(tx, source)?;
            if disconnected == knowledge.off_since_ms.is_some() {
                return Ok(Ok(false));
            }
            knowledge.off_since_ms = disconnected.then_some(now);
            if !disconnected {
                if !owns_entry {
                    knowledge.clear_verification();
                }
                if let Some(entry) = expected.filter(|entry| entry.ids.is_some()) {
                    let envelope: Vec<u8> = tx.query_row(
                        "SELECT envelope FROM credentials WHERE credential_id = ?1",
                        [id],
                        |row| row.get(0),
                    )?;
                    let record = credentials::open_credential_read_only(
                        &self.key,
                        id,
                        sql_i64(entry.version)?,
                        &envelope,
                    )
                    .ok()
                    .and_then(|bytes| VaultRecord::decode(&bytes).ok());
                    if let Some(record) = record {
                        let version = match self.write_relay_own_tx(
                            tx,
                            source,
                            expected,
                            record,
                            AuditOp::Overwrite,
                        )? {
                            Ok(version) => version,
                            Err(error) => return Ok(Err(error)),
                        };
                        credentials::audit_invalidation_tx(
                            tx,
                            id,
                            &self.audit_key,
                            AuditCtx::route_admin(AuditOp::Overwrite, ACTOR),
                        )?;
                        if let Some(tag) = knowledge.verified.as_mut().filter(|tag| {
                            tag.version == entry.version && tag.incarnation == entry.incarnation
                        }) {
                            tag.version = version;
                        }
                    }
                }
                knowledge.reported_version = None;
            }
            write_knowledge(tx, source, &knowledge)?;
            Ok(Ok(true))
        })
    }

    /// Persist proof of which account computer owns the entry, not simply that the
    /// relay recognizes its credential id. A portable copy has no such proof here.
    pub fn relay_verify_own(
        &self,
        source: RelaySource,
        entry: &RelayEntry,
        account: &str,
        key_id: &str,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let id = source.own_id();
            if !unchanged(tx, id, Some(entry))? {
                return Ok(Err(StoreOpError::RowChanged));
            }
            self.mark_written_credential_tx(tx, id, AuditCtx::route_admin(AuditOp::Put, ACTOR))?;
            verified(tx, source, account, key_id, entry.version)?;
            Ok(Ok(()))
        })
    }
}
