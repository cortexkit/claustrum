//! Credential metadata, plan tiers, and read-only inventory.

use super::*;

impl EncryptedStore {
    /// Count lifecycle states and refresh intents without opening any envelope.
    pub fn health_snapshot(&self) -> crate::health::VaultHealth {
        self.health_snapshot_at(now_ms())
    }

    pub(crate) fn health_snapshot_at(&self, now: i64) -> crate::health::VaultHealth {
        self.read_health_snapshot(now, false)
            .unwrap_or_else(|_| crate::health::VaultHealth::unreadable())
    }

    /// Keep SQLite damage distinct from an unavailable health snapshot during startup.
    pub fn health_snapshot_for_startup(&self) -> Result<crate::health::VaultHealth, StoreOpError> {
        self.read_health_snapshot(now_ms(), true)
    }

    fn read_health_snapshot(
        &self,
        now: i64,
        starting: bool,
    ) -> Result<crate::health::VaultHealth, StoreOpError> {
        use crate::health::{
            HealthAccumulator, VaultHealth, MAX_LISTED_ID_BYTES, MAX_REFRESH_INTENT_AGE_MS,
        };
        let cutoff = now.saturating_sub(MAX_REFRESH_INTENT_AGE_MS);
        let snapshot = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut summary = HealthAccumulator::new();
            let schema = read_schema_version(&tx)?;
            let adapter = refresh_adapter_column(schema);
            // Intent diagnostics are optional. Keep state counts even if the intent
            // table cannot be read, as the credential table may still be serviceable. The
            // number of intents then stays unknown.
            if let Some((open, overdue)) = optional_health_read(starting, tx.query_row(
                "SELECT COUNT(*), COUNT(CASE WHEN started_at_ms < ?1 THEN 1 END) FROM refresh_intent",
                [cutoff], |row| Ok((super::get_sql_uint(row, 0)?, super::get_sql_uint(row, 1)?)),
            ))? {
                summary.health.open_intents = Some(open);
                summary.health.overdue_intents = overdue;
                if overdue > 0 {
                    optional_health_read(starting, sample_overdue_intents(&tx, cutoff, &mut summary))?;
                }
            }
            // Optional too: an older store has no table of failing renewals.
            if let Some(failing) = optional_health_read(starting, super::refresh::failing_renewals_from_conn(&tx))? {
                summary.add_failing_renewals(&failing);
                for id in summary.health.failing_renewal_ids.clone() {
                    let whose: Option<String> = tx.query_row(
                        &format!("SELECT {adapter} FROM credentials WHERE credential_id = ?1"),
                        [&id],
                        |row| row.get(0),
                    )?;
                    summary.note_whose(&id, whose.as_deref());
                }
            }
            let install_pending = super::github_app_store::install_pending_column(schema);
            let token_end = token_ends_at_column(schema);
            let mut stmt = tx.prepare(&format!(
                "SELECT CASE WHEN (ended OR state <> 'active') \
                  AND length(CAST(credential_id AS BLOB)) <= ?1 THEN credential_id END, \
                  state, COALESCE(ended, 0), adapter FROM (SELECT credential_id, state, \
                    {token_end} <= ?2 AS ended, {adapter} AS adapter \
                  FROM credentials WHERE {install_pending} = 0) ORDER BY credential_id",
            ))?;
            let mut rows =
                stmt.query(rusqlite::params![super::sql_i64(MAX_LISTED_ID_BYTES)?, now])?;
            while let Some(row) = rows.next()? {
                let id: Option<String> = row.get(0)?;
                let mut state = RecordState::from_str(&row.get::<_, String>(1)?);
                let whose: Option<String> = row.get(3)?;
                // The same decision as `RecordMeta::state_at`. The comparison with the clock is in
                // the query, which sends the id only for a row that is listed.
                if state == RecordState::Active
                    && row.get::<_, bool>(2)?
                    && crate::health::over_at_its_end(whose.as_deref())
                {
                    state = RecordState::NeedsReauth;
                    summary.health.over_at_end += 1;
                }
                summary.add_record(id.as_deref(), whose.as_deref(), state);
            }
            if schema >= TOKEN_END_SCHEMA_VERSION {
                collect_ending_tokens(&tx, schema, now, &mut summary)?;
            }
            Ok(summary.finish(self.is_fenced_out()))
        });
        let mut health = match snapshot {
            Ok(health) => health,
            Err(error) if starting && error.is_damaged() => return Err(error.into()),
            Err(_) => return Ok(VaultHealth::unreadable()),
        };
        // If the audit tip can't be read, leave its sequence and MAC unset rather
        // than reporting an older value an outside checker would trust.
        match self.audit_tip() {
            Ok(Some((seq, entry_mac))) => {
                health.audit_seq = Some(seq);
                health.audit_tip_mac = Some(entry_mac);
            }
            Err(error) if starting && error.is_damaged() => return Err(error),
            _ => {}
        }
        Ok(health)
    }
}

fn optional_health_read<T>(
    starting: bool,
    result: rusqlite::Result<T>,
) -> rusqlite::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if starting && sqlite_error_is_damaged(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

/// Collect the Claude tokens that end soon. The other logins with an end get no warning in
/// advance: an MCP server's tokens often last only hours, and a DigitalOcean login about a
/// month, so it would always be on. Their end date is in the credential's own row.
fn collect_ending_tokens(
    conn: &rusqlite::Connection,
    schema: u32,
    now_ms: i64,
    summary: &mut crate::health::HealthAccumulator,
) -> rusqlite::Result<()> {
    let token_end = token_ends_at_column(schema);
    let adapter = refresh_adapter_column(schema);
    let mut stmt = conn.prepare(&format!(
        "SELECT credential_id, ends_at_ms, adapter \
         FROM (SELECT credential_id, {token_end} AS ends_at_ms, {adapter} AS adapter \
               FROM credentials WHERE state = 'active') \
         WHERE ends_at_ms <= ?1 ORDER BY ends_at_ms, credential_id"
    ))?;
    let mut rows = stmt.query([crate::health::token_end_cutoff(now_ms)])?;
    while let Some(row) = rows.next()? {
        // The sample leaves out an id that is too long, and the login is counted all the same.
        let (id, whose): (String, Option<String>) = (row.get(0)?, row.get(2)?);
        if crate::health::is_claude(whose.as_deref()) {
            summary.add_token_end(Some(&id), row.get(1)?, now_ms);
        }
    }
    Ok(())
}

fn sample_overdue_intents(
    conn: &rusqlite::Connection,
    cutoff: i64,
    summary: &mut crate::health::HealthAccumulator,
) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(
        "SELECT credential_id FROM refresh_intent WHERE started_at_ms < ?1 \
          AND length(CAST(credential_id AS BLOB)) <= ?2 ORDER BY credential_id",
    )?;
    let mut rows = stmt.query(rusqlite::params![
        cutoff,
        super::sql_i64(crate::health::MAX_LISTED_ID_BYTES)?
    ])?;
    while summary.wants_overdue_sample() {
        let Some(row) = rows.next()? else {
            break;
        };
        summary.sample_overdue_intent(&row.get::<_, String>(0)?);
    }
    Ok(())
}

pub(super) fn split_categories(categories: String) -> Vec<String> {
    if categories.is_empty() {
        Vec::new()
    } else {
        categories.split(',').map(str::to_string).collect()
    }
}

/// Split a comma-joined provider-id list read with `group_concat`, and sort it.
///
/// SQLite does not promise that `group_concat` keeps the order of its source rows, and
/// the wire promises ascending byte order, so the order is established here rather than
/// trusted. Provider ids cannot contain a comma, so the split is exact.
pub(super) fn split_provider_ids(joined: String) -> Vec<String> {
    let mut ids = split_categories(joined);
    ids.sort_unstable();
    ids
}

/// The SQL expression for one credential's comma-joined provider ids, correlated to
/// the `credentials` row of the enclosing query, or an empty string on a store below
/// [`PROVIDER_ID_SCHEMA_VERSION`], where the table does not exist and a credential
/// truly has none.
pub(super) fn provider_ids_column(schema_version: u32) -> &'static str {
    if schema_version >= PROVIDER_ID_SCHEMA_VERSION {
        "COALESCE((SELECT group_concat(provider_id, ',') FROM credential_provider_ids \
         WHERE credential_id = credentials.credential_id), '')"
    } else {
        "''"
    }
}

/// One credential's provider ids in ascending byte order, or none on a store below
/// [`PROVIDER_ID_SCHEMA_VERSION`].
pub(super) fn provider_ids_from_conn(
    conn: &rusqlite::Connection,
    credential_id: &str,
    schema_version: u32,
) -> rusqlite::Result<Vec<String>> {
    if schema_version < PROVIDER_ID_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT provider_id FROM credential_provider_ids WHERE credential_id = ?1 ORDER BY provider_id",
    )?;
    let ids = stmt
        .query_map(rusqlite::params![credential_id], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(ids)
}

pub(super) fn plan_tier_column(schema_version: u32) -> &'static str {
    if schema_version >= 16 {
        "(SELECT plan_tier FROM credential_plan_tiers WHERE credential_id = credentials.credential_id)"
    } else {
        "NULL"
    }
}

/// Read the deadline and its credential in one snapshot. Neither an earlier
/// lifetime of the id nor an earlier sealed version can describe this row.
pub(super) fn token_ends_at_column(schema_version: u32) -> &'static str {
    if schema_version >= TOKEN_END_SCHEMA_VERSION {
        "(SELECT ends_at_ms FROM credential_token_ends AS token_end \
          WHERE token_end.credential_id = credentials.credential_id \
            AND token_end.incarnation = credentials.incarnation \
            AND token_end.record_version = credentials.record_version)"
    } else {
        "NULL"
    }
}

/// The adapter's name as the vault noted it from the sealed record, see
/// [`RecordMeta::refresh_adapter`].
pub(super) fn refresh_adapter_column(schema_version: u32) -> &'static str {
    if schema_version >= RECORD_ADAPTER_SCHEMA_VERSION {
        "credentials.refresh_adapter"
    } else {
        "NULL"
    }
}

fn mcp_resource_column(schema_version: u32) -> &'static str {
    if schema_version >= MCP_RESOURCE_SCHEMA_VERSION {
        "resource"
    } else {
        "NULL"
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OwnClientMetadata {
    pub scopes: Vec<String>,
    client_fingerprint: String,
}

impl std::fmt::Debug for OwnClientMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnClientMetadata")
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

impl OwnClientMetadata {
    pub fn client_matches(&self, client_id: &str) -> bool {
        self.client_fingerprint == own_client_fingerprint(client_id)
    }
}

pub(super) fn own_client_fingerprint(client_id: &str) -> String {
    sha256_hex_of_bytes(client_id.as_bytes())[..16].to_owned()
}

fn own_client_columns(schema_version: u32) -> &'static str {
    if schema_version >= OWN_CLIENT_SCHEMA_VERSION {
        "own_client_scopes, own_client_fingerprint"
    } else {
        "NULL, NULL"
    }
}

fn own_client_metadata(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Option<OwnClientMetadata>> {
    let columns = row
        .get::<_, Option<String>>(index)?
        .zip(row.get::<_, Option<String>>(index + 1)?);
    columns
        .map(|(scopes, client_fingerprint)| {
            let scopes = serde_json::from_str(&scopes).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    index,
                    rusqlite::types::Type::Text,
                    Box::new(err),
                )
            })?;
            Ok(OwnClientMetadata {
                scopes,
                client_fingerprint,
            })
        })
        .transpose()
}

fn mcp_granted_scopes_column(schema_version: u32) -> &'static str {
    if schema_version >= SIGN_IN_SCHEMA_VERSION {
        "mcp_granted_scopes"
    } else {
        "NULL"
    }
}

pub(super) fn signed_in_at_column(schema_version: u32) -> &'static str {
    if schema_version >= SIGN_IN_SCHEMA_VERSION {
        "signed_in_at_ms"
    } else {
        "NULL"
    }
}

fn mcp_granted_scopes(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Option<Vec<String>>> {
    row.get::<_, Option<String>>(index)?
        .map(|scopes| serde_json::from_str(&scopes))
        .transpose()
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Text,
                Box::new(err),
            )
        })
}

/// Keep in the open what health and the lists need to know of the sealed record: whose login
/// it is and when it ends. Called after a successful versioned envelope write, for the
/// incarnation and version of the row just written in this transaction.
pub(super) fn write_token_end_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    sealed: &VaultRecord,
) -> rusqlite::Result<()> {
    let schema = read_schema_version(tx)?;
    if schema >= RECORD_ADAPTER_SCHEMA_VERSION {
        tx.execute(
            "UPDATE credentials SET refresh_adapter = ?2 WHERE credential_id = ?1",
            [id, open_adapter(sealed)],
        )?;
    }
    if let Some(ends_at_ms) = known_end(id, sealed) {
        if schema >= TOKEN_END_SCHEMA_VERSION {
            tx.execute(
                "INSERT INTO credential_token_ends (credential_id, incarnation, record_version, ends_at_ms) \
                 SELECT credential_id, incarnation, record_version, ?2 FROM credentials WHERE credential_id = ?1 \
                 ON CONFLICT(credential_id) DO UPDATE SET incarnation = excluded.incarnation, \
                    record_version = excluded.record_version, ends_at_ms = excluded.ends_at_ms",
                rusqlite::params![id, ends_at_ms],
            )?;
        }
    } else {
        delete_token_end_tx(tx, id)?;
    }
    Ok(())
}

/// What [`RecordMeta::refresh_adapter`] keeps of a record.
fn open_adapter(record: &VaultRecord) -> &str {
    record.refresh_adapter.as_deref().unwrap_or_default()
}

/// The end of a login that the vault can't renew, as its provider's adapter decides. It is the
/// true one whatever the id says, because reads refuse the login from then on. Before it is
/// shown it goes through [`shown_end`].
///
/// A one-year Claude token under the id of another provider has none: it isn't over at its
/// end, and a warning before the end would name the wrong provider.
fn known_end(id: &str, record: &VaultRecord) -> Option<i64> {
    let adapter = record.refresh_adapter.as_deref();
    let ends_at_ms = crate::refresh_adapters::record_renewal(record)?.ends_at_ms();
    if crate::health::is_claude(adapter) {
        shown_end(id, adapter, ends_at_ms)
    } else {
        ends_at_ms
    }
}

/// The end that may leave the vault. `None` if the id names another provider than the login is
/// from: programs that get the date know only the id, so they would tell the person to sign in
/// to the wrong provider.
pub(super) fn shown_end(
    id: &str,
    refresh_adapter: Option<&str>,
    ends_at_ms: Option<i64>,
) -> Option<i64> {
    ends_at_ms.filter(|_| {
        !refresh_adapter
            .is_some_and(|adapter| crate::health::id_names_another_provider(id, adapter))
    })
}

/// Which rule the vault has noted adapters and end dates by. Raise [`TOKEN_ENDS_RULE`] when
/// either would be another one for a record that is stored already.
pub(super) const TOKEN_ENDS_FILLED_SETTING: &str = "token_ends.filled";
pub(super) const TOKEN_ENDS_RULE: &str = "3";

/// What a stored record says about itself, for the row with this incarnation and version.
struct OpenedRecord {
    credential_id: String,
    incarnation: String,
    record_version: u64,
    refresh_adapter: String,
    ends_at_ms: Option<i64>,
}

impl EncryptedStore {
    /// Note the adapter and the end date of records that an earlier version stored, and
    /// return how many have a date. Every later write does that by itself, so this opens the
    /// records once: the next start finds the note that it is done.
    ///
    /// A date that the record doesn't confirm is removed. Earlier versions also kept none for a
    /// login under the id of another provider. A record that can't be opened keeps what
    /// it has and doesn't stop the others.
    pub fn fill_in_token_ends(&self) -> Result<usize, StoreOpError> {
        let candidates: Option<Vec<String>> = self.store.with_read(|conn| {
            let filled = super::federation_store::read_setting(conn, TOKEN_ENDS_FILLED_SETTING)?;
            if filled.as_deref() == Some(TOKEN_ENDS_RULE)
                || read_schema_version(conn)? < RECORD_ADAPTER_SCHEMA_VERSION
            {
                return Ok(None);
            }
            let mut stmt = conn.prepare(
                "SELECT credential_id FROM credentials WHERE state <> 'corrupt' \
                 ORDER BY credential_id",
            )?;
            let ids = stmt
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Some(ids))
        })?;
        let Some(candidates) = candidates else {
            return Ok(0);
        };
        // One short read per record, so that programs asking meanwhile don't wait for all.
        let mut found = Vec::new();
        for id in candidates {
            let row: Option<(String, u64, Vec<u8>)> = self.store.with_read(|conn| {
                conn.query_row(
                    "SELECT incarnation, record_version, envelope FROM credentials \
                     WHERE credential_id = ?1",
                    [&id],
                    |row| Ok((row.get(0)?, get_sql_uint(row, 1)?, row.get(2)?)),
                )
                .optional()
            })?;
            let Some((incarnation, version, blob)) = row else {
                continue;
            };
            let binding = RecordBinding {
                credential_id: &id,
                record_version: version,
            };
            let record = open_credential_envelope(&self.key, &blob, &binding)
                .ok()
                .and_then(|plain| VaultRecord::decode(&plain).ok());
            if let Some(record) = record {
                found.push(OpenedRecord {
                    refresh_adapter: open_adapter(&record).to_owned(),
                    ends_at_ms: known_end(&id, &record),
                    credential_id: id,
                    incarnation,
                    record_version: version,
                });
            }
        }
        Ok(self.fenced_write(|tx| {
            let mut stored = 0;
            for record in found {
                // A write since the look above has noted what the newer record says.
                let unchanged: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 \
                       AND incarnation = ?2 AND record_version = ?3)",
                    rusqlite::params![
                        record.credential_id,
                        record.incarnation,
                        sql_i64(record.record_version)?
                    ],
                    |row| row.get(0),
                )?;
                if !unchanged {
                    continue;
                }
                tx.execute(
                    "UPDATE credentials SET refresh_adapter = ?2 WHERE credential_id = ?1",
                    [&record.credential_id, &record.refresh_adapter],
                )?;
                let Some(ends_at_ms) = record.ends_at_ms else {
                    delete_token_end_tx(tx, &record.credential_id)?;
                    continue;
                };
                stored += tx.execute(
                    "INSERT INTO credential_token_ends (credential_id, incarnation, record_version, ends_at_ms) \
                     SELECT credential_id, incarnation, record_version, ?2 FROM credentials \
                     WHERE credential_id = ?1 \
                     ON CONFLICT(credential_id) DO UPDATE SET incarnation = excluded.incarnation, \
                        record_version = excluded.record_version, ends_at_ms = excluded.ends_at_ms",
                    rusqlite::params![record.credential_id, ends_at_ms],
                )?;
            }
            super::federation_store::write_setting_tx(
                tx,
                TOKEN_ENDS_FILLED_SETTING,
                TOKEN_ENDS_RULE,
            )?;
            Ok(stored)
        })?)
    }
}

pub(super) fn delete_token_end_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? >= TOKEN_END_SCHEMA_VERSION {
        tx.execute(
            "DELETE FROM credential_token_ends WHERE credential_id = ?1",
            [id],
        )?;
    }
    Ok(())
}

pub(super) fn plan_tier_observed_column(schema_version: u32) -> &'static str {
    if schema_version >= PLAN_TIER_OBSERVED_SCHEMA_VERSION {
        "(SELECT observed_at_ms FROM credential_plan_tiers WHERE credential_id = credentials.credential_id)"
    } else {
        "NULL"
    }
}

pub(super) fn plan_tier_since_column(schema_version: u32) -> &'static str {
    if schema_version >= PLAN_TIER_SINCE_SCHEMA_VERSION {
        "(SELECT since_ms FROM credential_plan_tiers WHERE credential_id = credentials.credential_id)"
    } else {
        "NULL"
    }
}

fn plan_tier_from_conn(
    conn: &rusqlite::Connection,
    id: &str,
    schema_version: u32,
) -> rusqlite::Result<Option<String>> {
    if schema_version < 16 {
        return Ok(None);
    }
    conn.query_row(
        "SELECT plan_tier FROM credential_plan_tiers WHERE credential_id = ?1",
        [id],
        |row| row.get(0),
    )
    .optional()
}

pub(super) fn write_plan_tier_tx(
    tx: &rusqlite::Transaction,
    audit_key: &[u8; 32],
    id: &str,
    tier: Option<&str>,
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<()> {
    write_plan_tier_in_tx(tx, audit_key, MetadataTables::Local, id, tier, None, ctx)
}

/// One id's stored plan tier and the time it counts from.
fn stored_plan(
    conn: &rusqlite::Connection,
    tables: MetadataTables,
    id: &str,
    schema_version: u32,
) -> rusqlite::Result<(Option<String>, Option<i64>)> {
    let tier = match tables {
        MetadataTables::Local => plan_tier_from_conn(conn, id, schema_version)?,
        MetadataTables::Remote => conn
            .query_row(
                "SELECT plan_tier FROM remote_record_plan_tiers WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?,
    };
    if schema_version < PLAN_TIER_SINCE_SCHEMA_VERSION {
        return Ok((tier, None));
    }
    let since_ms = conn
        .query_row(
            &format!(
                "SELECT since_ms FROM {} WHERE credential_id = ?1",
                tables.plan_tiers()
            ),
            [id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    Ok((tier, since_ms))
}

impl EncryptedStore {
    /// Whether `id` already has exactly this plan, so that setting it would write nothing.
    pub(crate) fn has_plan(
        &self,
        id: &str,
        tier: Option<&str>,
        since_ms: Option<u64>,
    ) -> Result<bool, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            let Some(tables) = metadata_tables_for(conn, id)? else {
                return Ok(false);
            };
            let (stored, stored_since) = stored_plan(conn, tables, id, read_schema_version(conn)?)?;
            Ok(stored.as_deref() == tier && stored_since == since_ms.map(|time| time as i64))
        })?)
    }
}

/// Set or clear one id's plan tier in the given table family, auditing only a change.
pub(super) fn write_plan_tier_in_tx(
    tx: &rusqlite::Transaction,
    audit_key: &[u8; 32],
    tables: MetadataTables,
    id: &str,
    tier: Option<&str>,
    since_ms: Option<i64>,
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<()> {
    let schema_version = read_schema_version(tx)?;
    let (old, old_since) = stored_plan(tx, tables, id, schema_version)?;
    if old.as_deref() == tier && old_since == since_ms {
        return Ok(());
    }
    write_plan_row_tx(
        tx,
        tables,
        id,
        old.as_deref(),
        (tier, since_ms),
        schema_version,
    )?;
    append_audit_tx(
        tx,
        audit_key,
        &AuditRecord {
            op: AuditOp::SetPlan,
            credential_id: Some(format!(
                "plan:{id}|{}|{}",
                old.as_deref().unwrap_or(""),
                tier.unwrap_or("")
            )),
            payload_hash: None,
            actor: ctx.actor.to_owned(),
            alarm: ctx.alarm,
        },
    )?;
    Ok(())
}

pub(super) fn write_plan_row_tx(
    tx: &rusqlite::Transaction,
    tables: MetadataTables,
    id: &str,
    old_tier: Option<&str>,
    (tier, since_ms): (Option<&str>, Option<i64>),
    schema_version: u32,
) -> rusqlite::Result<()> {
    if old_tier == tier {
        // A date edit changes the assertion, not when the vault first saw its tier.
        tx.execute(
            &format!(
                "UPDATE {} SET since_ms = ?2 WHERE credential_id = ?1",
                tables.plan_tiers()
            ),
            rusqlite::params![id, since_ms],
        )?;
    } else {
        tx.execute(
            &format!(
                "DELETE FROM {} WHERE credential_id = ?1",
                tables.plan_tiers()
            ),
            [id],
        )?;
        if let Some(tier) = tier {
            if schema_version >= PLAN_TIER_SINCE_SCHEMA_VERSION {
                tx.execute(
                &format!("INSERT INTO {} (credential_id, plan_tier, observed_at_ms, since_ms) VALUES (?1, ?2, ?3, ?4)", tables.plan_tiers()),
                rusqlite::params![id, tier, now_ms(), since_ms],
            )?;
            } else if schema_version >= PLAN_TIER_OBSERVED_SCHEMA_VERSION {
                tx.execute(
                    &format!(
                    "INSERT INTO {} (credential_id, plan_tier, observed_at_ms) VALUES (?1, ?2, ?3)",
                    tables.plan_tiers()
                ),
                    rusqlite::params![id, tier, now_ms()],
                )?;
            } else {
                tx.execute(
                    &format!(
                        "INSERT INTO {} (credential_id, plan_tier) VALUES (?1, ?2)",
                        tables.plan_tiers()
                    ),
                    rusqlite::params![id, tier],
                )?;
            }
        }
    }
    Ok(())
}

/// Read sealed observations without a lease, mutations, or quarantine side effects.
/// Inventory remains available if a key is missing or an individual envelope is bad.
pub fn detected_plans_read_only(
    path: &std::path::Path,
    key: &MasterKey,
) -> Result<DetectedPlanListing, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map)?;
    detected_plans_from_conn(&conn, key).map_err(map)
}

pub(super) fn detected_plans_from_conn(
    conn: &rusqlite::Connection,
    key: &MasterKey,
) -> rusqlite::Result<DetectedPlanListing> {
    let mut stmt =
        conn.prepare("SELECT credential_id, record_version, envelope FROM credentials")?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)? as u64,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut plans = std::collections::BTreeMap::new();
    for row in rows {
        let (id, version, envelope) = row?;
        if let Some(plan) = envelope::open(
            key,
            &envelope,
            &RecordBinding {
                credential_id: &id,
                record_version: version,
            },
        )
        .ok()
        .and_then(|plain| VaultRecord::decode(&plain).ok())
        .and_then(|record| {
            record
                .detected_plan
                .map(|plan| (plan, record.detected_plan_tier_observed_at_ms))
        }) {
            plans.insert(id, (version, plan.0, plan.1));
        }
    }
    Ok(plans)
}

/// From when on a login is over at its end, read from the opened record. Readers that have
/// only the open columns use [`RecordMeta::state_at`].
pub(super) fn over_from_ms(record: &VaultRecord) -> Option<i64> {
    use crate::refresh_adapters::{record_renewal, Renewal};
    match record_renewal(record) {
        Some(Renewal::SignInAgainAt(end)) => Some(end),
        _ => None,
    }
}

pub(super) fn home_watch_candidates_from_conn(
    conn: &rusqlite::Connection,
    key: &MasterKey,
) -> rusqlite::Result<Vec<HomeWatchCandidate>> {
    let now = now_ms();
    let pending = super::github_app_store::install_pending_column(read_schema_version(conn)?);
    let mut stmt = conn.prepare(&format!(
        "SELECT credential_id, state, record_version, envelope, incarnation FROM credentials \
         WHERE state IN ('active', 'needs_reauth') AND {pending} = 0 ORDER BY credential_id",
    ))?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)? as u64,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, String>(4)?,
        ))
    })?;
    let mut candidates = Vec::new();
    for row in rows {
        let (id, state, version, envelope, incarnation) = row?;
        let Some(record) = envelope::open(
            key,
            &envelope,
            &RecordBinding {
                credential_id: &id,
                record_version: version,
            },
        )
        .ok()
        .and_then(|plain| VaultRecord::decode(&plain).ok()) else {
            continue;
        };
        let is_refreshable = record.is_refreshable();
        let identity = crate::provider_identity::shared_login_identity(&id, &record);
        let condition = super::conditions::local_condition_conn(conn, &id, &incarnation)?;
        let resource =
            crate::refresh_adapters::mcp::generic_record_resource(&record).map(str::to_owned);
        let state = crate::health::state_by_clock(
            RecordState::from_str(&state),
            over_from_ms(&record),
            now,
        );
        candidates.push(HomeWatchCandidate {
            resource,
            credential_id: id,
            state,
            record_version: version,
            kind: record.kind,
            refresh_adapter: record.refresh_adapter,
            identity,
            detected_plan: record.detected_plan,
            condition,
            is_refreshable,
        });
    }
    Ok(candidates)
}

/// Check one inventory row's kind without taking the writer lease or returning its
/// payload. A missing or unreadable row does not establish a mismatch. The writer
/// must still check the row it actually replaces.
pub fn check_replacement_kind_read_only(
    path: &std::path::Path,
    key: &MasterKey,
    id: &str,
    incoming_kind: CredentialKind,
) -> Result<(), StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map)?;
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map)?;
    if let Some((version, envelope)) = row {
        EncryptedStore::check_replacement_kind(key, id, version, &envelope, incoming_kind)?;
    }
    Ok(())
}

/// Auth metadata derived without returning any key or token material.
#[derive(Default)]
pub struct ListedAuth {
    pub auth_method: Option<crate::ListAuthMethod>,
    pub resource: Option<String>,
    pub refresh_adapter: Option<String>,
    pub record_version: u64,
    pub incarnation: Option<String>,
}

/// Read the auth methods without a lease, without exposing other record metadata.
pub fn auth_methods_read_only(
    path: &std::path::Path,
    key: &MasterKey,
) -> Result<std::collections::BTreeMap<String, Option<crate::ListAuthMethod>>, StoreOpError> {
    Ok(listed_auth_read_only(path, key)?
        .into_iter()
        .map(|(id, row)| (id, row.auth_method))
        .collect())
}

/// Read each credential's auth metadata without a lease, for `ck auth list --json`.
///
/// The value comes from the same closed table `credential.list_scoped` reports
/// (gateway settings first, then [`crate::list_auth_method::list_auth_method`] over
/// the unsealed record's kind and stored refresh adapter), never from the credential
/// id, so `ck auth list --json` and `credential.list_scoped` cannot disagree.
/// A non-gateway row that fails to open or decode maps to `None` (its JSON row carries
/// null) rather than failing the whole listing: one unreadable envelope must not hide
/// the other credentials, the same way `detected_plans_read_only` skips rather than refuses.
///
/// Lease-free and read-only, like the other inventory readers `ck auth list` uses:
/// safe beside a running daemon and against a stopped one.
pub fn listed_auth_read_only(
    path: &std::path::Path,
    key: &MasterKey,
) -> Result<std::collections::BTreeMap<String, ListedAuth>, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map)?;
    listed_auth_from_conn(&conn, key).map_err(map)
}

/// What `ck auth list --json` adds to a status report from the store itself.
#[derive(Default)]
pub struct ListedLocal {
    pub auth: std::collections::BTreeMap<String, ListedAuth>,
    /// The credentials that a person keeps on this computer only.
    pub this_computer_only: std::collections::BTreeSet<String>,
    pub sync: std::collections::BTreeMap<String, SyncRowInventory>,
}

/// [`listed_auth_read_only`] with the sync items of each credential and its mark for this
/// computer only. All of it is read in one transaction: keeping a credential here removes its
/// sync items without a new record version, so two reads could show it both ways at once.
pub fn listed_local_read_only(
    path: &std::path::Path,
    key: &MasterKey,
) -> Result<ListedLocal, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map)?;
    let tx = conn.unchecked_transaction().map_err(map)?;
    Ok(ListedLocal {
        auth: listed_auth_from_conn(&tx, key).map_err(map)?,
        this_computer_only: this_computer_only::ids(&tx).map_err(map)?,
        sync: sync::inventory_from_snapshot(&tx, key, sync::ConflictDomain::Credential)
            .map_err(map)?,
    })
}

fn listed_auth_from_conn(
    conn: &rusqlite::Connection,
    key: &MasterKey,
) -> rusqlite::Result<std::collections::BTreeMap<String, ListedAuth>> {
    let incarnation = if read_schema_version(conn)? >= 33 {
        "incarnation"
    } else {
        "NULL"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT credential_id, record_version, envelope, {incarnation} FROM credentials"
    ))?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)? as u64,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut methods = std::collections::BTreeMap::new();
    for row in rows {
        let (id, version, envelope, incarnation) = row?;
        if gateway::has_settings(conn, &id)? {
            methods.insert(
                id,
                ListedAuth {
                    auth_method: Some(crate::ListAuthMethod::Gateway),
                    resource: None,
                    refresh_adapter: None,
                    record_version: version,
                    incarnation,
                },
            );
            continue;
        }
        let record = envelope::open(
            key,
            &envelope,
            &RecordBinding {
                credential_id: &id,
                record_version: version,
            },
        )
        .ok()
        .and_then(|plain| VaultRecord::decode(&plain).ok());
        let resource = record.as_ref().and_then(|record| {
            crate::refresh_adapters::mcp::record_resource(&id, record).map(str::to_owned)
        });
        let auth_method = record.as_ref().and_then(|record| {
            crate::list_auth_method::list_auth_method(
                record.kind,
                record.refresh_adapter.as_deref(),
            )
        });
        // Keep unreadable envelopes in the inventory, without claiming an auth method
        // or resource for a record the vault could not open.
        methods.insert(
            id,
            ListedAuth {
                auth_method,
                resource,
                refresh_adapter: record.and_then(|record| record.refresh_adapter),
                incarnation,
                record_version: version,
            },
        );
    }
    Ok(methods)
}

/// Which family of tables holds an id's operator metadata (categories, provider ids
/// and plan tier). A local record's live beside `credentials`; a remote record's live
/// beside `remote_records`, because the local tables' foreign keys point at
/// `credentials`, which never holds a remote id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MetadataTables {
    Local,
    Remote,
}

impl MetadataTables {
    pub(super) const fn categories(self) -> &'static str {
        match self {
            Self::Local => "credential_categories",
            Self::Remote => "remote_record_categories",
        }
    }

    pub(super) const fn provider_ids(self) -> &'static str {
        match self {
            Self::Local => "credential_provider_ids",
            Self::Remote => "remote_record_provider_ids",
        }
    }

    const fn plan_tiers(self) -> &'static str {
        match self {
            Self::Local => "credential_plan_tiers",
            Self::Remote => "remote_record_plan_tiers",
        }
    }
}

/// Which record table holds `credential_id`, or `None` when neither does. The remote
/// tables are consulted only on a store that has them, so a reader meeting a store
/// from before federation sees local records exactly as before.
pub(super) fn metadata_tables_for(
    conn: &rusqlite::Connection,
    credential_id: &str,
) -> rusqlite::Result<Option<MetadataTables>> {
    let local: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)",
        [credential_id],
        |row| row.get(0),
    )?;
    if local {
        return Ok(Some(MetadataTables::Local));
    }
    if read_schema_version(conn)? < REMOTE_METADATA_SCHEMA_VERSION {
        return Ok(None);
    }
    let remote: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM remote_records WHERE credential_id = ?1)",
        [credential_id],
        |row| row.get(0),
    )?;
    Ok(remote.then_some(MetadataTables::Remote))
}

/// Whether a table of this name exists, so a guard that runs BEFORE the migration
/// chain can query a store whose shape it does not yet know.
pub(super) fn table_exists(conn: &rusqlite::Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        rusqlite::params![name],
        |row| row.get(0),
    )
}

pub(super) fn list_meta_from_conn(
    conn: &rusqlite::Connection,
    schema_version: u32,
) -> rusqlite::Result<Vec<(String, RecordMeta)>> {
    // Below migration 9 there is no `credential_categories` table, so the category
    // subquery would fail the whole read. Reading the pre-9 shape and reporting an
    // empty category list is the TRUE reading of that store: no categories exist yet.
    let sql = if schema_version >= CATEGORY_SCHEMA_VERSION {
        "SELECT credential_id, record_version, key_id, state, stale_pending, \
         COALESCE((SELECT group_concat(category, ',') FROM (\
             SELECT category FROM credential_categories WHERE credential_id = credentials.credential_id ORDER BY category\
         )), '') \
         FROM credentials ORDER BY credential_id"
    } else {
        "SELECT credential_id, record_version, key_id, state, stale_pending, '' \
         FROM credentials ORDER BY credential_id"
    };
    // CLI inventory reads can run before migration, without a writer lease.
    // Report no known creator when the store has no created_by column yet.
    let creator = if schema_version >= 14 {
        "created_by"
    } else {
        "NULL"
    };
    // The same holds one migration later for provider ids: below
    // PROVIDER_ID_SCHEMA_VERSION the table is absent and every credential has none.
    let providers = provider_ids_column(schema_version);
    let token_end = token_ends_at_column(schema_version);
    let install_pending = super::github_app_store::install_pending_column(schema_version);
    let mcp_resource = mcp_resource_column(schema_version);
    let own_client = own_client_columns(schema_version);
    let mcp_grant = mcp_granted_scopes_column(schema_version);
    let adapter = refresh_adapter_column(schema_version);
    let sql = sql.replace(
        "FROM credentials ORDER BY",
        &format!(
            ", {creator}, {providers}, {}, {}, {}, {}, {token_end}, {install_pending}, {mcp_resource}, {own_client}, {mcp_grant}, {adapter} FROM credentials ORDER BY",
            plan_tier_column(schema_version),
            if schema_version >= 33 {
                "incarnation"
            } else {
                "NULL"
            },
            plan_tier_observed_column(schema_version),
            plan_tier_since_column(schema_version)
        ),
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows: Vec<(String, RecordMeta)> = stmt
        .query_map([], |row| {
            let categories: String = row.get(5)?;
            Ok((
                row.get(0)?,
                RecordMeta {
                    record_version: row.get::<_, i64>(1)? as u64,
                    key_id_hex: row.get(2)?,
                    state: RecordState::from_str(&row.get::<_, String>(3)?),
                    stale_pending: row.get::<_, i64>(4)? != 0,
                    categories: split_categories(categories),
                    created_by: row.get(6)?,
                    provider_ids: split_provider_ids(row.get(7)?),
                    plan_tier: row.get(8)?,
                    incarnation: row.get(9)?,
                    plan_tier_observed_at_ms: row.get(10)?,
                    plan_tier_since_ms: row.get(11)?,
                    token_ends_at_ms: row.get(12)?,
                    hidden_end_ms: None,
                    waiting_for_install: row.get(13)?,
                    gateway: None,
                    resource: row.get(14)?,
                    own_client: own_client_metadata(row, 15)?,
                    mcp_granted_scopes: mcp_granted_scopes(row, 17)?,
                    refresh_adapter: row.get(18)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.retain(|(id, _)| !is_github_app_companion_id(id));
    for (id, meta) in &mut rows {
        meta.hide_misleading_end(id);
    }
    for (id, meta) in &mut rows {
        meta.gateway = gateway::from_conn(conn, id, schema_version)?;
    }
    Ok(rows)
}

/// List credential metadata from a store file WITHOUT a lease or a master key, with
/// the store's recorded schema version.
///
/// The version rides along so a caller can say what the store is MISSING rather than
/// silently rendering a reduced view: a store one migration behind has no categories
/// yet, and an empty category column there is a fact about the store, not about the
/// credentials.
pub fn list_meta_read_only_with_schema(
    store_path: &std::path::Path,
) -> Result<(Vec<(String, RecordMeta)>, u32), StoreOpError> {
    let (inventory, schema) = credential_inventory_read_only(store_path, None)?;
    Ok((inventory.rows, schema))
}

/// Local credential rows plus sync metadata read from their snapshot.
pub struct CredentialInventoryMetadata {
    pub rows: Vec<(String, RecordMeta)>,
    pub sync: std::collections::BTreeMap<String, SyncRowInventory>,
}

/// Read inventory without taking a writer lease or migrating the store. A key is
/// needed to distinguish different values from equal copies of the same item.
pub fn credential_inventory_read_only(
    store_path: &std::path::Path,
    key: Option<&MasterKey>,
) -> Result<(CredentialInventoryMetadata, u32), StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(map)?;
    let tx = conn.unchecked_transaction().map_err(map)?;
    let schema_version = read_schema_version(&tx).map_err(map)?;
    #[cfg(all(windows, debug_assertions, feature = "test-support"))]
    crate::test_support::windows_runtime_pause("reader")
        .map_err(|e| StoreOpError::from(StoreError::Io(e)))?;
    credential_inventory_from_snapshot(&tx, schema_version, key)
        .map(|inventory| (inventory, schema_version))
        .map_err(map)
        .map_err(|error| match error {
            StoreOpError::Store(message) if message.contains("no such table: credentials") => {
                StoreOpError::NotFound
            }
            other => other,
        })
}

fn credential_inventory_from_snapshot(
    conn: &rusqlite::Connection,
    schema_version: u32,
    key: Option<&MasterKey>,
) -> rusqlite::Result<CredentialInventoryMetadata> {
    let rows = list_meta_from_conn(conn, schema_version)?;
    let sync = match key {
        Some(key) => sync::inventory_from_snapshot(conn, key, sync::ConflictDomain::Credential)?,
        None => Default::default(),
    };
    Ok(CredentialInventoryMetadata { rows, sync })
}

/// List credential metadata from a store file WITHOUT a lease or a master key.
///
/// A thin wrapper over [`list_meta_read_only_with_schema`] for callers that want only
/// the rows. Reach for the version-aware reader when the caller has to say anything
/// about what the store is missing; do not add a third reader beside these two.
pub fn list_meta_read_only(
    store_path: &std::path::Path,
) -> Result<Vec<(String, RecordMeta)>, StoreOpError> {
    list_meta_read_only_with_schema(store_path).map(|(rows, _)| rows)
}

/// Count open refresh intents from a store file WITHOUT a lease or a master key.
pub fn count_refresh_intents_read_only(
    store_path: &std::path::Path,
) -> Result<usize, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(map)?;

    conn.query_row("SELECT COUNT(*) FROM refresh_intent", [], |row| {
        row.get::<_, i64>(0)
    })
    .map(|count| count as usize)
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(_, Some(ref m)) if m.contains("no such table") => {
            StoreOpError::NotFound
        }
        other => map(other),
    })
}

/// Count what a whole-file placement of `store_path` would resurrect.
///
/// WHY THIS EXISTS AS CODE RATHER THAN AS A DOCUMENTED RULE: backup restores depend on
/// the scrub list it reports on, and as a written rule alone that list would have no
/// implementation and nothing that would notice if the reasoning were wrong.
///
/// Drilled against a real captured generation it found ZERO re-armed handles -- not
/// because the hazard is absent, but because that 24-hour window happened to contain no
/// mint-then-later-revoke pair straddling the capture. A null from a window that did not
/// contain the case is not evidence, and a zero reported without that sentence reads as
/// "hazard refuted", after which the remedy quietly gets dropped. Making the number
/// visible on any copy is what stops that.
pub fn restore_resurrection_read_only(
    store_path: &std::path::Path,
) -> Result<RestoreResurrection, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    // A restored file can have a WAL-mode header but no accompanying WAL files.
    // It needs the immutable URI option; a live store must read its uncheckpointed WAL.
    // Encode the path before adding the option so SQLite treats path bytes literally.
    use std::fmt::Write as _;
    let path = store_path.as_os_str().as_encoded_bytes();
    let mut uri = String::from("file:");
    for (index, &byte) in path.iter().enumerate() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':')
            // A leading double slash is a path, not a URI authority.
            || (byte == b'/' && (index != 0 || !path.starts_with(b"//")))
        {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    uri.push_str("?immutable=1");
    let conn = rusqlite::Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(map)?;

    restore_resurrection(&conn)
}

/// The keys of a store that have live handles. No command lists handles, so a person who
/// restored a copy learns from this which keys to look at.
pub(crate) fn keys_with_live_handles(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare("SELECT DISTINCT credential_id FROM handles WHERE revoked = 0 ORDER BY 1")?
        .query_map([], |row| row.get(0))?
        .collect()
}

/// [`restore_resurrection_read_only`] for a store that is already open.
pub(crate) fn restore_resurrection(
    conn: &rusqlite::Connection,
) -> Result<RestoreResurrection, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let count = |sql: &str| -> Result<usize, StoreOpError> {
        conn.query_row(sql, [], |row| row.get::<_, i64>(0))
            .map(|n| n as usize)
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(_, Some(ref m)) if m.contains("no such table") => {
                    StoreOpError::NotFound
                }
                other => map(other),
            })
    };

    let live_handles = count("SELECT COUNT(*) FROM handles WHERE revoked = 0")?;
    let open_intents = count("SELECT COUNT(*) FROM refresh_intent")?;
    let read_grants = count("SELECT COUNT(*) FROM read_grants")?;
    let enrollments =
        match count("SELECT COUNT(*) FROM enrolled_consumers WHERE revoked_at_ms IS NULL") {
            Err(StoreOpError::NotFound) => None,
            enrollments => Some(enrollments?),
        };
    // ABSENT rather than zero when the table is missing. A store predating the fence table
    // has no epoch, which is a different fact from an epoch of 0 -- and reporting 0 would
    // tell an operator the placement is fence-safe when nothing was read.
    let fence_epoch = conn
        .query_row("SELECT MAX(epoch) FROM cortexkit_fence", [], |row| {
            row.get::<_, Option<i64>>(0)
        })
        .unwrap_or(None);

    Ok(RestoreResurrection {
        live_handles,
        open_intents,
        fence_epoch,
        read_grants,
        enrollments,
    })
}

impl EncryptedStore {
    /// Read non-secret metadata for an id WITHOUT decrypting.
    pub fn meta(&self, credential_id: &str) -> Result<RecordMeta, StoreOpError> {
        self.store
            .with_read(|conn| {
                let schema_version = read_schema_version(conn)?;
                let meta = conn.query_row(
                    &format!("SELECT record_version, key_id, state, stale_pending, \
                     COALESCE((SELECT group_concat(category, ',') FROM (\
                         SELECT category FROM credential_categories WHERE credential_id = ?1 ORDER BY category\
                        )), ''), created_by, {}, {}, {}, {}, {}, {}, {}, {}, {} \
                       FROM credentials WHERE credential_id = ?1",
                      if schema_version >= 33 { "incarnation" } else { "NULL" },
                      plan_tier_observed_column(schema_version),
                      plan_tier_since_column(schema_version),
                       token_ends_at_column(schema_version),
                        super::github_app_store::install_pending_column(schema_version),
                         mcp_resource_column(schema_version),
                         own_client_columns(schema_version),
                         mcp_granted_scopes_column(schema_version),
                         refresh_adapter_column(schema_version)),
                    rusqlite::params![credential_id],
                    |row| {
                        let categories: String = row.get(4)?;
                        Ok(RecordMeta {
                            incarnation: row.get(6)?,
                            plan_tier_observed_at_ms: row.get(7)?,
                            plan_tier_since_ms: row.get(8)?,
                            record_version: row.get::<_, i64>(0)? as u64,
                            key_id_hex: row.get(1)?,
                            state: RecordState::from_str(&row.get::<_, String>(2)?),
                            stale_pending: row.get::<_, i64>(3)? != 0,
                            categories: split_categories(categories),
                            created_by: row.get(5)?,
                            provider_ids: Vec::new(),
                            plan_tier: None,
                            token_ends_at_ms: row.get(9)?,
                            hidden_end_ms: None,
                            waiting_for_install: row.get(10)?,
                            gateway: None,
                             resource: row.get(11)?,
                             own_client: own_client_metadata(row, 12)?,
                             mcp_granted_scopes: mcp_granted_scopes(row, 14)?,
                             refresh_adapter: row.get(15)?,
                        })
                    },
                )
                .optional()?;
                match meta {
                    Some(mut meta) => {
                        meta.hide_misleading_end(credential_id);
                        meta.provider_ids = provider_ids_from_conn(
                            conn,
                            credential_id,
                            schema_version,
                        )?;
                        meta.plan_tier = plan_tier_from_conn(conn, credential_id, schema_version)?;
                        meta.gateway = gateway::from_conn(conn, credential_id, schema_version)?;
                        Ok(Some(meta))
                    }
                    None => Ok(None),
                }
            })
            .map_err(StoreOpError::from)?
            .ok_or(StoreOpError::NotFound)
    }

    /// List every record's id and non-secret metadata without decrypting.
    pub fn list_meta(&self) -> Result<Vec<(String, RecordMeta)>, StoreOpError> {
        self.store
            .with_read(|conn| list_meta_from_conn(conn, read_schema_version(conn)?))
            .map_err(StoreOpError::from)
    }

    pub(crate) fn credential_inventory_metadata(
        &self,
    ) -> Result<CredentialInventoryMetadata, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            credential_inventory_from_snapshot(conn, read_schema_version(conn)?, Some(&self.key))
        })?)
    }
}
