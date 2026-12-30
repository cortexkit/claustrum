//! Durable copies of the permission rows changed by explicit terminal commands.

use super::{now_ms, EncryptedStore, StoreOpError};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

const MAX_PRESSES: i64 = 200;
const RETENTION_LIMIT_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const MAX_ROWS: usize = 64;
const MAX_CALL_BYTES: usize = 1_310_720;

#[derive(Clone, Copy)]
pub enum Kind {
    Given,
    Removed,
}

impl Kind {
    pub const fn method(self) -> &'static str {
        match self {
            Self::Given => "permissions.report_given",
            Self::Removed => "permissions.report_removed",
        }
    }

    fn time_field(self) -> &'static str {
        match self {
            Self::Given => "given_at_ms",
            Self::Removed => "removed_at_ms",
        }
    }

    fn column(self) -> &'static str {
        match self {
            Self::Given => "given",
            Self::Removed => "removed",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Press {
    pub verified: bool,
}

impl Press {
    pub(super) fn save(
        self,
        tx: &Transaction<'_>,
        kind: Kind,
        now: i64,
        rows: Vec<Value>,
    ) -> rusqlite::Result<()> {
        self.save_in_scope(tx, kind, now, rows, false)
    }

    pub(super) fn save_remote_removal(
        self,
        tx: &Transaction<'_>,
        now: i64,
        rows: Vec<Value>,
    ) -> rusqlite::Result<()> {
        self.save_in_scope(tx, Kind::Removed, now, rows, true)
    }

    fn save_in_scope(
        self,
        tx: &Transaction<'_>,
        kind: Kind,
        now: i64,
        mut rows: Vec<Value>,
        remote: bool,
    ) -> rusqlite::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        rows.iter_mut().for_each(name_subject);
        let id = crate::enrollment::mint_hex_32()
            .map_err(|_| super::rusqlite_err("terminal history id unavailable"))?;
        let Some(params) = report_params(&id, kind, now, self.verified, rows, remote) else {
            // Not even one row fits, and a shortened text could say something else.
            return Ok(());
        };
        tx.execute(
            &format!(
                "INSERT INTO terminal_history_outbox (pressed_at_ms, {}) VALUES (?1, ?2)",
                kind.column()
            ),
            params![now, params.to_string()],
        )?;
        prune(tx, now)?;
        Ok(())
    }
}

/// The permissions list shows a credential or group above its permissions, so its texts say
/// "this credential". In the history that text stands alone, as the title of an entry.
fn name_subject(row: &mut Value) {
    if !row["id"].as_str().is_some_and(|id| id.starts_with("cg_")) {
        return;
    }
    let (Some(label), Some(subject)) = (row["scope_label"].as_str(), row["subject_label"].as_str())
    else {
        return;
    };
    let named = label
        .replace(
            "see this account and its plan",
            &format!("see the account and plan of {subject}"),
        )
        .replace("this credential", subject)
        .replace("in this group", &format!("in “{subject}”"))
        .replace("this bot", subject);
    row["scope_label"] = json!(named);
}

fn report_params(
    id: &str,
    kind: Kind,
    now: i64,
    verified: bool,
    rows: Vec<Value>,
    remote: bool,
) -> Option<Value> {
    let shared = remote
        || rows.iter().any(|row| {
            row["fleet"]["computers"]
                .as_array()
                .is_some_and(|computers| computers.len() > 1)
        });
    let scope = if shared {
        "all_computers"
    } else {
        "this_computer"
    };
    let mut params = json!({
        "id": id, kind.time_field(): now, "scope": scope, "pressed": "command_line",
        "by": {"place": "this_computer"}, "rows": []
    });
    if verified {
        params["by"]["verified"] = json!(true);
    }
    let total = rows.len();
    // Include the method envelope in the byte budget, not just the parameters.
    let mut bytes = json!({"method": kind.method(), "params": &params})
        .to_string()
        .len();
    let included = params["rows"].as_array_mut().expect("rows is an array");
    for row in rows {
        let size = row.to_string().len() + usize::from(!included.is_empty());
        let omitted = total - included.len() - 1;
        let more_bytes = if omitted == 0 {
            0
        } else {
            ",\"more\":".len() + omitted.to_string().len()
        };
        if size + more_bytes <= MAX_CALL_BYTES - bytes {
            included.push(row);
            bytes += size;
            if included.len() == MAX_ROWS {
                break;
            }
        }
    }
    match (included.len(), total - included.len()) {
        (0, _) => return None,
        (_, 0) => {}
        (_, more) => params["more"] = json!(more),
    }
    Some(params)
}

#[cfg(test)]
#[path = "store_terminal_history_tests.rs"]
mod tests;

fn prune(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM terminal_history_outbox WHERE pressed_at_ms <= ?1",
        [now.saturating_sub(RETENTION_LIMIT_MS)],
    )?;
    tx.execute(
        "DELETE FROM terminal_history_outbox WHERE seq IN (
           SELECT seq FROM terminal_history_outbox ORDER BY seq DESC LIMIT -1 OFFSET ?1
         )",
        [MAX_PRESSES],
    )?;
    Ok(())
}

impl EncryptedStore {
    /// Bound a sending pass to reports already queued, before inspecting capabilities.
    pub fn terminal_history_end(&self) -> Result<i64, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM terminal_history_outbox",
                [],
                |row| row.get(0),
            )
        })?)
    }

    /// Load one report at a time; each can approach the wire size limit.
    pub fn next_terminal_report(
        &self,
        kind: Kind,
        after: i64,
        end: i64,
    ) -> Result<Option<(i64, Value)>, StoreOpError> {
        let entry: Option<(i64, String)> = self.store.with_conn(|conn| {
            let column = kind.column();
            conn.query_row(
                &format!(
                    "SELECT seq, {column} FROM terminal_history_outbox
                  WHERE seq > ?1 AND seq <= ?2 AND pressed_at_ms > ?3 AND {column} IS NOT NULL
                  ORDER BY seq LIMIT 1"
                ),
                params![after, end, now_ms().saturating_sub(RETENTION_LIMIT_MS)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
        })?;
        entry
            .map(|(seq, params)| {
                serde_json::from_str(&params)
                    .map(|params| (seq, params))
                    .map_err(|_| StoreOpError::Store("invalid terminal history report".into()))
            })
            .transpose()
    }

    /// Forget one kind only, after acknowledgment, terminal refusal or proven absence.
    pub fn forget_terminal_reports(
        &self,
        kind: Kind,
        first: i64,
        end: i64,
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                &format!(
                    "UPDATE terminal_history_outbox SET {} = NULL WHERE seq BETWEEN ?1 AND ?2",
                    kind.column()
                ),
                params![first, end],
            )?;
            tx.execute(
                "DELETE FROM terminal_history_outbox WHERE given IS NULL AND removed IS NULL",
                [],
            )?;
            prune(tx, now_ms())
        })?;
        Ok(())
    }

    pub fn expire_terminal_reports(&self) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| prune(tx, now_ms()))?;
        Ok(())
    }
}
