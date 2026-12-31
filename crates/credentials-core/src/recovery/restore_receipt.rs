//! Persist and replay the result of a committed restore run.

use super::{restore_context::RestoreRunContext, restore_summary::RestoreSummary};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use std::fmt;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RestoreReceiptError {
    BindingMismatch,
    Damaged,
    Storage,
}

impl fmt::Display for RestoreReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BindingMismatch => "restore run context does not match the stored receipt",
            Self::Damaged => "restore receipt is damaged",
            Self::Storage => "restore receipt storage failed",
        })
    }
}

impl std::error::Error for RestoreReceiptError {}

/// A receipt hit is a replay, not a result of a new visit to the source.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RestoreReplay(pub RestoreSummary);

/// Use on the store connection for the early lookup and on the transaction for the
/// recheck. An unreadable row is a refusal, never a miss.
pub(crate) fn lookup(
    conn: &Connection,
    context: &RestoreRunContext,
) -> Result<Option<RestoreReplay>, RestoreReceiptError> {
    conn.query_row(
        "SELECT binding, summary FROM restore_receipts WHERE restore_run_id = ?1",
        [context.restore_run_id()],
        |row| Ok(read_receipt(row, context)),
    )
    .optional()
    .map_err(|_| RestoreReceiptError::Storage)?
    .transpose()
}

fn read_receipt(
    row: &Row<'_>,
    context: &RestoreRunContext,
) -> Result<RestoreReplay, RestoreReceiptError> {
    let blob = |index| {
        row.get_ref(index)
            .ok()
            .and_then(|value| value.as_blob().ok())
            .ok_or(RestoreReceiptError::Damaged)
    };
    let binding: &[u8; 32] = blob(0)?
        .try_into()
        .map_err(|_| RestoreReceiptError::Damaged)?;
    let summary = RestoreSummary::decode_receipt_summary(blob(1)?)
        .map_err(|_| RestoreReceiptError::Damaged)?;
    if !bool::from(binding.ct_eq(receipt_binding(context, &summary))) {
        return Err(RestoreReceiptError::BindingMismatch);
    }
    check_details(context, &summary)?;
    Ok(RestoreReplay(summary))
}

fn receipt_binding<'a>(context: &'a RestoreRunContext, summary: &RestoreSummary) -> &'a [u8; 32] {
    if summary.skipped().is_some() {
        context.skip_binding()
    } else {
        context.receipt_binding()
    }
}

fn check_details(
    context: &RestoreRunContext,
    summary: &RestoreSummary,
) -> Result<(), RestoreReceiptError> {
    for entry in summary.entries() {
        if entry
            .module_id()
            .is_some_and(|id| !context.allows_module_detail(id))
        {
            return Err(RestoreReceiptError::Damaged);
        }
    }
    Ok(())
}

/// The caller inserts only after the transaction's lookup returns a miss. A uniqueness
/// failure aborts the transaction instead of replacing the previously committed receipt.
pub(crate) fn insert(
    tx: &Transaction<'_>,
    context: &RestoreRunContext,
    summary: &RestoreSummary,
) -> Result<(), RestoreReceiptError> {
    check_details(context, summary)?;
    let inserted = tx
        .execute(
            "INSERT INTO restore_receipts (restore_run_id, binding, summary) VALUES (?1, ?2, ?3)",
            params![
                context.restore_run_id(),
                receipt_binding(context, summary).as_slice(),
                summary.encode_receipt_summary()
            ],
        )
        .map_err(|_| RestoreReceiptError::Storage)?;
    if inserted != 1 {
        return Err(RestoreReceiptError::Storage);
    }
    Ok(())
}
