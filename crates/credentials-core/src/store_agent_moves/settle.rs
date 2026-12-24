//! Finishing a move that its driver, the module Agents and Projects, no longer finishes.
//! That happens when a restored backup was made in the middle of the move.

use super::*;

/// Which half of a move this vault holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveSide {
    /// The Fonso leaves this computer; its App is frozen here.
    Source,
    /// The Fonso comes to this computer; its App is staged here, but not installed.
    Receiver,
}

impl MoveSide {
    /// The word the store and Agents and Projects both use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Receiver => "receiver",
        }
    }
}

/// A move in this store that is neither installed, released nor aborted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMove {
    pub cut_id: String,
    pub side: MoveSide,
    /// The Fonsos that move together.
    pub agents: Vec<String>,
}

/// How to finish an open move on this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Install the staged App.
    Activate,
    /// Drop the staged App on the receiver, or unfreeze the App on the source.
    Abort,
}

impl Settlement {
    fn op(self) -> Op {
        match self {
            Self::Activate => Op::Activate,
            Self::Abort => Op::Abort,
        }
    }
}

impl EncryptedStore {
    pub fn open_agent_moves(&self) -> Result<Vec<OpenMove>, StoreOpError> {
        self.store
            .with_read(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT cut_id, side, refs FROM agent_moves
                     WHERE side IN ('source', 'receiver')
                       AND step IN ('preparing', 'prepared', 'exported', 'imported')
                     ORDER BY cut_id",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                rows.map(|row| {
                    let (cut_id, side, refs) = row?;
                    let refs: Refs = checkpoint::decode(&refs)?;
                    Ok(OpenMove {
                        cut_id,
                        side: if side == "source" {
                            MoveSide::Source
                        } else {
                            MoveSide::Receiver
                        },
                        agents: refs.as_slice().iter().map(|r| r.r#ref.clone()).collect(),
                    })
                })
                .collect()
            })
            .map_err(StoreOpError::from)
    }

    /// Finish an open move exactly as the driver's own `activate` or `abort` would. The
    /// request is rebuilt from what the driver sent at the start of the move and is saved
    /// with its reply, so the driver's own call gets that reply if it still comes.
    ///
    /// `None` when the move is no longer open: the driver finished it first, and its
    /// result stands.
    pub fn agent_move_settle(
        &self,
        cut_id: &str,
        settlement: Settlement,
    ) -> Result<Option<LocalCommit>, ErrorBody> {
        self.fenced_write_or_rollback(|tx| {
            let Some(request) = open_request(tx, cut_id, settlement.op())? else {
                return Ok(Ok(None));
            };
            Ok(self.finish_local_tx(tx, &request)?.map(Some))
        })
        .map_err(|_| unavailable())?
    }
}

fn open_request(conn: &Connection, cut_id: &str, op: Op) -> rusqlite::Result<Option<Request>> {
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT refs, source_cut_id FROM agent_moves
             WHERE cut_id = ?1 AND step IN ('preparing', 'prepared', 'exported', 'imported')",
            [cut_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((refs, source_cut_id)) = row else {
        return Ok(None);
    };
    let mut params = json!({"cutId": cut_id, "refs": checkpoint::decode::<Value>(&refs)?});
    if let Some(source_cut_id) = source_cut_id {
        params["sourceCutId"] = source_cut_id.into();
    }
    Request::decode(op.method(), &params)
        .map(Some)
        .map_err(|_| rusqlite::Error::InvalidQuery)
}
