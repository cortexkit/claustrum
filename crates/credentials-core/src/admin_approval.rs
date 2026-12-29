//! Checks writes that would let more callers use credentials or secrets.
//! The transaction reads `terminal_widening` before making the change.

use super::{flow_entries::FlowPinCarryPlan, DeclaredGrantSet, EncryptedStore, StoreOpError};
use crate::{
    admin_ops::AdminOpBody,
    admin_widening::{WideningClass, WideningEffects},
    settings::TerminalWidening,
};
use rusqlite::Transaction;
use std::time::Duration;

/// Maximum time the vault waits for the daemon's operator confirmation reply.
pub const OPERATOR_CONFIRM_DEADLINE: Duration = Duration::from_secs(290);

/// A caller must choose how its operation was authorized.
#[derive(Clone, Copy)]
pub enum ApprovalContext<'a> {
    Exempt,
    Offline,
    Confirmed {
        effects: &'a WideningEffects,
        live: &'a [DeclaredGrantSet],
    },
}

/// The request whose effects a recording transaction must recheck.
#[derive(Clone, Copy)]
pub struct ApprovalGuard<'a> {
    widening: Option<(&'a AdminOpBody, ApprovalContext<'a>)>,
    flow_pins: Option<&'a FlowPinCarryPlan>,
    history: Option<super::terminal_history::Press>,
}

impl<'a> ApprovalGuard<'a> {
    pub const EXEMPT: Self = Self {
        widening: None,
        flow_pins: None,
        history: None,
    };

    pub fn for_op(op: &'a AdminOpBody, context: ApprovalContext<'a>) -> Self {
        if matches!(context, ApprovalContext::Exempt) || op.widening_class() == WideningClass::Never
        {
            return Self::EXEMPT;
        }
        Self {
            widening: Some((op, context)),
            flow_pins: None,
            history: None,
        }
    }

    pub(crate) fn with_terminal_history(
        mut self,
        history: Option<super::terminal_history::Press>,
    ) -> Self {
        self.history = history;
        self
    }

    pub(crate) fn terminal_history(self) -> Option<super::terminal_history::Press> {
        self.history
    }

    /// Attach the snapshot only after the computer confirms carrying these pins.
    pub fn with_confirmed_flow_pins(mut self, plan: Option<&'a FlowPinCarryPlan>) -> Self {
        self.flow_pins = plan;
        self
    }

    pub(super) fn confirmed_flow_pins(self) -> Option<&'a FlowPinCarryPlan> {
        self.flow_pins
    }

    pub(super) fn check(
        self,
        store: &EncryptedStore,
        tx: &Transaction<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let Some((op, context)) = self.widening else {
            return Ok(Ok(()));
        };
        if TerminalWidening::read(tx)? == TerminalWidening::Allowed {
            return Ok(Ok(()));
        }
        Ok(match context {
            ApprovalContext::Exempt => Ok(()),
            ApprovalContext::Offline => {
                if store.admin_widening_effects_in_tx(tx, op, &[]).is_empty() {
                    Ok(())
                } else {
                    Err(StoreOpError::ApprovalRequiresVault)
                }
            }
            ApprovalContext::Confirmed { effects, live } => {
                if store
                    .admin_widening_effects_in_tx(tx, op, live)
                    .is_subset(effects)
                {
                    Ok(())
                } else {
                    Err(StoreOpError::ApprovalStale)
                }
            }
        })
    }
}

impl EncryptedStore {
    /// Admit a daemon operation before it calls out. Reversible calls must also
    /// check approval in the transaction that records the result.
    pub fn check_admin_approval(&self, approval: ApprovalGuard<'_>) -> Result<(), StoreOpError> {
        if approval.widening.is_none() {
            return Ok(());
        }
        self.fenced_write_or_refuse(|tx| approval.check(self, tx))
    }

    pub(super) fn fenced_write_approved<T>(
        &self,
        approval: ApprovalGuard<'_>,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreOpError> {
        self.fenced_write_or_refuse_approved(approval, |tx| work(tx).map(Ok))
    }

    pub(super) fn fenced_write_after_commit_approved<T>(
        &self,
        approval: ApprovalGuard<'_>,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
        after_commit: impl FnOnce(&T),
    ) -> Result<T, StoreOpError> {
        let mut refusal = None;
        let result = self.fenced_write_after_commit(
            |tx| match approval.check(self, tx)? {
                Ok(()) => work(tx),
                Err(error) => {
                    refusal = Some(error);
                    Err(rusqlite::Error::InvalidQuery)
                }
            },
            after_commit,
        );
        result.map_err(|error| refusal.unwrap_or_else(|| error.into()))
    }

    pub(super) fn fenced_write_or_refuse_approved<T>(
        &self,
        approval: ApprovalGuard<'_>,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<Result<T, StoreOpError>>,
    ) -> Result<T, StoreOpError> {
        self.fenced_write_or_refuse(|tx| match approval.check(self, tx)? {
            Ok(()) => work(tx),
            Err(error) => Ok(Err(error)),
        })
    }
}
