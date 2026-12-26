//! What the vault's daemon and the `ck auth` command both use: the client with which the
//! vault calls other modules, the sign-in exchanges, and small shared values.
//!
//! The command must not depend on `claustrum-daemon`, so whatever both need stands here.
#![forbid(unsafe_code)]

pub mod admin_refusal;
pub mod data_home;
pub mod desktop_confirm;
pub mod engram_catalog;
pub mod login_shared;
pub mod outbound;
pub mod supervisor_catalog;
pub mod switch_readers;
