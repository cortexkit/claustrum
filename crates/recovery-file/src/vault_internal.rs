//! Building blocks that the vault's own recovery files share with the passkey file.
//!
//! The vault keeps two more file formats, one opened by a password and one that wraps its
//! master key. Both seal 32 bytes the same way as the passkey file, and the vault decodes
//! base64url with the same bounds as [`crate::Statement`]. They use the functions here so
//! that this code exists once. Apps don't need this module, and it can change in any
//! release.

pub use crate::{
    aead::{open_secret, seal_secret},
    encoding::decode_bounded,
};
