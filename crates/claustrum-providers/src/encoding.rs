use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

pub fn base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
