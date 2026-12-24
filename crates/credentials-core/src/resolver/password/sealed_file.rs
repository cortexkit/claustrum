//! `sealed-key.json`: a vault's master key, sealed with a key that a password derives.
//! The file is JSON with a version, the settings of the derivation and one sealed value
//! for each key slot. It is only ever replaced as a whole.

use super::{VaultPassword, WrappingKey, WRAPPING_KEY_BYTES};
use crate::key::{MasterKey, MASTER_KEY_LEN};
use crate::resolver::{KeySlot, MasterKeyError};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const VERSION: u32 = 1;
const KDF_NAME: &str = "argon2id";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const SEALED_BYTES: usize = NONCE_BYTES + MASTER_KEY_LEN + TAG_BYTES;

/// Limits on the settings a file may ask for. Below them a password is too cheap to
/// guess; above them a changed file could use up the computer.
const MIN_MEMORY_KIB: u32 = 32 * 1024;
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MIN_PASSES: u32 = 1;
const MAX_PASSES: u32 = 10;
const MIN_LANES: u32 = 1;
const MAX_LANES: u32 = 4;
/// The longest file this program writes is about 400 bytes.
pub(super) const MAX_FILE_BYTES: u64 = 4096;
/// A computer with less free memory than this gets the settings that need less of it.
const MIN_FREE_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;

fn invalid(reason: &str) -> MasterKeyError {
    MasterKeyError::InvalidKeyMaterial(format!("sealed-key.json: {reason}"))
}

/// What one derivation costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Cost {
    /// 256 MiB, or 64 MiB with twice the passes when little memory is free. An unknown
    /// amount counts as little: the smaller setting works everywhere.
    fn for_free_memory(free_bytes: Option<u64>) -> Self {
        if free_bytes.is_some_and(|free| free >= MIN_FREE_MEMORY_BYTES) {
            Self {
                m_kib: 262_144,
                t: 3,
                p: 1,
            }
        } else {
            Self {
                m_kib: 65_536,
                t: 6,
                p: 1,
            }
        }
    }

    pub(super) fn for_this_computer() -> Self {
        let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
        Self::for_free_memory(meminfo.as_deref().and_then(available_bytes))
    }
}

/// The kernel's estimate of the memory that new programs can use without swapping.
fn available_bytes(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Kdf {
    name: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt_b64url: String,
}

impl Kdf {
    pub(super) fn with_salt(cost: Cost, salt: [u8; SALT_BYTES]) -> Self {
        Self {
            name: KDF_NAME.into(),
            m_kib: cost.m_kib,
            t: cost.t,
            p: cost.p,
            salt_b64url: URL_SAFE_NO_PAD.encode(salt),
        }
    }

    pub(super) fn with_random_salt(cost: Cost) -> Result<Self, MasterKeyError> {
        let mut salt = [0; SALT_BYTES];
        getrandom::getrandom(&mut salt).map_err(|_| MasterKeyError::Csprng)?;
        Ok(Self::with_salt(cost, salt))
    }

    fn salt(&self) -> Result<[u8; SALT_BYTES], MasterKeyError> {
        URL_SAFE_NO_PAD
            .decode(&self.salt_b64url)
            .ok()
            .and_then(|salt| salt.try_into().ok())
            .ok_or_else(|| invalid("the salt must be 16 bytes"))
    }

    /// Refuse settings before any work: they come from a file that could be changed.
    fn check(&self) -> Result<(), MasterKeyError> {
        if self.name != KDF_NAME {
            return Err(invalid("the password function is unknown"));
        }
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.m_kib)
            || !(MIN_PASSES..=MAX_PASSES).contains(&self.t)
            || !(MIN_LANES..=MAX_LANES).contains(&self.p)
        {
            return Err(invalid("the password settings are out of range"));
        }
        self.salt().map(|_| ())
    }

    /// Names the wrapping key in the key memory. It changes with the salt, so a key from
    /// an earlier password is never taken for the new one.
    pub(super) fn memory_name(&self, service: &str) -> Result<String, MasterKeyError> {
        let digest = Sha256::digest(self.salt()?);
        let id: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        Ok(format!("cortexkit:claustrum:{service}:{id}"))
    }

    pub(super) fn derive(&self, password: &VaultPassword) -> Result<WrappingKey, MasterKeyError> {
        self.check()?;
        let failed = |e: argon2::Error| {
            MasterKeyError::Io(std::io::Error::other(format!("password function: {e}")))
        };
        let params =
            Params::new(self.m_kib, self.t, self.p, Some(WRAPPING_KEY_BYTES)).map_err(failed)?;
        // Argon2's own working memory isn't scrubbed when it is dropped, so provide it.
        // Ask for it fallibly: a small server may not have it, and must not abort.
        let mut memory = Zeroizing::new(Vec::<Block>::new());
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| {
                MasterKeyError::Io(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    format!(
                        "the password check needs {} MiB of free memory",
                        self.m_kib / 1024
                    ),
                ))
            })?;
        memory.resize(params.block_count(), Block::default());
        let mut output = Zeroizing::new([0; WRAPPING_KEY_BYTES]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password.bytes(),
                &self.salt()?,
                output.as_mut_slice(),
                memory.as_mut_slice(),
            )
            .map_err(failed)?;
        Ok(WrappingKey::new(*output))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slots {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SealedFile {
    v: u32,
    pub(super) kdf: Kdf,
    slots: Slots,
}

fn slot_name(slot: KeySlot) -> &'static str {
    match slot {
        KeySlot::Current => "current",
        KeySlot::Next => "next",
    }
}

impl SealedFile {
    pub(super) fn new(kdf: Kdf) -> Self {
        Self {
            v: VERSION,
            kdf,
            slots: Slots::default(),
        }
    }

    pub(super) fn parse(bytes: &[u8]) -> Result<Self, MasterKeyError> {
        let file: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("the format is unknown"))?;
        if file.v != VERSION {
            return Err(invalid("the version is unknown"));
        }
        file.kdf.check()?;
        Ok(file)
    }

    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(self).expect("a sealed key file is plain JSON");
        bytes.push(b'\n');
        bytes
    }

    fn value(&self, slot: KeySlot) -> &Option<String> {
        match slot {
            KeySlot::Current => &self.slots.current,
            KeySlot::Next => &self.slots.next,
        }
    }

    pub(super) fn has(&self, slot: KeySlot) -> bool {
        self.value(slot).is_some()
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.has(KeySlot::Current) && !self.has(KeySlot::Next)
    }

    /// Everything around the sealed value is authenticated with it, so a value from the
    /// other slot, from another vault or under changed settings doesn't open.
    fn associated_data(&self, service: &str, slot: KeySlot) -> Vec<u8> {
        serde_jcs::to_vec(&serde_json::json!({
            "kdf": self.kdf,
            "service": service,
            "slot": slot_name(slot),
            "v": self.v,
        }))
        .expect("associated data is plain JSON")
    }

    pub(super) fn seal(
        &mut self,
        service: &str,
        slot: KeySlot,
        wrapping: &WrappingKey,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError> {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
        self.seal_with_nonce(service, slot, wrapping, key, &nonce);
        Ok(())
    }

    fn seal_with_nonce(
        &mut self,
        service: &str,
        slot: KeySlot,
        wrapping: &WrappingKey,
        key: &MasterKey,
        nonce: &[u8; NONCE_BYTES],
    ) {
        let mut buffer = Zeroizing::new(*key.as_bytes());
        let tag = XChaCha20Poly1305::new(wrapping.expose().into())
            .encrypt_in_place_detached(
                nonce.into(),
                &self.associated_data(service, slot),
                buffer.as_mut_slice(),
            )
            .expect("a key and its associated data fit in one message");
        let mut sealed = [0; SEALED_BYTES];
        sealed[..NONCE_BYTES].copy_from_slice(nonce);
        sealed[NONCE_BYTES..NONCE_BYTES + MASTER_KEY_LEN].copy_from_slice(buffer.as_slice());
        sealed[NONCE_BYTES + MASTER_KEY_LEN..].copy_from_slice(&tag);
        let value = Some(URL_SAFE_NO_PAD.encode(sealed));
        match slot {
            KeySlot::Current => self.slots.current = value,
            KeySlot::Next => self.slots.next = value,
        }
    }

    pub(super) fn clear(&mut self, slot: KeySlot) {
        match slot {
            KeySlot::Current => self.slots.current = None,
            KeySlot::Next => self.slots.next = None,
        }
    }

    /// `None` when the slot is empty or its value doesn't open with this key.
    pub(super) fn open(
        &self,
        service: &str,
        slot: KeySlot,
        wrapping: &WrappingKey,
    ) -> Option<MasterKey> {
        let sealed: [u8; SEALED_BYTES] = URL_SAFE_NO_PAD
            .decode(self.value(slot).as_ref()?)
            .ok()?
            .try_into()
            .ok()?;
        let (nonce, rest) = sealed.split_at(NONCE_BYTES);
        let (ciphertext, tag) = rest.split_at(MASTER_KEY_LEN);
        let mut key = Zeroizing::new([0; MASTER_KEY_LEN]);
        key.copy_from_slice(ciphertext);
        XChaCha20Poly1305::new(wrapping.expose().into())
            .decrypt_in_place_detached(
                nonce.into(),
                &self.associated_data(service, slot),
                key.as_mut_slice(),
                Tag::from_slice(tag),
            )
            .ok()?;
        Some(MasterKey::from_bytes(*key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;

    const SERVICE: &str = "cortexkit-credentials:0123456789abcdef";
    const SALT: [u8; SALT_BYTES] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn password(text: &str) -> VaultPassword {
        VaultPassword::entered(&Secret::new(text.to_owned()))
    }

    /// Two whole files that another implementation (argon2-cffi and libsodium) made from
    /// the same password, salt, nonces and keys. A difference means that a file written
    /// by an earlier vault doesn't open any more.
    #[test]
    fn sealed_key_files_match_the_independent_samples() {
        for (cost, wrapping_hex, sample) in [
            (
                Cost {
                    m_kib: 32_768,
                    t: 2,
                    p: 1,
                },
                "67781338c2c8894fe088c8b3854db20df340d8571a40eff9352164a9a283c88a",
                concat!(
                    r#"{"v":1,"kdf":{"name":"argon2id","m_kib":32768,"t":2,"p":1,"salt_b64url":"AAECAwQFBgcICQoLDA0ODw"},"#,
                    r#""slots":{"current":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzdDqx9hBAx5S4nFsDqFhOx7j9DIR1c2lzJTV_nTZ6R4xkwaHYkEtO69e0rPUYfQAO","#,
                    r#""next":"RERERERERERERERERERERERERERERERE_bkKi7i2NHrDDeY5a_m6o72UQeTjsqLuF1UfaQoh6NXAZtyFchp3UDMaNEyQVzjM"}}"#,
                ),
            ),
            (
                Cost::for_free_memory(None),
                "ff893ba5f559aeb77237bab205c472067ab87cdd2299bd561c678135a4cec82b",
                concat!(
                    r#"{"v":1,"kdf":{"name":"argon2id","m_kib":65536,"t":6,"p":1,"salt_b64url":"AAECAwQFBgcICQoLDA0ODw"},"#,
                    r#""slots":{"current":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzmCjw6tMImwOoSbUj89gCP7xg0D95XpZIaZGkp4ypVmao7H3OEqyBd-gwvWuln1W6","#,
                    r#""next":"REREREREREREREREREREREREREREREREJbKPmWmkosMx-daYITXdGOMXLu-Zy53CWzfUVFNowqIVFWw3uqwEDiu24pzUAEDI"}}"#,
                ),
            ),
        ] {
            let kdf = Kdf::with_salt(cost, SALT);
            // The accent is a separate character here, and one with its letter after normalization.
            let wrapping = kdf.derive(&password("Cafe\u{301} au lait 12")).unwrap();
            let hex: String = wrapping
                .expose()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(hex, wrapping_hex);
            assert_eq!(
                kdf.derive(&password("Caf\u{e9} au lait 12")).unwrap(),
                wrapping
            );
            assert_eq!(
                kdf.memory_name(SERVICE).unwrap(),
                "cortexkit:claustrum:cortexkit-credentials:0123456789abcdef:be45cb2605bf36be"
            );
            let current = MasterKey::from_bytes([0x11; 32]);
            let next = MasterKey::from_bytes([0x22; 32]);
            let mut file = SealedFile::new(kdf);
            file.seal_with_nonce(
                SERVICE,
                KeySlot::Current,
                &wrapping,
                &current,
                &[0x33; NONCE_BYTES],
            );
            file.seal_with_nonce(
                SERVICE,
                KeySlot::Next,
                &wrapping,
                &next,
                &[0x44; NONCE_BYTES],
            );
            assert_eq!(
                String::from_utf8(file.to_bytes()).unwrap(),
                format!("{sample}\n")
            );
            let read = SealedFile::parse(sample.as_bytes()).unwrap();
            for (slot, key) in [(KeySlot::Current, current), (KeySlot::Next, next)] {
                assert_eq!(
                    read.open(SERVICE, slot, &wrapping).unwrap().as_bytes(),
                    key.as_bytes()
                );
            }
        }
    }

    fn sealed() -> (SealedFile, WrappingKey) {
        let wrapping = WrappingKey::new([7; WRAPPING_KEY_BYTES]);
        let mut file = SealedFile::new(Kdf::with_salt(Cost::for_free_memory(None), SALT));
        for (slot, byte) in [(KeySlot::Current, 1), (KeySlot::Next, 2)] {
            let key = MasterKey::from_bytes([byte; 32]);
            file.seal(SERVICE, slot, &wrapping, &key).unwrap();
        }
        (file, wrapping)
    }

    #[test]
    fn a_swapped_slot_a_changed_setting_or_another_vault_does_not_open() {
        let (file, wrapping) = sealed();
        let opens = |file: &SealedFile, service: &str| {
            [KeySlot::Current, KeySlot::Next].map(|s| file.open(service, s, &wrapping).is_some())
        };
        assert_eq!(opens(&file, SERVICE), [true, true]);

        let mut swapped = file.clone();
        std::mem::swap(&mut swapped.slots.current, &mut swapped.slots.next);
        assert_eq!(opens(&swapped, SERVICE), [false, false]);

        // The right wrapping key is used here, so only the authenticated settings refuse.
        let changes: [fn(&mut SealedFile); 6] = [
            |f| f.kdf.m_kib += 1,
            |f| f.kdf.t += 1,
            |f| f.kdf.p += 1,
            |f| f.kdf.name.push('x'),
            |f| f.kdf.salt_b64url = URL_SAFE_NO_PAD.encode([9; SALT_BYTES]),
            |f| f.v += 1,
        ];
        for change in changes {
            let mut changed = file.clone();
            change(&mut changed);
            assert_eq!(opens(&changed, SERVICE), [false, false], "{changed:?}");
        }

        assert_eq!(
            opens(&file, "cortexkit-credentials:fedcba9876543210"),
            [false, false]
        );
        let other = WrappingKey::new([8; WRAPPING_KEY_BYTES]);
        assert!(file.open(SERVICE, KeySlot::Current, &other).is_none());
    }

    fn with_cost(m_kib: u32, t: u32, p: u32) -> bool {
        let file = SealedFile::new(Kdf::with_salt(Cost { m_kib, t, p }, SALT));
        SealedFile::parse(&file.to_bytes()).is_ok()
    }

    #[test]
    fn password_settings_accept_32_mib_to_1_gib_and_refuse_one_kib_outside() {
        for (m_kib, accepted) in [
            (32 * 1024 - 1, false),
            (32 * 1024, true),
            (1024 * 1024, true),
            (1024 * 1024 + 1, false),
        ] {
            assert_eq!(with_cost(m_kib, 3, 1), accepted, "{m_kib}");
        }
    }

    #[test]
    fn password_settings_accept_1_to_10_passes_and_1_to_4_lanes() {
        for (value, passes, lanes) in [
            (0, false, false),
            (1, true, true),
            (4, true, true),
            (5, true, false),
            (10, true, false),
            (11, false, false),
        ] {
            assert_eq!(with_cost(65_536, value, 1), passes, "{value} passes");
            assert_eq!(with_cost(65_536, 3, value), lanes, "{value} lanes");
        }
    }

    /// The derivation checks too, so no caller can start one with refused settings.
    #[test]
    fn refused_settings_never_reach_the_password_function() {
        let cost = Cost {
            m_kib: 32 * 1024 - 1,
            t: 1,
            p: 1,
        };
        assert!(matches!(
            Kdf::with_salt(cost, SALT).derive(&password("a password")),
            Err(MasterKeyError::InvalidKeyMaterial(_))
        ));
    }

    #[test]
    fn unknown_versions_functions_members_and_salts_are_refused() {
        let (file, _) = sealed();
        let good = serde_json::to_value(&file).unwrap();
        assert!(SealedFile::parse(good.to_string().as_bytes()).is_ok());
        for (pointer, value) in [
            ("/v", serde_json::json!(2)),
            ("/kdf/name", serde_json::json!("argon2i")),
            (
                "/kdf/salt_b64url",
                serde_json::json!(URL_SAFE_NO_PAD.encode([0; 15])),
            ),
            (
                "/kdf/salt_b64url",
                serde_json::json!(URL_SAFE_NO_PAD.encode([0; 17])),
            ),
            ("/kdf/salt_b64url", serde_json::json!("not base64url!")),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(
                matches!(
                    SealedFile::parse(bad.to_string().as_bytes()),
                    Err(MasterKeyError::InvalidKeyMaterial(_))
                ),
                "{pointer}"
            );
        }
        for parent in ["", "/kdf", "/slots"] {
            let mut bad = good.clone();
            bad.pointer_mut(parent).unwrap()["extra"] = serde_json::json!(1);
            assert!(SealedFile::parse(bad.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn free_memory_of_1_gib_selects_256_mib_and_one_byte_less_selects_64_mib() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let large = Cost {
            m_kib: 262_144,
            t: 3,
            p: 1,
        };
        let small = Cost {
            m_kib: 65_536,
            t: 6,
            p: 1,
        };
        assert_eq!(Cost::for_free_memory(Some(GIB)), large);
        assert_eq!(Cost::for_free_memory(Some(GIB - 1)), small);
        assert_eq!(Cost::for_free_memory(None), small);
        assert_eq!(
            available_bytes("MemTotal:  8136192 kB\nMemAvailable:    1048576 kB\nBuffers: 1 kB\n"),
            Some(GIB)
        );
        for unusable in [
            "",
            "MemFree: 5 kB\n",
            "MemAvailable: many kB\n",
            "MemAvailable: 5\n",
        ] {
            assert_eq!(available_bytes(unusable), None);
        }
    }
}
