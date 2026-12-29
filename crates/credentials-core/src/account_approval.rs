//! Recognize the account service's enrollment approval transcript without normalizing it.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use crate::store::{now_ms, payload_hash, StoreOpError};

const KEY_PREFIX: &str = "signing:ck-account-machine:";
const DOMAIN: &str = "cortexkit-machine-approve";

pub(crate) fn is_machine_key(id: &str) -> bool {
    let Some(suffix) = id.strip_prefix(KEY_PREFIX) else {
        return false;
    };
    suffix
        .parse::<u64>()
        .is_ok_and(|n| n > 0 && n.to_string() == suffix)
}

/// A lookalike domain is reserved too, but only the exact transcript may be approved.
/// Keep recognition separate from validation so an unknown version cannot become ordinary signing.
pub(crate) fn is_candidate(id: &str, payload: &[u8]) -> bool {
    if !is_machine_key(id) {
        return false;
    }
    // Examine the valid prefix even if the rest of the payload is not UTF-8.
    let text = std::str::from_utf8(payload).unwrap_or_else(|error| {
        std::str::from_utf8(&payload[..error.valid_up_to()]).expect("valid UTF-8 prefix")
    });
    text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .as_bytes()
        .get(..DOMAIN.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(DOMAIN.as_bytes()))
}

fn ulid(text: &str) -> bool {
    text.len() == 26
        && text.as_bytes()[0] <= b'7'
        && text
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

fn hex_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn device_id(roster: &str, text: &str) -> bool {
    match roster {
        "machine" => ulid(text),
        "rendezvous" | "pair" => hex_digest(text),
        _ => false,
    }
}

fn decimal(text: &str) -> Option<u64> {
    if !text.is_empty()
        && (text == "0" || !text.starts_with('0'))
        && text.bytes().all(|b| b.is_ascii_digit())
    {
        text.parse().ok()
    } else {
        None
    }
}

fn positive_decimal(text: &str) -> bool {
    decimal(text).is_some_and(|value| value > 0)
}

fn nonce(text: &str) -> bool {
    text.len() == 43
        && URL_SAFE_NO_PAD
            .decode(text)
            .is_ok_and(|value| value.len() == 32)
}

fn parse(payload: &[u8]) -> Option<ApprovalText<'_>> {
    let mut fields = std::str::from_utf8(payload).ok()?.split('|');
    let [domain, version, audience, account, lifecycle, roster, enrollment, enrollment_version, target, fingerprint, predecessor, predecessor_generation, predecessor_fingerprint, approver_roster, approver, approver_generation, actor_key, challenge, challenge_nonce, expiry] =
        std::array::from_fn(|_| fields.next().unwrap_or_default());
    (fields.next().is_none()
        && domain == DOMAIN
        && version == "v1"
        && audience == "account.cortexkit.io"
        && ulid(account)
        && decimal(lifecycle).is_some()
        && ulid(enrollment)
        && positive_decimal(enrollment_version)
        && device_id(roster, target)
        && hex_digest(fingerprint)
        && ((predecessor, predecessor_generation, predecessor_fingerprint) == ("-", "-", "-")
            || (roster != "pair"
                && device_id(roster, predecessor)
                && positive_decimal(predecessor_generation)
                && hex_digest(predecessor_fingerprint)))
        && approver_roster == "machine"
        && ulid(approver)
        && positive_decimal(approver_generation)
        && actor_key == "-"
        && ulid(challenge)
        && nonce(challenge_nonce))
    .then_some(ApprovalText {
        fingerprint,
        expires_at_ms: decimal(expiry)?,
    })
}

fn comparison_code(fingerprint: &str) -> String {
    // The fingerprint is already checked as lowercase hex. Sixteen hex digits are
    // the first eight bytes interpreted in big-endian order.
    let first = u64::from_str_radix(&fingerprint[..16], 16).expect("valid fingerprint");
    let digits = format!("{:012}", first % 1_000_000_000_000);
    format!("{}-{}-{}", &digits[..4], &digits[4..8], &digits[8..])
}

pub(crate) struct ApprovalText<'a> {
    fingerprint: &'a str,
    pub(crate) expires_at_ms: u64,
}

impl ApprovalText<'_> {
    pub(crate) fn summary(&self) -> String {
        format!(
            "Let the new device with the code {} into your CortexKit account?",
            comparison_code(self.fingerprint)
        )
    }

    pub(crate) fn check_deadline(&self) -> Result<(), StoreOpError> {
        check_deadline(self.expires_at_ms)
    }
}

fn check_deadline(expires_at_ms: u64) -> Result<(), StoreOpError> {
    if expires_at_ms <= now_ms().max(0) as u64 {
        Err(StoreOpError::ApprovalStale)
    } else {
        Ok(())
    }
}

pub(crate) fn decode<'a>(
    id: &str,
    payload: &'a [u8],
) -> Result<Option<ApprovalText<'a>>, StoreOpError> {
    if !is_candidate(id, payload) {
        return Ok(None);
    }
    parse(payload).map(Some).ok_or_else(|| {
        StoreOpError::Encode("invalid_params: invalid account device approval text".into())
    })
}

/// The exact bytes and stored key identity shown by one question. The daemon may
/// submit this plan to the applier only after that question received an interactive yes.
pub struct AccountApprovalPlan {
    id: String,
    version: u64,
    incarnation: String,
    hash: [u8; 32],
    summary: String,
    expires_at_ms: u64,
}

impl AccountApprovalPlan {
    pub(crate) fn new(
        id: &str,
        version: u64,
        incarnation: String,
        payload: &[u8],
        text: ApprovalText<'_>,
    ) -> Self {
        Self {
            id: id.into(),
            version,
            incarnation,
            hash: payload_hash(payload),
            summary: text.summary(),
            expires_at_ms: text.expires_at_ms,
        }
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn check_deadline(&self) -> Result<(), StoreOpError> {
        check_deadline(self.expires_at_ms)
    }

    pub(crate) fn check(
        &self,
        id: &str,
        identity: (u64, &str),
        hash: &[u8; 32],
    ) -> Result<(), StoreOpError> {
        if !self.matches_key(id, identity) || self.hash != *hash {
            return Err(StoreOpError::ApprovalStale);
        }
        self.check_deadline()
    }

    pub(crate) fn matches_key(&self, id: &str, identity: (u64, &str)) -> bool {
        self.id == id && (self.version, self.incarnation.as_str()) == identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "signing:ck-account-machine:1";

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/account-approval-v1/transcripts.json"
        ))
        .unwrap()
    }

    #[test]
    fn recorded_approval_transcripts_show_the_account_comparison_code() {
        let vectors = vectors();
        for sample in vectors["approvals"].as_array().unwrap() {
            let payload = sample["transcript"].as_str().unwrap().as_bytes();
            let code = sample["comparison_code"].as_str().unwrap();
            let text = decode(KEY, payload).unwrap().unwrap();
            assert_eq!(
                text.summary(),
                format!("Let the new device with the code {code} into your CortexKit account?")
            );
        }
        let zero = &vectors["leading_zero"];
        assert_eq!(
            comparison_code(zero["fingerprint"].as_str().unwrap()),
            zero["comparison_code"].as_str().unwrap()
        );
    }

    #[test]
    fn reserved_approval_spellings_and_noncanonical_fields_are_refused() {
        let vectors = vectors();
        let exact = vectors["approvals"][0]["transcript"].as_str().unwrap();
        assert!(decode(KEY, exact.as_bytes()).unwrap().is_some());
        let with_field = |index, field| {
            let mut fields: Vec<_> = exact.split('|').collect();
            fields[index] = field;
            fields.join("|")
        };
        for bad in [
            format!(" {exact}"),
            format!("\u{feff}\r\n{exact}"),
            format!("{exact}\r\n"),
            format!("{exact}|"),
            exact.replacen("|v1|", "\r\nv1|", 1),
            exact.replacen(DOMAIN, "CortexKit-machine-approve", 1),
            "cortexkit-machine-approve|".into(),
            with_field(1, "v2"),
            with_field(2, "example.invalid"),
            with_field(3, "81ARZ3NDEKTSV4RRFFQ69G5FAV"),
            with_field(4, "00"),
            with_field(5, "phone"),
            with_field(7, "0"),
            with_field(8, "01ARZ3NDEKTSV4RRFFQ69G5FAW"),
            with_field(
                9,
                "BDA8F9387E66DF73D48532A2094E306F8BD22D6A7865F46D042B818527F84A97",
            ),
            with_field(11, "1"),
            with_field(13, "rendezvous"),
            with_field(15, "0"),
            with_field(16, "01ARZ3NDEKTSV4RRFFQ69G5FAW"),
            with_field(18, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"),
            with_field(19, "-1"),
        ] {
            assert!(
                matches!(decode(KEY, bad.as_bytes()), Err(StoreOpError::Encode(_))),
                "{bad}"
            );
        }
        assert!(decode(KEY, &[exact.as_bytes(), b"\xff"].concat()).is_err());
        assert!(decode("signing:root:1", exact.as_bytes())
            .unwrap()
            .is_none());
    }
}
