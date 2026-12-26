//! The refusal texts of the signed admin route, for the vault that writes them and the
//! command that reads them.
//!
//! The route answers a refused `admin.op` with an `admin_refused` error whose `message` is
//! one line of text. Older commands print that line as it is, so its bytes are fixed. The
//! same refusal without a running vault is a typed [`StoreOpError`], whose own text can
//! differ: compare reasons, never the two texts.

use std::fmt;

use credentials_core::agent_secret::UnusableKeyReason;
use credentials_core::store::StoreOpError;

/// Why the vault refused an admin op, as far as a reader acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminRefusal {
    /// A create named an id that holds a credential.
    AlreadyExists,
    /// A secret's rule names a port, which the installed Approvals cannot show.
    SecretPortUnsupported,
    /// The key of a new secret can never work.
    SecretKeyUnusable(UnusableKeyReason),
    /// The vault could not read the request. Carries the reader's own words; see
    /// [`AdminRefusal::unknown_op`].
    Undecodable(String),
    Recovery(RecoveryReason),
    /// Any other text, kept whole. It may contain the words of a known refusal, for example
    /// inside a storage error, and still must not be taken for it.
    Unknown(String),
}

/// Why the vault refused a step of making or exporting a recovery key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryReason {
    KeyExists,
    NoKey,
    KeyUnreadable,
    KeyMismatch,
    KeyChanged,
    PasswordRejected,
    ChangeUnfinished,
    Busy,
    RequestUnknown,
    FileLimitReached,
}

const UNDECODABLE: &str = "admin op body not decodable: ";

impl AdminRefusal {
    /// Read the `message` of an `admin_refused` error.
    pub fn read(message: &str) -> Self {
        if let Some(detail) = message.strip_prefix(UNDECODABLE) {
            return Self::Undecodable(detail.to_owned());
        }
        let exact = [Self::AlreadyExists, Self::SecretPortUnsupported]
            .into_iter()
            .chain(UNUSABLE_KEY_REASONS.map(Self::SecretKeyUnusable));
        for refusal in exact {
            if message == refusal.to_string() {
                return refusal;
            }
        }
        // A recovery refusal is known by its code alone. The class and a detail may follow.
        if let Some((code, _)) = message.split_once('/') {
            if let Some(reason) = RecoveryReason::ALL
                .into_iter()
                .find(|reason| reason.parts().0 == code)
            {
                return Self::Recovery(reason);
            }
        }
        Self::Unknown(message.to_owned())
    }

    /// The reason of a refusal by the store, or `None` for one that no reader singles out.
    pub fn of_store(error: &StoreOpError) -> Option<Self> {
        match error {
            StoreOpError::AlreadyExists => Some(Self::AlreadyExists),
            StoreOpError::SecretPortUnsupported => Some(Self::SecretPortUnsupported),
            StoreOpError::SecretKeyUnusable(reason) => Some(Self::SecretKeyUnusable(*reason)),
            _ => None,
        }
    }

    /// The op this vault does not know, if that is why it could not read the request. Such
    /// a vault is older than the command that asked.
    pub fn unknown_op(&self) -> Option<&str> {
        let Self::Undecodable(detail) = self else {
            return None;
        };
        // serde_json's words for an enum tag it does not know.
        let (op, _) = detail.strip_prefix("unknown variant `")?.split_once('`')?;
        Some(op)
    }
}

const UNUSABLE_KEY_REASONS: [UnusableKeyReason; 3] = [
    UnusableKeyReason::TooShort,
    UnusableKeyReason::PlaceholderText,
    UnusableKeyReason::UnsendableCharacter,
];

/// Writes the exact `message` of the route error.
impl fmt::Display for AdminRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("credential already exists"),
            Self::SecretPortUnsupported => f.write_str("secret_port_unsupported/permanent"),
            // The store already prints this refusal in the route's own shape.
            Self::SecretKeyUnusable(reason) => {
                StoreOpError::SecretKeyUnusable(*reason).fmt(f)
            }
            Self::Undecodable(detail) => write!(f, "{UNDECODABLE}{detail}"),
            Self::Recovery(reason) => {
                let (code, class) = reason.parts();
                write!(f, "{code}/{class}")
            }
            Self::Unknown(message) => f.write_str(message),
        }
    }
}

impl RecoveryReason {
    const ALL: [Self; 10] = [
        Self::KeyExists,
        Self::NoKey,
        Self::KeyUnreadable,
        Self::KeyMismatch,
        Self::KeyChanged,
        Self::PasswordRejected,
        Self::ChangeUnfinished,
        Self::Busy,
        Self::RequestUnknown,
        Self::FileLimitReached,
    ];

    /// The refusal's code and class. The desktop's recovery calls answer with the same two
    /// in a JSON object.
    pub const fn parts(self) -> (&'static str, &'static str) {
        match self {
            Self::KeyExists => ("recovery_key_exists", "permanent"),
            Self::NoKey => ("no_recovery_key", "permanent"),
            Self::KeyUnreadable => ("recovery_key_unreadable", "permanent"),
            Self::KeyMismatch => ("recovery_key_mismatch", "permanent"),
            Self::KeyChanged => ("recovery_key_changed", "permanent"),
            Self::PasswordRejected => ("password_rejected", "permanent"),
            Self::ChangeUnfinished => ("recovery_change_unfinished", "transient"),
            Self::Busy => ("recovery_busy", "transient"),
            Self::RequestUnknown => ("request_unknown", "permanent"),
            Self::FileLimitReached => ("file_limit_reached", "permanent"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The texts are written out, not made with the writer: released commands and vaults
    /// send and expect exactly these bytes.
    #[test]
    fn admin_refusal_texts_are_fixed_and_read_back() {
        use RecoveryReason::*;
        let cases = [
            ("credential already exists", AdminRefusal::AlreadyExists),
            (
                "secret_port_unsupported/permanent",
                AdminRefusal::SecretPortUnsupported,
            ),
            (
                "secret_key_unusable/permanent: reason=too_short min_length=16",
                AdminRefusal::SecretKeyUnusable(UnusableKeyReason::TooShort),
            ),
            (
                "secret_key_unusable/permanent: reason=placeholder_text",
                AdminRefusal::SecretKeyUnusable(UnusableKeyReason::PlaceholderText),
            ),
            (
                "secret_key_unusable/permanent: reason=unsendable_character",
                AdminRefusal::SecretKeyUnusable(UnusableKeyReason::UnsendableCharacter),
            ),
            (
                "recovery_key_exists/permanent",
                AdminRefusal::Recovery(KeyExists),
            ),
            ("no_recovery_key/permanent", AdminRefusal::Recovery(NoKey)),
            (
                "recovery_key_unreadable/permanent",
                AdminRefusal::Recovery(KeyUnreadable),
            ),
            (
                "recovery_key_mismatch/permanent",
                AdminRefusal::Recovery(KeyMismatch),
            ),
            (
                "recovery_key_changed/permanent",
                AdminRefusal::Recovery(KeyChanged),
            ),
            (
                "password_rejected/permanent",
                AdminRefusal::Recovery(PasswordRejected),
            ),
            (
                "recovery_change_unfinished/transient",
                AdminRefusal::Recovery(ChangeUnfinished),
            ),
            ("recovery_busy/transient", AdminRefusal::Recovery(Busy)),
            (
                "request_unknown/permanent",
                AdminRefusal::Recovery(RequestUnknown),
            ),
            (
                "file_limit_reached/permanent",
                AdminRefusal::Recovery(FileLimitReached),
            ),
        ];
        assert_eq!(
            cases
                .iter()
                .filter(|(_, refusal)| matches!(refusal, AdminRefusal::Recovery(_)))
                .count(),
            RecoveryReason::ALL.len()
        );
        for (text, refusal) in cases {
            assert_eq!(AdminRefusal::read(text), refusal, "{text}");
            assert_eq!(refusal.to_string(), text);
        }
    }

    #[test]
    fn admin_refusal_keeps_a_text_that_only_contains_a_known_one() {
        for text in [
            "",
            "invalid label: credential already exists",
            "credential already exists: more",
            "secret_port_unsupported",
            "secret_key_unusable/permanent: reason=other",
            "store error: storage error: recovery_key_exists/permanent",
            "recovery_key_exists",
        ] {
            let refusal = AdminRefusal::read(text);
            assert_eq!(refusal, AdminRefusal::Unknown(text.into()));
            assert_eq!(refusal.to_string(), text);
            assert_eq!(refusal.unknown_op(), None);
        }
    }

    #[test]
    fn admin_refusal_reads_a_recovery_code_before_any_class_or_detail() {
        assert_eq!(
            AdminRefusal::read("recovery_busy/permanent: later vaults may say more"),
            AdminRefusal::Recovery(RecoveryReason::Busy)
        );
    }

    /// The name of an unknown op comes out of serde_json's message, so this reads a real one.
    #[test]
    fn admin_refusal_names_an_op_the_vault_does_not_know() {
        let undecodable = |body: &str| {
            let error = serde_json::from_str::<credentials_core::admin_ops::AdminOpBody>(body)
                .err()
                .expect("the body must not decode");
            AdminRefusal::read(&format!("admin op body not decodable: {error}"))
        };
        let refusal = undecodable(r#"{"op":"admin.from_the_future","v":2}"#);
        assert_eq!(refusal.unknown_op(), Some("admin.from_the_future"));

        let missing_field = undecodable(r#"{"op":"recovery.key_create_prepare","v":2}"#);
        assert!(matches!(missing_field, AdminRefusal::Undecodable(_)));
        assert_eq!(missing_field.unknown_op(), None);
    }

    /// Without a running vault the same refusals arrive typed, and mean the same.
    #[test]
    fn admin_refusal_gives_a_store_error_the_reason_its_route_text_has() {
        for (error, text) in [
            (StoreOpError::AlreadyExists, "credential already exists"),
            (
                StoreOpError::SecretPortUnsupported,
                "secret_port_unsupported/permanent",
            ),
            (
                StoreOpError::SecretKeyUnusable(UnusableKeyReason::PlaceholderText),
                "secret_key_unusable/permanent: reason=placeholder_text",
            ),
        ] {
            assert_eq!(
                AdminRefusal::of_store(&error),
                Some(AdminRefusal::read(text))
            );
        }
        assert_eq!(AdminRefusal::of_store(&StoreOpError::NotFound), None);
    }
}
