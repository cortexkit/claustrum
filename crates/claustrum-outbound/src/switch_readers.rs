//! The app readers that a person confirms before the vault switches its secrets.

/// The installed app readers the vault cannot observe. The command lists each one and
/// the operator confirms it by its id; a missing confirmation refuses the run.
pub const READERS: [(&str, &str); 7] = [
    (
        "cingulate-grant-0.4.0",
        "Approvals and the apps read cingulate-grant 0.4.0 records",
    ),
    (
        "secret-vocabulary-v1",
        "the apps read the secret-vocabulary-v1 actions",
    ),
    (
        "automations-flow-install-grants",
        "Automations sends client_features [\"flow-install-grants\"]",
    ),
    (
        "phone-consent-key-signing",
        "the phone signs fleet use and local-program statements with its Connected Devices key",
    ),
    (
        "desktop-consent-key-signing",
        "Desktop signs paired computers' fleet use and local-program statements with its Connected Devices key",
    ),
    (
        "phone-secret-home-mode",
        "the phone reads secret.home's mode and fleet deletes",
    ),
    (
        "desktop-secret-home-mode",
        "Desktop reads secret.home's mode and fleet deletes",
    ),
];
