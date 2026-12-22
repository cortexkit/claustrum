/// The named levels below each verb. Values such as member ids are operands, not
/// command paths. The argument parser and the help walk use the same table.
pub fn children(path: &str) -> &'static [&'static str] {
    match path {
        "enroll" => &["list", "approve", "label", "deny", "revoke", "reissue"],
        "transfer" => &["init", "send", "receive", "accept", "reject"],
        "remote" => &["add", "remove", "list"],
        "member" => &["grant", "revoke", "list"],
        "provider" => &["list", "set", "remove"],
        "federation" => &["self", "mapping", "sharing"],
        "federation mapping" => &["on", "off"],
        "federation sharing" => &["status"],
        "github" => &["bindings"],
        "github bindings" => &["remove", "move", "app"],
        "github-app" => &[
            "create",
            "relay-retry",
            "rotate-webhook-secret",
            "record-fonsos",
        ],
        "manifest" => &[
            "import",
            "sign",
            "export",
            "list",
            "retire-machine",
            "one-tap",
        ],
        "policy" => &["derive", "sign", "list", "export", "migrate"],
        "policy migrate" => &["dry-run", "start", "status", "cancel"],
        "policy-root" => &["init", "show"],
        "ssh-key" => &["allow", "deny"],
        "module-secret" => &["list", "delete", "move"],
        "recovery-key" => &["create", "export", "import", "passkey-file"],
        "sync" => &["status", "resolve", "clear"],
        "secret" => &[
            "put",
            "list",
            "grants",
            "delete",
            "revoke",
            "home",
            "phone-gate",
            "multi-host",
            "basic-auth",
            "local-programs",
            "dev-desktop-approvals",
            "desktop-confirm",
            "switch",
            "this-computer-only",
        ],
        "secret home" => &["show", "set", "unset"],
        "secret switch" => &["dry-run", "status", "start"],
        "manifest one-tap"
        | "secret phone-gate"
        | "secret multi-host"
        | "secret basic-auth"
        | "secret local-programs"
        | "secret dev-desktop-approvals"
        | "secret desktop-confirm" => &["on", "off", "status"],
        _ => &[],
    }
}
