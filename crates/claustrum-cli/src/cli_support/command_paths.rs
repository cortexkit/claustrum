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
        "github-app" => &["create", "relay-retry", "rotate-webhook-secret"],
        "key" => &["password", "status"],
        "policy-root" => &["show"],
        "ssh-key" => &["allow", "deny"],
        "module-secret" => &["list", "delete", "move", "set-aside", "put-back"],
        "recovery-key" => &["create", "cover", "export", "import", "passkey-file"],
        "sync" => &["status", "resolve", "clear"],
        "secret" => &[
            "put",
            "edit",
            "list",
            "program",
            "copies-check",
            "copies",
            "grants",
            "delete",
            "revoke",
            "home",
            "phone-gate",
            "multi-host",
            "basic-auth",
            "local-programs",
            "desktop-confirm",
            "switch",
            "this-computer-only",
        ],
        "secret home" => &["show", "set", "unset"],
        "secret program" => &["list", "add", "confirm", "remove"],
        "secret switch" => &["dry-run", "status", "start"],
        "secret phone-gate"
        | "secret multi-host"
        | "secret basic-auth"
        | "secret local-programs"
        | "secret desktop-confirm" => &["on", "off", "status"],
        _ => &[],
    }
}
