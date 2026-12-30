pub(super) const THIS_COMPUTER_ONLY: &str = "ck auth this-computer-only --id <id> [--off]\n\
    \n\
    \x20 --id <id>  credential to keep on this computer\n\
    \x20 --off      clear the mark and allow the key to sync again\n\
    \n\
    NOTES\n\
    A marked key never syncs or conflicts with another computer's key. Marking\n\
    a synced key keeps its value here and deletes it from your other computers;\n\
    the CLI reads the latest set without an extra flag. If the others have\n\
    different values, they keep theirs. Marking a synced key and clearing the\n\
    mark both require confirmation at Careful and Locked. Use ck auth list to\n\
    see the mark, or put --this-computer-only to set it while saving a key.";

/// Detail pages for commands whose group page doubles as an overview of its verbs.
pub(super) fn subcommand_help(path: &str) -> Option<String> {
    let (usage, details) = match path {
        "help" => (
            " [<verb> [<subcommand> ...]]",
            "Show usage for the named command, or list the top-level verbs.\n\n  --help, -h  show usage and exit",
        ),
        "enroll list" => ("", "List pending requests and approved consumers."),
        "enroll approve" => (
            " --request-id <id> [--name <name>] [--keep-grants]\n  [--display-name <text>] [--grant-requested | --no-grants]",
            "  --request-id <id>      pending request from ck auth enroll list\n  --name <name>          use this name instead of the proposed name\n  --display-name <text>  replace the proposed display name\n  --keep-grants          keep any grants already attached to this name\n  --grant-requested      give the consumer the grants it requested\n  --no-grants            approve without the requested grants\n\nApprove a pending request so the consumer can collect its own token.",
        ),
        "enroll label" => (
            " --name <name> (--display-name <text> | --clear)",
            "  --name <name>          approved consumer to relabel\n  --display-name <text>  new display name\n  --clear                remove the display name\n\nChange an approved consumer's display name without changing its access.",
        ),
        "enroll deny" => (
            " --request-id <id>",
            "  --request-id <id>  pending request from ck auth enroll list\n\nDeny a pending consumer enrollment request.",
        ),
        "enroll revoke" => (
            " --name <name>",
            "  --name <name>  approved consumer whose access should end\n\nRevoke a consumer's enrollment and its grants.",
        ),
        "enroll reissue" => (
            " --name <name>",
            "  --name <name>  approved consumer whose token should change\n\nReplace the consumer's token without changing its grants.\nThe new token is the only output. Redirect it to a private file.",
        ),
        "ssh-key allow" => (
            " <id> --target <destination>...",
            "  --target <destination>  allow [user@]host[:port] (repeatable)\n\nReplace the destinations where Fonsos may use this signing key for SSH.\nEnable local programs first. Put brackets around IPv6 addresses.\nChanging the destinations revokes existing SSH grants for this key.",
        ),
        "ssh-key deny" => (
            " <id>",
            "Stop Fonsos from using this signing key for SSH and revoke old SSH grants.",
        ),
        "transfer init" => (
            " (--self <member> | --replace)",
            "  --self <member>  set up this member's key using the running daemon\n  --replace        replace an existing inactive key and cancel pending transfers\n\nSet up or recover this vault's key for receiving transfers.",
        ),
        "transfer send" => (
            " (--id <credential> --to <member> | --resume <transfer-id>)",
            "  --id <credential>      static credential to send (not a rotating login, nor\n                         a key marked this computer only)\n  --to <member>          member that should receive it\n  --resume <transfer-id> deliver a saved transfer again, unless its key was\n                         deleted or replaced here\n\nSend a sealed copy of a credential to another vault.\nThe daemon must be running. The receiving operator must accept the transfer.",
        ),
        "transfer receive" => ("", "List incoming transfers awaiting a decision."),
        "transfer accept" => (
            " <transfer-id> --from <member> [--replace]",
            "  --from <member>  member that sent the transfer\n  --replace        replace an existing credential of the same kind\n\nAccept an incoming transfer and save the credential in this vault.\nThe daemon must be running.",
        ),
        "transfer reject" => (
            " <transfer-id> --from <member>",
            "  --from <member>  member that sent the transfer\n\nReject an incoming transfer without saving the credential.",
        ),
        "remote add" => (
            " --id <credential> --home <member>",
            "  --id <credential>  login id, the same on both vaults\n  --home <member>    member whose vault holds the login\n\nSet up this vault to fetch access tokens for a login held by another vault.\nThe daemon must be running. This does not replace a local login.",
        ),
        "remote remove" => (
            " --id <credential>",
            "  --id <credential>  remote login to stop serving here\n\nRemove this vault's reference to a remote login without changing its home.",
        ),
        "remote list" => ("", "List the remote logins this vault serves and their home vaults."),
        "member grant" | "member revoke" => (
            " --member <member> --operation <op>\n  [--id <credential> | --category <name>]",
            if path == "member grant" {
                "  --member <member>  paired member to give access\n  --operation <op>   remote_read, transfer_deliver or secret_use\n  --id <credential>  grant remote_read for one login\n  --category <name>  grant remote_read for logins in a category\n\nLet a paired vault read login tokens, send transfers, or use Fonso secrets.\nThe daemon must be running. Grant again if the member pairs again."
            } else {
                "  --member <member>  member whose access should end\n  --operation <op>   remote_read, transfer_deliver or secret_use\n  --id <credential>  revoke remote_read for one login\n  --category <name>  revoke remote_read for logins in a category\n\nRevoke another vault's grant to read login tokens, send transfers, or\nuse Fonso secrets."
            },
        ),
        "member list" => ("", "List the access grants this vault has given to other members."),
        "federation self" => (
            " <member>",
            "Set this vault's member id; it must match this computer.\nThe daemon must be running.",
        ),
        "federation mapping" => (
            " <on|off>",
            "Let your paired computers and phone use this vault, or stop them.\nThis is on unless you turn it off. A change takes effect without a restart.",
        ),
        "federation mapping on" => ("", "Let your paired computers and phone use this vault."),
        "federation mapping off" => (
            "",
            "Stop your paired computers and phone from using this vault. It stays off until\nyou turn it on. Keys and secrets that were already copied stay where they are.",
        ),
        "federation sharing" => (
            " <status>",
            "Inspect the login sharing setting. Edit claustrum.jsonc to change it.",
        ),
        "manifest one-tap on" => (
            "",
            "Allow new one-tap approval requests.\nOnly for vaults that began before approval cards. A new computer signs nothing:\nyou allow each GitHub bot on an approval card.",
        ),
        "manifest one-tap off" => (
            "",
            "Block new one-tap approval requests without affecting pending requests.",
        ),
        "manifest one-tap status" => ("", "Show whether new one-tap approval requests are allowed."),
        "sync" => (
            " <status|resolve|clear>",
            "NOTES\nShow sync health, choose between copies, or acknowledge a failed hand-over.\nRun ck auth sync <subcommand> --help for its flags.",
        ),
        "sync status" => (
            " [--json]",
            "  --json  print the status as JSON\n\nNOTES\nShows generations, counts, and conditions, never key or secret values.",
        ),
        "sync resolve" => (
            " --id <selector> --keep <item_id>\n                     [--candidates <id:version,...>]",
            "  --id <selector>                   secret:<name> or credential:<id>\n  --keep <item_id>                  the chosen 32-character lowercase hex id\n  --candidates <id:version,...>     all shown pairs, sorted by item id\n\nNOTES\nUse the item id from the duplicate listing, not the owning computer's id.\nThis edits the key or secret to keep the chosen value. With --candidates,\nresolve refuses if any item or version changed since the listing.",
        ),
        "sync clear" => (
            " --peer <fingerprint> --reason handover_unavailable",
            "  --peer <fingerprint>  the writer's fingerprint from sync status\n  --reason <reason>     only handover_unavailable may be cleared\n\nNOTES\nThe retained list could not be read, so its items did not move. This command\nacknowledges that outcome; it does not repair the list or move any items.",
        ),
        _ => return secret_help(path),
    };
    Some(format!("ck auth {path}{usage}\n\n{details}"))
}

fn secret_help(path: &str) -> Option<String> {
    let (usage, details) = match path {
        "secret put" => (
            " (<name> | --name <name>) --kind <kind> [flags]",
            "  --kind <kind>           api-key, site-login, or local-program\n  --name <name>           secret name, if not given as the first argument\n  --host <host[:port]>    API key: allow requests to this host or IP address\n  --rule <host[:port][/prefix]>\n                          API key: allow this host and path (repeatable)\n  --path-prefix <path>    API key: narrow --host to paths with this prefix\n  --location <where>      API key: where to put it (default: bearer header)\n  --origin <https://host> site login: allow sign-in at this origin (repeatable)\n  --program <sudo>        local program that receives the value\n  --use <use>             optional use, which must match the program\n  --target <user>         approved local user (repeatable)\n  --material-file <path>  read the secret from a private file (mode 0600)\n  --this-computer-only    keep the new secret on this computer; it never syncs\n\nStore a Fonso secret under a new name. Omit --material-file to enter the\nsecret without echoing it. Use --rule or --host with an optional prefix,\nnot both.\n\nFor a service on another port or without a name, write nas.home.example:8443,\n192.0.2.10 or [2001:db8::1]:8443, and leave out port 443. The service must use\nhttps with a certificate this computer trusts.",
        ),
        "secret edit" => (
            " (<name> | --name <name>) [--new-value]\n    [--add-host <rule>] [--remove-host <rule>] [--location <where>]\n    [--add-origin <origin>] [--remove-origin <origin>]",
            "Change the websites of a saved secret, replace its value, or do both.\nUse host flags for an API key and origin flags for a site login. Each can\nbe repeated. A saved sudo password can only take a new value.\n\nFor a key saved without a website, use --add-host to add its first website.\nOnly then can you set --location as in secret put; it defaults to the bearer\nheader. You cannot remove the last website from a saved secret.\n\nFor a removal, copy the full text after rule= or origin= in secret list.\nWrite host[:port][/path] with brackets around an IPv6 address. No path means\nevery path; leave out the '(every path)' annotation when copying a rule.\n\n--new-value prompts as secret put does; never give a value on the command\nline. For a site login, a field you leave empty stays as it is.\nThe running vault asks you to verify it's you before making a change.\nAfter the edit, the command prints the new list without the value.",
        ),
        "secret list" => ("", "List stored Fonso secrets, where they can be used, and their grants.\nThe (every path) annotation is not part of a rule copied for secret edit.\nSynced names show the owning computer and version of each item.\nA secret kept on this computer only ends with (this computer only).\nA sudo password of another computer is listed with the computer it works on.\nThe running vault may also show separate remote reports with unknown signers."),
        "secret program" => (" <list|add|confirm|remove>", "Choose which files can use a saved API key on this computer."),
        "secret program list" => (" [<name>] [--json]", "Show programs for one key, or all keys with a program or no website.\n  --json  print the rows as JSON\nWith the vault stopped, show the last known state."),
        "secret program add" => (" <name> <path>", "Allow a program at this path to use a saved API key.\nThis needs the running vault and asks you to verify it's you."),
        "secret program confirm" => (" <name> <program>", "Allow a changed program. Use the chosen path or place id from the list.\nThis needs the running vault and asks you to verify it's you."),
        "secret program remove" => (" <name> <program>", "Forget a program. Use the chosen path or place id from the list.\nYou can do this with the vault stopped."),
        "secret copies-check" => (" --fingerprint <hex> [--json]", "  --fingerprint <hex>  32 lowercase hex characters from the pairing\n  --json               print the vault's check reply as JSON\n\nTake evidence while this computer is still paired to the running vault.\nThe reply contains no saved names. The check lasts at most one hour."),
        "secret copies" => (" --check <id> [--json]", "  --check <id>  check ID from secret copies-check\n  --json        print the checklist as JSON\n\nList saved names to check after the account confirms the removal.\nUse the same running vault. The list may be incomplete.\nCheck other computers too."),
        "secret this-computer-only" => (
            " --name <name> [--off]",
            "  --name <name>  secret to keep on this computer\n  --off          clear the mark and allow the secret to sync again\n\nNOTES\nA marked secret never syncs or conflicts with another computer's secret.\nMarking a synced secret keeps its value here and deletes it from your other\ncomputers, with their grants and pending requests for it; the CLI reads the\nlatest set without an extra flag. If the others have different values, they\nkeep theirs. Marking a synced secret and clearing the mark both require\nconfirmation at Careful and Locked. Mark a sudo password on the computer that\nit belongs to: no other computer can use it.\nUse ck auth secret list to see the mark.",
        ),
        "secret grants" => ("", "List grants to use Fonso secrets. The running vault may also show separate\nremote reports with unknown signers. A shown: reference is for secret revoke."),
        "secret delete" => (
            " (<name> | --name <name>) [--computer <id or name>]",
            "  --name <name>            secret name, instead of giving it as the first\n                           argument\n  --computer <id or name>  delete the sudo password of this other computer, as\n                           ck auth secret list names it\n\nDelete a Fonso secret along with its grants and pending requests.\nFor a synced secret, this deletes the value on all your computers.\nResolve different live values before deleting.\nWithout --computer, a sudo password is the one of this computer.",
        ),
        "secret revoke" => (
            " --grant-id <id-or-reference>",
            "  --grant-id <id-or-reference>  a plain ID or the full shown: reference\n\nRevoke a permission without deleting the Fonso secret. For a permission on\nanother computer with an unknown signer, copy the full shown: reference from\nsecret list or secret grants. That form needs the running vault. Success means\nrevocation has started, not that access has already stopped.",
        ),
        "secret home" => (
            " <show|set|unset>",
            "Show, set, or clear which vault holds the Fonso secrets.",
        ),
        "secret home show" => ("", "Show which vault holds Fonso secrets and this vault's role."),
        "secret home set" => (
            " <member-id|self>",
            "Choose the paired vault that holds Fonso secrets, or use self for this vault.\nThe daemon must be running to check another member's id.",
        ),
        "secret home unset" => ("", "Clear the configured home for Fonso secrets."),
        path if path == "secret switch" || path.starts_with("secret switch ") => {
            return Some(super::cli_support::secret_switch_cli::help_text(path));
        }
        _ => return secret_switch_help(path),
    };
    Some(format!("ck auth {path}{usage}\n\n{details}"))
}

fn secret_switch_help(path: &str) -> Option<String> {
    let path_without_action = path
        .trim_end_matches(" status")
        .trim_end_matches(" on")
        .trim_end_matches(" off");
    let setting = match path_without_action {
        "secret phone-gate" => "approvals and new secrets from your paired phone",
        "secret multi-host" => "new secrets with several hosts or sites, or a wildcard",
        "secret basic-auth" => "new secrets for HTTP Basic sign-in",
        "secret local-programs" => "secrets for programs on this computer, such as sudo",
        "secret desktop-confirm" => "approvals in the Alfonso app on this computer",
        _ => return None,
    };
    let default = "This is on unless you turn it off.";
    let (usage, detail) = match path.strip_prefix(path_without_action)? {
        "" => (
            " <on|off|status>",
            format!("Allow, block or check {setting}.\n{default}"),
        ),
        " on" => ("", format!("Allow {setting}.\n{default}")),
        " off" => (
            "",
            format!("Block {setting}.\nIt stays off until you turn it on."),
        ),
        " status" if path_without_action == "secret phone-gate" => (
            "",
            "Show whether phone access and member mapping are on.\nBoth are on unless you turn one off.".into(),
        ),
        " status" => ("", format!("Show the setting for {setting}.\n{default}")),
        _ => return None,
    };
    Some(format!("ck auth {path}{usage}\n\n{detail}"))
}
