use std::collections::BTreeMap;

type Writer<'a> = (&'a str, &'a str, &'a str, &'a str);
type Inventory = BTreeMap<(String, String, String), usize>;

const OVERWRITE: &str = "UPDATE credentials \
    SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, \
    envelope = ?4, updated_at_ms = ?5, \
    github_app_id = NULL, github_app_slug = NULL, github_app_created_at_ms = NULL, \
    github_app_agent = NULL, github_app_relay_slot = NULL, github_app_install_pending = 0 \
    WHERE credential_id = ?1 AND record_version = ?6";

// Every entry names one SQL statement, its containing function, and why it may write.
// Keep the full statement: another write in the same function is not interchangeable.
const KNOWN: &[Writer<'_>] = &[
    ("store.rs", "commit_master_key_rotation", "UPDATE credentials SET state = ?2 WHERE credential_id = ?1", "Only marks unreadable rows corrupt."),
    ("store.rs", "commit_master_key_rotation", "UPDATE credentials SET envelope = ?2, key_id = ?3 WHERE credential_id = ?1", "Rewraps the same bytes; neither material nor serving state changes."),
    ("store_agent_moves/app.rs", "restore_record", "UPDATE credentials SET incarnation = ?2, created_at_ms = ?3, state = ?4 WHERE credential_id = ?1", "Restores only a moved GitHub App or its companion key."),
    ("store_agent_secrets.rs", "ensure_secret_deposit_key", "INSERT INTO credentials (credential_id, record_version, key_id, envelope, state, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, ?3, 'active', ?4, ?4, 'vault')", "Creates only the vault's deposit key."),
    ("store_credential_permissions.rs", "connector_inventory_keeps_coherent_rows_across_replacement_and_removal", "UPDATE credentials SET envelope=?1,incarnation=?2,state='retired' WHERE credential_id=?3", "Test fixture substitutes a retired row."),
    ("store_credential_permissions.rs", "connector_naming_opens_only_the_record_it_names", "UPDATE credentials SET envelope = x'00' WHERE credential_id = 'opaque:broken'", "Test fixture damages an envelope."),
    ("store_credentials.rs", "replace_envelope_for_test", "UPDATE credentials SET record_version = ?2, envelope = ?3 WHERE credential_id = ?1", "Test-only envelope substitution."),
    ("store_credentials.rs", "deposit_cookie", "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, 'active', ?3, ?4, ?4, ?5) ON CONFLICT(credential_id) DO NOTHING", "Only creates a cookie."),
    ("store_credentials.rs", "deposit_cookie", "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, envelope = ?4, updated_at_ms = ?5 WHERE credential_id = ?1 AND created_by = ?6 AND record_version = ?7", "Only seals a cookie; tries to capture the fingerprint before overwriting an unreadable row."),
    ("store_credentials.rs", "insert_prepared_record_in_tx", "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?5, 'operator') ON CONFLICT(credential_id) DO NOTHING", "Ordinary creation checks the final record in insert_new_record_in_tx; a login move must check the incoming sign-in in take_login_move_audited. Other callers construct keys or Apps."),
    ("store_credentials.rs", "set_agent_ssh_audited_approved", "UPDATE credentials SET record_version=?2, envelope=?3, updated_at_ms=?4 WHERE credential_id=?1", "Changes metadata on an SSH key only."),
    ("store_credentials.rs", "overwrite_cas_audited_approved", OVERWRITE, "Checks the final record and any retained sign-in id before the CAS write."),
    ("store_credentials.rs", "overwrite_audited_with_identity", OVERWRITE, "Checks both token inheritance and the final record with any retained sign-in id."),
    ("store_credentials.rs", "set_identity_audited", "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6", "Checks the edited record without changing its sign-in id."),
    ("store_credentials.rs", "retire_and_revoke_all_fenced", "UPDATE credentials SET state = ?2, updated_at_ms = ?3 WHERE credential_id = ?1 AND state IN (?4, ?5)", "Binds only retired."),
    ("store_credentials.rs", "invalidate_and_revoke_all_audited", "UPDATE credentials SET state = ?2, updated_at_ms = ?3 WHERE credential_id = ?1 AND state NOT IN (?2, 'corrupt')", "Binds only needs_reauth."),
    ("store_credentials.rs", "reactivate_audited_approved", "UPDATE credentials SET state = ?2, updated_at_ms = ?3 WHERE credential_id = ?1 AND (state IN (?4, ?5) OR (?6 AND state = ?7))", "Opens the row and checks its sign-in id and token before setting it active."),
    ("store_credentials.rs", "set_state", "UPDATE credentials SET state = ?2, updated_at_ms = ?3 WHERE credential_id = ?1 AND state <> ?2 AND state <> 'corrupt'", "Internal quarantine and interrupted-intent paths bind only corrupt or needs_reauth."),
    ("store_detected_plan.rs", "commit_claude_profile", "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6 AND incarnation = ?7 AND state = 'active' AND NOT EXISTS (SELECT 1 FROM refresh_intent WHERE credential_id = ?1)", "Checks the profile record with its unchanged sign-in id."),
    ("store_federation.rs", "accept_incoming_transfer_audited_approved", "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, 'active', ?3, ?4, ?4, 'operator')", "Federated key transfer creates only eligible static records."),
    ("store_federation.rs", "accept_incoming_transfer_audited_approved", "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, envelope = ?4, updated_at_ms = ?5, created_by = 'operator' WHERE credential_id = ?1 AND record_version = ?6", "Federated key transfer replaces only eligible static records."),
    ("store_federation.rs", "recover_vault_transfer_key_audited_approved", "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, envelope = ?4, updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6", "Recovers only the vault's transfer key."),
    ("store_fleet.rs", "ensure_fleet_keys", "INSERT INTO credentials (credential_id, record_version, key_id, envelope, state, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, ?3, 'active', ?4, ?4, 'vault')", "Creates a vault fleet key, never a provider login."),
    ("store_fleet.rs", "rotate_bus_hub_tls_with", "UPDATE credentials SET record_version = ?2, envelope = ?3, updated_at_ms = ?4 WHERE credential_id = ?1", "Rotates the fleet's bus TLS key only."),
    ("store_gateway.rs", "gateway_create_with_local_mark", "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, 'active', ?3, ?4, ?4, 'operator') ON CONFLICT(credential_id) DO NOTHING", "Gateway deposit only creates static API keys."),
    ("store_github_app.rs", "rotate_github_app_webhook_audited", "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6 AND incarnation = ?7 AND state = 'active' AND EXISTS (SELECT 1 FROM credentials WHERE credential_id = ?8 AND incarnation = ?9 AND state = 'active' AND github_app_relay_slot = ?10)", "Rotates an App's webhook key, not a provider login."),
    ("store_handles.rs", "force_vault_transfer_key_state_for_test", "UPDATE credentials SET state = ?1 WHERE credential_id LIKE ?2", "Test-only state change on a fixture transfer key."),
    ("store_recovery_transfer_generation.rs", "local_transfer_generation_tracks_reversals_not_ordinary_writes", "UPDATE credentials SET state=?1 WHERE credential_id=?2", "Test-only state change that has to count as a local change."),
    ("store_home_watch.rs", "cached_home_watch_matches_the_decoder_and_only_opens_changed_rows", "UPDATE credentials SET envelope = X'00' WHERE credential_id = 'broken'", "Test fixture damages an envelope."),
    ("store_refresh.rs", "confirm_refresh_intent_valid", "UPDATE credentials SET state = 'active' WHERE credential_id = ?1 AND state = 'needs_reauth'", "Interrupted renewal; the validity-confirmation transaction owns the replacement check."),
    ("store_refresh.rs", "commit_refresh_from", "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, envelope = ?4, updated_at_ms = ?5, github_app_id = CASE WHEN github_app_created_at_ms IS NULL THEN COALESCE(?8, github_app_id) ELSE github_app_id END, github_app_slug = CASE WHEN github_app_created_at_ms IS NULL THEN COALESCE(?9, github_app_slug) ELSE github_app_slug END WHERE credential_id = ?1 AND record_version = ?6 AND state = 'active' AND incarnation = ?7", "Checks the matching sign-in and the final record against the committed hold and fence before sealing."),
    ("store_relay_own.rs", "write_relay_own_tx", "UPDATE credentials SET record_version = ?2, envelope = ?3, state = 'active', updated_at_ms = ?4 WHERE credential_id = ?1", "Only changes the computer's own relay record after checking the row's version and incarnation in the transaction."),
    ("store_sync_live.rs", "sync_credential_tx", "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, updated_at_ms = ?5, state = CASE WHEN ?6 OR state = 'retired' THEN state ELSE 'active' END, stale_pending = CASE WHEN ?6 THEN stale_pending ELSE 0 END WHERE credential_id = ?1", "Sync does not carry provider logins."),
    ("store_sync_local.rs", "first_start_seeds_only_readable_eligible_rows_and_marker_atomically", "UPDATE credentials SET envelope = X'00' WHERE credential_id = 'apikey:broken'", "Test fixture damages an API key."),
    ("store_token_keys.rs", "replace_catalog_field_record_in_tx", "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, envelope = ?4, updated_at_ms = ?5, incarnation = lower(hex(randomblob(16))) WHERE credential_id = ?1 RETURNING incarnation", "Replaces only a readable token key or chat bot key."),
    ("sync_key.rs", "ensure_sync_key", "INSERT INTO credentials (credential_id, record_version, key_id, envelope, state, updated_at_ms, created_at_ms, created_by) VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?5, 'vault') ON CONFLICT(credential_id) DO UPDATE SET record_version = excluded.record_version, key_id = excluded.key_id, envelope = excluded.envelope, state = 'active', stale_pending = 0, updated_at_ms = excluded.updated_at_ms, incarnation = lower(hex(randomblob(16)))", "Creates or replaces only the vault's sync key."),
    ("sync_key.rs", "corrupt", "UPDATE credentials SET envelope = X'00', state = 'corrupt' WHERE credential_id = ?1", "Test fixture damages the sync key."),
    ("sync_key.rs", "sync_key_replaces_unreadable_record_on_restart", "UPDATE credentials SET envelope = X'00' WHERE credential_id = ?1", "Test fixture damages the sync key."),
];

fn normalized(source: &str) -> String {
    source
        .replace("\\\n", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn function_name(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let (prefix, rest) = line.split_once("fn ")?;
    if !prefix.is_empty()
        && !["pub", "async ", "const "]
            .iter()
            .any(|p| prefix.starts_with(p))
    {
        return None;
    }
    let name = rest.split(['<', '(']).next()?;
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then_some(name)
}

fn writer_sql(fragment: &str) -> Option<&str> {
    let lower = fragment.to_ascii_lowercase();
    for (start, _) in ["update ", "insert ", "replace "]
        .iter()
        .flat_map(|keyword| lower.match_indices(keyword))
    {
        let tokens: Vec<_> = lower[start..]
            .split(|c: char| c.is_whitespace() || c == '(')
            .collect();
        match tokens.as_slice() {
            ["insert" | "replace", "into", "credentials", ..]
            | ["insert", "or", _, "into", "credentials", ..] => return Some(&fragment[start..]),
            ["update", "credentials", "set", ..]
            | ["update", "or", _, "credentials", "set", ..] => {
                let set = lower[start..].split_once(" set ")?.1;
                let assignments = set.split_once(" where ").map_or(set, |(set, _)| set);
                let writes = assignments
                    .split(',')
                    .filter_map(|s| s.split_once('='))
                    .any(|(name, value)| {
                        let value = value.trim();
                        name.trim() == "envelope"
                            || (name.trim() == "state"
                                && (value.contains("'active'")
                                    || value.contains(['?', ':', '@', '$'])))
                    });
                if writes {
                    return Some(&fragment[start..]);
                }
            }
            _ => {}
        }
    }
    None
}

fn collect_statement_writers(file: &str, function: &str, source: &str, into: &mut Inventory) {
    // Double quotes bound the Rust literals; semicolons also separate SQL in batches.
    for fragment in normalized(source).split(['"', ';']) {
        if let Some(sql) = writer_sql(fragment.trim()) {
            *into
                .entry((file.into(), function.into(), sql.into()))
                .or_default() += 1;
        }
    }
}

fn scan(file: &str, source: &str, into: &mut Inventory) {
    let mut name = "<outside function>";
    let mut body = String::new();
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        if let Some(next) = function_name(line) {
            collect_statement_writers(file, name, &body, into);
            name = next;
            body.clear();
        }
        body.push_str(line);
        body.push('\n');
    }
    collect_statement_writers(file, name, &body, into);
}

fn expected(writers: &[Writer<'_>]) -> Inventory {
    let mut result = Inventory::new();
    for &(file, function, sql, reason) in writers {
        assert!(!reason.is_empty(), "{file}::{function} needs a reason");
        *result
            .entry((file.into(), function.into(), normalized(sql)))
            .or_default() += 1;
    }
    result
}

fn scan_tree(root: &std::path::Path, relative: &str, found: &mut Inventory) {
    for entry in std::fs::read_dir(root.join(relative)).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let file = format!("{relative}{name}");
        if entry.file_type().unwrap().is_dir() {
            scan_tree(root, &format!("{file}/"), found);
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            scan(
                &file,
                &std::fs::read_to_string(entry.path()).unwrap(),
                found,
            );
        }
    }
}

#[test]
fn every_statement_that_replaces_a_stored_record_is_known() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Inventory::new();
    scan_tree(&source, "", &mut found);
    let expected = expected(KNOWN);
    let extra: Vec<_> = found
        .iter()
        .filter(|(writer, n)| expected.get(*writer) != Some(*n))
        .collect();
    let missing: Vec<_> = expected
        .iter()
        .filter(|(writer, n)| found.get(*writer) != Some(*n))
        .collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "unlisted writers: {extra:#?}\nmissing or changed writers: {missing:#?}"
    );
}

#[test]
fn replacement_statements_are_counted_with_either_checkout_line_ending() {
    for ending in ["\n", "\r\n"] {
        let source = [
            "fn write() {",
            "\"UPDATE credentials \\",
            " SET envelope = ?2 WHERE credential_id = ?1\"",
            "\"UPDATE credentials SET stale_pending = 1\"",
            "\"INSERT INTO credentials (credential_id, envelope) VALUES (?1, ?2) \\",
            " ON CONFLICT(credential_id) DO UPDATE SET envelope = excluded.envelope\"",
        ]
        .join(ending);
        let mut found = Inventory::new();
        scan("fixture.rs", &source, &mut found);
        assert_eq!(found, expected(&[
            ("fixture.rs", "write", "UPDATE credentials SET envelope = ?2 WHERE credential_id = ?1", "fixture"),
            ("fixture.rs", "write", "INSERT INTO credentials (credential_id, envelope) VALUES (?1, ?2) ON CONFLICT(credential_id) DO UPDATE SET envelope = excluded.envelope", "fixture"),
        ]), "{ending:?}");
    }
}

#[test]
fn credential_writer_inventory_catches_bound_activation_and_same_file_exchange() {
    let known = expected(&[(
        "fixture.rs",
        "write",
        "UPDATE credentials SET envelope=?1",
        "fixture",
    )]);
    let baseline = r#"fn write() { run("UPDATE credentials SET envelope=?1"); }"#;
    let inventory = |source: &str| {
        let mut found = Inventory::new();
        scan("fixture.rs", source, &mut found);
        found
    };
    assert_eq!(inventory(baseline), known);
    let activation = r#"fn activate() { run("update credentials set state = :state"); }"#;
    let added = inventory(&format!("{baseline}\n{activation}"));
    assert_eq!(added.len(), 2);
    assert_ne!(added, known);
    let exchanged =
        inventory(r#"fn write() { run("INSERT INTO credentials (envelope) VALUES (?1)"); }"#);
    assert_eq!(exchanged.len(), known.len());
    assert_ne!(exchanged, known);
}
