//! Status, inventory, audit, event, and usability-report commands.

use super::{
    admin_client, has_flag, optional, print_read_grants, resolve_data_dir, resolve_store_key,
    resolver, resolver_config, store_path, store_path_in, AdminOpBody, CliError, EncryptedStore,
    GlobalArgs, MasterKey, ParsedOptions, StoreOpError, ADMIN_OP_SCHEMA_V1,
};
use crate::cli_support::report::{self, reportln, requiredln};
use crate::recovery_transfer::status_view;
use credentials_core::recovery::{read_status_with_context, RecoveryCoverageStatus};
use credentials_core::store::{StoreAuditCheckError, StoreDatabaseCheck, SyncOff};

pub(super) fn request_admin_status(global: &GlobalArgs) -> Result<serde_json::Value, CliError> {
    request_admin_status_with_schema(global).map(|(result, _)| result)
}

/// The store's recorded schema version when the report came from the lease-free
/// readers, or `None` when a live module answered.
///
/// A live module has already migrated on boot, so there is nothing behind to report;
/// only the offline path can meet a store the binary is ahead of.
type StoreSchemaVersion = Option<u32>;

/// Build the status report, and say which schema the store was read at.
///
/// The version is threaded out rather than printed here because the note belongs AFTER
/// the verb's own output: a caller that printed it first would put a diagnostic above
/// the inventory an operator is reading, and a script capturing stdout would still be
/// fine but a human tailing the transcript would not.
pub(super) fn request_admin_status_with_schema(
    global: &GlobalArgs,
) -> Result<(serde_json::Value, StoreSchemaVersion), CliError> {
    let (result, schema, _) = request_inventory_report(global, false)?;
    Ok((result, schema))
}

/// Set in a report that was read beside a running vault that is closed. Such a vault serves
/// nothing, whatever the stored states say.
const VAULT_CLOSED: &str = "vault_closed";

/// The report, its schema, and whether sync conflicts may exist that need the master key.
///
/// `for_list` asks for the last of these. A report read from the store carries no sync items:
/// a listing reads them later, together with the mark for this computer only.
fn request_inventory_report(
    global: &GlobalArgs,
    for_list: bool,
) -> Result<(serde_json::Value, StoreSchemaVersion, bool), CliError> {
    let op = AdminOpBody::Status {
        v: ADMIN_OP_SCHEMA_V1,
    };
    let mut closed = false;
    if let Some(conn_path) = &global.subc_conn {
        match admin_client::commit(
            &global.data_dir,
            &resolver_config(global),
            &global.custody,
            conn_path,
            &op,
            None,
        ) {
            admin_client::RouteCommit::Committed(mut v) => {
                // Creator display is advisory: a metadata read failure must not hide inventory.
                if let Ok((metas, _)) =
                    credentials_core::store::list_meta_read_only_with_schema(&store_path(global))
                {
                    attach_inventory_creators(&mut v, &metas);
                    attach_refresh_adapters(&mut v, &metas);
                }
                return Ok((v, None, false));
            }
            admin_client::RouteCommit::Refused(m) => return Err(CliError::RouteRefused(m)),
            admin_client::RouteCommit::LocalFailure(m) => return Err(CliError::LocalFailure(m)),
            admin_client::RouteCommit::Indeterminate(m) => {
                return Err(CliError::RouteIndeterminate(m))
            }
            // Reads take no writer lease, so a restarting vault is no reason to
            // refuse: say so and read directly, as for no live module below.
            admin_client::RouteCommit::VaultRestarting(m) => {
                eprintln!("({m}; reading plaintext metadata directly)");
            }
            // The report below needs neither the key nor the running vault. The sentence says
            // why the vault serves nothing now.
            admin_client::RouteCommit::VaultClosed(m) => {
                eprintln!("{m}\n(reading plaintext metadata directly)");
                closed = true;
            }
            admin_client::RouteCommit::NoLiveModule(m) => {
                // NOT the lease path: read verbs do not take the writer lease, and the
                // message must not say they do. The test pins stdout AND stderr
                // byte-for-byte against the online run, so a wrong sentence here would
                // stay pinned. A diagnostic that describes a mechanism the read does not
                // use is how an operator concludes a read is unsafe to run beside a live
                // daemon.
                eprintln!("(no live module: {m}; reading plaintext metadata directly)");
            }
        }
    }

    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "no vault at {} (run 'ck auth bootstrap' first)",
            global.data_dir.display()
        )));
    }
    let key = match resolve_store_key(global) {
        Ok(key) => Some(key),
        Err(CliError::MasterKey(_)) => None,
        Err(_) if !for_list => None,
        Err(error) => return Err(error),
    };
    let (metas, meta_schema) = match credentials_core::store::list_meta_read_only_with_schema(&db) {
        Ok((metas, schema)) => (metas, Some(schema)),
        Err(StoreOpError::NotFound) => (Vec::new(), None),
        Err(error) => return Err(CliError::Store(error)),
    };
    // A store below the selector migration still holds legacy prefix grants, which the
    // grant reader refuses rather than misreport. `list` and `status` must keep working
    // during the placement window anyway, so they show no grants and let the store-behind
    // note say why; `ck auth grants` itself still surfaces the refusal.
    let behind_selectors =
        meta_schema.is_some_and(|schema| schema < credentials_core::store::SELECTOR_SCHEMA_VERSION);
    let (grants, grant_schema) = if behind_selectors {
        (Vec::new(), meta_schema)
    } else {
        match credentials_core::store::list_read_grants_read_only_with_schema(&db) {
            Ok((grants, schema)) => (grants, Some(schema)),
            Err(StoreOpError::NotFound) => (Vec::new(), None),
            Err(error) => return Err(CliError::Store(error)),
        }
    };
    let open_intents = match credentials_core::store::count_refresh_intents_read_only(&db) {
        Ok(count) => count,
        Err(StoreOpError::NotFound) => 0,
        Err(error) => return Err(CliError::Store(error)),
    };
    let mut result =
        credentials_core::admin_ops::status_result(&metas, &grants, open_intents, false);
    if !for_list {
        let coverage = read_status_with_context(&global.data_dir, (None, false), key.as_ref())
            .map(|status| status.coverage)
            .unwrap_or_default();
        coverage.attach(&mut result);
    }
    credentials_core::admin_ops::apply_failing_renewals(
        &mut result,
        credentials_core::usable::open_store_read_only(&db)
            .ok()
            .and_then(|db| EncryptedStore::failing_renewals_read_only(&db).ok())
            .map_or(0, |failing| failing.len()),
    );
    let remote = EncryptedStore::remote_inventory_read_only(&db).map_err(CliError::Store)?;
    let read_only = credentials_core::usable::open_store_read_only(&db).ok();
    let computers = read_only
        .as_ref()
        .and_then(|db| credentials_core::store::computer_names_read_only(db).ok())
        .unwrap_or_default();
    credentials_core::admin_ops::attach_remote_credentials(&mut result, &remote, &computers);
    let hidden = read_only
        .as_ref()
        .and_then(|db| credentials_core::store::hidden_logins_read_only(db, key.as_ref()).ok())
        .unwrap_or_default();
    credentials_core::admin_ops::attach_hidden_logins(&mut result, &hidden);
    let read_condition = |id: &str, incarnation: &str| {
        credentials_core::store::condition_read_only(&db, id, incarnation)
    };
    credentials_core::admin_ops::attach_login_conditions(
        &mut result,
        &remote,
        read_condition,
        read_condition,
    )
    .map_err(CliError::Store)?;
    if let Some(key) = key.as_ref() {
        if let Ok(plans) = credentials_core::store::detected_plans_read_only(&db, key) {
            credentials_core::admin_ops::attach_detected_plans(&mut result, &plans);
        }
    }
    if let Ok(Some(copy)) = credentials_core::store::charge_basis_inventory_read_only(&db)
        .map(|inventory| inventory.catalog)
    {
        credentials_core::charge_basis::CatalogCopyStatus::new(
            &copy,
            copy.fetched_at_ms,
            charge_basis_now(),
        )
        .attach(&mut result);
    }
    attach_inventory_creators(&mut result, &metas);
    attach_refresh_adapters(&mut result, &metas);
    credentials_core::admin_ops::attach_declared_grants(
        &mut result,
        credentials_core::store::declared_grant_sets_read_only(&db),
    );
    credentials_core::admin_ops::attach_settings_grants(
        &mut result,
        credentials_core::store::settings_ref_sets_read_only(&db),
    );
    if closed {
        result[VAULT_CLOSED] = true.into();
    }
    Ok((
        result,
        meta_schema.or(grant_schema),
        for_list && key.is_none() && sync_conflicts_may_exist(&db),
    ))
}

/// Say, once, that the store this read met is behind the binary.
///
/// *** THE WINDOW THIS DESCRIBES IS THE PLACEMENT WINDOW. *** A CLI-only change is
/// placed first and the daemon, which migrates on boot, is restarted later. Between the
/// two the offline readers meet a store one migration behind: no categories exist yet,
/// and its legacy prefix grants are left out rather than misreported. Without this
/// line the reduced view is indistinguishable from a vault that genuinely has no
/// categories, which is the reading that would send an operator looking for a bug in
/// their classification rather than at the restart they have not done yet.
///
/// STDERR, and stdout is untouched, so a script parsing the inventory keeps working.
pub(super) fn print_store_behind_note(store_schema: StoreSchemaVersion) {
    let Some(store_schema) = store_schema else {
        return;
    };
    if let Some(note) = store_behind_note(store_schema) {
        eprintln!("{note}");
    }
}

fn print_inventory_store_behind_note(schema: StoreSchemaVersion) {
    print_store_behind_note(schema);
    if let Some(note) = schema.and_then(provider_store_behind_note) {
        eprintln!("{note}");
    }
}

pub(super) fn provider_store_behind_note(schema: u32) -> Option<String> {
    let provider_schema = credentials_core::store::PROVIDER_ID_SCHEMA_VERSION;
    (schema < provider_schema).then(|| format!(
        "note: store schema {schema} is behind this binary's {}; provider ids appear after the daemon restarts (migration {provider_schema})",
        credentials_core::store::newest_migration_version()
    ))
}

/// The note text, or `None` when the store already has what the note says is missing.
///
/// Gated on the CATEGORY migration, not on "any migration behind": a store that has
/// categories but lacks a later migration would otherwise be told its categories are
/// missing, which is false and points the operator at the wrong thing.
pub(super) fn store_behind_note(store_schema: u32) -> Option<String> {
    let category_schema = credentials_core::store::CATEGORY_SCHEMA_VERSION;
    if store_schema >= category_schema {
        return None;
    }
    Some(format!(
        "note: store schema {store_schema} is behind this binary's {}; \
         categories and category grants appear after the daemon restarts (migration {category_schema})",
        credentials_core::store::newest_migration_version()
    ))
}

pub(super) fn attach_inventory_creators(
    result: &mut serde_json::Value,
    metas: &[(String, credentials_core::store::RecordMeta)],
) {
    if let Some(rows) = result
        .get_mut("credentials")
        .and_then(serde_json::Value::as_array_mut)
    {
        for row in rows {
            let creator = metas
                .iter()
                .find(|(id, _)| row["id"].as_str() == Some(id.as_str()))
                .and_then(|(_, meta)| meta.created_by.as_deref());
            row["created_by"] = serde_json::json!(creator);
        }
    }
}

/// Say of each row whose login it is, as the store on this computer has it in the open, for
/// the texts of this command. No output for scripts includes it. A row that has changed since
/// the report stays without it.
fn attach_refresh_adapters(
    result: &mut serde_json::Value,
    metas: &[(String, credentials_core::store::RecordMeta)],
) {
    for row in result["credentials"].as_array_mut().into_iter().flatten() {
        let adapter = metas
            .iter()
            .find(|(id, meta)| {
                row["id"].as_str() == Some(id.as_str())
                    && row["record_version"].as_u64() == Some(meta.record_version)
                    && row["incarnation"].as_str() == meta.incarnation.as_deref()
            })
            .and_then(|(_, meta)| meta.refresh_adapter.as_deref());
        if let Some(adapter) = adapter {
            row["refresh_adapter"] = serde_json::json!(adapter);
        }
    }
}

type InventoryRow = (String, u64, String, Vec<String>, Vec<String>);

pub(super) fn parse_inventory(result: &serde_json::Value) -> Result<Vec<InventoryRow>, CliError> {
    let rows = result
        .get("credentials")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            CliError::StatusReportInvalid("admin.status omitted credential inventory".into())
        })?;
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            let state = row
                .get("state")
                .and_then(serde_json::Value::as_str)
                .filter(|state| matches!(*state, "active" | "needs_reauth" | "retired" | "corrupt"))
                .ok_or_else(|| {
                    CliError::StatusReportInvalid(format!(
                        "admin.status returned an invalid state at credential row {index}"
                    ))
                })?;
            let version = row
                .get("record_version")
                .and_then(serde_json::Value::as_u64)
                .filter(|version| *version > 0)
                .ok_or_else(|| {
                    CliError::StatusReportInvalid(format!(
                        "admin.status returned an invalid version at credential row {index}"
                    ))
                })?;
            let id = row
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    CliError::StatusReportInvalid(format!(
                        "admin.status returned an invalid id at credential row {index}"
                    ))
                })?;
            let categories = row
                .get("categories")
                .and_then(serde_json::Value::as_array)
                .and_then(|values| {
                    values
                        .iter()
                        .map(|value| value.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })
                .unwrap_or_default();
            let mut providers = row
                .get("provider_ids")
                .and_then(serde_json::Value::as_array)
                .and_then(|values| {
                    values
                        .iter()
                        .map(|v| v.as_str().map(str::to_owned))
                        .collect::<Option<Vec<_>>>()
                })
                .unwrap_or_default();
            if row.get("plan_tier").is_some_and(|tier| {
                !tier.is_null()
                    && !tier
                        .as_str()
                        .is_some_and(credentials_core::plan_tier::valid_plan_tier)
            }) {
                return Err(CliError::StatusReportInvalid(format!(
                    "admin.status returned an invalid plan tier at credential row {index}"
                )));
            }
            providers.sort();
            Ok((
                state.to_string(),
                version,
                id.to_string(),
                categories,
                providers,
            ))
        })
        .collect()
}

pub(super) fn render_inventory_row(
    (state, version, id, categories, providers): &InventoryRow,
    result: &serde_json::Value,
) -> String {
    let entry = result["credentials"].as_array().and_then(|rows| {
        rows.iter()
            .find(|row| row["id"].as_str() == Some(id.as_str()))
    });
    let creator = entry
        .and_then(|row| row["created_by"].as_str())
        .filter(|by| by.starts_with("reserved:") || by.starts_with("enrolled:"));
    let categories = if categories.is_empty() {
        "-".to_string()
    } else {
        categories.join(",")
    };
    let creator = creator.map(|by| format!("  by={by}")).unwrap_or_default();
    let providers = if providers.is_empty() {
        "-".into()
    } else {
        providers.join(",")
    };
    let plan = if inventory_has_plan(result) {
        let row = result["credentials"].as_array().and_then(|rows| {
            rows.iter()
                .find(|row| row["id"].as_str() == Some(id.as_str()))
        });
        let tier = row.and_then(|row| row["plan_tier"].as_str()).unwrap_or("-");
        let marker = if row.is_some_and(|row| row["plan_tier_source"] == "detected") {
            "*"
        } else {
            ""
        };
        let since = row
            .filter(|row| row["plan_tier_source"] == "operator")
            .and_then(|row| row["plan_tier_since_ms"].as_i64())
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(|date| {
                format!(
                    " since={}",
                    date.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                )
            })
            .unwrap_or_default();
        format!("  {tier}{marker}{since}")
    } else {
        String::new()
    };
    let gateway = entry
        .and_then(|row| row["base_url"].as_str().map(|base_url| (row, base_url)))
        .map(|(row, base_url)| {
            let mut names: Vec<&str> = row["headers"]
                .as_object()
                .map(|headers| headers.keys().map(String::as_str).collect())
                .unwrap_or_default();
            names.sort_unstable();
            let headers = if names.is_empty() {
                "-".into()
            } else {
                names.join(",")
            };
            format!("  method=gateway  base_url={base_url}  headers={headers}")
        })
        .unwrap_or_default();
    let condition = entry.and_then(inventory_condition_text).unwrap_or_default();
    let token_end = entry
        .and_then(|row| row["token_ends_at_ms"].as_i64())
        .map(|ends_at_ms| {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let adapter = entry.and_then(|row| row["refresh_adapter"].as_str());
            format!(
                "  {}",
                token_end_note(id, adapter, state, ends_at_ms, now_ms)
            )
        })
        .unwrap_or_default();
    let install_note = if entry.is_some_and(|row| row["waiting_for_install"] == true) {
        "  waiting for install"
    } else {
        ""
    };
    let local_note = if entry.is_some_and(|row| row["this_computer_only"] == true) {
        "  (this computer only)"
    } else {
        ""
    };
    let no_model = entry
        .filter(|_| state != "retired")
        .and_then(|row| super::provider_cli::no_model_reason(id, row))
        .map(|reason| format!("  {reason}"))
        .unwrap_or_default();
    format!("{state:<14} v{version:<4} {id}  {categories}  {providers}{plan}{creator}{gateway}{condition}{token_end}{install_note}{local_note}{no_model}")
}

/// When a login's token ends. Once a login that the vault can't renew is over, the note says
/// so with the command to sign in again, or, when the id doesn't tell whose login it is, with
/// the command that does. Two kinds keep the plain date: a one-year Claude token, which is
/// served until Anthropic refuses it, and an MCP login, which often lasts only hours.
fn token_end_note(
    id: &str,
    refresh_adapter: Option<&str>,
    state: &str,
    ends_at_ms: i64,
    now_ms: i64,
) -> String {
    use credentials_core::{health, refresh_adapters::mcp};

    let date = health::token_end_date_utc(ends_at_ms);
    let keeps_date =
        health::is_claude(refresh_adapter) || refresh_adapter == Some(mcp::GENERIC_ADAPTER_NAME);
    if now_ms < ends_at_ms || !matches!(state, "active" | "needs_reauth") || keeps_date {
        return format!("token ends {date}");
    }
    match refresh_adapter.and_then(|adapter| sign_in_again_command(id, adapter, None)) {
        Some(command) => format!("token ended {date}, sign in again: {command}"),
        None => format!("token ended {date}, see ck auth usable"),
    }
}

/// The command that signs in again to `id`, or `None` if none can save under this id.
fn sign_in_again_command(
    id: &str,
    refresh_adapter: &str,
    resource: Option<&str>,
) -> Option<String> {
    credentials_core::health::sign_in_command(id, refresh_adapter, resource, true)
}

/// How `ck auth usable` tells a person to sign in again. The record is open here, so the
/// provider comes from its own renewal adapter. If the id doesn't fit, the sentence names the
/// provider and the command makes a new id. The first part is empty or ends with a space, the
/// second one follows the word "Sign".
fn how_to_sign_in_again(
    id: &str,
    refresh_adapter: &str,
    resource: Option<&str>,
) -> (String, String) {
    if let Some(command) = sign_in_again_command(id, refresh_adapter, resource) {
        (String::new(), format!("in again: {command}"))
    } else if let Some(provider) = credentials_core::health::provider_of_adapter(refresh_adapter) {
        (
            format!(
                "This login is from {}, and its id doesn't fit. ",
                provider.connector_display_name.unwrap_or(provider.key)
            ),
            format!(
                "in under a new id: ck auth login --provider {} --id {}:<label>",
                provider.key, provider.default_id
            ),
        )
    } else {
        (
            String::new(),
            "in under a new id: ck auth login --provider <provider>".to_owned(),
        )
    }
}

/// What `ck auth usable` says about a login that the vault can't renew and that is over at
/// its end, and whether it still works.
fn sign_in_end_note(
    id: &str,
    state: &str,
    refresh_adapter: &str,
    resource: Option<&str>,
    ends_at_ms: i64,
    now_ms: i64,
) -> (String, bool) {
    let date = credentials_core::health::token_end_date_utc(ends_at_ms);
    let (whose, how) = how_to_sign_in_again(id, refresh_adapter, resource);
    if now_ms >= ends_at_ms {
        (format!("ended on {date}. {whose}Sign {how}"), false)
    } else if state == "needs_reauth" {
        // The provider refused the token before its date.
        (format!("no longer works. {whose}Sign {how}"), false)
    } else {
        let note = format!("works until {date} and can't be renewed. {whose}Then sign {how}");
        (note, true)
    }
}

fn inventory_condition_text(row: &serde_json::Value) -> Option<String> {
    let condition = &row["condition"];
    let reason = condition["reason"].as_str()?;
    let since = condition["since_ms"].as_u64()?;
    let link = condition["action_url"]
        .as_str()
        .map(|link| format!("  action_url={link}"))
        .unwrap_or_default();
    Some(format!("  condition={reason} since_ms={since}{link}"))
}

fn inventory_has_plan(result: &serde_json::Value) -> bool {
    result["credentials"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row["plan_tier"].is_string()))
}

fn print_inventory(
    rows: &[InventoryRow],
    result: &serde_json::Value,
    show_conflicts: bool,
) -> Result<(), CliError> {
    let plan_header = if inventory_has_plan(result) {
        "  PLAN_TIER"
    } else {
        ""
    };
    reportln!("STATE          VER   CREDENTIAL  CATEGORIES  PROVIDERS{plan_header}")?;
    for row in rows {
        reportln!("{}", render_inventory_row(row, result))?;
        if show_conflicts {
            let id = &row.2;
            let conflict = result["credentials"]
                .as_array()
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|entry| entry["id"].as_str() == Some(id))
                })
                .and_then(|entry| inventory_sync_conflict(Some(entry)));
            if let Some(conflict) = conflict {
                print_sync_conflict("credential", id, &conflict)?;
            }
        }
    }
    if let Some(remote) = result["remote_credentials"].as_array() {
        for row in remote {
            if let (Some(id), Some(condition)) = (row["id"].as_str(), inventory_condition_text(row))
            {
                reportln!("shared copy   {id}{condition}  (clear at the home vault)")?;
            }
        }
    }
    if result["credentials"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row["plan_tier_source"] == "detected"))
    {
        reportln!("\n* detected subscription tier; an operator set-plan override always wins.")?;
    }

    // Keep this caveat unconditional: stored lifecycle state and subscription
    // observations cannot prove that a provider currently accepts a token.
    // Only an actual credential read or consumer request can establish that.
    if !rows.is_empty() {
        reportln!(
            "\n(`active` = nothing has reported it dead. Not a check that the provider \
             still accepts it;\n that costs a real call. `ck auth usable` opens the \
             envelopes; only a get proves service.)"
        )?;
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct StatusJson<'a> {
    status: &'a str,
    serving: u64,
    total: u64,
    safety: StatusSafetyJson<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secrets_sync: Option<bool>,
    recovery_key_id: Option<&'a str>,
    /// True while an earlier recovery key counts again because an older store was put back;
    /// absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    earlier_recovery_key_counts: Option<bool>,
    recovery_change_pending: bool,
    recovery_wrap: Option<&'a str>,
    #[serde(flatten)]
    coverage: &'a RecoveryCoverageStatus,
    fleet_recovery_key_id: Option<&'a str>,
    fleet_recovery_key_conflict: bool,
    fleet_recovery_key_known: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_transfer: Option<&'a status_view::Progress>,
    /// True if the running vault can get the recovery key from another computer; absent if
    /// it can't, or didn't say.
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_transfer_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected_devices: Option<&'static str>,
    #[serde(flatten)]
    catalog_copy: Option<credentials_core::charge_basis::CatalogCopyStatus>,
    /// Sign-ins on their way to another computer; absent when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    moving: Vec<serde_json::Value>,
    /// Logins that live on other computers, as the vault reports them; absent when there is
    /// none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    remote_credentials: Vec<serde_json::Value>,
    /// Logins that went from here with a removed computer; absent when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    lost_logins: Vec<serde_json::Value>,
    /// Logins of other computers that aren't used here because a login here has their id, as
    /// the vault reports them; absent when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hidden_logins: Vec<serde_json::Value>,
}

#[derive(serde::Serialize)]
struct StatusSafetyJson<'a> {
    media_keys_for_new_keys: &'a str,
    terminal_widening: &'a str,
}

/// The logins of other computers that a login here hides. A vault from before the member
/// reports none.
fn hidden_logins(result: &serde_json::Value) -> Vec<credentials_core::store::HiddenLogin> {
    result["hidden_logins"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| serde::Deserialize::deserialize(row).ok())
        .collect()
}

/// What `ck auth status --json` says about a login that went with its computer.
fn lost_login_json(lost: &credentials_core::store::LostLogin) -> serde_json::Value {
    let mut row = serde_json::json!({
        "credential_id": lost.credential_id,
        "home_computer": lost.home_member,
        "lost_at_ms": lost.lost_at_ms,
    });
    if let Some(name) = &lost.computer {
        row["home_computer_name"] = serde_json::json!(name);
    }
    row
}

pub(super) fn cmd_status(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let (result, store_schema) = request_admin_status_with_schema(global)?;
    let inventory = parse_inventory(&result)?;
    let mut recovery = credentials_core::recovery::read_status_with_fleet(
        &global.data_dir,
        (
            result["fleet_recovery_key_id"].as_str(),
            result["fleet_recovery_key_conflict"].as_bool() == Some(true),
        ),
    )
    .map_err(|_| super::RecoveryRefusal::RecoveryStoreUnreadable)?;
    // Keep the legacy plaintext fields, including recovery_wrap. For coverage,
    // use the report from the reader that had the vault's master key, if any.
    if result.get("recovery_opens_with").is_some() {
        recovery.coverage = serde::Deserialize::deserialize(&result).map_err(|error| {
            CliError::StatusReportInvalid(format!("admin.status recovery coverage: {error}"))
        })?;
    }
    let fleet_recovery_key_conflict = recovery.fleet_key_conflict;
    let fleet_recovery_key_id = recovery.fleet_key_id.as_deref();

    let status = result["status"].as_str().unwrap_or("unknown");
    let total = result["credentials_total"].as_u64().unwrap_or(0);
    let serving = result["active"].as_u64().unwrap_or(0);
    let connected_devices =
        (result["connected_devices"] == "update_needed").then_some("update_needed");
    use credentials_core::settings::{MediaKeysForNewKeys, TerminalWidening};
    let db = credentials_core::usable::open_store_read_only(&store_path(global)).ok();
    let transfer_view = status_view::read(global);
    let recorded_progress;
    let recovery_transfer = match &transfer_view {
        Some(view) => view.progress.as_ref(),
        None => {
            recorded_progress = db.as_ref().and_then(status_view::Progress::recorded_final);
            recorded_progress.as_ref()
        }
    };
    let media = db
        .as_ref()
        .and_then(|db| MediaKeysForNewKeys::read(db).ok())
        .unwrap_or(MediaKeysForNewKeys::Ask);
    let widening = db
        .as_ref()
        .and_then(|db| TerminalWidening::read(db).ok())
        .unwrap_or(TerminalWidening::Approve);
    let catalog_copy =
        <credentials_core::charge_basis::CatalogCopyStatus as serde::Deserialize>::deserialize(
            &result,
        )
        .ok();
    let leaving = db
        .as_ref()
        .and_then(|db| credentials_core::store::leaving_logins_read_only(db).ok())
        .unwrap_or_default();
    let lost = db
        .as_ref()
        .and_then(|db| {
            let now_ms = chrono::Utc::now().timestamp_millis();
            credentials_core::store::lost_logins_read_only(db, now_ms).ok()
        })
        .unwrap_or_default();
    if has_flag(args, "--json") {
        let report = StatusJson {
            status,
            serving,
            total,
            safety: StatusSafetyJson {
                media_keys_for_new_keys: media.as_str(),
                terminal_widening: widening.as_str(),
            },
            secrets_sync: db.as_ref().and_then(|db| {
                credentials_core::EncryptedStore::secrets_sync_read_only(db)
                    .ok()
                    .filter(|enabled| !enabled)
            }),
            recovery_key_id: recovery.key_id.as_deref(),
            earlier_recovery_key_counts: recovery.earlier_key_counts.then_some(true),
            recovery_change_pending: recovery.change_pending,
            recovery_wrap: recovery.wrap.map(|wrap| wrap.as_str()),
            coverage: &recovery.coverage,
            fleet_recovery_key_id,
            fleet_recovery_key_conflict,
            fleet_recovery_key_known: result["fleet_recovery_key_known"].as_bool() == Some(true),
            recovery_transfer,
            recovery_transfer_supported: transfer_view.is_some().then_some(true),
            connected_devices,
            catalog_copy,
            moving: leaving
                .iter()
                .map(super::login_move_cli::status_json)
                .collect(),
            remote_credentials: result["remote_credentials"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
            lost_logins: lost.iter().map(lost_login_json).collect(),
            hidden_logins: result["hidden_logins"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        };
        let json = serde_json::to_string(&report)
            .map_err(|error| CliError::Io(format!("could not serialize status: {error}")))?;
        requiredln!("{json}")?;
        print_inventory_store_behind_note(store_schema);
        return Ok(());
    }

    if result[VAULT_CLOSED] == true {
        reportln!("vault: closed (0/{total} serving)")?;
    } else {
        reportln!("vault: {status} ({serving}/{total} serving)")?;
    }
    if let Some(copy) = catalog_copy {
        reportln!(
            "Model Catalog copy: rates_version={}, last confirmed {}s ago",
            copy.catalog_copy_rates_version,
            copy.catalog_copy_age_ms / 1_000
        )?;
        for notice in copy.notices {
            reportln!("notice: {notice} (using the last good Model Catalog copy)")?;
        }
    }
    reportln!(
        "safety: voice and media keys {}; terminal access changes {}",
        media.as_str(),
        widening.as_str(),
    )?;
    if let Some((_, text)) = db
        .as_ref()
        .and_then(|db| EncryptedStore::sync_off_read_only(db).ok().flatten())
        .filter(|off| matches!(off, SyncOff::SecretsSync | SyncOff::LoginSharing))
        .and_then(SyncOff::setting)
    {
        reportln!("saved keys: {text}")?;
    }
    // The line is about a person's other computers, so their first one doesn't need it.
    let others = db
        .as_ref()
        .filter(|db| !credentials_core::store::is_alone_read_only(db));
    if let Some(line) = others.and_then(|db| {
        // A report without a schema version came from the running vault.
        let running = store_schema.is_none().then_some(global);
        crate::cli_support::secret_switch_cli::automatic_move_line(db, running)
    }) {
        reportln!("{line}")?;
    }
    if result["fenced_out"].as_bool() == Some(true) {
        reportln!("FENCED OUT: this writer lost the single-writer lease to a newer instance")?;
    }
    let open_intents = result["open_intents"].as_u64().unwrap_or(0);
    if open_intents > 0 {
        reportln!("open refresh intents: {open_intents}")?;
    }
    if let Some(db) = &db {
        for row in &leaving {
            for line in super::login_move_cli::status_lines(db, row)? {
                reportln!("{line}")?;
            }
        }
    }
    for line in recovery.lines() {
        reportln!("{line}")?;
    }
    if fleet_recovery_key_conflict || transfer_view.as_ref().is_some_and(|view| view.conflict) {
        reportln!(
            "Your other computers keep different recovery keys. Keep them all: each key opens \
             the vault of the computer that made it. To use one for all, see \
             ck auth help recovery-key import."
        )?;
        reportln!("To import from another computer, select a recovery key ID with --expect-id.")?;
    } else if let (Some(fleet), Some(kept)) = (fleet_recovery_key_id, recovery.key_id.as_deref()) {
        if fleet != kept {
            reportln!(
                "Your other computers keep another recovery key (id {fleet}). Keep both: each \
                 key opens the vault of the computer that made it. To use one for all, see \
                 ck auth help recovery-key import."
            )?;
        }
    }
    if let Some(view) = &transfer_view {
        for line in view.offer_lines(recovery.key_id.as_deref()) {
            reportln!("{line}")?;
        }
    }
    if let Some(progress) = recovery_transfer {
        for line in progress.lines(transfer_view.as_ref()) {
            reportln!("{line}")?;
        }
    }
    if connected_devices.is_some() {
        reportln!(
            "{}",
            credentials_core::contract::CONNECTED_DEVICES_UPDATE_ADVICE
        )?;
    }
    reportln!()?;
    print_inventory(&inventory, &result, false)?;
    print_read_grants(&result)?;
    // Actionable tail: name what needs the operator, like the health probe does.
    let needs: Vec<&str> = result["needs_reauth_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    if !needs.is_empty() {
        reportln!()?;
        reportln!(
            "needs re-login: {} (fix: `login --provider <p> --replace`, or `import --replace`)",
            needs.join(", ")
        )?;
    }
    super::shared_copy_cli::print_ended(global)?;
    let gone = credentials_core::store::lost_login_lines(&lost);
    if !gone.is_empty() {
        reportln!()?;
    }
    for line in &gone {
        reportln!("{line}")?;
    }
    if !gone.is_empty() {
        reportln!("  You don't need one of them any more? ck auth remove --id <id>")?;
    }
    let hidden = credentials_core::store::hidden_login_lines(&hidden_logins(&result));
    if !hidden.is_empty() {
        reportln!()?;
    }
    for line in hidden {
        reportln!("{line}")?;
    }
    // A store that has no such table yet lists none.
    let failing = db
        .as_ref()
        .and_then(|db| EncryptedStore::failing_renewals_read_only(db).ok())
        .unwrap_or_default();
    if !failing.is_empty() {
        let logins: Vec<_> = failing
            .iter()
            .map(|(id, since)| format!("{id} (since {})", format_ts_ms(*since)))
            .collect();
        reportln!()?;
        reportln!(
            "renewals failing for more than a day: {} (the vault keeps trying; if a program can't use the login: `login --provider <p> --replace`)",
            logins.join(", ")
        )?;
    }
    let retired: Vec<&str> = result["retired_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    if !retired.is_empty() {
        reportln!()?;
        reportln!(
            "retired: {} (intentionally not serving; not counted as degraded)",
            retired.join(", ")
        )?;
    }
    print_inventory_store_behind_note(store_schema);
    Ok(())
}

pub(super) fn cmd_audit(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let limit = optional(args, "--limit")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|e| CliError::Usage(format!("--limit not an integer: {e}")))?;
    // Lease-free, like `verify-audit` and `events`: the audit_log columns are all
    // plaintext, so this needs neither the lease nor a master key. It used to take the
    // lease, which meant the forensic log was unreadable while the vault ran -- i.e.
    // whenever anyone actually wanted it.
    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "no vault at {} (run 'ck auth bootstrap' first)",
            global.data_dir.display()
        )));
    }
    let entries =
        credentials_core::store::read_audit_read_only(&db, limit).map_err(CliError::Store)?;
    for e in entries {
        // PRINT THE REASON, NOT A BARE "ALARM".
        //
        // The alarm column is set on every admin write by design, so admin activity is
        // loud -- 169 of the 172 flagged rows in this vault are ordinary mints and
        // revokes, and 3 are the real detection signal (fetch_rate_anomaly). Rendering
        // both as the same word makes the routine 98% look like faults and buries the
        // one thing an operator scans for. The reason already distinguishes them; the
        // renderer was discarding it.
        let alarm = match (e.alarm, e.alarm_reason.as_deref()) {
            (true, Some(reason)) => format!(" [{reason}]"),
            // Flagged with no reason recorded: say so rather than printing nothing,
            // because a silent flag is indistinguishable from an unflagged row.
            (true, None) => " [alarm: reason not recorded]".to_string(),
            (false, _) => String::new(),
        };
        // A row with a payload hash carries it as the final column, so an
        // operator script can match a signature to its audit row. Rows
        // without one print exactly as before.
        let hash_column = match e.payload_hash.as_deref() {
            Some(hash) => format!(" {hash}"),
            None => String::new(),
        };
        reportln!(
            "{:>5} {} {} {}{}{}",
            e.seq,
            e.op,
            e.credential_id.as_deref().unwrap_or("-"),
            e.actor,
            alarm,
            hash_column
        )?;
    }
    Ok(())
}

/// Print recent authentication events.
///
/// It reads the store without the writer lease and without the master key, so it also works
/// while the vault runs. That is when a person asks why a login stopped working.
pub(super) fn cmd_events(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let limit: u32 = optional(args, "--limit")
        .map(|s| s.parse::<u32>())
        .transpose()
        .map_err(|e| CliError::Usage(format!("--limit not an integer: {e}")))?
        .unwrap_or(20);
    if limit == 0 {
        return Err(CliError::Usage("--limit must be at least 1".into()));
    }

    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "no vault at {} (run 'ck auth bootstrap' first)",
            global.data_dir.display()
        )));
    }

    let events = match credentials_core::store::read_auth_events_by_last_seen_read_only(&db, limit)
    {
        Ok(events) => events,
        // An older store has no table. That isn't the same as a table without events.
        Err(credentials_core::store::StoreOpError::NotFound) => {
            reportln!("this vault has no authentication-event table yet")?;
            reportln!(
                "  The vault creates it the next time it starts. Until then it records no events."
            )?;
            return Ok(());
        }
        Err(e) => return Err(CliError::Store(e)),
    };

    // The vault never sees a provider's answer, so no rows doesn't mean that all is well. A
    // person reads this while looking for a cause, so the output has to say it.
    if events.is_empty() {
        reportln!("no authentication events recorded")?;
        reportln!()?;
        reportln!(
            "  That doesn't show that every login works. A provider can refuse a login or key"
        )?;
        reportln!(
            "  without the vault seeing it. The vault learns it only from the program that got"
        )?;
        reportln!("  the refusal. To check a login, ask the program that uses it.")?;
        return Ok(());
    }

    reportln!("Most rows show why a login or key stopped working. A scoped_first_use row is")?;
    reportln!(
        "no error: a program used its permission for a login or key for the first time. The row"
    )?;
    reportln!("doesn't say whether the program then got what it asked for.")?;
    reportln!("Renewals that worked aren't shown. ck auth audit lists them as refresh_commit.")?;
    reportln!()?;

    type EventRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    );
    let mut rows: Vec<EventRow> = Vec::with_capacity(events.len());
    for e in &events {
        let when = format_ts_ms(e.last_seen_ms);
        let what = match (e.provider_status, e.detail.as_deref()) {
            (Some(s), Some(d)) => format!("{s} {d}"),
            (Some(s), None) => s.to_string(),
            (None, Some(d)) => d.to_string(),
            (None, None) => "-".to_string(),
        };
        let principal = match (e.principal_kind.as_deref(), e.principal_id.as_deref()) {
            (Some(kind), Some(id)) => format!("{kind}:{id}"),
            (Some(kind), None) => kind.to_string(),
            (None, _) => "-".to_string(),
        };
        let version = e
            .record_version
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| "-".into());
        // Only what the reporting program says about itself, so it is shown only when present.
        let source = e
            .reporter_source
            .as_deref()
            .map(|s| format!(" src={s}"))
            .unwrap_or_default();
        let repeats = if e.repeat_count > 1 {
            format!(
                " ({} times, {} to {when})",
                e.repeat_count,
                format_ts_ms(e.ts_ms)
            )
        } else {
            String::new()
        };
        rows.push((
            when,
            e.credential_id.clone(),
            e.kind.clone(),
            principal,
            what,
            version,
            if e.applied { "yes" } else { "no" }.to_string(),
            source,
            repeats,
        ));
    }

    // Fixed widths would make every row wrap in an ordinary terminal.
    let w = |f: &dyn Fn(&EventRow) -> &str, head: &str| {
        rows.iter()
            .map(|r| f(r).chars().count())
            .chain(std::iter::once(head.chars().count()))
            .max()
            .unwrap_or(head.len())
    };
    let wc = w(&|r| r.1.as_str(), "CREDENTIAL");
    let wk = w(&|r| r.2.as_str(), "KIND");
    let wp = w(&|r| r.3.as_str(), "PRINCIPAL");
    let ww = w(&|r| r.4.as_str(), "DETAIL");
    let wv = w(&|r| r.5.as_str(), "VER");
    reportln!(
        "{:19}  {:wc$} {:wk$} {:wp$} {:ww$} {:wv$} APPLIED",
        "WHEN",
        "CREDENTIAL",
        "KIND",
        "PRINCIPAL",
        "DETAIL",
        "VER"
    )?;
    for (when, cred, kind, principal, what, version, applied, source, repeats) in &rows {
        reportln!(
            "{when}  {cred:wc$} {kind:wk$} {principal:wp$} {what:ww$} {version:wv$} applied={applied}{source}{repeats}"
        )?;
    }
    // Old rows are deleted without a trace, so say where some may be missing.
    match credentials_core::store::auth_events_at_cap_read_only(&db) {
        Ok(ids) if !ids.is_empty() => {
            reportln!()?;
            reportln!(
                "note: {} credential(s) are at the {}-row diagnostic retention cap;",
                ids.len(),
                credentials_core::store::AUTH_EVENTS_PER_CREDENTIAL
            )?;
            reportln!("      older rows may have been discarded:")?;
            for id in &ids {
                reportln!("        {id}")?;
            }
        }
        // The events are already printed, so a problem with this note isn't an error.
        Ok(_) | Err(_) => {}
    }
    Ok(())
}

/// Render a millisecond timestamp as UTC `YYYY-MM-DD HH:MM:SS`.
///
/// The arithmetic is the civil-from-days algorithm, independent of the local timezone.
pub(super) fn format_ts_ms(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (h, m, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);

    // Civil date from a days-since-epoch count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02} {h:02}:{m:02}:{s:02}")
}

/// The report behind `ck auth list` for a person, with the sync state of each row. With
/// `--json`, [`inventory_json_rows`] reads the sync state itself. `read` gets the report.
fn list_report(
    global: &GlobalArgs,
    mut read: impl FnMut() -> Result<(serde_json::Value, StoreSchemaVersion, bool), CliError>,
) -> Result<(serde_json::Value, StoreSchemaVersion, bool), CliError> {
    read_until_unchanged(|| {
        let (mut result, store_schema, conflicts_without_key) = read()?;
        let unchanged = attach_sync_state(global, &mut result)?;
        Ok(unchanged.then_some((result, store_schema, conflicts_without_key)))
    })
}

/// Say of each row in the report whether it stays on this computer only, or else which
/// different values it has on several computers. Both facts come from one reading of the
/// store, so no row is shown both ways when the mark changes meanwhile.
///
/// Without the master key the values can't be compared. Then the conflicts stay as a running
/// vault reported them, except on a row that has the mark by now: its sync items are gone.
///
/// `false` when a row was changed, replaced or removed after the report was made. The sync
/// state read here would then belong to another credential than the rest of the row.
fn attach_sync_state(
    global: &GlobalArgs,
    result: &mut serde_json::Value,
) -> Result<bool, CliError> {
    use credentials_core::store;

    // A new vault has no table to read until something is saved.
    if result["credentials"].as_array().is_none_or(Vec::is_empty) {
        return Ok(true);
    }
    let db = store_path(global);
    let local = match resolve_store_key(global) {
        Ok(key) => Some(store::listed_local_read_only(&db, &key).map_err(CliError::Store)?),
        Err(CliError::MasterKey(_)) => None,
        Err(error) => return Err(error),
    };
    if local
        .as_ref()
        .is_some_and(|local| !rows_unchanged(result, &local.auth))
    {
        return Ok(false);
    }
    let (sync, this_computer_only) = match local {
        Some(local) => (Some(local.sync), local.this_computer_only),
        None => (
            None,
            store::this_computer_only_ids_read_only(&db).map_err(CliError::Store)?,
        ),
    };
    for row in result["credentials"].as_array_mut().into_iter().flatten() {
        let Some(id) = row["id"].as_str().map(str::to_owned) else {
            continue;
        };
        let here_only = this_computer_only.contains(&id);
        if here_only {
            row["this_computer_only"] = serde_json::json!(true);
        }
        if here_only || sync.is_some() {
            if let Some(row) = row.as_object_mut() {
                row.remove("sync");
                row.remove("sync_conflict");
            }
        }
    }
    if let Some(sync) = &sync {
        credentials_core::admin_ops::attach_sync_inventory(result, sync);
    }
    Ok(true)
}

pub(super) fn cmd_list(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    if has_flag(args, "--json") {
        let (rows, store_schema) = consistent_json_rows(global, || {
            let (result, store_schema, _) = request_inventory_report(global, true)?;
            Ok((result, store_schema))
        })?;
        requiredln!("{}", serde_json::json!({ "v": 1, "credentials": rows }))?;
        print_inventory_store_behind_note(store_schema);
        return Ok(());
    }
    let (result, store_schema, conflicts_without_key) =
        list_report(global, || request_inventory_report(global, true))?;
    let rows = parse_inventory(&result)?;
    print_inventory(&rows, &result, true)?;
    super::shared_copy_cli::print_ended(global)?;
    if conflicts_without_key {
        reportln!("{SYNC_CONFLICTS_NEED_KEY}")?;
    }
    print_inventory_store_behind_note(store_schema);
    Ok(())
}

pub(super) const SYNC_CONFLICTS_NEED_KEY: &str =
    "Sync duplicates can't be shown without the master key.";

pub(super) fn sync_conflicts_may_exist(db: &std::path::Path) -> bool {
    // The advisory needs evidence of sync activity; a failed check must not hide the listing.
    matches!(EncryptedStore::has_sync_activity_read_only(db), Ok(true))
}

fn inventory_sync_conflict(
    row: Option<&serde_json::Value>,
) -> Option<credentials_core::store::SyncConflict> {
    serde_json::from_value(row?.get("sync_conflict")?.clone()).ok()
}

pub(super) fn print_sync_conflict(
    domain: &str,
    id: &str,
    conflict: &credentials_core::store::SyncConflict,
) -> Result<(), CliError> {
    let candidates = conflict
        .candidates
        .iter()
        .map(|candidate| {
            let in_use = if candidate.in_use { ", in use" } else { "" };
            format!(
                "{}:{} ({} at {} UTC{in_use})",
                candidate.item_id,
                candidate.version,
                candidate.owner,
                format_ts_ms(candidate.created_at_ms)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    reportln!("  {} versions from different computers; pick one with `ck auth sync resolve --id {domain}:{id} --keep <item_id>`: {candidates}", conflict.candidates.len())
}

/// How often the whole list is read again when a row changed between its two reads.
const MAX_LIST_REREADS: usize = 3;

/// Read a list again as long as `read` says with `None` that a row changed meanwhile.
fn read_until_unchanged<T>(
    mut read: impl FnMut() -> Result<Option<T>, CliError>,
) -> Result<T, CliError> {
    for _ in 0..=MAX_LIST_REREADS {
        if let Some(list) = read()? {
            return Ok(list);
        }
    }
    Err(CliError::Io(
        "The vault is changing right now, so there is no list. Try again.".into(),
    ))
}

/// The rows of the stable machine-readable inventory for operator scripts.
///
/// One JSON document on stdout, `{"v":1,"credentials":[...]}`, rows sorted by
/// id. The existing keys keep their order and absent optionals render null.
/// Only gateway rows add `base_url` and a name-to-value `headers` object;
/// ordinary rows omit both keys. Nothing secret is printed: the rows
/// come from the same `admin.status` report the human table renders, plus the
/// `auth_method` derived below without exposing any payload.
///
/// `read` gets that report. The report and the rest of a row are read one after the other,
/// so another command can change a row in between. Then everything is read again.
fn consistent_json_rows(
    global: &GlobalArgs,
    mut read: impl FnMut() -> Result<(serde_json::Value, StoreSchemaVersion), CliError>,
) -> Result<(Vec<serde_json::Value>, StoreSchemaVersion), CliError> {
    read_until_unchanged(|| {
        let (result, store_schema) = read()?;
        Ok(inventory_json_rows(&result, global)?.map(|rows| (rows, store_schema)))
    })
}

/// Build the `--json` rows from the `admin.status` report.
///
/// Shared fields reuse [`parse_inventory`]'s validation so a malformed report is
/// refused the same way in both renderings; `plan_tier_source` and `creator` are
/// passed through as strings with null for unset, matching the report's own
/// vocabulary (`created_by` on the wire is `creator` here).
///
/// `None` when a row was changed, replaced or removed after the report was made. Its auth
/// method would then belong to another credential than the rest of the row.
///
/// The sync items and the mark for this computer only don't come from the report, but both
/// from one reading of the store. They can change without a new version of the record.
fn inventory_json_rows(
    result: &serde_json::Value,
    global: &GlobalArgs,
) -> Result<Option<Vec<serde_json::Value>>, CliError> {
    let rows = parse_inventory(result)?;
    let registered = credentials_core::store::registered_providers_read_only(&store_path(global))
        .map_err(CliError::Store)?;
    let charge_basis =
        credentials_core::store::charge_basis_inventory_read_only(&store_path(global))
            .unwrap_or_default();
    let now_ms = charge_basis_now();
    let local = if rows.is_empty() {
        credentials_core::store::ListedLocal::default()
    } else {
        read_inventory(global, credentials_core::store::listed_local_read_only)?
    };
    let methods = &local.auth;
    if !rows_unchanged(result, methods) {
        return Ok(None);
    }
    let mut out: Vec<serde_json::Value> = rows
        .iter()
        .map(
            |(state, version, id, categories, providers): &InventoryRow| {
                let entry = result["credentials"].as_array().and_then(|entries| {
                    entries
                        .iter()
                        .find(|row| row["id"].as_str() == Some(id.as_str()))
                });
                let plan_tier = entry
                    .and_then(|row| row.get("plan_tier"))
                    .and_then(serde_json::Value::as_str);
                let plan_tier_source = entry
                    .and_then(|row| row.get("plan_tier_source"))
                    .and_then(serde_json::Value::as_str);
                let creator = entry
                    .and_then(|row| row.get("created_by"))
                    .and_then(serde_json::Value::as_str);
                let auth_method = methods
                    .get(id)
                    .and_then(|entry| entry.auth_method)
                    .map(|method| method.as_str());
                // A row with no condition, and a condition with no link, omit the
                // member: unmarked rows keep the bytes they had before conditions
                // existed, as the scoped listing and connectors rows do.
                let condition = entry.and_then(|row| row["condition"].as_object()).map(|condition| {
                    let mut value = serde_json::json!({
                        "reason": condition.get("reason"),
                        "since_ms": condition.get("since_ms"),
                    });
                    if let Some(link) = condition.get("action_url").filter(|link| !link.is_null()) {
                        value["action_url"] = link.clone();
                    }
                    value
                });
                let mut row = serde_json::json!({
                    "id": id,
                    "state": state,
                    "record_version": version,
                    "categories": categories,
                    "provider_ids": providers,
                    "auth_method": auth_method,
                    "plan_tier": plan_tier,
                    "plan_tier_source": plan_tier_source,
                    "provider": credentials_core::store::RegisteredProvider::service_for_id(&registered, id),
                    "incarnation": entry.and_then(|row| row.get("incarnation")).cloned().unwrap_or(serde_json::Value::Null),
                    "plan_tier_observed_at_ms": entry.and_then(|row| row.get("plan_tier_observed_at_ms")).cloned().unwrap_or(serde_json::Value::Null),
                    "plan_tier_since_ms": entry.and_then(|row| row.get("plan_tier_since_ms")).cloned().unwrap_or(serde_json::Value::Null),
                    "creator": creator,
                });
                if let Some(metadata) = methods.get(id).filter(|metadata| {
                    metadata.record_version == *version && metadata.incarnation.as_deref() == row["incarnation"].as_str()
                }) {
                    let provider_id = inventory_charge_provider_id(id, metadata, &registered);
                    if let Some(basis) = credentials_core::charge_basis::resolve(
                        metadata.incarnation.as_deref().and_then(|incarnation| charge_basis.override_for(id, incarnation)),
                        charge_basis.catalog.as_ref().map(|copy| &copy.timelines),
                        provider_id.as_deref(), plan_tier, metadata.auth_method, now_ms,
                    ) {
                        row["charge_basis"] = serde_json::json!(basis.basis);
                        row["charge_basis_source"] = serde_json::json!(basis.source);
                        if let Some(allowance) = metadata.incarnation.as_deref().and_then(|incarnation| charge_basis.allowance_for(id, incarnation)) {
                            row["charge_allowance"] = serde_json::json!(allowance);
                        }
                    }
                }
                if let Some(resource) = methods.get(id).and_then(|entry| entry.resource.as_deref()) {
                    row["resource"] = serde_json::json!(resource);
                }
                if let Some(condition) = condition {
                    row["condition"] = condition;
                }
                if let Some(ends_at_ms) = entry.and_then(|row| row["token_ends_at_ms"].as_i64()) {
                    row["token_ends_at_ms"] = serde_json::json!(ends_at_ms);
                }
                 if entry.is_some_and(|entry| entry["waiting_for_install"] == true) {
                     row["waiting_for_install"] = serde_json::json!(true);
                 }
                 if local.this_computer_only.contains(id) {
                     row["this_computer_only"] = serde_json::json!(true);
                 }
                if let Some(gateway) = entry.filter(|row| row.get("base_url").is_some()) {
                    row["base_url"] = gateway["base_url"].clone();
                    row["headers"] = gateway["headers"].clone();
                }
                if let Some(sync) = local.sync.get(id) {
                    if let Some(conflict) = &sync.conflict {
                        row["sync_conflict"] = serde_json::json!(conflict);
                    }
                    row["sync"] = serde_json::json!(sync.live);
                }
                row
            },
        )
        .collect();
    out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(Some(out))
}

/// Whether every row of the report still has the record that was read after it.
fn rows_unchanged(
    result: &serde_json::Value,
    read: &std::collections::BTreeMap<String, credentials_core::store::ListedAuth>,
) -> bool {
    let mut rows = result["credentials"].as_array().into_iter().flatten();
    rows.all(|row| {
        let id = row["id"].as_str();
        id.and_then(|id| read.get(id))
            .is_some_and(|read| same_record(row, read))
    })
}

/// Whether a row of the report and the record read after it are the same version of the
/// same credential. A store from before incarnations has none, and then neither has the row.
fn same_record(row: &serde_json::Value, read: &credentials_core::store::ListedAuth) -> bool {
    row["record_version"].as_u64() == Some(read.record_version)
        && row["incarnation"]
            .as_str()
            .is_none_or(|incarnation| read.incarnation.as_deref() == Some(incarnation))
}

fn charge_basis_now() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

/// The categories whose keys can be billed per call, so an unknown charge basis
/// leaves their spend uncounted. Connectors (`connector`), data-warehouse and
/// cloud keys are deliberately absent.
const METERED_CHARGE_CATEGORIES: [&str; 5] = [
    "llm-provider",
    "media-provider",
    "embedding-provider",
    "web-search",
    "llm-gateway",
];

/// The `fusiform_provider_id` a `list --json` or `list_scoped` row joins catalog
/// claims with: none for gateways, otherwise the catalog or registered id.
fn inventory_charge_provider_id(
    id: &str,
    metadata: &credentials_core::store::ListedAuth,
    registered: &[credentials_core::store::RegisteredProvider],
) -> Option<String> {
    use credentials_core::{store::RegisteredProvider, ListAuthMethod};
    if metadata.auth_method == Some(ListAuthMethod::Gateway) {
        return None;
    }
    let adapter = match metadata.auth_method {
        Some(ListAuthMethod::Chatgpt | ListAuthMethod::Antigravity | ListAuthMethod::Oauth) => {
            metadata.refresh_adapter.as_deref()
        }
        _ => None,
    };
    let catalog = credentials_core::catalog::inventory_provider(id, adapter);
    let extra = (!catalog.catalogued)
        .then(|| RegisteredProvider::for_uncatalogued_id(registered, id))
        .flatten();
    RegisteredProvider::fusiform_inventory_id(&catalog, extra).map(str::to_owned)
}

fn unknown_charge_basis_note_text(id: &str) -> String {
    format!(
        "CortexKit doesn't know how this key is paid, so its calls don't count toward your spending limits yet.\n\
         If you pay per use: ck auth set-charge-basis --id {id} --basis metered_api\n\
         If a plan covers it: ck auth set-charge-basis --id {id} --basis subscription_included"
    )
}

/// The note `put` and API-key `login` print after saving a key whose effective
/// charge basis is unknown. Returns `None` (stay silent) on any doubt, matching
/// `created_id_is_already_reachable`.
///
/// `admin.status` carries the effective `plan_tier` but not `charge_basis`, so the
/// basis is resolved the same way `inventory_json_rows` resolves it for `list
/// --json`: local overrides plus the trusted catalog copy, joined by the list's
/// provider id, plan tier and auth method.
fn unknown_charge_basis_note_for_row(
    status: &serde_json::Value,
    charge_basis: &credentials_core::store::ChargeBasisInventory,
    methods: &std::collections::BTreeMap<String, credentials_core::store::ListedAuth>,
    registered: &[credentials_core::store::RegisteredProvider],
    id: &str,
    now_ms: u64,
) -> Option<String> {
    use credentials_core::ListAuthMethod;

    // Without a usable catalog copy, every key the catalog would rate looks
    // unknown. That covers a brand-new vault, a withdrawn or untrusted copy, and a
    // store schema older than charge basis.
    charge_basis.catalog.as_ref()?;
    let row = status
        .get("credentials")?
        .as_array()?
        .iter()
        .find(|row| row["id"].as_str() == Some(id))?;
    let categories = row.get("categories")?.as_array()?;
    if !categories
        .iter()
        .filter_map(serde_json::Value::as_str)
        .any(|category| METERED_CHARGE_CATEGORIES.contains(&category))
    {
        return None;
    }
    let metadata = methods.get(id)?;
    // `set-charge-basis` only accepts local `ApiKey` records and rows with gateway
    // settings (`charge_basis_target`); `listed_auth_read_only` reports exactly
    // those as `apikey` and `gateway`. Any other kind costs nothing per call here
    // or cannot take the suggested override, so say nothing.
    if !matches!(
        metadata.auth_method,
        Some(ListAuthMethod::Apikey | ListAuthMethod::Gateway)
    ) {
        return None;
    }
    let incarnation = row.get("incarnation")?.as_str()?;
    if metadata.record_version != row.get("record_version")?.as_u64()?
        || metadata.incarnation.as_deref() != Some(incarnation)
    {
        return None;
    }
    let provider_id = inventory_charge_provider_id(id, metadata, registered);
    let plan_tier = row.get("plan_tier").and_then(serde_json::Value::as_str);
    if charge_basis
        .resolve_row(
            id,
            incarnation,
            provider_id.as_deref(),
            plan_tier,
            metadata.auth_method,
            now_ms,
        )
        .is_some()
    {
        return None;
    }
    Some(unknown_charge_basis_note_text(id))
}

/// Print the unknown-charge-basis note on stderr, if one applies to `id`.
///
/// Every failure is silent: this only advises after a save that already succeeded,
/// and must never change the command's exit code, stdout or JSON output.
pub(super) fn print_unknown_charge_basis_note(global: &GlobalArgs, id: &str) {
    let db = store_path(global);
    // Check the local snapshot before touching the route: with no usable catalog
    // copy nothing can print, and a needless `admin.status` round-trip would only
    // add traffic to a running daemon.
    let Ok(charge_basis) = credentials_core::store::charge_basis_inventory_read_only(&db) else {
        return;
    };
    if charge_basis.catalog.is_none() {
        return;
    }
    let Ok(status) = request_admin_status(global) else {
        return;
    };
    let metered = status["credentials"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["id"].as_str() == Some(id))
        .filter_map(|row| row["categories"].as_array())
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .any(|category| METERED_CHARGE_CATEGORIES.contains(&category));
    if !metered {
        return;
    }
    // `inventory_auth` unseals envelopes to derive `auth_method`; run it only for
    // the metered-category candidate that passed the checks above.
    let Ok(methods) = inventory_auth(global) else {
        return;
    };
    let Ok(registered) = credentials_core::store::registered_providers_read_only(&db) else {
        return;
    };
    if let Some(note) = unknown_charge_basis_note_for_row(
        &status,
        &charge_basis,
        &methods,
        &registered,
        id,
        charge_basis_now(),
    ) {
        eprintln!("{note}");
    }
}

/// Map each inventory id to its listed `auth_method`, derived without seeing a
/// payload: gateway metadata takes precedence; otherwise the record's kind and
/// refresh adapter (the stored choice of token-refresh flow) select through the
/// same [`credentials_core::list_auth_method::list_auth_method`] table that
/// `credential.list_scoped` rows use, never parsed from the credential id.
///
/// Lease-free and read-only (the same property `ck auth list` already keeps):
/// the store file is opened `SQLITE_OPEN_READ_ONLY` and no lease is taken, so
/// this works beside a running daemon and against a stopped one.
///
/// A missing store, an unresolvable master key or a failed read refuses the whole
/// listing. Scripts treat a null `auth_method` as "this credential has none", so
/// printing null for every row when the key was simply unreachable would read as a
/// fact about the credentials rather than about this shell. Only a single envelope
/// that will not open degrades its own row to null; that row's state already says
/// what is wrong with it.
pub(super) fn inventory_auth(
    global: &GlobalArgs,
) -> Result<std::collections::BTreeMap<String, credentials_core::store::ListedAuth>, CliError> {
    read_inventory(global, credentials_core::store::listed_auth_read_only)
}

fn read_inventory<T>(
    global: &GlobalArgs,
    read: fn(&std::path::Path, &MasterKey) -> Result<T, StoreOpError>,
) -> Result<T, CliError> {
    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "--json needs the local store to derive auth_method, and {} does not exist",
            db.display()
        )));
    }
    let key = resolve_store_key(global)?;
    read(&db, &key).map_err(|error| {
        CliError::Usage(format!(
            "--json could not read auth_method from the store: {error}"
        ))
    })
}

/// One line for each record at the time `now`, and then how many there are of each kind.
fn usable_report(rows: &[credentials_core::usable::RecordUsability], now: i64) -> String {
    use credentials_core::usable::Usability;

    let mut report = String::new();
    let mut line = |text: String| {
        report.push_str(&text);
        report.push('\n');
    };
    let (mut serviceable, mut stranded, mut unreadable, mut bad_identity) = (0, 0, 0, 0);
    let mut declared_expired = 0;
    let mut unsupported_refresh = 0;
    let mut sign_in_again = 0;
    let mut not_in_use = 0;
    for row in rows {
        let id = &row.credential_id;
        let claude_identity = match (&row.person_id, &row.org_id) {
            (Some(person), Some(org)) => format!(" person={person} org={org}"),
            _ => String::new(),
        };
        if row.unservable_identity {
            line(format!(
                "  {id:34} IDENTITY    email with no account_id: serves a label that \
                 resolves nothing (re-login or re-import to repair)"
            ));
            bad_identity += 1;
        }
        // A read refuses such a login or key whatever its record holds, so say nothing about
        // how long it works or how to replace it.
        let served = matches!(row.state.as_str(), "active" | "needs_reauth");
        if !served && !matches!(row.usability, Usability::Unreadable { .. }) {
            let kind = match row.usability {
                Usability::Static { .. } => "static",
                Usability::Cookie { .. } => "cookie",
                _ => "oauth",
            };
            let account = row
                .account_id
                .as_deref()
                .map(|account| format!("  account={account}"))
                .unwrap_or_default();
            line(format!(
                "  {id:34} {kind:<7} {}{account}  not in use: the vault gives it to no program",
                row.state
            ));
            not_in_use += 1;
            continue;
        }
        let adapter = row.refresh_adapter.as_deref().unwrap_or_default();
        let resource = row.resource.as_deref();
        let refused = row.state == "needs_reauth";
        // Health sends the person here when it can't name the provider itself. A GitHub App
        // has an adapter, too, but no sign-in.
        let signs_in = credentials_core::LOGIN_PROVIDERS
            .iter()
            .any(|provider| provider.adapter_name == adapter);
        let again = if refused && signs_in {
            let (whose, how) = how_to_sign_in_again(id, adapter, resource);
            format!(". {whose}Sign {how}")
        } else {
            String::new()
        };
        // Two kinds that can't be renewed are shown like any other token as long as it is
        // good: a one-year Claude token, and an MCP login, which often lasts only hours.
        let good_until = match row.usability {
            Usability::SignInEnds { ends_at_ms } if resource.is_some() => Some(ends_at_ms),
            Usability::ServedUntilRefused { ends_at_ms } => Some(ends_at_ms),
            _ => None,
        }
        .filter(|end| now < *end && !refused);
        let still_good = good_until.map(|end| Usability::Serviceable {
            expires_at_ms: Some(end),
        });
        match still_good.as_ref().unwrap_or(&row.usability) {
            Usability::Unreadable { why } => {
                line(format!("  {id:34} UNREADABLE  {why}"));
                unreadable += 1;
            }
            Usability::ServedUntilRefused { ends_at_ms } if !refused => {
                let date = credentials_core::health::token_end_date_utc(*ends_at_ms);
                let (whose, how) = how_to_sign_in_again(id, adapter, resource);
                line(format!(
                    "  {id:34} oauth   {}  account={}{claude_identity}  its announced end was {date}. \
                     It is served until the provider refuses it. {whose}Sign {how}",
                    row.state,
                    row.account_id.as_deref().unwrap_or("none")
                ));
                serviceable += 1;
            }
            Usability::SignInEnds { ends_at_ms } | Usability::ServedUntilRefused { ends_at_ms } => {
                let (note, works) =
                    sign_in_end_note(id, &row.state, adapter, resource, *ends_at_ms, now);
                line(format!(
                    "  {id:34} oauth   {}  account={}  {note}",
                    row.state,
                    row.account_id.as_deref().unwrap_or("none")
                ));
                if works {
                    serviceable += 1;
                } else {
                    sign_in_again += 1;
                }
            }
            Usability::Stranded => {
                line(format!(
                    "  {id:34} oauth   {}  account={}{claude_identity}  STRANDED: no access token that works and no refresh token{again}",
                    row.state,
                    row.account_id.as_deref().unwrap_or("none")
                ));
                stranded += 1;
            }
            Usability::UnsupportedRefreshConfiguration => {
                line(format!(
                    "  {id:34} oauth   {}  unsupported refresh configuration{again}",
                    row.state
                ));
                unsupported_refresh += 1;
            }
            Usability::Static {
                expires_at_ms,
                written_at_ms,
            } => {
                // AGE, not a lifetime claim. For a static record nothing but an
                // operator write moves this column -- no refresh touches the row -- so
                // elapsed time since it is exactly "how long since a human last put
                // this". It says nothing about whether the provider still honours the
                // credential, and deliberately does not try to.
                let age_days = (now - written_at_ms) / 86_400_000;
                // A declared expiry is the ONLY forward-looking signal a
                // non-refreshable credential can carry, and it is the operator's own
                // statement rather than the provider's -- so a key past it is called
                // out as DECLARED dead, not proven dead. Counted separately from
                // serviceable because an audit that folds it in tells an operator
                // everything is fine while a credential they themselves marked
                // short-lived sits a day past its date.
                if credentials_core::usable::static_past_declared_expiry(*expires_at_ms, now) {
                    let mins = (now - expires_at_ms.unwrap_or(now)) / 60_000;
                    line(format!(
                        "  {id:34} static  {}  DECLARED EXPIRED {mins}m ago: no refresh \
                         path, so only a re-put replaces it",
                        row.state
                    ));
                    declared_expired += 1;
                } else {
                    let ttl = match expires_at_ms {
                        Some(exp) => format!("declared good for {}m", (exp - now) / 60_000),
                        None => "no expiry declared".to_string(),
                    };
                    let again = if refused {
                        ". It no longer works: save a new one with ck auth put --replace"
                    } else {
                        ""
                    };
                    line(format!(
                        "  {id:34} static  {}  written {age_days}d ago, {ttl}{again}",
                        row.state
                    ));
                    serviceable += 1;
                }
            }
            Usability::Cookie { written_at_ms } => {
                let age_days = (now - written_at_ms) / 86_400_000;
                line(format!(
                    "  {id:34} cookie  {}  session cookie captured {age_days}d ago; \
                     age is a staleness signal, re-capture after provider rejection",
                    row.state
                ));
                serviceable += 1;
            }
            Usability::Serviceable { expires_at_ms } => {
                // Expiry is printed as context and never scored: an expired access
                // token is the routine state of a healthy credential, so counting it
                // would report normal operation as a problem.
                // "refreshes on next get" is TRUE OF THE MATERIAL AND FALSE OF THE
                // RECORD once the state is needs_reauth. EncryptedStore::get refuses at
                // the state check, before decrypting and long before the engine could
                // attempt a refresh -- so there is no next get, and the phrase invites
                // an operator to wait for a recovery that cannot arrive.
                //
                // Live instance: one login sat needs_reauth for five hours
                // reading "refreshes on next get", while three sibling anthropic
                // accounts refreshed normally around it.
                let refresh_reachable = row.state != "needs_reauth";
                let ttl = match expires_at_ms {
                    Some(exp) => {
                        let mins = (exp - now) / 60_000;
                        if mins >= 0 {
                            format!("access good for {mins}m")
                        } else if row.leaving {
                            format!(
                                "access expired {}m ago. It is on its way to another computer, \
                                 which renews it. ck auth status says where",
                                -mins
                            )
                        } else if refresh_reachable {
                            format!("access expired {}m ago, refreshes on next get", -mins)
                        } else {
                            format!(
                                "access expired {}m ago; refresh material is intact but \
                                 UNREACHABLE while the state is {} -- only a login clears it",
                                -mins, row.state
                            )
                        }
                    }
                    None => "no expiry recorded".to_string(),
                };
                line(format!(
                    "  {id:34} oauth   {}  account={}{}{claude_identity}  {ttl}{again}",
                    row.state,
                    row.account_id.as_deref().unwrap_or("none"),
                    // Only when it says something the account id does not -- the scan
                    // suppresses an email equal to it, so this appends exactly where a
                    // provider uuid would otherwise leave five accounts indistinguishable.
                    row.email
                        .as_deref()
                        .map(|email| format!(" ({email})"))
                        .unwrap_or_default()
                ));
                serviceable += 1;
            }
        }
    }

    let sign_in_again = match sign_in_again {
        0 => String::new(),
        count => format!("   sign in again: {count}"),
    };
    let not_in_use = match not_in_use {
        0 => String::new(),
        count => format!("   not in use: {count}"),
    };
    line(String::new());
    line(format!(
        "  serviceable: {serviceable}   declared expired: {declared_expired}   \
         stranded: {stranded}   unreadable: {unreadable}   \
         unservable identity: {bad_identity}   unsupported refresh configuration: {unsupported_refresh}{sign_in_again}{not_in_use}"
    ));
    report
}

/// Report whether each credential still holds material the engine can work with.
///
/// The only command that OPENS EVERY ENVELOPE. `status` and `list` read plaintext
/// metadata, so neither can see a record that decrypts to nothing usable -- the one
/// state that needs an operator login and that no gauge can infer from the outside.
///
/// Lease-free like `events`, and for the same reason: the moment an operator asks is
/// the moment the vault is running, and a diagnostic that needs an outage to read is
/// useless exactly when it is needed. Unlike `events` this needs the master key, so it
/// resolves one WITHOUT opening an `EncryptedStore` (which would take the lease).
pub(super) fn cmd_usable(global: &GlobalArgs) -> Result<(), CliError> {
    use credentials_core::usable::{self, ScanError};

    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "no vault at {} (run 'ck auth bootstrap' first)",
            global.data_dir.display()
        )));
    }
    let conn = usable::open_store_read_only(&db).map_err(|e| CliError::Io(e.to_string()))?;

    // Resolve the slot the STORE names, exactly as the daemon does. A rotation that
    // crashed after the rewrap and before the promote leaves the store sealed under
    // `next`; loading `current` would report every record unreadable on a vault that is
    // serving perfectly well.
    let cfg = resolver_config(global);
    let key = global
        .custody
        .resolve(&cfg, usable::read_db_key_id_read_only(&conn))
        .map_err(CliError::MasterKey)?;

    let rows = match usable::scan(&conn, &key) {
        Ok(rows) => rows,
        // Bootstrapped but never written: the schema arrives with the first write, not
        // with `bootstrap`. Said plainly, because the raw sqlite error reads as a
        // corrupt store when the store is merely empty.
        Err(ScanError::NoSchema) => {
            reportln!("{} holds no credentials yet", global.data_dir.display())?;
            reportln!("  (the vault is bootstrapped; its schema is created by the first write)")?;
            return Ok(());
        }
        Err(e) => return Err(CliError::Io(e.to_string())),
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    report::text(format_args!("{}", usable_report(&rows, now)))?;
    reportln!()?;
    reportln!("  Serviceable means the record decrypts under the current master key and")?;
    reportln!("  holds material the engine can either serve or refresh from. It is NOT a")?;
    reportln!("  claim that the provider will still honour it: only spending a token")?;
    reportln!("  answers that, and for rotating providers spending it invalidates the copy")?;
    reportln!("  we hold, so no dry run exists even in principle. The authoritative signal")?;
    reportln!("  for a provider-rejected credential is the `needs_reauth` state, which a")?;
    reportln!("  consumer sets via report_auth_failure and the health gauge already counts.")?;
    Ok(())
}

/// Verify the tamper-evidence chain, WITHOUT stopping the daemon.
///
/// This used to go through `open_for_admin`, which takes the single-writer lease and
/// therefore required the vault offline. That made it unrunnable in practice: nobody
/// takes the credential vault down to run an integrity check, so the check that
/// justifies the whole HMAC chain had never once run against the live store. A
/// tamper-evidence mechanism nobody can afford to invoke provides evidence of nothing.
///
/// The verification is a pure read -- fetch the entries, recompute each MAC over its
/// predecessor -- and needs the master key only to unseal the stored audit key. So it
/// resolves the key the way the daemon does (matching the slot the store's own
/// fingerprint names, so a vault left mid-rotation still verifies) and reads through a
/// lease-free connection, exactly like `events` and `usable`.
pub(super) fn cmd_verify_audit(global: &GlobalArgs) -> Result<(), CliError> {
    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "no vault at {} (run 'ck auth bootstrap' first)",
            global.data_dir.display()
        )));
    }

    let conn = credentials_core::usable::open_store_read_only(&db)
        .map_err(|e| CliError::Io(e.to_string()))?;
    let cfg = resolver_config(global);
    let key = global
        .custody
        .resolve(
            &cfg,
            credentials_core::usable::read_db_key_id_read_only(&conn),
        )
        .map_err(CliError::MasterKey)?;
    drop(conn);

    audit_chain_result(credentials_core::store::verify_audit_chain_read_only(
        &db, &key,
    ))?;
    reportln!("audit chain verified: intact")?;
    Ok(())
}

fn audit_chain_result(result: Result<Option<i64>, StoreOpError>) -> Result<(), CliError> {
    match result {
        Ok(None) => Ok(()),
        Ok(Some(seq)) => Err(CliError::Io(format!(
            "audit chain BROKEN at seq {seq} (tamper detected)"
        ))),
        // An absent audit key is not an empty chain. Reporting "intact" for a store
        // whose key cannot be found would be the exact false green the chain exists to
        // prevent.
        Err(credentials_core::store::StoreOpError::NotFound) => Err(CliError::Io(
            "this vault has no audit key, so the chain cannot be verified \
             (it predates the sealed-audit-key scheme, or the row was removed)"
                .to_string(),
        )),
        Err(e) => Err(CliError::Store(e)),
    }
}

pub(super) fn cmd_verify_audit_store(globals: &ParsedOptions) -> Result<(), CliError> {
    let checks = (|| {
        let (data_dir, _) = resolve_data_dir(globals)?;
        let db = store_path_in(&data_dir);
        let mut conn = credentials_core::usable::open_store_read_only(&db)
            .map_err(|e| CliError::Io(e.to_string()))?;
        let observed_id = credentials_core::usable::read_db_key_id_read_only(&conn);
        let key_path = globals.optional("--key-path").map(std::path::PathBuf::from);
        // A bad custody record or unavailable key is an audit failure, not a reason to
        // skip SQLite. Source discovery can reuse the connection for legacy vaults.
        let custody = crate::custody_for(&data_dir);
        let key = custody
            .select_source_for_open_store(key_path.as_deref(), &conn)
            .and_then(|source| {
                let config = resolver::ResolverConfig { data_dir, source };
                custody.resolve_read_only(&config, observed_id)
            });
        credentials_core::store::verify_store_snapshot(&mut conn, observed_id, key)
            .map_err(|e| CliError::Io(format!("could not start a read snapshot: {e}")))
    })();

    let (database, audit) = match checks {
        Ok(checks) => (
            match checks.database {
                StoreDatabaseCheck::Ok => Ok(()),
                StoreDatabaseCheck::Damage(messages) => Err(CliError::Io(format!(
                    "SQLite reported damage: {}; change nothing and send a \
                     `ck-claustrum doctor check --json` report first",
                    messages.join("; ")
                ))),
                StoreDatabaseCheck::Unfinished(e) => {
                    Err(CliError::Io(format!("could not run: {e}")))
                }
            },
            snapshot_audit_result(checks.audit),
        ),
        Err(e) => (
            Err(CliError::Io(format!("could not run: {e}"))),
            Err(CliError::Io(
                "could not run without a store read snapshot".into(),
            )),
        ),
    };

    let database_output = match &database {
        Ok(()) => reportln!("database check: ok"),
        Err(e) => {
            eprintln!("database check: {}", check_detail(e));
            Ok(())
        }
    };
    let audit_output = match &audit {
        Ok(()) => reportln!("audit chain verified: intact"),
        Err(e) => {
            eprintln!("audit check: {}", check_detail(e));
            Ok(())
        }
    };
    database_output.and(audit_output)?;
    // Keep the master-key exit code if resolution failed, even when SQLite also failed.
    match audit.err().or_else(|| database.err()) {
        Some(e) => Err(CliError::Reported(e.exit_code())),
        None => Ok(()),
    }
}

fn check_detail(error: &CliError) -> String {
    error.to_string().lines().collect::<Vec<_>>().join("; ")
}

fn snapshot_audit_result(
    result: Result<Option<i64>, StoreAuditCheckError>,
) -> Result<(), CliError> {
    match result {
        Ok(seq) => audit_chain_result(Ok(seq)),
        Err(StoreAuditCheckError::Store(e)) => audit_chain_result(Err(e)),
        Err(StoreAuditCheckError::MasterKey(e)) => Err(CliError::MasterKey(e)),
        Err(StoreAuditCheckError::KeyChanged) => Err(CliError::Io(
            "master-key rotation changed the store's key id; run the command again".into(),
        )),
    }
}

#[cfg(test)]
#[test]
fn verify_store_tells_operator_to_retry_after_rotation() {
    let e = snapshot_audit_result(Err(StoreAuditCheckError::KeyChanged)).unwrap_err();
    assert_eq!(e.exit_code(), std::process::ExitCode::FAILURE);
    assert_eq!(
        e.to_string(),
        "master-key rotation changed the store's key id; run the command again"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new vault with a key file. The folder goes when the first value is dropped.
    fn test_vault(name: &str) -> (credentials_core::test_support::TestTempDir, GlobalArgs) {
        let root = credentials_core::test_support::TestTempDir::new(name);
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        super::super::run_args(
            vec![
                "bootstrap".into(),
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--key-path".into(),
                key_path.display().to_string(),
            ],
            "test",
        )
        .unwrap();
        let global = GlobalArgs {
            custody: crate::custody_for(&data_dir),
            data_dir,
            key_source: credentials_core::resolver::KeySource::OperatorPath { path: key_path },
            subc_conn: None,
        };
        (root, global)
    }

    #[test]
    fn token_end_inventory_preserves_json_millis_and_renders_every_utc_date() {
        use super::super::{open_for_admin, run_args};
        use credentials_core::{
            resolver::KeySource, test_support::TestTempDir, OAuthCredential, VaultRecord,
        };

        let root = TestTempDir::new("token-end-cli-inventory");
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        run_args(
            vec![
                "bootstrap".into(),
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--key-path".into(),
                key_path.display().to_string(),
            ],
            "test",
        )
        .unwrap();
        let global = GlobalArgs {
            custody: crate::custody_for(&data_dir),
            data_dir,
            key_source: KeySource::OperatorPath { path: key_path },
            subc_conn: None,
        };
        let store = open_for_admin(&global, false).unwrap();
        let cases = [
            (
                "oauth:anthropic:date",
                1_893_456_000_001_i64,
                "",
                Some("token ends 2030-01-01"),
            ),
            (
                "oauth:anthropic:far",
                i64::MAX,
                "",
                Some("token ends after 9999-12-31"),
            ),
            (
                "oauth:anthropic:last-date",
                253_402_300_799_999,
                "",
                Some("token ends 9999-12-31"),
            ),
            (
                "oauth:anthropic:next-year",
                253_402_300_800_000,
                "",
                Some("token ends after 9999-12-31"),
            ),
            (
                "oauth:anthropic:refreshing",
                1_893_456_000_001,
                "synthetic-refresh",
                None,
            ),
        ];
        for (id, ends_at_ms, refresh_token, _) in cases {
            store
                .create(
                    id,
                    &VaultRecord::new_oauth(
                        "test",
                        "anthropic",
                        OAuthCredential {
                            access_token: "synthetic-access".to_owned().into(),
                            refresh_token: refresh_token.to_owned().into(),
                            expires_at_ms: Some(ends_at_ms),
                            token_url: String::new(),
                            client_id: None,
                            client_secret: None,
                            mcp_token_auth: None,
                            service_resource: None,
                            scopes: vec![],
                        },
                        b"synthetic-access".to_vec(),
                    ),
                )
                .unwrap();
            store
                .set_providers_audited(
                    id,
                    credentials_core::store::SetProvidersMode::Set,
                    &["anthropic".into()],
                    credentials_core::audit::AuditCtx::admin(
                        credentials_core::audit::AuditOp::SetProviders,
                    ),
                )
                .unwrap();
        }

        let (report, _) = request_admin_status_with_schema(&global).unwrap();
        let json_rows = inventory_json_rows(&report, &global).unwrap().unwrap();
        let human_rows = parse_inventory(&report).unwrap();
        assert_eq!(json_rows.len(), cases.len());
        assert_eq!(human_rows.len(), cases.len());
        for ((id, ends_at_ms, _, suffix), (json, human)) in
            cases.into_iter().zip(json_rows.iter().zip(&human_rows))
        {
            assert_eq!(json["id"], id);
            assert_eq!(human.2, id);
            let display = render_inventory_row(human, &report);
            if let Some(suffix) = suffix {
                assert_eq!(json["token_ends_at_ms"], ends_at_ms);
                assert_eq!(display.rsplit("  ").next(), Some(suffix));
            } else {
                assert!(json.get("token_ends_at_ms").is_none());
                assert!(!display.contains("token ends"));
            }
        }
    }

    #[test]
    fn a_login_that_cannot_be_renewed_shows_its_end_and_then_the_command_to_sign_in_again() {
        const END: i64 = 1_924_992_000_000;
        for (id, adapter, state, now, expected) in [
            (
                "oauth:devin",
                Some("devin"),
                "active",
                END - 1,
                "token ends 2031-01-01",
            ),
            (
                "oauth:devin",
                Some("devin"),
                "active",
                END,
                "token ended 2031-01-01, sign in again: \
                 ck auth login --provider devin --id oauth:devin --replace",
            ),
            (
                "oauth:digitalocean:work",
                Some("digitalocean"),
                "needs_reauth",
                END + 1,
                "token ended 2031-01-01, sign in again: \
                 ck auth login --provider digitalocean --id oauth:digitalocean:work --replace",
            ),
            (
                "oauth:devin",
                Some("devin"),
                "retired",
                END + 1,
                "token ends 2031-01-01",
            ),
            // A Devin sign-in can't save under these ids, and the last one hasn't been looked
            // at yet. No provider is named then.
            (
                "devin:work",
                Some("devin"),
                "active",
                END,
                "token ended 2031-01-01, see ck auth usable",
            ),
            (
                "a name of my own",
                Some("devin"),
                "active",
                END,
                "token ended 2031-01-01, see ck auth usable",
            ),
            (
                "a name of my own",
                Some("devin"),
                "active",
                END - 1,
                "token ends 2031-01-01",
            ),
            (
                "oauth:devin",
                None,
                "active",
                END,
                "token ended 2031-01-01, see ck auth usable",
            ),
            // These two kinds keep their text, whatever the id is.
            (
                "oauth:anthropic",
                Some("anthropic"),
                "active",
                END + 1,
                "token ends 2031-01-01",
            ),
            (
                "a name of my own",
                Some("anthropic"),
                "active",
                END + 1,
                "token ends 2031-01-01",
            ),
            (
                "oauth:mcp:mcp.example.test",
                Some("mcp"),
                "active",
                END + 1,
                "token ends 2031-01-01",
            ),
        ] {
            assert_eq!(
                token_end_note(id, adapter, state, END, now),
                expected,
                "{id} {adapter:?} {state}"
            );
        }
    }

    #[test]
    fn usable_says_until_when_such_a_login_works_and_how_to_sign_in_again() {
        const END: i64 = 1_924_992_000_000;
        let command = "ck auth login --provider devin --id oauth:devin --replace";
        for (state, now, expected) in [
            (
                "active",
                END - 1,
                (
                    format!(
                        "works until 2031-01-01 and can't be renewed. Then sign in again: {command}"
                    ),
                    true,
                ),
            ),
            (
                "active",
                END,
                (
                    format!("ended on 2031-01-01. Sign in again: {command}"),
                    false,
                ),
            ),
            (
                "needs_reauth",
                END - 1,
                (format!("no longer works. Sign in again: {command}"), false),
            ),
        ] {
            assert_eq!(
                sign_in_end_note("oauth:devin", state, "devin", None, END, now),
                expected
            );
        }
        // Devin's sign-in refuses two labels, so there is no command that replaces this one.
        assert_eq!(
            sign_in_again_command("oauth:devin:one:two", "devin", None),
            None
        );
        // A Snowflake id has the account before the label.
        assert_eq!(
            sign_in_again_command("oauth:snowflake:acct-1:work", "snowflake", None).unwrap(),
            "ck auth login --provider snowflake --id oauth:snowflake:acct-1:work --replace"
        );
    }

    /// The same Devin login under three ids that no Devin sign-in saves to. A `--replace`
    /// command for the first would put a DigitalOcean login where programs read this one.
    #[test]
    fn usable_never_offers_to_replace_a_login_with_one_of_another_provider() {
        const END: i64 = 1_924_992_000_000;
        let whose = "This login is from Devin, and its id doesn't fit.";
        let command = "in under a new id: ck auth login --provider devin --id oauth:devin:<label>";
        for id in ["oauth:digitalocean:work", "devin:work", "a name of my own"] {
            for (state, now, expected) in [
                (
                    "active",
                    END - 1,
                    format!(
                        "works until 2031-01-01 and can't be renewed. {whose} Then sign {command}"
                    ),
                ),
                (
                    "active",
                    END,
                    format!("ended on 2031-01-01. {whose} Sign {command}"),
                ),
                (
                    "needs_reauth",
                    END - 1,
                    format!("no longer works. {whose} Sign {command}"),
                ),
            ] {
                let (note, _) = sign_in_end_note(id, state, "devin", None, END, now);
                assert_eq!(note, expected, "{id} {state}");
            }
        }
        // Several services share this adapter, so it doesn't say which one the login is from.
        let (note, _) = sign_in_end_note("oauth:devin", "active", "hosted-mcp", None, END, END);
        assert_eq!(
            note,
            "ended on 2031-01-01. Sign in under a new id: ck auth login --provider <provider>"
        );
    }

    /// The same rows a moment before their end and at it. The vault's own reads follow the
    /// same rule: from the end on it serves the Claude tokens and no other of these logins.
    #[test]
    fn usable_never_takes_a_known_end_for_a_missing_token() {
        use credentials_core::{usable, OAuthCredential, VaultRecord};

        const END: i64 = 1_924_992_000_000;
        let (_root, global) = test_vault("usable-known-end");
        let store = super::super::open_for_admin(&global, false).unwrap();
        for (id, adapter, access, resource) in [
            ("oauth:anthropic:year", "anthropic", "access", None),
            ("a name of my own", "anthropic", "access", None),
            ("another name", "devin", "access", None),
            (
                "oauth:mcp:mcp.example.test",
                "mcp",
                "access",
                Some("https://mcp.example.test/mcp"),
            ),
            ("oauth:anthropic:empty", "anthropic", "", None),
        ] {
            let mut record = VaultRecord::new_oauth(
                "test",
                adapter,
                OAuthCredential {
                    access_token: access.to_owned().into(),
                    refresh_token: String::new().into(),
                    expires_at_ms: Some(END),
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: vec![],
                },
                access.as_bytes().to_vec(),
            );
            record.resource = resource.map(str::to_owned);
            store.create(id, &record).unwrap();
        }
        drop(store);
        let conn = usable::open_store_read_only(&store_path(&global)).unwrap();
        let rows = usable::scan(&conn, &resolve_store_key(&global).unwrap()).unwrap();
        let end_of = |report: &str, id: &str| {
            let line = report.lines().find(|line| line.contains(id)).unwrap();
            line.split("account=none  ").nth(1).unwrap().to_owned()
        };

        let before = usable_report(&rows, END - 60_000);
        for id in ["oauth:anthropic:year", "a name of my own", "oauth:mcp:"] {
            assert_eq!(end_of(&before, id), "access good for 1m", "{id}");
        }
        assert!(before.contains("serviceable: 4 "), "{before}");

        let at_the_end = usable_report(&rows, END);
        let served =
            "its announced end was 2031-01-01. It is served until the provider refuses it.";
        for (id, expected) in [
            (
                "oauth:anthropic:year",
                format!(
                    "{served} Sign in again: ck auth login --provider anthropic \
                     --id oauth:anthropic:year --replace"
                ),
            ),
            (
                "a name of my own",
                format!(
                    "{served} This login is from Claude, and its id doesn't fit. Sign in under a \
                     new id: ck auth login --provider anthropic --id oauth:anthropic:<label>"
                ),
            ),
            (
                "another name",
                "ended on 2031-01-01. This login is from Devin, and its id doesn't fit. Sign in \
                 under a new id: ck auth login --provider devin --id oauth:devin:<label>"
                    .to_owned(),
            ),
            (
                "oauth:mcp:",
                "ended on 2031-01-01. Sign in again: ck auth login --provider mcp \
                 --resource https://mcp.example.test/mcp --id oauth:mcp:mcp.example.test --replace"
                    .to_owned(),
            ),
        ] {
            assert_eq!(end_of(&at_the_end, id), expected);
        }
        for report in [&before, &at_the_end] {
            assert_eq!(
                end_of(report, "oauth:anthropic:empty"),
                "STRANDED: no access token that works and no refresh token"
            );
            assert!(report.contains("stranded: 1 "), "{report}");
        }
        assert!(at_the_end.contains("serviceable: 2 "), "{at_the_end}");
        assert!(at_the_end.ends_with("sign in again: 2\n"), "{at_the_end}");
    }

    /// Health names no provider when the id doesn't tell whose login it is, and sends the
    /// person here instead. So every login that needs a sign-in says how.
    #[test]
    fn usable_says_how_to_sign_in_again_to_every_refused_login() {
        use credentials_core::{
            audit::{AuditCtx, AuditOp},
            record::CredentialKind,
            usable, OAuthCredential, VaultRecord,
        };

        const END: i64 = 1_924_992_000_000;
        let (_root, global) = test_vault("usable-refused");
        let store = super::super::open_for_admin(&global, false).unwrap();
        let login = |refresh_token: &str| {
            VaultRecord::new_oauth(
                "test",
                "xai",
                OAuthCredential {
                    access_token: "access".to_owned().into(),
                    refresh_token: refresh_token.to_owned().into(),
                    expires_at_ms: Some(END),
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: vec![],
                },
                b"access".to_vec(),
            )
        };
        let key = VaultRecord::new_static(CredentialKind::Opaque, "test", b"k".to_vec(), None);
        for (id, record) in [
            ("oauth:xai", login("refresh")),
            ("oauth:openai:work", login("refresh")),
            ("dsn:warehouse", key),
        ] {
            store.create(id, &record).unwrap();
            let report = AuditCtx::admin(AuditOp::ReportAuthFailure);
            store.invalidate_if_version_audited(id, 1, report).unwrap();
        }
        drop(store);
        let conn = usable::open_store_read_only(&store_path(&global)).unwrap();
        let rows = usable::scan(&conn, &resolve_store_key(&global).unwrap()).unwrap();
        let report = usable_report(&rows, END);
        for (id, end) in [
            (
                "oauth:xai",
                ". Sign in again: ck auth login --provider xai --id oauth:xai --replace",
            ),
            (
                "oauth:openai:work",
                "and its id doesn't fit. Sign in under a new id: \
                 ck auth login --provider xai --id oauth:xai:<label>",
            ),
            (
                "dsn:warehouse",
                ". It no longer works: save a new one with ck auth put --replace",
            ),
        ] {
            let line = report
                .lines()
                .find(|line| line.contains(&format!("  {id} ")))
                .unwrap();
            assert!(line.ends_with(end), "{line}");
        }
    }

    /// This vault renews a login no more once it is on its way to another computer.
    #[test]
    fn usable_promises_no_renewal_of_a_login_that_is_on_its_way() {
        use credentials_core::{
            audit::{AuditCtx, AuditOp},
            store::NewLoginMove,
            usable, OAuthCredential, VaultRecord,
        };

        const END: i64 = 1_924_992_000_000;
        let (_root, global) = test_vault("usable-leaving");
        let store = super::super::open_for_admin(&global, false).unwrap();
        for id in ["oauth:xai:here", "oauth:xai:leaving"] {
            let record = VaultRecord::new_oauth(
                "test",
                "xai",
                OAuthCredential {
                    access_token: "synthetic-access".to_owned().into(),
                    refresh_token: "synthetic-refresh".to_owned().into(),
                    expires_at_ms: Some(END),
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: vec![],
                },
                b"synthetic-access".to_vec(),
            );
            store.create(id, &record).unwrap();
        }
        let own = "fed-computer:0123456789abcdef0123456789abcdef";
        store
            .set_federation_self_member_audited(own, AuditCtx::vault(AuditOp::FederationSelfSet))
            .unwrap();
        let new = NewLoginMove {
            move_id: &"a".repeat(32),
            credential_id: "oauth:xai:leaving",
            to: "fed-computer:fedcba9876543210fedcba9876543210",
            drop_handles: false,
        };
        store.begin_login_move_audited(&new, "test").unwrap();
        drop(store);

        let conn = usable::open_store_read_only(&store_path(&global)).unwrap();
        let rows = usable::scan(&conn, &resolve_store_key(&global).unwrap()).unwrap();
        let report = usable_report(&rows, END + 300_000);
        for (id, end) in [
            (
                "oauth:xai:here",
                "access expired 5m ago, refreshes on next get",
            ),
            (
                "oauth:xai:leaving",
                "access expired 5m ago. It is on its way to another computer, which renews it. \
                 ck auth status says where",
            ),
        ] {
            let line = report.lines().find(|line| line.contains(id)).unwrap();
            assert!(line.ends_with(end), "{line}");
        }
        let good = usable_report(&rows, END - 300_000);
        assert_eq!(good.matches("access good for 5m").count(), 2, "{good}");
    }

    #[test]
    fn a_login_that_is_not_in_use_is_neither_said_to_work_nor_to_be_replaced() {
        use credentials_core::{
            audit::{AuditCtx, AuditOp},
            usable, OAuthCredential, VaultRecord,
        };

        const END: i64 = 1_924_992_000_000;
        let (_root, global) = test_vault("usable-not-in-use");
        let store = super::super::open_for_admin(&global, false).unwrap();
        for id in ["oauth:devin", "oauth:devin:parked"] {
            let record = VaultRecord::new_oauth(
                "test",
                "devin",
                OAuthCredential {
                    access_token: "synthetic-access".to_owned().into(),
                    refresh_token: "synthetic-access".to_owned().into(),
                    expires_at_ms: Some(END),
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: vec![],
                },
                b"synthetic-access".to_vec(),
            );
            store.create(id, &record).unwrap();
        }
        store
            .retire_and_revoke_all_audited(
                "oauth:devin:parked",
                AuditCtx::admin(AuditOp::Invalidate),
            )
            .unwrap();
        // The vault refuses to read it, so the report may not say that it works.
        assert!(store.get("oauth:devin:parked").is_err());
        drop(store);

        let conn = usable::open_store_read_only(&store_path(&global)).unwrap();
        let rows = usable::scan(&conn, &resolve_store_key(&global).unwrap()).unwrap();
        for (now, counts) in [
            (END - 1, "serviceable: 1 "),
            (END, "serviceable: 0 "),
            (END + 1, "serviceable: 0 "),
        ] {
            let report = usable_report(&rows, now);
            let parked = report
                .lines()
                .find(|line| line.contains("oauth:devin:parked"))
                .unwrap();
            assert!(
                parked.ends_with("oauth   retired  not in use: the vault gives it to no program"),
                "{parked}"
            );
            let summary = report.lines().last().unwrap();
            assert!(summary.contains(counts), "{summary}");
            let again = if now < END { "" } else { "   sign in again: 1" };
            assert!(
                summary.ends_with(&format!(
                    "unsupported refresh configuration: 0{again}   not in use: 1"
                )),
                "{summary}"
            );
        }
    }

    #[test]
    fn a_json_list_reads_again_three_times_when_a_row_changes_and_not_a_fourth_time() {
        use super::super::{open_for_admin, run_args};
        use credentials_core::{
            record::CredentialKind, resolver::KeySource, test_support::TestTempDir, VaultRecord,
        };

        let root = TestTempDir::new("list-json-changing");
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        run_args(
            vec![
                "bootstrap".into(),
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--key-path".into(),
                key_path.display().to_string(),
            ],
            "test",
        )
        .unwrap();
        let global = GlobalArgs {
            custody: crate::custody_for(&data_dir),
            data_dir,
            key_source: KeySource::OperatorPath { path: key_path },
            subc_conn: None,
        };
        let store = open_for_admin(&global, false).unwrap();
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None);
        let ids = ["apikey:kept", "apikey:replaced", "apikey:removed"];
        for id in ids {
            store.create(id, &record).unwrap();
        }
        let remove = |id: &str| {
            let actor =
                credentials_core::audit::AuditCtx::admin(credentials_core::audit::AuditOp::Remove);
            store.remove_audited(id, actor).unwrap();
        };
        let list = |changes: usize, change: &dyn Fn()| {
            let mut reads = 0;
            let rows = consistent_json_rows(&global, || {
                let report = request_inventory_report(&global, true)?;
                reads += 1;
                if reads <= changes {
                    change();
                }
                Ok((report.0, report.1))
            });
            (rows.map(|(rows, _)| rows), reads)
        };

        // The same id and version again, but another credential.
        let replace = || {
            remove("apikey:replaced");
            store.create("apikey:replaced", &record).unwrap();
        };
        let (rows, reads) = list(3, &replace);
        assert_eq!(reads, 4);
        let rows = rows.unwrap();
        assert_eq!(rows.len(), 3);
        for row in &rows {
            assert_eq!(row["auth_method"], "apikey", "{row}");
            let id = row["id"].as_str().unwrap();
            assert_eq!(
                row["incarnation"].as_str().unwrap(),
                store.credential_incarnation(id).unwrap()
            );
        }

        let (refused, reads) = list(usize::MAX, &replace);
        assert_eq!(reads, 4);
        assert_eq!(
            refused.unwrap_err().to_string(),
            "The vault is changing right now, so there is no list. Try again."
        );

        let (rows, reads) = list(1, &|| remove("apikey:removed"));
        assert_eq!(reads, 2);
        let left: Vec<_> = rows
            .unwrap()
            .into_iter()
            .map(|row| row["id"].clone())
            .collect();
        assert_eq!(left, ["apikey:kept", "apikey:replaced"]);
    }

    #[test]
    fn a_json_row_never_mixes_the_mark_for_this_computer_with_sync_items_of_another_moment() {
        use super::super::{open_for_admin, run_args};
        use credentials_core::{
            admin_approval::ApprovalContext,
            admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V2},
            resolver::KeySource,
            store::{SyncApplyOutcome, SyncReadContext},
            test_support::TestTempDir,
        };

        let root = TestTempDir::new("list-json-kept-here");
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        run_args(
            vec![
                "bootstrap".into(),
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--key-path".into(),
                key_path.display().to_string(),
            ],
            "test",
        )
        .unwrap();
        let global = GlobalArgs {
            custody: crate::custody_for(&data_dir),
            data_dir,
            key_source: KeySource::OperatorPath { path: key_path },
            subc_conn: None,
        };
        let store = open_for_admin(&global, false).unwrap();
        let id = "apikey:sync-listing";
        let other = "a".repeat(32);
        let list = serde_json::json!({
            "kind": "list", "generation": "1", "notes": [],
            "items": [{
                "item_id": "1".repeat(32), "owner": other, "version": 1,
                "name": {"domain": "credential", "id": id}, "created_at_ms": 1_700_000_000_000_i64,
                "value": {"kind": "api_key", "payload": "Zml4dHVyZQ==", "provider_ids": []}
            }],
            "for_you": {"floor": "0", "held": [], "deleted": [], "regressed": [], "notes_done": []}
        });
        let context = SyncReadContext {
            fingerprint: &other,
            stream_key: "fixture",
            writer_box: &other,
            own_box: &"c".repeat(32),
            generation: 1,
        };
        assert_eq!(
            store
                .apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap())
                .unwrap(),
            SyncApplyOutcome::Applied
        );
        let set_mark = |this_computer_only: bool| {
            let items = this_computer_only
                .then(|| store.sync_items_for("credential", id).unwrap())
                .flatten();
            apply(
                &store,
                AdminOpBody::SetThisComputerOnly {
                    v: ADMIN_OP_SCHEMA_V2,
                    credential_id: id.into(),
                    this_computer_only,
                    incarnation: None,
                    items,
                },
                "test",
                ApprovalContext::Exempt,
            )
            .unwrap();
        };
        let report = || request_inventory_report(&global, true).unwrap().0;
        let row = |report: &serde_json::Value| {
            let mut rows = inventory_json_rows(report, &global).unwrap().unwrap();
            assert_eq!(rows.len(), 1);
            rows.remove(0)
        };

        let synced = report();
        assert_eq!(row(&synced)["sync"]["items"][0]["in_use"], true);

        // The mark changes after the report, without a new version of the record.
        set_mark(true);
        let kept = row(&synced);
        assert_eq!(kept["this_computer_only"], true);
        assert!(kept.get("sync").is_none(), "{kept}");

        let kept_report = report();
        set_mark(false);
        let synced_again = row(&kept_report);
        assert!(synced_again.get("this_computer_only").is_none());
        assert_eq!(synced_again["sync"]["items"][0]["in_use"], true);
    }

    #[test]
    fn the_human_list_never_mixes_the_mark_for_this_computer_with_a_conflict_of_another_moment() {
        use credentials_core::{
            admin_approval::ApprovalContext,
            admin_ops::{apply, attach_sync_inventory, AdminOpBody, ADMIN_OP_SCHEMA_V2},
            store::{listed_local_read_only, SyncApplyOutcome, SyncReadContext},
        };

        let (_root, global) = test_vault("list-human-kept-here");
        let store = super::super::open_for_admin(&global, false).unwrap();
        let id = "apikey:sync-listing";
        // Two computers have different values for the same key.
        let copies = [
            ("a", "1", 1_700_000_000_000_i64, "Zmlyc3Q="),
            ("b", "2", 1_700_000_001_000, "c2Vjb25k"),
        ];
        let receive = |(owner, item, created_at_ms, payload): (&str, &str, i64, &str)| {
            let (owner, own_box) = (owner.repeat(32), "c".repeat(32));
            let list = serde_json::json!({
                "kind": "list", "generation": "1", "notes": [],
                "items": [{
                    "item_id": item.repeat(32), "owner": owner, "version": 1,
                    "name": {"domain": "credential", "id": id}, "created_at_ms": created_at_ms,
                    "value": {"kind": "api_key", "payload": payload, "provider_ids": []}
                }],
                "for_you": {"floor": "0", "held": [], "deleted": [], "regressed": [], "notes_done": []}
            });
            let context = SyncReadContext {
                fingerprint: &owner,
                stream_key: "fixture",
                writer_box: &owner,
                own_box: &own_box,
                generation: 1,
            };
            assert_eq!(
                store
                    .apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap())
                    .unwrap(),
                SyncApplyOutcome::Applied
            );
        };
        let key = resolve_store_key(&global).unwrap();
        // As a running vault answers it, with the sync state of that moment.
        let report = || {
            let mut result = request_inventory_report(&global, true).unwrap().0;
            let local = listed_local_read_only(&store_path(&global), &key).unwrap();
            attach_sync_inventory(&mut result, &local.sync);
            result
        };
        let shown = |mut result: serde_json::Value| {
            assert!(attach_sync_state(&global, &mut result).unwrap());
            let rows = parse_inventory(&result).unwrap();
            assert_eq!(rows.len(), 1);
            let conflict = inventory_sync_conflict(Some(&result["credentials"][0]));
            (
                render_inventory_row(&rows[0], &result).contains("(this computer only)"),
                conflict.map(|conflict| conflict.candidates.len()),
            )
        };

        receive(copies[0]);
        let one_value = report();
        receive(copies[1]);
        let two_values = report();
        assert!(two_values["credentials"][0]["sync_conflict"].is_object());
        assert_eq!(shown(two_values.clone()), (false, Some(2)));
        assert_eq!(shown(one_value), (false, Some(2)));

        // The mark comes after the report. It ends the conflict on this computer.
        let items = store.sync_items_for("credential", id).unwrap();
        apply(
            &store,
            AdminOpBody::SetThisComputerOnly {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: id.into(),
                this_computer_only: true,
                incarnation: None,
                items,
            },
            "test",
            ApprovalContext::Exempt,
        )
        .unwrap();
        assert_eq!(shown(two_values.clone()), (true, None));

        // The same without the key, where the conflict can only come from the report.
        let without_key = GlobalArgs {
            custody: global.custody.clone(),
            data_dir: global.data_dir.clone(),
            key_source: credentials_core::resolver::KeySource::OperatorPath {
                path: global.data_dir.with_file_name("no-such.key"),
            },
            subc_conn: None,
        };
        let mut result = two_values.clone();
        assert!(attach_sync_state(&without_key, &mut result).unwrap());
        let row = &result["credentials"][0];
        assert_eq!(row["this_computer_only"], true);
        assert!(row.get("sync_conflict").is_none(), "{row}");

        // Another credential takes the id after the report. Its mark and its conflicts don't
        // belong to the row that was reported, so everything is read again.
        let remove = || {
            let actor =
                credentials_core::audit::AuditCtx::admin(credentials_core::audit::AuditOp::Remove);
            store.remove_audited(id, actor).unwrap();
        };
        let record = credentials_core::VaultRecord::new_static(
            credentials_core::record::CredentialKind::ApiKey,
            "test",
            b"another".to_vec(),
            None,
        );
        let list = |changes: usize| {
            let mut reads = 0;
            let result = list_report(&global, || {
                let report = request_inventory_report(&global, true)?;
                reads += 1;
                if reads <= changes {
                    remove();
                    store.create(id, &record).unwrap();
                }
                Ok(report)
            });
            (result.map(|(result, _, _)| result), reads)
        };
        let (result, reads) = list(3);
        assert_eq!(reads, 4);
        let result = result.unwrap();
        let row = &result["credentials"][0];
        assert_eq!(
            row["incarnation"].as_str().unwrap(),
            store.credential_incarnation(id).unwrap()
        );
        assert!(row.get("this_computer_only").is_none(), "{row}");
        assert!(row.get("sync_conflict").is_none(), "{row}");
        let (refused, reads) = list(usize::MAX);
        assert_eq!(reads, 4);
        assert_eq!(
            refused.unwrap_err().to_string(),
            "The vault is changing right now, so there is no list. Try again."
        );
    }

    /// The categories note fires only on a store that lacks categories. A store past the
    /// category migration but behind a later one must not be told categories are missing.
    #[test]
    fn the_categories_note_fires_only_below_the_category_migration() {
        let category = credentials_core::store::CATEGORY_SCHEMA_VERSION;
        assert!(super::store_behind_note(category - 1).is_some());
        assert_eq!(super::store_behind_note(category), None);
        assert_eq!(
            super::store_behind_note(credentials_core::store::newest_migration_version() - 1),
            None,
            "one migration behind, but categories already exist"
        );
    }

    #[test]
    fn a_model_key_without_a_provider_says_so_in_the_list_unless_it_is_retired() {
        let listed = |state: &str, providers: serde_json::Value| {
            let inventory = serde_json::json!({"credentials": [
                {"id":"chatgpt:openai", "state":state, "record_version":1,
                 "categories":["llm-provider"], "provider_ids":providers}
            ]});
            render_inventory_row(&parse_inventory(&inventory).unwrap()[0], &inventory)
        };
        let command = "ck auth set-providers --id chatgpt:openai --add openai";
        for state in ["active", "needs_reauth"] {
            assert!(listed(state, serde_json::json!([])).ends_with(command));
        }
        for row in [
            listed("retired", serde_json::json!([])),
            listed("active", serde_json::json!(["openai"])),
            // An older vault doesn't say.
            listed("active", serde_json::Value::Null),
        ] {
            assert!(!row.contains("Model Runner"), "{row}");
        }
    }

    #[test]
    fn github_app_inventory_adds_a_waiting_for_install_note() {
        let mut inventory = serde_json::json!({"credentials": [
            {"id":"github_app:example", "state":"active", "record_version":1,
             "waiting_for_install":true}
        ]});
        let rows = parse_inventory(&inventory).unwrap();
        assert!(render_inventory_row(&rows[0], &inventory).ends_with("waiting for install"));
        inventory["credentials"][0]
            .as_object_mut()
            .unwrap()
            .remove("waiting_for_install");
        assert!(!render_inventory_row(&rows[0], &inventory).contains("waiting for install"));
    }

    #[test]
    fn inventory_parser_accepts_exact_rows_and_rejects_malformed_status() {
        let valid = serde_json::json!({
            "credentials": [
                {"id": "apikey:test", "state": "active", "record_version": 7}
            ]
        });
        assert_eq!(
            parse_inventory(&valid).expect("valid inventory"),
            vec![(
                "active".to_string(),
                7,
                "apikey:test".to_string(),
                Vec::new(),
                Vec::new(),
            )]
        );

        for malformed in [
            serde_json::json!({}),
            serde_json::json!({"credentials": [{"id": "apikey:test", "state": "unknown", "record_version": 7}]}),
            serde_json::json!({"credentials": [{"id": "apikey:test", "state": "active", "record_version": 0}]}),
            serde_json::json!({"credentials": [{"id": "", "state": "active", "record_version": 7}]}),
        ] {
            assert!(
                parse_inventory(&malformed).is_err(),
                "malformed admin status must fail closed: {malformed}"
            );
        }
    }

    /// The running vault and this command can be from different versions during an update.
    #[test]
    fn a_vault_without_hidden_logins_and_one_that_says_more_about_them_are_both_read() {
        let older = serde_json::json!({
            "credentials": [{"id": "apikey:test", "state": "active", "record_version": 7}]
        });
        assert!(hidden_logins(&older).is_empty());
        let mut newer = older.clone();
        newer["hidden_logins"] = serde_json::json!([
            {"id": "oauth:anthropic", "home_computer": "fed-computer:0123", "added_later": 1},
            {"added_later": 2},
        ]);
        let hidden = hidden_logins(&newer);
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].credential_id, "oauth:anthropic");
        // A command from before the member finds everything else where it was.
        assert_eq!(
            parse_inventory(&newer).unwrap(),
            parse_inventory(&older).unwrap()
        );
    }

    #[test]
    fn unknown_charge_basis_note_matches_lists_and_fails_open_on_doubt() {
        use super::super::{open_for_admin, run_args};
        use credentials_core::{
            admin_approval::ApprovalContext,
            admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V2},
            charge_basis::{CatalogClaim, CatalogCopy, CatalogTimelines, ChargeBasis},
            record::CredentialKind,
            test_support::TestTempDir,
            VaultRecord,
        };

        let root = TestTempDir::new("unknown-charge-basis-note");
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        run_args(
            vec![
                "bootstrap".into(),
                "--data-dir".into(),
                data_dir.display().to_string(),
                "--key-path".into(),
                key_path.display().to_string(),
            ],
            "test",
        )
        .unwrap();
        let global = GlobalArgs {
            custody: crate::custody_for(&data_dir),
            data_dir,
            key_source: credentials_core::resolver::KeySource::OperatorPath { path: key_path },
            subc_conn: None,
        };
        let store = open_for_admin(&global, false).unwrap();

        let claim = |provider: &str, key: &str, basis: &str| CatalogClaim {
            provider_id: provider.into(),
            key: key.into(),
            basis: basis.into(),
            established_at_ms: 1,
            until_ms: None,
        };
        store
            .save_catalog_copy(&CatalogCopy {
                rates_version: 3,
                trust_id: None,
                fetched_at_ms: 25,
                timelines: CatalogTimelines::new(
                    vec![claim("tavily", "plus", "subscription_included")],
                    vec![claim("openai", "apikey", "metered_api")],
                )
                .unwrap(),
            })
            .unwrap();
        let trust_dir = root.join("fusiform");
        std::fs::create_dir_all(&trust_dir).unwrap();
        std::fs::write(
            trust_dir.join("catalog-trust.json"),
            serde_json::json!({
                "format": "cortexkit-catalog-trust/v1",
                "state": "verified",
                "id": "0123456789abcdef0123456789abcdef",
                "since_ms": 0,
                "key_list_seq": 0,
                "reason": "",
            })
            .to_string(),
        )
        .unwrap();

        let create = |id: &str, kind: CredentialKind| {
            store
                .create(
                    id,
                    &VaultRecord::new_static(kind, "test", b"fixture".to_vec(), None),
                )
                .unwrap();
        };
        create("apikey:openai:method", CredentialKind::ApiKey);
        create("apikey:tavily:plan", CredentialKind::ApiKey);
        create("apikey:tavily:override", CredentialKind::ApiKey);
        create("apikey:tavily:unknown", CredentialKind::ApiKey);
        create("apikey:pagerduty", CredentialKind::ApiKey);
        create("opaque:charge-note", CredentialKind::Opaque);

        apply(
            &store,
            AdminOpBody::SetPlan {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: "apikey:tavily:plan".into(),
                plan_tier: Some("plus".into()),
                since_ms: None,
                items: None,
            },
            "test",
            ApprovalContext::Exempt,
        )
        .unwrap();
        apply(
            &store,
            AdminOpBody::SetChargeBasis {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: "apikey:tavily:override".into(),
                incarnation: None,
                charge_basis: Some(ChargeBasis::MeteredApi),
                allowance: None,
                items: None,
            },
            "test",
            ApprovalContext::Exempt,
        )
        .unwrap();
        drop(store);

        let db = store_path(&global);
        let charge_basis = credentials_core::store::charge_basis_inventory_read_only(&db).unwrap();
        assert!(
            charge_basis.catalog.is_some(),
            "trust file permits the saved copy"
        );
        let methods = inventory_auth(&global).unwrap();
        let registered = credentials_core::store::registered_providers_read_only(&db).unwrap();
        let (status, _) = request_admin_status_with_schema(&global).unwrap();
        let now = charge_basis_now();

        let note_for = |status: &serde_json::Value, id: &str| {
            unknown_charge_basis_note_for_row(status, &charge_basis, &methods, &registered, id, now)
        };

        for known in [
            "apikey:openai:method",
            "apikey:tavily:plan",
            "apikey:tavily:override",
        ] {
            assert!(note_for(&status, known).is_none(), "{known} must be known");
        }
        assert_eq!(
            note_for(&status, "apikey:tavily:unknown").unwrap(),
            concat!(
                "CortexKit doesn't know how this key is paid, so its calls don't count toward your spending limits yet.\n",
                "If you pay per use: ck auth set-charge-basis --id apikey:tavily:unknown --basis metered_api\n",
                "If a plan covers it: ck auth set-charge-basis --id apikey:tavily:unknown --basis subscription_included"
            )
        );

        // Connector category and non-api_key kinds never prompt, even with a
        // metered category forced onto the status row.
        assert!(note_for(&status, "apikey:pagerduty").is_none());
        assert!(note_for(&status, "opaque:charge-note").is_none());
        let mut forced_categories = status.clone();
        for row in forced_categories["credentials"].as_array_mut().unwrap() {
            row["categories"] = serde_json::json!(["llm-provider"]);
        }
        assert!(note_for(&forced_categories, "opaque:charge-note").is_none());
        assert!(note_for(&forced_categories, "missing-id").is_none());

        // No catalog copy yet: the unknown row stays silent.
        let no_copy = credentials_core::store::ChargeBasisInventory::default();
        assert!(unknown_charge_basis_note_for_row(
            &status,
            &no_copy,
            &methods,
            &registered,
            "apikey:tavily:unknown",
            now,
        )
        .is_none());

        // If the row's shape or freshness is uncertain, print no note.
        let unknown_row_index = status["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .position(|row| row["id"] == "apikey:tavily:unknown")
            .unwrap();
        for (label, kind) in [
            ("no incarnation", 0_u8),
            ("version mismatch", 1),
            ("incarnation mismatch", 2),
            ("missing categories", 3),
            ("no listed method", 4),
        ] {
            let mut altered = status.clone();
            let row = &mut altered["credentials"].as_array_mut().unwrap()[unknown_row_index];
            match kind {
                0 => {
                    row.as_object_mut().unwrap().remove("incarnation");
                }
                1 => row["record_version"] = serde_json::json!(999),
                2 => row["incarnation"] = serde_json::json!("f".repeat(32)),
                3 => {
                    row.as_object_mut().unwrap().remove("categories");
                }
                _ => {}
            }
            if kind == 4 {
                let mut token_methods = inventory_auth(&global).unwrap();
                token_methods
                    .get_mut("apikey:tavily:unknown")
                    .unwrap()
                    .auth_method = None;
                assert!(
                    unknown_charge_basis_note_for_row(
                        &altered,
                        &charge_basis,
                        &token_methods,
                        &registered,
                        "apikey:tavily:unknown",
                        now,
                    )
                    .is_none(),
                    "{label}"
                );
                continue;
            }
            assert!(
                note_for(&altered, "apikey:tavily:unknown").is_none(),
                "{label}"
            );
        }

        // A gateway row can take an override: unknown prompts.
        let mut gateway_methods = inventory_auth(&global).unwrap();
        {
            let gw_auth = gateway_methods.get_mut("apikey:tavily:unknown").unwrap();
            gw_auth.auth_method = Some(credentials_core::ListAuthMethod::Gateway);
        }
        assert!(unknown_charge_basis_note_for_row(
            &status,
            &charge_basis,
            &gateway_methods,
            &registered,
            "apikey:tavily:unknown",
            now,
        )
        .is_some());

        // An override bound to an older incarnation is not the current key's basis.
        let mut other_incarnation = status.clone();
        let override_row_index = status["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .position(|row| row["id"] == "apikey:tavily:override")
            .unwrap();
        let new_incarnation = "e".repeat(32);
        other_incarnation["credentials"].as_array_mut().unwrap()[override_row_index]
            ["incarnation"] = serde_json::json!(new_incarnation);
        let mut override_methods = inventory_auth(&global).unwrap();
        override_methods
            .get_mut("apikey:tavily:override")
            .unwrap()
            .incarnation = Some(new_incarnation);
        assert!(unknown_charge_basis_note_for_row(
            &other_incarnation,
            &charge_basis,
            &override_methods,
            &registered,
            "apikey:tavily:override",
            now,
        )
        .is_some());
    }
}
