#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;

use credentials_core::catalog::{sign_in_warning_for_id, PLAN_RULES_SHOWN};
use credentials_core::record::VaultRecord;
use credentials_core::refresh_adapters::{anthropic, antigravity, openai};
#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
use serde::Deserialize;
use serde_json::Value;

use super::cli_support::import_detect::slice2_contract::{
    self, CommitAction, CommitSeam, PromptRequest, PromptResponse, PromptSeam, PromptSource,
};
use super::cli_support::import_detect::{
    self, classify_inventory_row, DetectedRow, EntryKind, EntrySelection, ImportAction,
    InventoryTuple,
};
use super::media_choice::{MediaChoice, Question};
use super::{
    attach_import_identity, build_import_record, commit_admin, commit_import_replacement,
    created_id_is_already_reachable, credential_cli::imported_claude_note, login_cli,
    login_id_is_valid, no_covering_grant_note, resolve_store_key, shared_copy_cli, AccountSwitch,
    CliError, GlobalArgs, IdentityFlags,
};
use credentials_core::admin_ops::{AdminAuditOp, AdminOpBody, ADMIN_OP_SCHEMA_V1};

const FLAG_FORM: &str = "ck auth import --source <harness> --id <id> --json <file>";

struct PickerRow {
    detected: DetectedRow,
    label: String,
    initial_action: Option<ImportAction>,
    final_id: Option<String>,
    prompt_opens: usize,
}

impl PickerRow {
    fn proposed_id(&self) -> Option<&str> {
        self.detected.metadata.proposed_id.as_deref()
    }

    fn selectable(&self) -> bool {
        self.detected.is_selectable()
    }
}

fn action_text(action: ImportAction) -> String {
    match action {
        ImportAction::Create => "create".to_string(),
        ImportAction::Replace { record_version } => format!("replace v{record_version}"),
    }
}

fn render_row(row: &DetectedRow, inventory: &[InventoryTuple]) -> (String, Option<ImportAction>) {
    let source = row.metadata.source.token();
    match row.metadata.proposed_id.as_deref() {
        Some(id) if row.is_selectable() => {
            let action = classify_inventory_row(inventory, id);
            (
                format!("{source}: {id} — {}", action_text(action)),
                Some(action),
            )
        }
        _ => (
            format!(
                "{source}: {} — not importable",
                row.non_selectable_text()
                    .unwrap_or_else(|| "unknown entry".to_string())
            ),
            None,
        ),
    }
}

struct TerminalPrompts {
    labels: Vec<String>,
    defaults: Vec<bool>,
}

impl PromptSeam for TerminalPrompts {
    type Error = CliError;

    fn prompt(&mut self, request: PromptRequest) -> Result<PromptResponse, Self::Error> {
        use dialoguer::{theme::ColorfulTheme, Confirm, Input, MultiSelect};

        match request {
            PromptRequest::PickRows => {
                let picked = MultiSelect::with_theme(&ColorfulTheme::default())
                    .with_prompt("Detected accounts ([all] and [none] apply at submit)")
                    .items(&self.labels)
                    .defaults(&self.defaults)
                    .interact_opt()
                    .map_err(|error| CliError::Io(format!("opening import picker: {error}")))?;
                Ok(match picked {
                    Some(indices) => PromptResponse::Picked(
                        indices
                            .into_iter()
                            .filter_map(|index| self.labels.get(index).cloned())
                            .collect(),
                    ),
                    None => PromptResponse::Cancel,
                })
            }
            PromptRequest::EditId { initial, .. } => {
                Input::<String>::with_theme(&ColorfulTheme::default())
                    .with_prompt("Credential id")
                    .default(initial)
                    .interact_text()
                    .map(PromptResponse::Id)
                    .map_err(|error| CliError::Io(format!("editing import id: {error}")))
            }
            PromptRequest::ConfirmSummary => Confirm::with_theme(&ColorfulTheme::default())
                .with_prompt("Import this batch?")
                .default(false)
                .interact_opt()
                .map(|answer| {
                    answer
                        .map(PromptResponse::Confirm)
                        .unwrap_or(PromptResponse::Cancel)
                })
                .map_err(|error| CliError::Io(format!("confirming import batch: {error}"))),
        }
    }
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
#[derive(Deserialize)]
#[serde(untagged)]
enum ScriptPrompt {
    Pick { pick: Vec<String> },
    Id { id: String },
    Confirm { confirm: bool },
    Cancel { cancel: bool },
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
struct ScriptPrompts {
    responses: VecDeque<ScriptPrompt>,
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
impl ScriptPrompts {
    fn from_env() -> Result<Self, CliError> {
        let path = std::env::var(slice2_contract::PROMPT_SCRIPT_ENV).map_err(|_| {
            CliError::Usage("import prompt script environment variable is missing".to_string())
        })?;
        let bytes = std::fs::read(&path).map_err(|error| {
            CliError::Io(format!("reading import prompt script {path}: {error}"))
        })?;
        let responses = serde_json::from_slice::<Vec<ScriptPrompt>>(&bytes)
            .map_err(|_| CliError::Usage("import prompt script is invalid JSON".to_string()))?;
        Ok(Self {
            responses: responses.into(),
        })
    }
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
impl PromptSeam for ScriptPrompts {
    type Error = CliError;

    fn prompt(&mut self, request: PromptRequest) -> Result<PromptResponse, Self::Error> {
        let response = self.responses.pop_front().ok_or_else(|| {
            CliError::Usage(slice2_contract::ScriptExhausted { seam: "prompt" }.to_string())
        })?;
        let response = match (request, response) {
            (PromptRequest::PickRows, ScriptPrompt::Pick { pick }) => PromptResponse::Picked(pick),
            (PromptRequest::EditId { .. }, ScriptPrompt::Id { id }) => PromptResponse::Id(id),
            (PromptRequest::ConfirmSummary, ScriptPrompt::Confirm { confirm }) => {
                PromptResponse::Confirm(confirm)
            }
            (_, ScriptPrompt::Cancel { cancel: true }) => PromptResponse::Cancel,
            _ => {
                return Err(CliError::Usage(
                    "import prompt script response does not match the opened prompt".to_string(),
                ))
            }
        };
        Ok(response)
    }
}

struct RealCommit<'a> {
    global: &'a GlobalArgs,
}

impl CommitSeam for RealCommit<'_> {
    type Error = CliError;

    fn commit(
        &mut self,
        final_id: &str,
        record: VaultRecord,
        action: CommitAction,
    ) -> Result<Value, Self::Error> {
        let op = match action {
            CommitAction::Create => {
                let media =
                    MediaChoice::for_create(self.global, final_id, Question::Import, false)?;
                let result = commit_admin(
                    self.global,
                    media.create_op(final_id, record, AdminAuditOp::Import),
                )?;
                media.print_hint(final_id, &result);
                return Ok(result);
            }
            CommitAction::Replace => AdminOpBody::StoreWithIdentityPolicy {
                items: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: final_id.to_string(),
                record: Box::new(record),
                audit_op: AdminAuditOp::Import,
                clear_identity: false,
                keep_granted_scopes: None,
                replace_account: None,
            },
        };
        commit_import_replacement(self.global, op, AccountSwitch::for_import(&[]))
    }
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
#[derive(Deserialize)]
#[serde(untagged)]
enum ScriptCommit {
    Stored { stored: bool },
    Refused { refused: bool },
    Indeterminate { indeterminate: bool },
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
struct InjectedCommit<'a> {
    outcomes: VecDeque<ScriptCommit>,
    real: RealCommit<'a>,
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
impl<'a> InjectedCommit<'a> {
    fn from_env(global: &'a GlobalArgs) -> Result<Option<Self>, CliError> {
        let Ok(path) = std::env::var(slice2_contract::COMMIT_SCRIPT_ENV) else {
            return Ok(None);
        };
        let bytes = std::fs::read(&path).map_err(|error| {
            CliError::Io(format!("reading import commit script {path}: {error}"))
        })?;
        let outcomes = serde_json::from_slice::<Vec<ScriptCommit>>(&bytes)
            .map_err(|_| CliError::Usage("import commit script is invalid JSON".to_string()))?;
        Ok(Some(Self {
            outcomes: outcomes.into(),
            real: RealCommit { global },
        }))
    }
}

#[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
impl CommitSeam for InjectedCommit<'_> {
    type Error = CliError;

    fn commit(
        &mut self,
        final_id: &str,
        record: VaultRecord,
        action: CommitAction,
    ) -> Result<Value, Self::Error> {
        match self.outcomes.pop_front().ok_or_else(|| {
            CliError::Usage(slice2_contract::ScriptExhausted { seam: "commit" }.to_string())
        })? {
            ScriptCommit::Stored { stored: true } => self.real.commit(final_id, record, action),
            ScriptCommit::Refused { refused: true } => {
                Err(CliError::RouteRefused("injected refusal".to_string()))
            }
            ScriptCommit::Indeterminate {
                indeterminate: true,
            } => {
                self.real.commit(final_id, record, action)?;
                Err(CliError::RouteIndeterminate(
                    "op was sent but no response arrived (injected lost reply); it may have committed — verify with `list`/`verify-audit` before retrying".to_string(),
                ))
            }
            _ => Err(CliError::Usage(
                "import commit script outcome must be true".to_string(),
            )),
        }
    }
}

fn disambiguate_labels(rows: &mut [PickerRow]) {
    let mut counts = BTreeMap::new();
    for row in rows.iter() {
        *counts.entry(row.label.clone()).or_insert(0) += 1;
    }
    for (index, row) in rows.iter_mut().enumerate() {
        if counts[&row.label] > 1 {
            row.label = format!("{} [entry {}]", row.label, index + 1);
        }
    }
}

fn resolve_selection(
    rows: &[PickerRow],
    picked: &[String],
) -> Result<(Vec<usize>, Vec<usize>), CliError> {
    let all = picked.iter().any(|value| value == "[all]");
    let none = picked.iter().any(|value| value == "[none]");
    if all && none {
        return Err(CliError::Usage(
            "[all] and [none] cannot both be checked; choose again".to_string(),
        ));
    }
    if none {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut selected = BTreeSet::new();
    if all {
        selected.extend(
            rows.iter()
                .enumerate()
                .filter_map(|(index, row)| row.selectable().then_some(index)),
        );
    }
    for value in picked {
        if matches!(value.as_str(), "[all]" | "[none]") {
            continue;
        }
        let matches = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.proposed_id() == Some(value.as_str()) || row.label == *value)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() > 1 {
            return Err(CliError::Usage(
                "ambiguous import selection; select the rendered entry labels".into(),
            ));
        }
        let Some(index) = matches.first().copied() else {
            return Err(CliError::Usage(format!(
                "import picker selection '{value}' is neither a proposed id nor a rendered label"
            )));
        };
        selected.insert(index);
    }
    let (selectable, dropped): (Vec<_>, Vec<_>) = selected
        .into_iter()
        .partition(|index| rows[*index].selectable());
    Ok((selectable, dropped))
}

/// `refuse` says why nothing can be saved under an id that names a login on another computer.
/// The person can then give the account another name.
fn prompt_id(
    prompts: &mut impl PromptSeam<Error = CliError>,
    refuse: &dyn Fn(&str) -> Result<(), CliError>,
    row_index: usize,
    row: &mut PickerRow,
) -> Result<Option<String>, CliError> {
    let base_id = row
        .detected
        .metadata
        .base_id
        .as_deref()
        .ok_or_else(|| CliError::Usage("importable row omitted its base id".to_string()))?;
    loop {
        if row.prompt_opens >= slice2_contract::ID_PROMPT_OPEN_LIMIT_PER_ROW {
            return Err(CliError::Usage(format!(
                "id prompt exhausted for {base_id} after {} opens",
                slice2_contract::ID_PROMPT_OPEN_LIMIT_PER_ROW
            )));
        }
        row.prompt_opens += 1;
        let initial = row
            .final_id
            .clone()
            .or_else(|| row.proposed_id().map(str::to_string))
            .ok_or_else(|| CliError::Usage("importable row omitted its proposed id".to_string()))?;
        match prompts.prompt(PromptRequest::EditId {
            row: row_index,
            initial,
        })? {
            PromptResponse::Id(id) if login_id_is_valid(base_id, &id) => match refuse(&id) {
                Ok(()) => return Ok(Some(id)),
                Err(error) if shared_copy_cli::is_refusal(&error) => eprintln!("{error}"),
                Err(error) => return Err(error),
            },
            PromptResponse::Id(_) => {
                eprintln!(
                    "invalid credential id; keep the fixed '{base_id}' prefix and optionally append one label"
                );
            }
            PromptResponse::Cancel => return Ok(None),
            _ => {
                return Err(CliError::Usage(
                    "import prompt returned a non-id response for an id prompt".to_string(),
                ))
            }
        }
    }
}

fn edit_ids(
    prompts: &mut impl PromptSeam<Error = CliError>,
    refuse: &dyn Fn(&str) -> Result<(), CliError>,
    rows: &mut [PickerRow],
    selected: &[usize],
) -> Result<bool, CliError> {
    for &index in selected {
        let Some(id) = prompt_id(prompts, refuse, index, &mut rows[index])? else {
            return Ok(false);
        };
        rows[index].final_id = Some(id);
    }

    loop {
        let mut by_id: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &index in selected {
            by_id
                .entry(
                    rows[index]
                        .final_id
                        .clone()
                        .expect("selected row has final id"),
                )
                .or_default()
                .push(index);
        }
        let collisions: Vec<_> = by_id
            .into_iter()
            .filter(|(_, indices)| indices.len() > 1)
            .collect();
        if collisions.is_empty() {
            return Ok(true);
        }
        for (id, indices) in collisions {
            let names = indices
                .iter()
                .map(|index| rows[*index].label.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!("duplicate final id '{id}' for rows: {names}");
            for index in indices {
                let Some(new_id) = prompt_id(prompts, refuse, index, &mut rows[index])? else {
                    return Ok(false);
                };
                rows[index].final_id = Some(new_id);
            }
        }
    }
}

/// Whether the service replaces the refresh token on every renewal and withdraws the
/// whole login when an old one comes back, so two programs can't share it.
fn renewal_replaces_token(adapter: Option<&str>) -> bool {
    matches!(
        adapter,
        Some(openai::ADAPTER_NAME | anthropic::ADAPTER_NAME | antigravity::ADAPTER_NAME)
    )
}

/// What to say before a login is imported that another program still uses. `None` for
/// a batch of API keys, which any number of programs can share.
fn shared_login_note(selected: &[&PickerRow]) -> Option<String> {
    let list = |rotating: bool| {
        selected
            .iter()
            .filter(|row| row.detected.metadata.entry_kind == Some(EntryKind::Oauth))
            .filter(|row| {
                renewal_replaces_token(row.detected.metadata.refresh_adapter.as_deref()) == rotating
            })
            .map(|row| {
                format!(
                    "  {} (in {})\n",
                    row.final_id.as_deref().expect("final id"),
                    row.detected.metadata.source.program()
                )
            })
            .collect::<String>()
    };
    let (rotating, other) = (list(true), list(false));
    let mut note = String::new();
    if !rotating.is_empty() {
        note.push_str(&format!(
            "\nBetter: answer no, and run `ck auth login` to give the vault its own login for\n\
             {rotating}\
             The service replaces such a login's token at each renewal. If the other program\n\
             and the vault both renew it, the service ends the login for both.\n\
             If you import it anyway, the other program must stop using this login. Sign in\n\
             again there right after the import, or remove the login there.\n"
        ));
    }
    if !other.is_empty() {
        note.push_str(&format!(
            "\nAfter the import, the other program must stop using this login:\n\
             {other}\
             We recommend `ck auth login` instead: it gives the vault its own login.\n"
        ));
    }
    (!note.is_empty()).then_some(note)
}

fn print_dropped(rows: &[PickerRow], dropped: &[usize]) {
    for &index in dropped {
        println!("{}: not importable", rows[index].label);
    }
}

fn drive<P, C>(
    global: &GlobalArgs,
    inventory: &[InventoryTuple],
    mut rows: Vec<PickerRow>,
    prompts: &mut P,
    commits: &mut C,
) -> Result<(), CliError>
where
    P: PromptSeam<Error = CliError>,
    C: CommitSeam<Error = CliError>,
{
    let (selected, dropped) = loop {
        let response = prompts.prompt(PromptRequest::PickRows)?;
        let picked = match response {
            PromptResponse::Picked(picked) => picked,
            PromptResponse::Cancel => return Ok(()),
            _ => {
                return Err(CliError::Usage(
                    "import prompt returned a non-selection response for the picker".to_string(),
                ))
            }
        };
        match resolve_selection(&rows, &picked) {
            Ok(selection) => break selection,
            Err(CliError::Usage(message)) if message.starts_with("[all]") => {
                eprintln!("{message}");
            }
            Err(error) => return Err(error),
        }
    };

    if selected.is_empty() {
        if dropped.is_empty() {
            return Ok(());
        }
        print_dropped(&rows, &dropped);
        return Err(CliError::Usage(
            "no selected account was importable".to_string(),
        ));
    }
    let refuse = |id: &str| shared_copy_cli::refuse(global, id);
    if !edit_ids(prompts, &refuse, &mut rows, &selected)? {
        return Ok(());
    }

    println!("Import summary:");
    for &index in &selected {
        let id = rows[index].final_id.as_deref().expect("final id");
        println!(
            "  {id}: {}",
            action_text(classify_inventory_row(inventory, id))
        );
    }
    // The person answers "Import this batch?" knowing each new plan's rule.
    let mut warned = Vec::new();
    for &index in &selected {
        let id = rows[index].final_id.as_deref().expect("final id");
        if classify_inventory_row(inventory, id) != ImportAction::Create {
            continue;
        }
        if let Some(warning) = sign_in_warning_for_id(id).filter(|_| PLAN_RULES_SHOWN) {
            if !warned.contains(&warning) {
                println!("\n{}", login_cli::sign_in_warning_text(warning));
                warned.push(warning);
            }
        }
    }
    let chosen: Vec<_> = selected.iter().map(|&index| &rows[index]).collect();
    if let Some(note) = shared_login_note(&chosen) {
        println!("{note}");
    }
    match prompts.prompt(PromptRequest::ConfirmSummary)? {
        PromptResponse::Confirm(true) => {}
        PromptResponse::Confirm(false) | PromptResponse::Cancel => return Ok(()),
        _ => {
            return Err(CliError::Usage(
                "import prompt returned a non-confirmation response for the summary".to_string(),
            ))
        }
    }

    let mut refused = !dropped.is_empty();
    print_dropped(&rows, &dropped);
    for &index in &selected {
        let row = &rows[index];
        let final_id = row.final_id.as_deref().expect("final id");
        let action = classify_inventory_row(inventory, final_id);
        let provider_selection = match &row.detected.metadata.entry_selection {
            EntrySelection::ProviderKey(provider) => Some(provider.as_str()),
            EntrySelection::AntigravityAccount(_) | EntrySelection::None => None,
        };
        let adapter = row.detected.metadata.refresh_adapter.clone();
        let source = row.detected.metadata.source.token();
        let payload = row
            .detected
            .payload()
            .expect("selected row payload")
            .as_bytes();
        let mut claude_note = None;
        let outcome = build_import_record(source, payload, final_id, provider_selection, adapter)
            .map(|(record, imported_email)| {
                attach_import_identity(record, IdentityFlags::default(), imported_email)
            })
            .and_then(|record| {
                claude_note = imported_claude_note(final_id, &record);
                commits.commit(
                    final_id,
                    record,
                    match action {
                        ImportAction::Create => CommitAction::Create,
                        ImportAction::Replace { .. } => CommitAction::Replace,
                    },
                )
            });
        match outcome {
            Ok(_) => {
                match action {
                    ImportAction::Create => {
                        println!("{final_id}: stored");
                        if !created_id_is_already_reachable(global, final_id) {
                            eprintln!("{}", no_covering_grant_note(final_id));
                        }
                    }
                    ImportAction::Replace { record_version } => {
                        println!("{final_id}: replaced v{}", record_version + 1);
                    }
                }
                if let Some(note) = claude_note {
                    eprintln!("{note}");
                }
            }
            Err(error @ CliError::RouteIndeterminate(_)) => {
                println!("{final_id}: outcome unknown; batch stopped");
                return Err(error);
            }
            Err(error) => {
                refused = true;
                println!("{final_id}: refused");
                eprintln!("{final_id}: {error}");
            }
        }
    }
    if refused {
        Err(CliError::Usage(
            "one or more selected accounts were not imported".to_string(),
        ))
    } else {
        Ok(())
    }
}

fn inventory(global: &GlobalArgs) -> Result<Vec<InventoryTuple>, CliError> {
    let path = super::store_path(global);
    if !path.exists() {
        return Ok(Vec::new());
    }
    if global.subc_conn.is_some() {
        let result = super::request_admin_status(global)?;
        return import_detect::parse_inventory(&result)
            .map_err(|message| CliError::RouteRefused(message.to_string()));
    }
    credentials_core::store::list_meta_read_only(&path)
        .map(|rows| {
            rows.into_iter()
                .map(|(id, meta)| {
                    (
                        format!("{:?}", meta.state).to_ascii_lowercase(),
                        meta.record_version,
                        id,
                    )
                })
                .collect()
        })
        .or_else(|error| match error {
            credentials_core::store::StoreOpError::NotFound => Ok(Vec::new()),
            error => Err(CliError::Store(error)),
        })
}

pub fn run(global: &GlobalArgs) -> Result<(), CliError> {
    #[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
    let prompt_script_is_set = std::env::var_os(slice2_contract::PROMPT_SCRIPT_ENV).is_some();
    #[cfg(not(all(debug_assertions, feature = "import-prompt-seam")))]
    let prompt_script_is_set = false;
    let prompt_source = slice2_contract::prompt_source(
        cfg!(all(debug_assertions, feature = "import-prompt-seam")),
        prompt_script_is_set,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    );
    if prompt_source == PromptSource::RefuseNoTty {
        return Err(CliError::Usage(format!(
            "interactive import requires a terminal; use the flag form: {FLAG_FORM}"
        )));
    }

    let _resolved_key = resolve_store_key(global)?;
    let inventory = inventory(global)?;
    let detected = import_detect::enumerate(&import_detect::ImportPaths::from_process_env());
    let mut rows = Vec::with_capacity(detected.len());
    let elsewhere = shared_copy_cli::listed(global);
    for detected in detected {
        let (mut label, mut initial_action) = render_row(&detected, &inventory);
        let copy = initial_action.and(
            elsewhere
                .iter()
                .find(|copy| detected.metadata.proposed_id.as_ref() == Some(&copy.credential_id)),
        );
        // Not chosen beforehand: it can be imported only under another name.
        if let Some(copy) = copy {
            let source = detected.metadata.source.token();
            label = format!("{source}: {} — on {}", copy.credential_id, copy.computer());
            initial_action = None;
        }
        rows.push(PickerRow {
            detected,
            label,
            initial_action,
            final_id: None,
            prompt_opens: 0,
        });
    }
    disambiguate_labels(&mut rows);
    if rows.is_empty() {
        return Err(CliError::Usage(format!(
            "no installed harness accounts were detected; use the flag form: {FLAG_FORM}"
        )));
    }

    let labels = std::iter::once("[all]".to_string())
        .chain(std::iter::once("[none]".to_string()))
        .chain(rows.iter().map(|row| row.label.clone()))
        .collect::<Vec<_>>();
    let defaults = [false, false]
        .into_iter()
        .chain(rows.iter().map(|row| {
            row.selectable() && matches!(row.initial_action, Some(ImportAction::Create))
        }))
        .collect::<Vec<_>>();

    #[cfg(all(debug_assertions, feature = "import-prompt-seam"))]
    if prompt_source == PromptSource::InjectedScript {
        let mut prompts = ScriptPrompts::from_env()?;
        if let Some(mut commits) = InjectedCommit::from_env(global)? {
            return drive(global, &inventory, rows, &mut prompts, &mut commits);
        }
        let mut commits = RealCommit { global };
        return drive(global, &inventory, rows, &mut prompts, &mut commits);
    }

    let mut prompts = TerminalPrompts { labels, defaults };
    let mut commits = RealCommit { global };
    drive(global, &inventory, rows, &mut prompts, &mut commits)
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn duplicate_account_labels_remain_individually_selectable() {
        let root = std::env::temp_dir().join(format!("ck-import-labels-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("accounts.json");
        std::fs::write(&file, r#"{"version":4,"activeIndex":0,"accounts":[{"email":"a@x.com","refreshToken":"fixture-a"},{"email":"a@y.com","refreshToken":"fixture-b"}]}"#).unwrap();
        let paths = import_detect::ImportPaths {
            opencode: root.join("missing-opencode"),
            pi: root.join("missing-pi"),
            gemini_cli: root.join("missing-gemini"),
            antigravity: file,
        };
        let mut rows = import_detect::enumerate(&paths)
            .into_iter()
            .filter(|row| row.is_selectable())
            .map(|detected| {
                let (label, initial_action) = render_row(&detected, &[]);
                PickerRow {
                    detected,
                    label,
                    initial_action,
                    final_id: None,
                    prompt_opens: 0,
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2);
        disambiguate_labels(&mut rows);
        assert_ne!(rows[0].label, rows[1].label);
        let picked = rows.iter().map(|row| row.label.clone()).collect::<Vec<_>>();
        assert_eq!(resolve_selection(&rows, &picked).unwrap().0, vec![0, 1]);
        assert_eq!(
            resolve_selection(&rows, &[rows[1].label.clone()])
                .unwrap()
                .0,
            vec![1]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Answers each id prompt with the next queued id and counts how many prompts
    /// were opened, so a test can see whether one more open happened.
    struct QueuedIds {
        ids: std::collections::VecDeque<String>,
        opened: usize,
    }

    impl PromptSeam for QueuedIds {
        type Error = CliError;

        fn prompt(&mut self, request: PromptRequest) -> Result<PromptResponse, CliError> {
            assert!(matches!(request, PromptRequest::EditId { .. }));
            self.opened += 1;
            let id = self.ids.pop_front().expect("a queued id for every open");
            Ok(PromptResponse::Id(id))
        }
    }

    /// One importable row detected from a single-account Antigravity file.
    fn importable_row(label: &str) -> PickerRow {
        let root = std::env::temp_dir().join(format!(
            "ck-import-prompt-limit-{label}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("accounts.json");
        std::fs::write(&file, r#"{"version":4,"activeIndex":0,"accounts":[{"email":"a@x.com","refreshToken":"fixture-a"}]}"#).unwrap();
        let paths = import_detect::ImportPaths {
            opencode: root.join("missing-opencode"),
            pi: root.join("missing-pi"),
            gemini_cli: root.join("missing-gemini"),
            antigravity: file,
        };
        let detected = import_detect::enumerate(&paths)
            .into_iter()
            .find(|row| row.is_selectable())
            .expect("one importable row");
        std::fs::remove_dir_all(root).unwrap();
        let (label, initial_action) = render_row(&detected, &[]);
        PickerRow {
            detected,
            label,
            initial_action,
            final_id: None,
            prompt_opens: 0,
        }
    }

    /// A row gets exactly `ID_PROMPT_OPEN_LIMIT_PER_ROW` id prompts. A valid id given
    /// on the last allowed open is accepted; after that many invalid ids the prompt is
    /// refused as exhausted without opening again, even though a valid id is waiting.
    #[test]
    fn id_prompt_accepts_the_last_allowed_open_and_never_opens_one_more() {
        let limit = slice2_contract::ID_PROMPT_OPEN_LIMIT_PER_ROW;
        let script = |row: &PickerRow, invalid: usize| {
            let base_id = row.detected.metadata.base_id.clone().expect("base id");
            assert!(login_id_is_valid(&base_id, &base_id));
            let rejected = format!("{base_id}:a:b");
            assert!(!login_id_is_valid(&base_id, &rejected));
            let mut ids: std::collections::VecDeque<String> =
                std::iter::repeat_n(rejected, invalid).collect();
            ids.push_back(base_id.clone());
            (QueuedIds { ids, opened: 0 }, base_id)
        };

        let mut row = importable_row("at-limit");
        let (mut prompts, base_id) = script(&row, limit - 1);
        let accepted =
            prompt_id(&mut prompts, &|_| Ok(()), 0, &mut row).expect("the last open is allowed");
        assert_eq!(accepted, Some(base_id));
        assert_eq!(prompts.opened, limit);
        assert_eq!(row.prompt_opens, limit);

        let mut row = importable_row("past-limit");
        let (mut prompts, _) = script(&row, limit);
        let error = prompt_id(&mut prompts, &|_| Ok(()), 0, &mut row).unwrap_err();
        assert!(
            matches!(&error, CliError::Usage(message) if message.contains("id prompt exhausted")),
            "{error:?}"
        );
        assert_eq!(prompts.opened, limit, "no prompt opens past the limit");
        assert_eq!(
            prompts.ids.len(),
            1,
            "the valid id after the limit is never read"
        );
    }
}
