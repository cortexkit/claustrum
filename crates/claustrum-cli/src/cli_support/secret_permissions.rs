//! Only the running vault knows which shared permissions count on this computer.
//! Use its Secrets page, not a reconstruction from the signed records on disk.

use crate::{admin_client, cli_support::report::reportln, CliError, GlobalArgs, MasterKey};
use credentials_core::store::OperatorSecretListing;
use serde::Deserialize;
use serde_json::Value;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use super::super::shown_grants;

const INCOMPLETE: &str = "Saved-key permissions cannot be shown. Check that the vault is running and up to date, then try again.";
const CATCHING_UP: &str = "The vault is catching up on shared permissions. Try again in a moment.";
const CHANGED: &str = "Saved keys or permissions changed during the check. Run the command again.";

#[derive(Default)]
pub(super) struct Permissions {
    by_name: BTreeMap<String, Vec<Grant>>,
    ssh: Vec<SshKey>,
    elsewhere: Vec<Computer>,
    shown: Vec<ShownRow>,
    shown_incomplete: bool,
}

#[derive(Deserialize)]
struct Page {
    secrets: Vec<Secret>,
    /// Keys only for programs. They have no permissions, because each run is asked for,
    /// and an answer has them apart so that older readers don't take them for others.
    #[serde(default)]
    program_secrets: Vec<ProgramSecret>,
    #[serde(default)]
    ssh_keys: Vec<SshKey>,
    #[serde(default)]
    other_computers: Vec<Computer>,
    #[serde(default)]
    shown_grants: Vec<ShownRow>,
    #[serde(default)]
    shown_grants_incomplete: bool,
}

#[derive(Deserialize)]
struct ProgramSecret {
    name: String,
    incarnation: String,
}

#[derive(Deserialize)]
struct Secret {
    name: String,
    incarnation: String,
    grants: Vec<LocalId>,
    flow_grants: Vec<LocalId>,
    fleet_grants: Option<Vec<Grant>>,
}

#[derive(Deserialize)]
struct LocalId {
    grant_id: String,
}

#[derive(Deserialize)]
struct SshKey {
    credential_id: String,
    fingerprint: String,
    grants: Vec<LocalId>,
    fleet_grants: Option<Vec<Grant>>,
}

#[derive(Deserialize)]
struct Computer {
    computer: String,
    secrets: Vec<RemoteSecret>,
}

#[derive(Deserialize)]
struct RemoteSecret {
    name: String,
    fleet_grants: Vec<Grant>,
}

#[derive(Deserialize)]
struct Grant {
    grant_id: String,
    holder: Holder,
    duration: String,
    state: String,
    expires_at_ms: Option<i64>,
    last_use_ms: Option<i64>,
    methods: Option<Vec<String>>,
    local_use: Option<Value>,
    #[serde(default)]
    sign_in: bool,
    #[serde(default)]
    removing: bool,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Holder {
    Agent {
        agent_id: Option<String>,
        workers: bool,
    },
    Flow {
        flow_id: String,
        version: u64,
        install_id: String,
    },
}

impl Holder {
    fn label(&self) -> String {
        match self {
            Holder::Agent { agent_id, workers } => format!(
                "agent:{} {}",
                agent_id.as_deref().unwrap_or("unknown"),
                if *workers {
                    "agent_and_workers"
                } else {
                    "agent_only"
                }
            ),
            Holder::Flow {
                flow_id,
                version,
                install_id,
            } => format!("flow:{flow_id}@{version}/{install_id}"),
        }
    }
}

impl Grant {
    fn summary(&self) -> String {
        let mut line = format!(
            "{} {} state={}",
            self.holder.label(),
            self.duration,
            self.state
        );
        if self.removing {
            line.push_str(" removing=true");
        }
        self.append_scope(&mut line);
        write!(
            line,
            " last_use={}",
            self.last_use_ms
                .map_or_else(|| "never".into(), |n| n.to_string())
        )
        .unwrap();
        line
    }

    // Two grants can name the same computer, key and holder but allow different actions.
    fn append_scope(&self, line: &mut String) {
        if self.sign_in {
            line.push_str(" sign_in=true");
        }
        if let Some(methods) = &self.methods {
            write!(line, " methods={}", methods.join(",")).unwrap();
        }
        if let Some(local) = &self.local_use {
            let scope = serde_json::json!({"program":local["program"], "use":local["use"], "target":local["target"]});
            write!(line, " local_use={scope}").unwrap();
        }
        write!(
            line,
            " expiry={}",
            self.expires_at_ms
                .map_or_else(|| "none".into(), |n| n.to_string())
        )
        .unwrap();
    }
}

#[derive(Deserialize)]
struct ShownRow {
    computer: String,
    name: String,
    grant: ShownGrant,
    can_revoke: bool,
}

#[derive(Deserialize)]
struct ShownGrant {
    record_digest: String,
    removing_since_ms: Option<i64>,
    #[serde(flatten)]
    details: Grant,
}

impl ShownRow {
    fn line(&self, names: &BTreeMap<String, String>) -> String {
        let grant = &self.grant.details;
        let mut line = format!(
            "Remote report: secret|{} computer={} holder={} signer=unknown state={} duration={}",
            self.name,
            shown_grants::computer_with_name(&self.computer, names, false),
            grant.holder.label(),
            grant.state,
            grant.duration,
        );
        grant.append_scope(&mut line);
        if grant.removing {
            if let Some(since) = self.grant.removing_since_ms {
                write!(
                    line,
                    "; {}",
                    shown_grants::waiting_label(
                        shown_grants::computer_label(&self.computer, names),
                        since
                    )
                )
                .unwrap();
            } else {
                line.push_str("; removal has started");
            }
        } else if self.can_revoke && grant.state == "live" {
            if let Some(reference) =
                shown_grants::reference(&self.computer, &grant.grant_id, &self.grant.record_digest)
            {
                write!(line, " {reference}").unwrap();
            }
        }
        line
    }

    fn print(&self, names: &BTreeMap<String, String>) -> Result<(), CliError> {
        reportln!("{}", self.line(names).escape_debug())
    }
}

impl Permissions {
    pub(super) fn read(
        global: &GlobalArgs,
        listing: &mut OperatorSecretListing,
        key: Option<&MasterKey>,
        with_inventory: bool,
    ) -> Result<Self, String> {
        use admin_client::RouteCommit;
        let result = global
            .subc_conn
            .as_deref()
            .map(|conn| admin_client::secret_list(global, conn, key));
        match result {
            Some(RouteCommit::Committed(body)) => {
                Self::from_page(body, listing, with_inventory).map_err(str::to_owned)
            }
            None | Some(RouteCommit::NoLiveModule(_)) if !listing.fleet_permissions => {
                Ok(Self::default())
            }
            Some(RouteCommit::VaultClosed(message) | RouteCommit::VaultRestarting(message)) => {
                Err(message)
            }
            _ => Err(INCOMPLETE.into()),
        }
    }

    fn from_page(
        body: Value,
        listing: &mut OperatorSecretListing,
        with_inventory: bool,
    ) -> Result<Self, &'static str> {
        if body.get("error").is_some() {
            return Err(if body["error"]["code"] == "secret_home_elsewhere" {
                "Check saved-key permissions on the computer that keeps your secrets."
            } else {
                INCOMPLETE
            });
        }
        // A partial reply must not look like a page from before fleet mode.
        if body.get("mode").is_none() && body.get("catch_up").is_some() {
            return Err(INCOMPLETE);
        }
        let fleet = match body.get("mode") {
            None if !listing.fleet_permissions => false,
            Some(mode) if mode == "fleet" => {
                if body["catch_up"]["complete"] != true {
                    return Err(CATCHING_UP);
                }
                true
            }
            _ => return Err(INCOMPLETE),
        };
        let mut page: Page = serde_json::from_value(body).map_err(|_| INCOMPLETE)?;
        // The store's own list has every key in one row, by name.
        let programs = std::mem::take(&mut page.program_secrets);
        page.secrets.extend(programs.into_iter().map(|key| Secret {
            name: key.name,
            incarnation: key.incarnation,
            grants: Vec::new(),
            flow_grants: Vec::new(),
            fleet_grants: fleet.then(Vec::new),
        }));
        page.secrets.sort_by(|a, b| a.name.cmp(&b.name));
        // The two lists have the same ordering. Never attach grants to a new
        // incarnation of the same name if the secret changed between reads.
        if (with_inventory || !fleet)
            && !listing
                .secrets
                .iter()
                .map(|s| (&s.name, &s.incarnation))
                .eq(page.secrets.iter().map(|s| (&s.name, &s.incarnation)))
        {
            return Err(CHANGED);
        }
        if !fleet {
            reconcile_local(page, listing)?;
            return Ok(Self::default());
        }
        let mut by_name = BTreeMap::new();
        for secret in page.secrets {
            let grants = secret.fleet_grants.ok_or(INCOMPLETE)?;
            if !secret.grants.is_empty()
                || !secret.flow_grants.is_empty()
                || by_name.insert(secret.name, grants).is_some()
            {
                return Err(INCOMPLETE);
            }
        }
        if page
            .ssh_keys
            .iter()
            .any(|k| k.fleet_grants.is_none() || !k.grants.is_empty())
        {
            return Err(INCOMPLETE);
        }
        // The page already includes local once/session rows in fleet_grants.
        clear_local(listing);
        Ok(Self {
            by_name,
            ssh: page.ssh_keys,
            elsewhere: page.other_computers,
            shown: page.shown_grants,
            shown_incomplete: page.shown_grants_incomplete,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.shown_incomplete
            && self.shown.is_empty()
            && self.by_name.values().all(Vec::is_empty)
            && self
                .ssh
                .iter()
                .all(|k| k.fleet_grants.as_ref().is_none_or(Vec::is_empty))
            && self
                .elsewhere
                .iter()
                .flat_map(|peer| &peer.secrets)
                .all(|s| s.fleet_grants.is_empty())
    }

    pub(super) fn print_under(&self, name: &str) -> Result<(), CliError> {
        for grant in self.by_name.get(name).into_iter().flatten() {
            reportln!("  grant {} {}", grant.grant_id, grant.summary())?;
        }
        Ok(())
    }

    pub(super) fn remote_hint(
        &self,
        name: &str,
        names: &BTreeMap<String, String>,
    ) -> Option<String> {
        let computers: BTreeSet<_> = self
            .shown
            .iter()
            .filter(|row| {
                row.name == name
                    && (row.grant.details.state == "live" || row.grant.details.removing)
            })
            .map(|row| row.computer.as_str())
            .collect();
        if computers.is_empty() {
            return None;
        }
        let labels = computers
            .iter()
            .take(3)
            .map(|computer| {
                shown_grants::computer_label(computer, names)
                    .escape_debug()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join(", ");
        let more = if computers.len() > 3 {
            format!(" and {} more", computers.len() - 3)
        } else {
            String::new()
        };
        Some(format!(
            "  also allowed on {labels}{more}, see the end of this list"
        ))
    }

    pub(super) fn print(
        &self,
        with_inventory: bool,
        names: &BTreeMap<String, String>,
    ) -> Result<(), CliError> {
        if !with_inventory {
            for (name, grants) in &self.by_name {
                for grant in grants {
                    reportln!("{} secret|{name} {}", grant.grant_id, grant.summary())?;
                }
            }
        }
        for key in &self.ssh {
            let subject = format!("{} {}", key.credential_id, key.fingerprint);
            if with_inventory {
                reportln!("ssh-key {subject}")?;
            }
            for grant in key.fleet_grants.iter().flatten() {
                if with_inventory {
                    reportln!("  grant {} {}", grant.grant_id, grant.summary())?;
                } else {
                    reportln!("{} {subject} {}", grant.grant_id, grant.summary())?;
                }
            }
        }
        // A remote copy is not necessarily the same key as a local one of that name.
        for peer in &self.elsewhere {
            for secret in &peer.secrets {
                for grant in &secret.fleet_grants {
                    reportln!(
                        "{} secret|{} computer={} {}",
                        grant.grant_id,
                        secret.name,
                        shown_grants::computer_with_name(&peer.computer, names, true),
                        grant.summary()
                    )?;
                }
            }
        }
        if !self.shown.is_empty() {
            for row in &self.shown {
                row.print(names)?;
            }
            reportln!(
                "In remote reports, live means the other computer reported applying the permission."
            )?;
            reportln!(
                "This vault cannot confirm whether access still works there, even if the row disappears."
            )?;
        }
        if self.shown_incomplete {
            reportln!("{}", shown_grants::INCOMPLETE)?;
        }
        Ok(())
    }
}

pub(super) fn clear_local(listing: &mut OperatorSecretListing) {
    for secret in &mut listing.secrets {
        secret.grants.clear();
        secret.flow_grants.clear();
    }
    listing.ssh_keys.clear();
}

// The forwarded page sweeps expired grants. Keep the operator-only asking-member
// column from the local snapshot, but never a permission the page no longer lists.
fn reconcile_local(page: Page, listing: &mut OperatorSecretListing) -> Result<(), &'static str> {
    if !page.other_computers.is_empty() {
        return Err(INCOMPLETE);
    }
    for (local, live) in listing.secrets.iter_mut().zip(page.secrets) {
        if live.fleet_grants.is_some() {
            return Err(INCOMPLETE);
        }
        let mut grants: BTreeSet<_> = live.grants.into_iter().map(|g| g.grant_id).collect();
        let mut flows: BTreeSet<_> = live.flow_grants.into_iter().map(|g| g.grant_id).collect();
        local.grants.retain(|g| grants.remove(&g.grant_id));
        local.flow_grants.retain(|g| flows.remove(&g.grant_id));
        if !grants.is_empty() || !flows.is_empty() {
            return Err(CHANGED);
        }
    }
    let mut ssh = BTreeSet::new();
    for key in page.ssh_keys {
        if key.fleet_grants.is_some() {
            return Err(INCOMPLETE);
        }
        for grant in key.grants {
            ssh.insert(grant.grant_id);
        }
    }
    for key in &mut listing.ssh_keys {
        key.grants.retain(|g| ssh.remove(&g.grant_id));
    }
    listing.ssh_keys.retain(|key| !key.grants.is_empty());
    if !ssh.is_empty() {
        return Err(CHANGED);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::store::OperatorSecretRow;
    use serde_json::json;

    fn desktop(case: &str) -> Value {
        let cases: Value = serde_json::from_str(include_str!(
            "../../../credentials-module/tests/fixtures/secrets-page-fleet-v1/cases.json"
        ))
        .unwrap();
        cases[case]["desktop"]["reply"]["result"].clone()
    }

    #[test]
    fn a_partial_page_or_a_changed_key_is_not_an_empty_permission_list() {
        let mut inventory = OperatorSecretListing {
            fleet_permissions: true,
            ..Default::default()
        };
        let page = desktop("fleet_own_grants");
        let read =
            |body| Permissions::from_page(body, &mut OperatorSecretListing::default(), false);
        assert!(matches!(
            read(desktop("catch_up_incomplete")),
            Err(CATCHING_UP)
        ));
        assert!(matches!(
            Permissions::from_page(page.clone(), &mut inventory, true),
            Err(CHANGED)
        ));
        for path in [
            "/catch_up/complete",
            "/mode",
            "/secrets/0/fleet_grants",
            "/ssh_keys/0/fleet_grants",
            "/secrets/0/fleet_grants/0/holder/kind",
        ] {
            let mut damaged = page.clone();
            *damaged.pointer_mut(path).unwrap() = json!("unknown");
            assert!(read(damaged).is_err(), "{path}");
        }
        let grants = read(page).unwrap();
        assert_eq!(grants.by_name["deploy-key"].len(), 6);
        assert_eq!(grants.ssh.len(), 1);
        let rows = read(desktop("two_digests")).unwrap();
        assert_eq!(rows.elsewhere[0].secrets[0].fleet_grants.len(), 2);
        let remote_only = read(desktop("copy_secret_missing_here")).unwrap();
        assert!(!remote_only.is_empty());
    }

    #[test]
    fn a_key_only_for_programs_does_not_look_like_a_change_during_the_check() {
        let row = |name: &str, incarnation: &str| OperatorSecretRow {
            name: name.into(),
            kind: "agent_api_key".into(),
            incarnation: incarnation.into(),
            state: "active".into(),
            host: None,
            path_prefix: None,
            location: None,
            origin: None,
            scope_json: None,
            grants: Vec::new(),
            flow_grants: Vec::new(),
            sync_conflict: None,
            sync: None,
        };
        let mut fleet = desktop("fleet_own_grants");
        let mut local = json!({"secrets":[
            {"name":"alpha", "incarnation":"a", "grants":[], "flow_grants":[]},
            {"name":"zulu", "incarnation":"z", "grants":[], "flow_grants":[]},
        ]});
        for (page, is_fleet) in [(&mut fleet, true), (&mut local, false)] {
            page["program_secrets"] = json!([{"name":"backup", "incarnation":"b"}]);
            let mut secrets: Vec<_> = page["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| {
                    row(
                        s["name"].as_str().unwrap(),
                        s["incarnation"].as_str().unwrap(),
                    )
                })
                .chain([row("backup", "b")])
                .collect();
            secrets.sort_by(|a, b| a.name.cmp(&b.name));
            let mut listing = OperatorSecretListing {
                fleet_permissions: is_fleet,
                secrets,
                ..Default::default()
            };
            assert!(Permissions::from_page(page.clone(), &mut listing, true).is_ok());
            // The same name with another key behind it is still a change.
            page["program_secrets"][0]["incarnation"] = json!("c");
            assert!(matches!(
                Permissions::from_page(page.clone(), &mut listing, true),
                Err(CHANGED)
            ));
        }
    }

    #[test]
    fn a_local_grant_only_prints_its_approved_use_not_the_command() {
        let mut page = desktop("fleet_own_grants");
        let usage = &mut page["secrets"][1]["fleet_grants"][0]["local_use"];
        usage["command"] = json!("not-for-display");
        let grants =
            Permissions::from_page(page, &mut OperatorSecretListing::default(), false).unwrap();
        let line = grants.by_name["root-sudo"][0].summary();
        assert!(line.contains("sudo_password"));
        assert!(!line.contains("not-for-display"));
    }

    #[test]
    fn remote_report_escapes_computer_names_and_keeps_unknown_ids() {
        let row: ShownRow = serde_json::from_value(json!({
            "computer":"fed-computer:one", "name":"key", "can_revoke":false,
            "grant":{"grant_id":"g", "record_digest":"d", "holder":{"kind":"agent", "agent_id":"a", "workers":false},
                     "duration":"always", "state":"live", "removing":true, "removing_since_ms":0}
        })).unwrap();
        let empty = BTreeMap::new();
        let unnamed = row.line(&empty);
        assert!(unnamed.contains("computer=fed-computer:one holder="));
        assert!(unnamed.contains("waiting for fed-computer:one (since"));
        let names = [(row.computer.clone(), "Linden\n\x1b[2J".to_owned())].into();
        let line = row.line(&names).escape_debug().to_string();
        assert!(
            line.contains(r"computer=fed-computer:one (Linden\n\u{1b}[2J)"),
            "{line}"
        );
        assert!(
            line.contains(r"waiting for Linden\n\u{1b}[2J (since"),
            "{line}"
        );
        assert!(!line.contains(['\n', '\x1b']));
        assert_eq!(
            shown_grants::computer_with_name(&row.computer, &names, true),
            r"fed-computer:one (Linden\n\u{1b}[2J)"
        );
    }

    #[test]
    fn remote_hints_count_distinct_live_or_removing_computers_and_limit_output() {
        let mut permissions = Permissions::default();
        for (computer, state, removing) in [
            ("one", "live", false),
            ("one", "live", false),
            ("two", "removed", true),
            ("three", "live", false),
            ("four", "live", false),
            ("ignored", "removed", false),
        ] {
            permissions.shown.push(serde_json::from_value(json!({
                "computer":computer, "name":"key", "can_revoke":false,
                "grant":{"grant_id":"g", "record_digest":"d", "holder":{"kind":"agent", "agent_id":"a", "workers":false},
                         "duration":"always", "state":state, "removing":removing}
            })).unwrap());
        }
        let names = [("one".to_owned(), "Linden\n\x1b[2J".to_owned())].into();
        assert_eq!(
            permissions.remote_hint("key", &names).as_deref(),
            Some(
                r"  also allowed on four, Linden\n\u{1b}[2J, three and 1 more, see the end of this list"
            )
        );
        assert_eq!(permissions.remote_hint("other-key", &names), None);
    }
}
