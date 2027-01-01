//! Domain health snapshot for the subc continuous-health probe (L3).
//!
//! The daemon probes this on a cadence (default 30s) with a short deadline, so
//! the report MUST be cheap: in-memory / no-decrypt state only, never a network
//! call, an envelope decrypt, an audit-chain HMAC recompute, or a lease write.
//!
//! The vault keeps no decrypted state in memory (the daemon never caches
//! payloads — every serve reads SQLite), so health reads only lifecycle states,
//! intent counts and a bounded sample of affected ids from SQLite.
//!
//! Fail-closed status ladder (deliberately never restart-flaps a serving vault):
//! - `Failing` — the daemon cannot correctly serve. Two triggers: the store is
//!   unreadable (a gone/corrupt store surfaces as a read error), OR the store has
//!   been fenced out (a newer writer took the single-writer lease, so this
//!   superseded daemon has lost write authority — it can still return stale reads
//!   but must not keep serving as the authority). The detail distinguishes them
//!   because the operator action differs: unreadable ⇒ check disk/lease; fenced
//!   ⇒ find the newer writer.
//!
//!   *** "FIND THE NEWER WRITER" IS THE RIGHT ADVICE FOR THE CASE THIS WAS WRITTEN
//!   FOR AND THE WRONG ADVICE AFTER A RESTORE. *** A restored store carries the fence
//!   epoch from the machine it was captured on, while the lease counter is a LOCAL
//!   file keyed on (module_id, backend, namespace) that starts fresh. If the restored
//!   epoch outruns the local counter, every write is refused and the daemon reports
//!   exactly this state — with no newer writer anywhere, because the competitor it
//!   names does not exist. Measured during the 2026-08-07 module rename: the store
//!   carried epoch 174 against a lease file at 1, and the refusal was correct,
//!   immediate, and pointed at a process nobody could find. It cost a maintenance
//!   window to diagnose.
//!
//!   So the fence epoch is CAPTURE-NEVER-RESTORE (pinned with engram 2026-09-06,
//!   alongside `handles` and `refresh_intent`), and if you are reading this detail on
//!   a store that was just restored, the answer is the epoch rather than a rival.
//! - `Degraded` — the store serves, but ≥1 credential needs operator action because
//!   it is `needs_reauth`, `corrupt`, has a token ending soon, has an overdue refresh intent,
//!   or couldn't be renewed for more than a day.
//!   `retired` is intentionally excluded: it records
//!   an operator decision, not an alarm. An expired token is a degraded DETAIL, never
//!   `failing`: we must not let one credential needing re-auth trigger a daemon restart
//!   of an otherwise-healthy vault.
//! - `Ok` — the store is readable, not fenced out, and has no degraded records
//!   or overdue refresh intents.

use std::collections::BTreeSet;

use crate::store::{RecordMeta, RecordState};
use chrono::{DateTime, Datelike};

/// A UTC calendar date for display in token-end notices, without changing the wire timestamp.
pub fn token_end_date_utc(ends_at_ms: i64) -> String {
    match DateTime::from_timestamp_millis(ends_at_ms) {
        Some(date) if (0..=9999).contains(&date.year()) => date.format("%Y-%m-%d").to_string(),
        _ if ends_at_ms < 0 => "before 0000-01-01".to_owned(),
        _ => "after 9999-12-31".to_owned(),
    }
}

/// The end of a login for a sentence: the day alone, and the day with the time. `None` for a
/// time that no calendar shows.
pub fn token_end_words_utc(ends_at_ms: i64) -> Option<(String, String)> {
    let end = DateTime::from_timestamp_millis(ends_at_ms)
        .filter(|end| (0..=9999).contains(&end.year()))?;
    Some((
        end.format("%-d %B").to_string(),
        end.format("%-d %B %Y at %H:%M UTC").to_string(),
    ))
}

/// Cap on how many affected credential ids the snapshot carries per bucket. The
/// counts (`needs_reauth`/`retired`/`corrupt`) remain the true totals; the id lists are a
/// bounded sample so the health metrics stay within their size cap.
const MAX_LISTED_IDS: usize = 32;
/// Total allowance for JSON-encoded identifiers across all samples, including
/// a separator per id. Leave room for other metrics and the health detail.
pub(crate) const MAX_LISTED_ID_BYTES: usize = 1024;

/// Allow a provider call to use its HTTP timeout and leave time for its commit.
pub(crate) const MAX_REFRESH_INTENT_AGE_MS: i64 =
    2 * crate::http::REQUEST_TIMEOUT.as_millis() as i64;

const MAX_TOKEN_END_NOTICE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub(crate) fn token_end_cutoff(now_ms: i64) -> i64 {
    now_ms.saturating_add(MAX_TOKEN_END_NOTICE_MS)
}

/// The login provider that a credential id names: `oauth:devin:work`, or the older form
/// `devin:work`. `None` for a name that says nothing about the provider.
pub fn provider_named_by(id: &str) -> Option<&'static crate::LoginProvider> {
    let older_form = || {
        let parsed = crate::parse_credential_id(id);
        let provider = parsed.method.is_none().then_some(parsed.provider)?;
        crate::login_provider(&provider)
    };
    crate::catalog::login_provider_for_id(id).or_else(older_form)
}

/// The one login provider whose logins this adapter renews. `None` for an adapter that the
/// catalog doesn't know, and for the one that several MCP services share.
pub fn provider_of_adapter(refresh_adapter: &str) -> Option<&'static crate::LoginProvider> {
    let mut providers = crate::LOGIN_PROVIDERS
        .iter()
        .filter(|provider| provider.adapter_name == refresh_adapter);
    let first = providers.next();
    first.filter(|_| providers.next().is_none())
}

/// Whether the id names one provider and the login is renewed as another one's. A person
/// can choose both for an import. What the id says about such a login is wrong, so nothing
/// may be told or counted by it.
pub fn id_names_another_provider(id: &str, refresh_adapter: &str) -> bool {
    provider_named_by(id).is_some_and(|provider| provider.adapter_name != refresh_adapter)
}

/// Whether a login with an end date is over from then on and needs a new sign-in.
///
/// It is the decision of the login's adapter ([`Renewal`](crate::refresh_adapters::Renewal))
/// for those who don't open the record, such as health and the lists. They know the adapter's
/// name, which the vault keeps in the open. Every login that can't be renewed is over at its
/// end, except a one-year Claude token: the vault serves that until Anthropic refuses it, and
/// warns before its end. `None` is a login whose adapter the vault hasn't noted yet. Nothing
/// is said about its end.
pub fn over_at_its_end(refresh_adapter: Option<&str>) -> bool {
    refresh_adapter.is_some_and(|adapter| !adapter.is_empty() && !is_claude(Some(adapter)))
}

/// The state that every reader shows at `now_ms` for a login that is over from `over_from_ms`
/// on. It needs a new sign-in from then on, but the stored state stays `active`, because the
/// clock may be wrong: once it is right again, the login works as before.
pub fn state_by_clock(stored: RecordState, over_from_ms: Option<i64>, now_ms: i64) -> RecordState {
    if stored == RecordState::Active && over_from_ms.is_some_and(|end| end <= now_ms) {
        RecordState::NeedsReauth
    } else {
        stored
    }
}

/// Whether the login is Anthropic's, whatever its id says.
pub fn is_claude(refresh_adapter: Option<&str>) -> bool {
    refresh_adapter == Some(crate::refresh_adapters::anthropic::ADAPTER_NAME)
}

/// Whether a sign-in at this provider can save its login under the id.
pub fn sign_in_saves_under(provider: &crate::LoginProvider, id: &str) -> bool {
    use crate::{oauth_login::login_id_is_valid, refresh_adapters::snowflake};

    if provider.adapter_name != snowflake::ADAPTER_NAME {
        return login_id_is_valid(provider.default_id, id);
    }
    // The account is part of every Snowflake id.
    id.strip_prefix(provider.default_id)
        .and_then(|rest| rest.strip_prefix(':'))
        .and_then(|rest| rest.split(':').next())
        .is_some_and(|account| snowflake::validate_credential_id(account, id).is_ok())
}

/// The provider whose sign-in saves a login that this adapter renews under `id`. `None` if
/// there is none: a sign-in at another provider would put that one's login under the id.
pub fn sign_in_provider(id: &str, refresh_adapter: &str) -> Option<&'static crate::LoginProvider> {
    crate::LOGIN_PROVIDERS.iter().find(|provider| {
        provider.adapter_name == refresh_adapter && sign_in_saves_under(provider, id)
    })
}

/// The command that signs in to `id`, as a person can paste it, with `--replace` for a login
/// that is there already. `None` if a sign-in at the record's own provider can't save under
/// this id: with `--replace` it would put another provider's login in its place.
pub fn sign_in_command(
    id: &str,
    refresh_adapter: &str,
    resource: Option<&str>,
    replace: bool,
) -> Option<String> {
    use crate::{refresh_adapters::mcp, resolver::shell_quoted};

    let provider = sign_in_provider(id, refresh_adapter)?;
    let argument = |text: &str| {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"._:@+-/".contains(&b);
        if text.bytes().all(plain) {
            text.to_owned()
        } else {
            shell_quoted(std::path::Path::new(text))
        }
    };
    // Without its address the server can't be found again.
    let resource = if refresh_adapter == mcp::GENERIC_ADAPTER_NAME {
        format!(
            " --resource {}",
            resource.map_or("<server-url>".to_owned(), argument)
        )
    } else {
        String::new()
    };
    Some(format!(
        "ck auth login --provider {}{resource} --id {}{}",
        provider.key,
        argument(id),
        if replace { " --replace" } else { "" }
    ))
}

/// Whether the id tells whose login the record holds and its provider can save there again,
/// so that a new sign-in may be offered under it. Under any other id, the sign-in would be
/// refused or put another provider's login where programs read this one, so the person is
/// sent to `ck auth usable`, which opens the record.
///
/// `refresh_adapter` is what the vault noted from the record: empty for one without an
/// adapter, such as an API key, and `None` as long as it hasn't looked.
pub fn id_fits_the_record(id: &str, refresh_adapter: Option<&str>) -> bool {
    match refresh_adapter {
        None => false,
        Some("") => id.starts_with("apikey:"),
        Some(adapter) => crate::LOGIN_PROVIDERS
            .iter()
            .any(|own| own.adapter_name == adapter && sign_in_saves_under(own, id)),
    }
}

/// The wire-agnostic domain health status. The module maps this onto the subc
/// protocol `HealthStatus`; core never depends on the protocol crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultHealthStatus {
    Ok,
    Degraded,
    Failing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarliestTokenEnd {
    pub ends_at_ms: i64,
    pub ended: bool,
}

impl VaultHealthStatus {
    /// The stable lowercase display form (matches the subc health table's wording).
    pub fn as_str(self) -> &'static str {
        match self {
            VaultHealthStatus::Ok => "ok",
            VaultHealthStatus::Degraded => "degraded",
            VaultHealthStatus::Failing => "failing",
        }
    }
}

/// A cheap, no-decrypt health snapshot of the vault's serveable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHealth {
    pub status: VaultHealthStatus,
    /// Whether the no-decrypt metadata scan succeeded. `false` ⇒ `Failing`.
    pub store_readable: bool,
    /// Whether a fenced write has ever been rejected because a newer writer took
    /// the lease. `true` ⇒ `Failing` (this daemon has lost write authority).
    pub fenced_out: bool,
    /// Whether the background health refresher has stopped updating this snapshot
    /// (wedged on a blocking scan, or dead from a panic). Set LIVE by the probe path
    /// when the last-refresh age exceeds the stale limit — it is NOT a stored age
    /// (which would violate the cheap-in-memory / QTA rule by letting a frozen snapshot
    /// mask its own staleness), it is a boolean the probe computes from a live clock at
    /// read time. `true` ⇒ `Failing`: a snapshot no one is refreshing cannot be trusted
    /// as current, so serving it as healthy would hide a real failure.
    pub refresher_stalled: bool,
    pub credentials_total: usize,
    pub active: usize,
    pub needs_reauth: usize,
    /// How many of `needs_reauth` are only over at their end ([`over_at_its_end`]), without a
    /// refusal by the provider.
    pub over_at_end: usize,
    pub retired: usize,
    pub corrupt: usize,
    /// The ids of credentials in `needs_reauth` (capped at [`MAX_LISTED_IDS`]) so
    /// the report NAMES which credential to re-import, not just how many. Credential
    /// ids are non-secret metadata (`<method>:<provider>[:<account>]`) and the
    /// health lane is authenticated-clients-only, so listing them turns an alert
    /// into a one-read action.
    pub needs_reauth_ids: Vec<String>,
    pub token_ends_soon: usize,
    /// An ordered prefix of ending-soon ids (earliest deadline first, then id).
    pub token_ends_soon_ids: Vec<String>,
    pub earliest_token_end: Option<EarliestTokenEnd>,
    /// The ids of intentionally `retired` credentials, same cap and rationale. This
    /// keeps parked credentials visible without treating them as an alarm.
    pub retired_ids: Vec<String>,
    /// The ids of `corrupt` (quarantined) credentials, same cap and rationale.
    pub corrupt_ids: Vec<String>,
    /// Open refresh intents, including exchanges that are still in flight. `None` when they
    /// couldn't be counted, which is no zero.
    pub open_intents: Option<usize>,
    /// Intents that outlived the refresh budget and may need operator attention.
    pub overdue_intents: usize,
    pub overdue_intent_ids: Vec<String>,
    /// Active logins whose renewal has failed for more than a day. The vault still tries,
    /// so they aren't in `needs_reauth`.
    pub failing_renewals: usize,
    pub failing_renewal_ids: Vec<String>,
    /// When the longest of these failures began.
    pub renewals_failing_since_ms: Option<i64>,
    /// The ids in the lists above that don't tell whose login they are
    /// ([`id_fits_the_record`]). Advice about them names no provider.
    pub ids_without_provider: BTreeSet<String>,
    /// The sequence number of the newest audit entry, when the chain is non-empty.
    /// This is informational and never contributes to the health status.
    pub audit_seq: Option<i64>,
    /// The MAC of the newest audit entry, paired with [`Self::audit_seq`]. A witness
    /// must retain both values: the MAC observed at a sequence must remain stable
    /// forever, because a sequence-only witness cannot detect tail truncation followed
    /// by fresh legitimate appends that reuse the old sequence number.
    pub audit_tip_mac: Option<String>,
}

impl VaultHealth {
    /// The `Failing` snapshot for an unreadable store — the one cheap signal of
    /// real serving inability.
    pub fn unreadable() -> Self {
        VaultHealth {
            status: VaultHealthStatus::Failing,
            store_readable: false,
            fenced_out: false,
            refresher_stalled: false,
            credentials_total: 0,
            active: 0,
            needs_reauth: 0,
            over_at_end: 0,
            retired: 0,
            corrupt: 0,
            needs_reauth_ids: Vec::new(),
            token_ends_soon: 0,
            token_ends_soon_ids: Vec::new(),
            earliest_token_end: None,
            retired_ids: Vec::new(),
            corrupt_ids: Vec::new(),
            open_intents: None,
            overdue_intents: 0,
            overdue_intent_ids: Vec::new(),
            failing_renewals: 0,
            failing_renewal_ids: Vec::new(),
            renewals_failing_since_ms: None,
            ids_without_provider: BTreeSet::new(),
            audit_seq: None,
            audit_tip_mac: None,
        }
    }

    /// Whether nothing is wrong except that logins reached their end.
    pub fn only_logins_over_at_end(&self) -> bool {
        self.status == VaultHealthStatus::Degraded
            && self.over_at_end > 0
            && self.needs_reauth == self.over_at_end
            && self.corrupt == 0
            && self.overdue_intents == 0
            && self.token_ends_soon == 0
            && self.failing_renewals == 0
    }

    /// Force the snapshot to `Failing` because the background refresher has stalled
    /// (last successful refresh is older than the daemon's stale limit). Called live on
    /// the probe path over a clone, never on the stored snapshot, so it reflects the
    /// refresher's liveness AT PROBE TIME rather than freezing an age into the content.
    pub fn mark_refresher_stalled(&mut self) {
        self.refresher_stalled = true;
        self.status = VaultHealthStatus::Failing;
    }

    /// Summarize the no-decrypt metadata histogram into the fail-closed ladder.
    /// Pure over the scan result so the ladder is unit-testable without a store.
    /// `fenced_out` reflects whether this store instance has lost the lease to a
    /// newer writer (a `Failing` trigger that outranks per-record state, since a
    /// fenced-out daemon must not keep serving as the authority even if every row
    /// it can still read looks Active).
    pub fn summarize(
        metas: &[(String, RecordMeta)],
        open_intents: usize,
        fenced_out: bool,
    ) -> Self {
        Self::summarize_at(metas, open_intents, fenced_out, crate::store::now_ms())
    }

    pub(crate) fn summarize_at(
        metas: &[(String, RecordMeta)],
        open_intents: usize,
        fenced_out: bool,
        now_ms: i64,
    ) -> Self {
        let mut accumulator = HealthAccumulator::new();
        let cutoff = token_end_cutoff(now_ms);
        let mut ending_soon = Vec::new();
        for (id, meta) in metas {
            // A login that is over at its end needs a new sign-in from then on. There is no
            // warning in advance: it would always be on for logins that last hours or weeks.
            let end = meta
                .token_ends_at_ms
                .filter(|_| meta.state == RecordState::Active);
            let adapter = meta.refresh_adapter.as_deref();
            let state = meta.state_at(now_ms);
            if state != meta.state {
                accumulator.add_record(Some(id), adapter, state);
                accumulator.health.over_at_end += 1;
                continue;
            }
            accumulator.add_record(Some(id), adapter, meta.state);
            if let Some(end) = end.filter(|&end| is_claude(adapter) && end <= cutoff) {
                ending_soon.push((end, id));
            }
        }
        ending_soon.sort_unstable();
        for (end, id) in ending_soon {
            accumulator.add_token_end(Some(id), end, now_ms);
        }
        accumulator.health.open_intents = Some(open_intents);
        accumulator.finish(fenced_out)
    }
}

pub(crate) struct HealthAccumulator {
    pub(crate) health: VaultHealth,
    remaining_id_bytes: usize,
}

impl HealthAccumulator {
    pub(crate) fn new() -> Self {
        Self {
            health: VaultHealth::unreadable(),
            remaining_id_bytes: MAX_LISTED_ID_BYTES,
        }
    }

    /// `refresh_adapter` as [`id_fits_the_record`] takes it.
    pub(crate) fn add_record(
        &mut self,
        id: Option<&str>,
        refresh_adapter: Option<&str>,
        state: RecordState,
    ) {
        self.health.credentials_total += 1;
        if state == RecordState::NeedsReauth && id.is_some_and(crate::store::is_relay_own_id) {
            return;
        }
        let bucket = match state {
            RecordState::Active => {
                self.health.active += 1;
                return;
            }
            RecordState::NeedsReauth => {
                self.health.needs_reauth += 1;
                &mut self.health.needs_reauth_ids
            }
            RecordState::Retired => {
                self.health.retired += 1;
                &mut self.health.retired_ids
            }
            RecordState::Corrupt => {
                self.health.corrupt += 1;
                &mut self.health.corrupt_ids
            }
        };
        if let Some(id) = id {
            if Self::sample(&mut self.remaining_id_bytes, bucket, id) {
                self.note_whose(id, refresh_adapter);
            }
        }
    }

    /// Remember whether the listed id tells whose login it is.
    pub(crate) fn note_whose(&mut self, id: &str, refresh_adapter: Option<&str>) {
        if !id_fits_the_record(id, refresh_adapter) {
            self.health.ids_without_provider.insert(id.to_owned());
        }
    }

    pub(crate) fn sample_overdue_intent(&mut self, id: &str) {
        Self::sample(
            &mut self.remaining_id_bytes,
            &mut self.health.overdue_intent_ids,
            id,
        );
    }

    /// `failing` starts with the renewal that has failed for the longest time.
    pub(crate) fn add_failing_renewals(&mut self, failing: &[(String, i64)]) {
        self.health.failing_renewals = failing.len();
        self.health.renewals_failing_since_ms = failing.first().map(|(_, since)| *since);
        for (id, _) in failing {
            Self::sample(
                &mut self.remaining_id_bytes,
                &mut self.health.failing_renewal_ids,
                id,
            );
        }
    }

    /// Called in deadline order, after the existing id buckets have had their budget.
    pub(crate) fn add_token_end(&mut self, id: Option<&str>, ends_at_ms: i64, now_ms: i64) {
        self.health
            .earliest_token_end
            .get_or_insert(EarliestTokenEnd {
                ends_at_ms,
                ended: ends_at_ms < now_ms,
            });
        // Keep a prefix, so the first sampled id always owns the displayed date
        // and remedy. If an id cannot fit, still count it and every later row.
        if let Some(id) =
            id.filter(|_| self.health.token_ends_soon_ids.len() == self.health.token_ends_soon)
        {
            Self::sample(
                &mut self.remaining_id_bytes,
                &mut self.health.token_ends_soon_ids,
                id,
            );
        }
        self.health.token_ends_soon += 1;
    }

    pub(crate) fn wants_overdue_sample(&self) -> bool {
        self.remaining_id_bytes >= 3 && self.health.overdue_intent_ids.len() < MAX_LISTED_IDS
    }

    /// Whether the id went into the bucket.
    fn sample(remaining: &mut usize, bucket: &mut Vec<String>, id: &str) -> bool {
        // The raw length check avoids allocating for an arbitrarily large id.
        if bucket.len() < MAX_LISTED_IDS && id.len() < *remaining {
            let encoded_bytes = serde_json::to_string(id)
                .expect("a string serializes to JSON")
                .len()
                + 1;
            if encoded_bytes <= *remaining {
                bucket.push(id.to_owned());
                *remaining -= encoded_bytes;
                return true;
            }
        }
        false
    }

    pub(crate) fn finish(mut self, fenced_out: bool) -> VaultHealth {
        let health = &mut self.health;
        health.store_readable = true;
        health.fenced_out = fenced_out;
        health.status = if fenced_out {
            VaultHealthStatus::Failing
        } else if health.needs_reauth > 0
            || health.corrupt > 0
            || health.overdue_intents > 0
            || health.token_ends_soon > 0
            || health.failing_renewals > 0
        {
            VaultHealthStatus::Degraded
        } else {
            VaultHealthStatus::Ok
        };
        self.health
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(state: RecordState) -> (String, RecordMeta) {
        meta_id("id", state)
    }

    fn meta_id(id: &str, state: RecordState) -> (String, RecordMeta) {
        (
            id.to_string(),
            RecordMeta {
                own_client: None,
                mcp_granted_scopes: None,
                resource: None,
                incarnation: None,
                plan_tier_observed_at_ms: None,
                plan_tier_since_ms: None,
                token_ends_at_ms: None,
                hidden_end_ms: None,
                refresh_adapter: None,
                waiting_for_install: false,
                record_version: 1,
                key_id_hex: "deadbeef".to_string(),
                state,
                stale_pending: false,
                categories: Vec::new(),
                created_by: None,
                plan_tier: None,
                provider_ids: Vec::new(),
                gateway: None,
            },
        )
    }

    #[test]
    fn empty_vault_is_ok() {
        let h = VaultHealth::summarize(&[], 0, false);
        assert_eq!(h.status, VaultHealthStatus::Ok);
        assert_eq!(h.credentials_total, 0);
        assert!(h.store_readable);
    }

    #[test]
    fn all_active_is_ok() {
        let metas = vec![meta(RecordState::Active), meta(RecordState::Active)];
        let h = VaultHealth::summarize(&metas, 0, false);
        assert_eq!(h.status, VaultHealthStatus::Ok);
        assert_eq!(h.active, 2);
    }

    #[test]
    fn a_needs_reauth_credential_is_degraded_never_failing() {
        let metas = vec![
            meta_id("apikey:openai", RecordState::Active),
            meta_id("oauth:google", RecordState::NeedsReauth),
        ];
        let h = VaultHealth::summarize(&metas, 0, false);
        // The load-bearing invariant: one credential needing re-auth must NOT
        // escalate to `failing` (which would restart-flap a serving vault).
        assert_eq!(h.status, VaultHealthStatus::Degraded);
        assert_eq!(h.active, 1);
        assert_eq!(h.needs_reauth, 1);
        // And it NAMES which credential, so the alert is actionable in one read.
        assert_eq!(h.needs_reauth_ids, vec!["oauth:google".to_string()]);
        assert!(h.corrupt_ids.is_empty());
    }

    #[test]
    fn an_mcp_login_without_renewal_needs_a_sign_in_when_it_has_ended_and_not_before() {
        const END: i64 = 1_924_992_000_000;
        let (id, mut row) = meta_id("oauth:mcp:mcp.example.test", RecordState::Active);
        row.token_ends_at_ms = Some(END);
        row.refresh_adapter = Some("mcp".into());
        row.resource = Some("https://mcp.example.test/mcp".into());
        let metas = [(id.clone(), row)];
        let before = VaultHealth::summarize_at(&metas, 0, false, END - 1);
        assert_eq!(before.status, VaultHealthStatus::Ok);
        assert_eq!((before.active, before.token_ends_soon), (1, 0));
        let ended = VaultHealth::summarize_at(&metas, 0, false, END);
        assert_eq!(ended.status, VaultHealthStatus::Degraded);
        assert_eq!((ended.active, ended.token_ends_soon), (0, 0));
        assert_eq!(ended.needs_reauth_ids, [id]);
    }

    /// Health follows the adapter's name alone. A read opens the record and asks the adapter.
    /// Both must come to the same decision.
    #[test]
    fn every_adapter_ends_a_login_as_the_name_alone_says() {
        use crate::refresh_adapters::{registered_refresh_adapters, Renewal};

        let mut with_an_end = Vec::new();
        for adapter in registered_refresh_adapters(Default::default()) {
            for refresh_token in ["", "access"] {
                let login = crate::oauth::OAuthCredential {
                    access_token: "access".to_owned().into(),
                    refresh_token: refresh_token.to_owned().into(),
                    expires_at_ms: Some(1),
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: Vec::new(),
                };
                let name = adapter.name();
                let over = match adapter.renewal(&login) {
                    Renewal::SignInAgainAt(_) => true,
                    Renewal::UntilReported(Some(_)) => false,
                    Renewal::Renewable | Renewal::UntilReported(None) => continue,
                };
                assert_eq!(over_at_its_end(Some(name)), over, "{name}");
                with_an_end.push(name.to_owned());
            }
        }
        for name in ["anthropic", "devin", "digitalocean", "mcp"] {
            assert!(with_an_end.contains(&name.to_owned()), "{name}");
        }
        for not_a_login in [None, Some("")] {
            assert!(!over_at_its_end(not_a_login));
        }
    }

    #[test]
    fn an_id_fits_only_a_record_that_the_vault_has_looked_at_and_that_is_from_its_provider() {
        for provider in crate::LOGIN_PROVIDERS {
            let adapter = Some(provider.adapter_name);
            let id = match provider.key {
                "snowflake" => "oauth:snowflake:acct-1:work",
                _ => provider.default_id,
            };
            assert!(id_fits_the_record(id, adapter), "{id}");
            assert!(!id_fits_the_record(id, None), "{id}");
            assert_eq!(id_fits_the_record(id, Some("")), id.starts_with("apikey:"));
            assert!(!id_fits_the_record("a name of my own", adapter), "{id}");
        }
        // These name the right provider, but its sign-in can't save under them.
        for (id, adapter) in [
            ("devin:work", "devin"),
            ("oauth:devin:one:two", "devin"),
            ("oauth:snowflake", "snowflake"),
        ] {
            assert!(!id_fits_the_record(id, Some(adapter)), "{id}");
        }
        assert!(id_fits_the_record("apikey:exa:work", Some("")));
        assert!(!id_fits_the_record("apikey:exa:work", None));
        assert!(!id_fits_the_record("apikey:exa:work", Some("devin")));
        assert!(!id_fits_the_record("dsn:warehouse", Some("")));
        assert!(!id_fits_the_record("oauth:digitalocean", Some("devin")));
    }

    #[test]
    fn an_id_names_another_provider_only_when_it_names_one_that_the_login_is_not_from() {
        for (id, adapter) in [
            ("oauth:digitalocean:work", "devin"),
            ("oauth:devin", "anthropic"),
            ("oauth:anthropic:work", "digitalocean"),
            ("devin:work", "digitalocean"),
            ("chatgpt:openai", "xai"),
        ] {
            assert!(id_names_another_provider(id, adapter), "{id} {adapter}");
        }
        for (id, adapter) in [
            ("oauth:devin:work", "devin"),
            ("devin:work", "devin"),
            ("chatgpt:openai:work", "openai"),
            ("oauth:mcp:mcp.example.test", "mcp"),
            ("a name of my own", "devin"),
            ("oauth:devinci", "devin"),
        ] {
            assert!(!id_names_another_provider(id, adapter), "{id} {adapter}");
        }
        assert_eq!(provider_of_adapter("devin").unwrap().key, "devin");
        for adapter in ["hosted-mcp", "no such adapter"] {
            assert!(provider_of_adapter(adapter).is_none(), "{adapter}");
        }
    }

    #[test]
    fn a_devin_or_digitalocean_login_needs_a_sign_in_when_it_has_ended_and_not_before() {
        const END: i64 = 1_924_992_000_000;
        for (id, adapter) in [
            ("oauth:devin", "devin"),
            ("oauth:digitalocean:work", "digitalocean"),
            ("a name of my own", "devin"),
        ] {
            let (id, mut row) = meta_id(id, RecordState::Active);
            row.token_ends_at_ms = Some(END);
            row.refresh_adapter = Some(adapter.into());
            let metas = [(id.clone(), row)];
            let before = VaultHealth::summarize_at(&metas, 0, false, END - 1);
            assert_eq!(before.status, VaultHealthStatus::Ok);
            assert_eq!((before.active, before.token_ends_soon), (1, 0));
            let ended = VaultHealth::summarize_at(&metas, 0, false, END);
            assert_eq!(ended.status, VaultHealthStatus::Degraded);
            assert_eq!((ended.active, ended.token_ends_soon), (0, 0));
            assert_eq!(
                ended.ids_without_provider.contains(&id),
                id == "a name of my own"
            );
            assert_eq!(ended.needs_reauth_ids, [id]);
        }
    }

    #[test]
    fn a_retired_credential_is_visible_without_degrading_health() {
        let metas = vec![
            meta_id("apikey:active", RecordState::Active),
            meta_id("apikey:parked", RecordState::Retired),
        ];
        let h = VaultHealth::summarize(&metas, 0, false);
        assert_eq!(h.status, VaultHealthStatus::Ok);
        assert_eq!(h.active, 1);
        assert_eq!(h.retired, 1);
        assert_eq!(h.retired_ids, vec!["apikey:parked".to_string()]);
        assert!(h.needs_reauth_ids.is_empty());
        assert!(h.corrupt_ids.is_empty());
    }

    #[test]
    fn a_corrupt_record_is_degraded() {
        let metas = vec![meta(RecordState::Active), meta(RecordState::Corrupt)];
        let h = VaultHealth::summarize(&metas, 0, false);
        assert_eq!(h.status, VaultHealthStatus::Degraded);
        assert_eq!(h.corrupt, 1);
    }

    #[test]
    fn open_intents_are_carried_but_do_not_change_status() {
        // An in-flight refresh holds an intent open; that alone is healthy.
        let metas = vec![meta(RecordState::Active)];
        let h = VaultHealth::summarize(&metas, 3, false);
        assert_eq!(h.status, VaultHealthStatus::Ok);
        assert_eq!(h.open_intents, Some(3));
    }

    #[test]
    fn fenced_out_is_failing_even_when_readable_rows_look_active() {
        // A superseded daemon still reads its stale rows fine (all Active), but it
        // lost the lease — it must report Failing, outranking the healthy-looking
        // per-record state.
        let metas = vec![meta(RecordState::Active), meta(RecordState::Active)];
        let h = VaultHealth::summarize(&metas, 0, true);
        assert_eq!(h.status, VaultHealthStatus::Failing);
        assert!(h.fenced_out);
        assert!(h.store_readable);
    }

    /// Each id bucket lists every id up to the cap and stops exactly there, while its
    /// count keeps the true total. Driven at the cap and one past it for every bucket,
    /// because each bucket has its own comparison and a cap that drifts by one in a
    /// single bucket would otherwise go unnoticed.
    #[test]
    fn id_lists_hold_the_cap_and_drop_only_the_id_past_it() {
        for state in [
            RecordState::NeedsReauth,
            RecordState::Retired,
            RecordState::Corrupt,
        ] {
            let ids: Vec<String> = (0..=MAX_LISTED_IDS).map(|i| format!("id-{i}")).collect();
            let bucket = |h: &VaultHealth| match state {
                RecordState::NeedsReauth => (h.needs_reauth, h.needs_reauth_ids.clone()),
                RecordState::Retired => (h.retired, h.retired_ids.clone()),
                RecordState::Corrupt => (h.corrupt, h.corrupt_ids.clone()),
                RecordState::Active => unreachable!("active records are never listed"),
            };

            let at_cap: Vec<_> = ids[..MAX_LISTED_IDS]
                .iter()
                .map(|id| meta_id(id, state))
                .collect();
            let (count, listed) = bucket(&VaultHealth::summarize(&at_cap, 0, false));
            assert_eq!(count, MAX_LISTED_IDS, "{state:?}: count at the cap");
            assert_eq!(
                listed,
                ids[..MAX_LISTED_IDS].to_vec(),
                "{state:?}: every id up to the cap is listed"
            );

            let past_cap: Vec<_> = ids.iter().map(|id| meta_id(id, state)).collect();
            let (count, listed) = bucket(&VaultHealth::summarize(&past_cap, 0, false));
            assert_eq!(
                count,
                MAX_LISTED_IDS + 1,
                "{state:?}: the count stays the true total past the cap"
            );
            assert_eq!(
                listed,
                ids[..MAX_LISTED_IDS].to_vec(),
                "{state:?}: the id one past the cap is dropped from the list"
            );
        }
    }

    #[test]
    fn health_id_samples_respect_encoded_bytes_without_losing_counts() {
        let huge = "é".repeat(9_000);
        let escaped = "\"".repeat(9_000);
        let metas = [
            meta_id(&huge, RecordState::NeedsReauth),
            meta_id(&escaped, RecordState::Corrupt),
            meta_id("oauth:actionable", RecordState::NeedsReauth),
        ];
        let health = VaultHealth::summarize(&metas, 0, false);
        assert_eq!(health.needs_reauth, 2);
        assert_eq!(health.corrupt, 1);
        assert_eq!(health.needs_reauth_ids, ["oauth:actionable"]);
        assert!(health.corrupt_ids.is_empty());
    }

    #[test]
    fn health_accepts_an_id_at_the_encoded_byte_budget_but_not_one_byte_more() {
        // Quotes are encoded as two bytes each, plus two outer quotes and a comma.
        let mut id = "\"".repeat((MAX_LISTED_ID_BYTES - 3) / 2);
        id.push('a');
        let accepted = VaultHealth::summarize(&[meta_id(&id, RecordState::Corrupt)], 0, false);
        assert_eq!(accepted.corrupt_ids, [id.clone()]);
        id.push('b');
        let refused = VaultHealth::summarize(&[meta_id(&id, RecordState::Corrupt)], 0, false);
        assert_eq!(refused.corrupt, 1);
        assert!(refused.corrupt_ids.is_empty());
    }

    #[test]
    fn unreadable_store_is_failing() {
        let h = VaultHealth::unreadable();
        assert_eq!(h.status, VaultHealthStatus::Failing);
        assert!(!h.store_readable);
    }
}
