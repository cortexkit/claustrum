use super::super::{
    bump_grants_generation_tx, create_read_grant_audited_tx,
    credentials::remove_credential_rows_tx,
    get_sql_uint,
    github_app_store::{github_app_companion_id, webhook_is_pending},
    now_ms, AuditCtx, GrantOperation, GrantProvenance, SelectorKind,
};
use super::*;
use crate::{
    agent_policy::{valid_app_slug, valid_github_app_agent},
    audit::{AuditOp, AuditRecord},
    record::{CredentialKind, RecordState, VaultRecord},
    refresh_adapters::github_app::GithubAppAdapter,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct App {
    pub agent: String,
    pub app_id: String,
    slug: String,
    attested_at: i64,
    relay_slot: Option<String>,
    pub record: Record,
    companion: Option<Record>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub id: String,
    incarnation: String,
    created_at: i64,
    state: String,
    body: VaultRecord,
}

impl App {
    fn key_digest(&self) -> Option<String> {
        let oauth = self.record.body.oauth.as_ref()?;
        Some(sha256_hex_of_bytes(oauth.refresh_token.expose().as_bytes()))
    }

    pub(super) fn valid(&self) -> bool {
        self.app_id
            .parse::<u64>()
            .is_ok_and(|id| id > 0 && id.to_string() == self.app_id)
            && valid_github_app_agent(&self.agent)
            && valid_app_slug(&self.slug)
            && self.record.id.strip_prefix("github_app:") == Some(self.slug.as_str())
            && self.record.valid()
            && self.record.body.kind == CredentialKind::Oauth
            && self.record.body.refresh_adapter.as_deref() == Some("github_app")
            && self.record.body.oauth.as_ref().is_some_and(|oauth| {
                oauth
                    .client_id
                    .as_ref()
                    .is_some_and(|client| !client.is_empty())
                    && GithubAppAdapter::valid_private_key_pem(oauth.refresh_token.expose())
            })
            && match (&self.relay_slot, &self.companion) {
                (Some(slot), Some(companion)) => {
                    !slot.is_empty()
                        && companion.valid()
                        && companion.id == github_app_companion_id(&self.slug)
                        && webhook_is_pending(&companion.body).is_some()
                }
                (None, None) => true,
                _ => false,
            }
    }

    pub(super) fn rotation_pending(&self) -> bool {
        self.companion
            .as_ref()
            .is_some_and(|record| webhook_is_pending(&record.body) == Some(true))
    }
}

impl Record {
    fn valid(&self) -> bool {
        cortexkit_role_agent_data::refs::is_session_ref(&self.incarnation)
            && self.body.record_version > 0
            && i64::try_from(self.body.record_version).is_ok()
            && RecordState::from_str(&self.state) != RecordState::Corrupt
    }
}

pub(super) fn snapshot(
    store: &EncryptedStore,
    conn: &Connection,
    agent: &str,
) -> rusqlite::Result<Option<(App, bool)>> {
    let binding = conn
        .query_row(
            "SELECT credential_id, github_app_id, github_app_slug, github_app_created_at_ms,
                github_app_relay_slot, github_app_install_pending
           FROM credentials WHERE github_app_agent = ?1",
            [agent],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get(1)?,
                    r.get::<_, String>(2)?,
                    r.get(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((id, app_id, slug, attested_at, relay_slot, pending)) = binding else {
        return Ok(None);
    };
    let record = read_record(store, conn, &id)?.ok_or(rusqlite::Error::InvalidQuery)?;
    let companion = if relay_slot.is_some() {
        Some(
            read_record(store, conn, &github_app_companion_id(&slug))?
                .ok_or(rusqlite::Error::InvalidQuery)?,
        )
    } else {
        None
    };
    let app = App {
        agent: agent.into(),
        app_id,
        slug,
        attested_at,
        relay_slot,
        record,
        companion,
    };
    if !app.valid() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(Some((app, pending)))
}

fn read_record(
    store: &EncryptedStore,
    conn: &Connection,
    id: &str,
) -> rusqlite::Result<Option<Record>> {
    let row = conn
        .query_row(
            "SELECT incarnation, created_at_ms, state, record_version, envelope
           FROM credentials WHERE credential_id = ?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    get_sql_uint(r, 3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?;
    row.map(|(incarnation, created_at, state, version, blob)| {
        let bytes = envelope::open(
            &store.key,
            &blob,
            &RecordBinding {
                credential_id: id,
                record_version: version,
            },
        )
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let body = VaultRecord::decode(&bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if body.record_version != version {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Record {
            id: id.into(),
            incarnation,
            created_at,
            state,
            body,
        })
    })
    .transpose()
}

pub(super) fn conflict(
    conn: &Connection,
    local: Option<&App>,
    incoming: Option<&App>,
) -> rusqlite::Result<Option<&'static str>> {
    let Some(incoming) = incoming else {
        return Ok(
            local.map(|_| "A local GitHub App is bound to this Fonso but is absent from the cut.")
        );
    };
    if local.is_some_and(|local| {
        local.app_id != incoming.app_id || local.key_digest() != incoming.key_digest()
    }) {
        return Ok(Some("The local GitHub App ID or key differs from the cut."));
    }
    let local_id = local.map(|app| app.record.id.as_str());
    let local_companion = local
        .and_then(|app| app.companion.as_ref())
        .map(|r| r.id.as_str());
    let id_taken: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id IN (?1, ?2)
                       AND credential_id IS NOT ?3 AND credential_id IS NOT ?4)
             OR EXISTS(SELECT 1 FROM remote_records WHERE credential_id IN (?1, ?2))",
        params![
            incoming.record.id,
            github_app_companion_id(&incoming.slug),
            local_id,
            local_companion
        ],
        |r| r.get(0),
    )?;
    Ok(id_taken.then_some(
        "The incoming GitHub App slug is already held by another local or remote record.",
    ))
}

fn restore_record(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    record: &Record,
) -> rusqlite::Result<()> {
    let now = now_ms();
    store
        .insert_prepared_record_in_tx(tx, &record.id, &record.body, now, Some(&[]))?
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    tx.execute(
        "UPDATE credentials SET incarnation = ?2, created_at_ms = ?3, state = ?4
          WHERE credential_id = ?1",
        params![
            record.id,
            record.incarnation,
            record.created_at,
            record.state
        ],
    )?;
    Ok(())
}

pub(super) fn install(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    cut: &str,
    app: &App,
) -> rusqlite::Result<()> {
    restore_record(store, tx, &app.record)?;
    tx.execute(
        "UPDATE credentials SET github_app_id = ?2, github_app_slug = ?3,
             github_app_created_at_ms = ?4, github_app_agent = ?5, github_app_relay_slot = ?6
           WHERE credential_id = ?1",
        params![
            app.record.id,
            app.app_id,
            app.slug,
            app.attested_at,
            app.agent,
            app.relay_slot
        ],
    )?;
    if let Some(companion) = &app.companion {
        restore_record(store, tx, companion)?;
    }
    let actor = actor(cut);
    create_read_grant_audited_tx(
        tx,
        &store.audit_key,
        "reserved",
        "plexus",
        SelectorKind::Exact,
        &app.record.id,
        GrantOperation::PolicyToken,
        now_ms(),
        GrantProvenance::BuiltInDefault,
        AuditCtx::route_admin(AuditOp::GrantCreate, &actor),
    )?;
    audit(store, tx, &app.record.id, cut, AuditOp::AgentMoveIn)
}

pub(super) fn delete(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    id: &str,
) -> rusqlite::Result<()> {
    let companion = super::super::github_app_store::managed_github_app_companion(tx, id)?;
    for id in companion.as_deref().into_iter().chain([id]) {
        remove_credential_rows_tx(store, tx, id)?;
        if tx.execute(
            "DELETE FROM read_grants WHERE selector_kind = 'exact' AND selector = ?1",
            [id],
        )? > 0
        {
            bump_grants_generation_tx(tx)?;
        }
    }
    Ok(())
}

fn actor(cut: &str) -> String {
    format!("reserved:entorhinal/cut:{cut}")
}

pub(super) fn audit(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    id: &str,
    cut: &str,
    op: AuditOp,
) -> rusqlite::Result<()> {
    super::super::append_audit_tx(
        tx,
        &store.audit_key,
        &AuditRecord {
            op,
            credential_id: Some(id.into()),
            payload_hash: None,
            actor: actor(cut),
            alarm: None,
        },
    )?;
    Ok(())
}
