use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use zeroize::Zeroizing;

use super::store_agent_secrets::serving_home_role_conn;
use super::{
    append_audit_tx, create_read_grant_audited_tx, grant_install_ms, hex32, now_ms,
    write_token_end_tx, AuditCtx, AuditOp, AuditRecord, EncryptedStore, GrantOperation,
    GrantProvenance, SelectorKind, StoreOpError, StoredRead,
};
use crate::agent_policy::{
    github_vocabulary::release_kinds, valid_app_slug, valid_github_app_agent, Kind,
};
use crate::oauth::OAuthCredential;
use crate::record::{CredentialKind, VaultRecord};
use crate::refresh_adapters::github_app::{GithubAppAdapter, ADAPTER_NAME};
use crate::secret::SecretString;

pub(super) const AGENT_EXISTS: &str =
    "github_app_agent_exists: this Fonso already has a GitHub App";
const COMPANION_PREFIX: &str = "opaque:github-app-webhook:";
const INSTALL_PENDING_SCHEMA: u32 = 66;

pub(super) fn github_app_operator_role(conn: &Connection) -> Result<(), StoreOpError> {
    match super::policy_token::serving_role(conn) {
        Ok(()) => Ok(()),
        Err(super::PolicyTokenError::NotFound) => match serving_home_role_conn(conn) {
            super::SecretHomeRole::Remote { home_member } => {
                Err(StoreOpError::SecretHomeElsewhere { home_member })
            }
            super::SecretHomeRole::RemoteSetupIncomplete { self_member } => {
                Err(StoreOpError::SecretRemoteSetupIncomplete {
                    remedy_member: self_member,
                })
            }
            _ => Err(StoreOpError::NotFound),
        },
        Err(_) => Err(StoreOpError::Store(
            "could not read the GitHub App serving role".into(),
        )),
    }
}

pub(super) fn install_pending_column(schema: u32) -> &'static str {
    if schema >= INSTALL_PENDING_SCHEMA {
        "github_app_install_pending"
    } else {
        "0"
    }
}

pub fn is_github_app_companion_id(id: &str) -> bool {
    id.starts_with(COMPANION_PREFIX)
}

pub(super) fn github_app_companion_id(slug: &str) -> String {
    format!("{COMPANION_PREFIX}{slug}")
}

pub(super) fn github_app_companion_slug(id: &str) -> Option<&str> {
    id.strip_prefix(COMPANION_PREFIX)
}

pub(super) fn webhook_is_pending(record: &VaultRecord) -> Option<bool> {
    if record.kind != CredentialKind::Opaque {
        return None;
    }
    let webhook: WebhookRecord = serde_json::from_slice(record.payload.expose()).ok()?;
    if webhook.current.expose().is_empty()
        || webhook.pending_put_confirmed && webhook.pending.is_none()
        || webhook
            .pending
            .as_ref()
            .is_some_and(|secret| secret.expose().is_empty())
    {
        return None;
    }
    Some(webhook.pending.is_some())
}

pub fn check_github_app_companion_id(id: &str) -> Result<(), StoreOpError> {
    if is_github_app_companion_id(id) {
        return Err(StoreOpError::GitHubAppCompanionProtected);
    }
    Ok(())
}

/// The locally recorded App identity a read or list grant can disclose.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ListedGitHubApp {
    pub app_id: String,
    pub slug: String,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<GitHubAppAttestation>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "created_by")]
pub enum GitHubAppAttestation {
    /// The vault attests the owner: from creating the App, or from the signed policy
    /// for an App saved by hand. `created_at_ms` is when the vault recorded it.
    #[serde(rename = "vault")]
    Vault { created_at_ms: i64, agent: String },
}

/// Read this before clearing an App's attestation in the same transaction.
/// A matching id alone is not evidence that a legacy record belongs to the App.
pub(super) fn managed_github_app_companion(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> rusqlite::Result<Option<String>> {
    let Some(slug) = id.strip_prefix("github_app:") else {
        return Ok(None);
    };
    if super::read_schema_version(tx)? < super::POLICY_ROOT_SCHEMA_VERSION {
        return Ok(None);
    }
    let managed = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 \
                        AND github_app_created_at_ms IS NOT NULL AND github_app_relay_slot IS NOT NULL)",
        [id],
        |row| row.get::<_, bool>(0),
    )?;
    Ok(managed.then(|| format!("{COMPANION_PREFIX}{slug}")))
}

pub(super) fn github_app_agent_exists_conn(
    conn: &Connection,
    agent: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE github_app_agent = ?1)",
        [agent],
        |row| row.get(0),
    )
}

pub(super) fn github_app_for_agent_conn(
    conn: &Connection,
    agent: &str,
) -> rusqlite::Result<Option<GitHubAppForAgent>> {
    conn.query_row(
        "SELECT credential_id, github_app_install_pending FROM credentials WHERE github_app_agent = ?1",
        [agent],
        |row| Ok(GitHubAppForAgent { id: row.get(0)?, pending: row.get(1)? }),
    )
    .optional()
}

/// Material from a validated GitHub manifest conversion. The relay slot and the
/// webhook secret, when present, belong to the same conversion.
pub struct GitHubAppCreation<'a> {
    pub slug: &'a str,
    pub app_id: u64,
    pub agent: &'a str,
    pub pem: &'a SecretString,
    pub client_id: &'a str,
    pub relay: Option<(&'a str, &'a SecretString)>,
}

pub struct GitHubAppForAgent {
    pub id: String,
    pub pending: bool,
}

/// An App that waits for a person to install it at GitHub.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct WaitingGitHubApp {
    pub id: String,
    pub agent: String,
    pub created_at_ms: i64,
}

pub struct GitHubAppInstallMaterial {
    pub id: String,
    pub slug: String,
    pub app_id: u64,
    pub oauth: OAuthCredential,
    incarnation: String,
    version: u64,
}

impl EncryptedStore {
    pub(crate) fn prepare_github_app_manifest(
        &self,
        agent: &str,
        machine: Option<&str>,
    ) -> Result<serde_json::Value, StoreOpError> {
        if !valid_github_app_agent(agent) {
            return Err(StoreOpError::Encode(
                "agent_invalid: expected agent_ followed by 8 or 16 lowercase hex digits".into(),
            ));
        }
        let (app, card_refusal) = self
            .store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                github_app_operator_role(&tx).map_err(|_| rusqlite::Error::InvalidQuery)?;
                let app = github_app_for_agent_conn(&tx, agent)?;
                let card_refusal = if app.is_some() {
                    None
                } else {
                    card_refusal(self, &tx, machine)?
                };
                tx.commit()?;
                Ok((app, card_refusal))
            })
            .map_err(|_| manifest_policy_unavailable())?;
        if let Some(app) = app {
            let slug = app
                .id
                .strip_prefix("github_app:")
                .ok_or_else(manifest_policy_unavailable)?;
            return Ok(serde_json::json!({
                "status": if app.pending { "pending" } else { "installed" },
                "slug": slug,
            }));
        }
        if let Some(refusal) = card_refusal {
            return Err(StoreOpError::Encode(refusal.into()));
        }
        let kinds = release_kinds().ok_or_else(manifest_policy_unavailable)?;

        Ok(serde_json::json!({
            "status": "absent",
            "default_permissions": github_app_manifest_permissions(kinds),
            "default_events": ["issues", "issue_comment", "pull_request", "pull_request_review",
                "pull_request_review_comment", "release", "workflow_job", "workflow_run"],
        }))
    }

    pub fn check_github_app_operator_role(&self) -> Result<(), StoreOpError> {
        self.store
            .with_read(|conn| Ok(github_app_operator_role(conn)))?
    }
    /// Open only the material needed to sign an App JWT. A vault-created App has
    /// no installation token yet, and a failed open must not quarantine the row.
    pub(super) fn open_github_app_material(
        &self,
        id: &str,
        version: u64,
        blob: &[u8],
    ) -> Result<Option<OAuthCredential>, StoreOpError> {
        let bytes = super::envelope::open(
            &self.key,
            blob,
            &super::RecordBinding {
                credential_id: id,
                record_version: version,
            },
        )
        .map_err(StoreOpError::Decrypt)?;
        let record = VaultRecord::decode(&bytes)
            .map_err(|error| StoreOpError::Corrupt(error.to_string()))?;
        if record.kind != CredentialKind::Oauth
            || record.refresh_adapter.as_deref() != Some(ADAPTER_NAME)
        {
            return Ok(None);
        }
        Ok(record.oauth.filter(|oauth| {
            oauth.client_id.as_ref().is_some_and(|id| !id.is_empty())
                && GithubAppAdapter::valid_private_key_pem(oauth.refresh_token.expose())
        }))
    }

    /// Model a row deposited before the webhook companion namespace was reserved.
    #[cfg(any(test, feature = "test-support"))]
    pub fn put_legacy_github_app_companion_for_tests(
        &self,
        id: &str,
        record: &VaultRecord,
    ) -> Result<(), StoreOpError> {
        assert!(is_github_app_companion_id(id));
        self.fenced_write_or_refuse(|tx| {
            self.create_audited_in_tx(
                tx,
                id,
                record,
                crate::audit::AuditCtx::admin(AuditOp::Put),
                now_ms(),
            )
        })
    }

    /// Check all states, including invalidated Apps, before consuming a GitHub code.
    pub fn github_app_agent_exists(&self, agent: &str) -> Result<bool, StoreOpError> {
        Ok(self
            .store
            .with_conn(|conn| github_app_agent_exists_conn(conn, agent))?)
    }

    /// Check the cut before consuming a one-use GitHub manifest code.
    pub fn github_app_creation_check(&self, agent: &str) -> Result<bool, StoreOpError> {
        self.store.with_read(|conn| {
            if let Err(error) = super::agent_moves::check_conversion(conn, agent) {
                return Ok(Err(error));
            }
            Ok(github_app_agent_exists_conn(conn, agent).map_err(super::store_sql_error))
        })?
    }

    pub fn github_app_rotation_check(&self, slug: &str) -> Result<(), StoreOpError> {
        self.store.with_read(|conn| {
            Ok(super::agent_moves::check_app_mutation(
                conn,
                &format!("github_app:{slug}"),
            ))
        })?
    }

    pub fn github_app_for_agent(&self, agent: &str) -> Result<GitHubAppForAgent, StoreOpError> {
        self.store
            .with_read(|conn| github_app_for_agent_conn(conn, agent))?
            .ok_or(StoreOpError::NotFound)
    }

    /// Whether this vault still has a record of an App, in any state. `ids` are the
    /// credential ids the App may be saved under. A record whose App id was never learned
    /// counts too: it can be that App.
    pub fn github_app_held(&self, app_id: u64, ids: [&str; 2]) -> Result<bool, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE github_app_id = ?1 \
                     OR (credential_id IN (?2, ?3) AND github_app_id IS NULL)) \
                 OR EXISTS(SELECT 1 FROM remote_records WHERE credential_id IN (?2, ?3))",
                params![app_id.to_string(), ids[0], ids[1]],
                |row| row.get(0),
            )
        })?)
    }

    /// The Fonso recorded for a GitHub App and the App's id at GitHub.
    pub fn github_app_recorded_fonso(
        &self,
        id: &str,
    ) -> Result<Option<(String, u64)>, StoreOpError> {
        let row = self.store.with_read(|conn| {
            conn.query_row(
                "SELECT github_app_agent, github_app_id FROM credentials WHERE credential_id = ?1 \
                 AND github_app_agent IS NOT NULL AND github_app_id IS NOT NULL",
                [id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
        })?;
        Ok(row.and_then(|(agent, app_id)| Some((agent, app_id.parse().ok()?))))
    }

    /// Only a published, vault-attested App held on this computer counts.
    pub fn github_app_present(&self, app_id: u64) -> Result<bool, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            conn.query_row(
                "SELECT COUNT(*) = 1 FROM (
                    SELECT 1 FROM credentials
                     WHERE github_app_id = ?1 AND state = 'active'
                       AND credential_id = 'github_app:' || github_app_slug
                       AND github_app_created_at_ms IS NOT NULL AND github_app_agent IS NOT NULL
                       AND github_app_install_pending = 0
                     LIMIT 2
                )",
                [app_id.to_string()],
                |row| row.get(0),
            )
        })?)
    }

    /// The Apps this vault created whose installation it hasn't seen yet.
    pub fn github_apps_waiting_for_install(&self) -> Result<Vec<WaitingGitHubApp>, StoreOpError> {
        self.github_apps_by_installation(true)
    }

    /// The Apps this vault holds for a Fonso whose installation it has seen. Whether Agents and
    /// Projects also knows them as the Fonso's bot isn't stored here.
    pub fn github_apps_installed(&self) -> Result<Vec<WaitingGitHubApp>, StoreOpError> {
        self.github_apps_by_installation(false)
    }

    fn github_apps_by_installation(
        &self,
        pending: bool,
    ) -> Result<Vec<WaitingGitHubApp>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            conn.prepare(
                "SELECT credential_id, github_app_agent, COALESCE(github_app_created_at_ms, 0) \
                   FROM credentials WHERE github_app_install_pending = ?1 \
                    AND github_app_agent IS NOT NULL AND state IN ('active', 'needs_reauth') \
                  ORDER BY credential_id",
            )?
            .query_map([pending], |row| {
                Ok(WaitingGitHubApp {
                    id: row.get(0)?,
                    agent: row.get(1)?,
                    created_at_ms: row.get(2)?,
                })
            })?
            .collect()
        })?)
    }

    /// The install check can open an unpublished App's key only when the stored
    /// record identifies it as the App created for this agent.
    pub fn github_app_install_material(
        &self,
        id: &str,
        agent: &str,
    ) -> Result<GitHubAppInstallMaterial, StoreOpError> {
        let (slug, app_id, incarnation, version, envelope) = self
            .store
            .with_read(|conn| {
                conn.query_row(
                    "SELECT github_app_slug, github_app_id, incarnation, \
                        record_version, envelope FROM credentials WHERE credential_id = ?1 \
                        AND github_app_agent = ?2 AND state IN ('active', 'needs_reauth')",
                    params![id, agent],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get(2)?,
                            super::get_sql_uint(row, 3)?,
                            row.get::<_, Vec<u8>>(4)?,
                        ))
                    },
                )
                .optional()
            })?
            .ok_or(StoreOpError::NotFound)?;
        let app_id = app_id
            .parse::<u64>()
            .ok()
            .filter(|id| *id != 0)
            .ok_or_else(invalid_webhook_record)?;
        if !valid_app_slug(&slug) || id.strip_prefix("github_app:") != Some(&slug) {
            return Err(invalid_webhook_record());
        }
        let oauth = self
            .open_github_app_material(id, version, &envelope)?
            .ok_or_else(invalid_webhook_record)?;
        Ok(GitHubAppInstallMaterial {
            id: id.into(),
            slug,
            app_id,
            oauth,
            incarnation,
            version,
        })
    }

    /// Publish this exact App after GitHub has confirmed an installation. The public
    /// view and its audit row change in the same commit, once only.
    pub fn publish_github_app_installation(
        &self,
        app: &GitHubAppInstallMaterial,
        agent: &str,
        actor: &str,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            if github_app_operator_role(tx).is_err() {
                return Ok(Err(StoreOpError::NotFound));
            }
            let pending = tx
                .query_row(
                    "SELECT github_app_install_pending FROM credentials WHERE credential_id=?1 \
                 AND github_app_agent=?2 AND incarnation=?3 AND record_version=?4",
                    params![app.id, agent, app.incarnation, app.version as i64],
                    |row| row.get::<_, bool>(0),
                )
                .optional()?;
            match pending {
                None => return Ok(Err(StoreOpError::NotFound)),
                Some(false) => return Ok(Ok(())),
                Some(true) => {}
            }
            tx.execute(
                "UPDATE credentials SET github_app_install_pending=0 WHERE credential_id=?1",
                [&app.id],
            )?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::GitHubAppInstalled,
                    credential_id: Some(app.id.clone()),
                    payload_hash: None,
                    actor: actor.into(),
                    alarm: None,
                },
            )?;
            Ok(Ok(()))
        })
    }

    /// Create the OAuth record, its agent association, optional webhook companion and
    /// Service Connections policy-token grant together.
    /// The caller holds the App lock through this write and the initial relay PUT.
    pub fn create_github_app_audited(
        &self,
        app: GitHubAppCreation<'_>,
        actor: &str,
    ) -> Result<(), StoreOpError> {
        self.create_github_app_in_state(app, actor, true)
    }

    /// Model a vault-created App that was already visible before installation tracking.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_visible_github_app_for_test(
        &self,
        app: GitHubAppCreation<'_>,
        actor: &str,
    ) -> Result<(), StoreOpError> {
        self.create_github_app_in_state(app, actor, false)
    }

    fn create_github_app_in_state(
        &self,
        app: GitHubAppCreation<'_>,
        actor: &str,
        pending: bool,
    ) -> Result<(), StoreOpError> {
        let GitHubAppCreation {
            slug,
            app_id,
            agent,
            pem,
            client_id,
            relay,
        } = app;
        if !valid_app_slug(slug)
            || !valid_github_app_agent(agent)
            || app_id == 0
            || client_id.is_empty()
        {
            return Err(StoreOpError::Encode(
                "invalid GitHub App conversion material".into(),
            ));
        }
        let id = format!("github_app:{slug}");
        let companion_id = format!("{COMPANION_PREFIX}{slug}");
        let oauth = OAuthCredential {
            access_token: String::new().into(),
            refresh_token: pem.clone(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: Some(client_id.into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        };
        let record = VaultRecord::new_oauth("operator", ADAPTER_NAME, oauth, Vec::new());
        let slot = relay.map(|(slot, _)| slot);
        let unencodable = |_| StoreOpError::Encode("could not encode GitHub App material".into());
        let companion = relay
            .map(|(_, secret)| {
                serde_json::to_vec(&WebhookRecord {
                    current: secret.clone(),
                    pending: None,
                    pending_put_confirmed: false,
                })
                .map(|payload| {
                    VaultRecord::new_static(CredentialKind::Opaque, "operator", payload, None)
                })
            })
            .transpose()
            .map_err(unencodable)?;
        let audit_input = Zeroizing::new(
            serde_json::to_vec(&(
                app_id,
                slug,
                agent,
                client_id,
                pem.expose(),
                slot,
                relay.map(|(_, secret)| secret.expose()),
            ))
            .map_err(unencodable)?,
        );
        let payload_hash = hex32(&crate::audit::payload_fingerprint(
            &self.audit_key,
            &audit_input,
        ));

        self.fenced_write_or_refuse(|tx| {
            if let Err(error) = github_app_operator_role(tx) {
                return Ok(Err(error));
            }
            if let Err(error) = super::agent_moves::check_agent_mutation(tx, agent) {
                return Ok(Err(error));
            }
            if let Err(error) = super::agent_moves::check_app_mutation(tx, &id) {
                return Ok(Err(error));
            }
            let id_taken: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id IN (?1, ?2)) \
                 OR EXISTS(SELECT 1 FROM remote_records WHERE credential_id IN (?1, ?2))",
                params![id, companion_id],
                |row| row.get(0),
            )?;
            if id_taken {
                return Ok(Err(StoreOpError::AlreadyExists));
            }
            // This read and the insert share one write transaction.
            // The unique index also prevents any other writer from duplicating an agent.
            if github_app_agent_exists_conn(tx, agent)? {
                return Ok(Err(StoreOpError::Encode(AGENT_EXISTS.into())));
            }
            let now = grant_install_ms();
            if let Err(error) = self.insert_new_record_in_tx(tx, &id, &record, now, None)? {
                return Ok(Err(error));
            }
            tx.execute(
                "UPDATE credentials SET github_app_id = ?2, github_app_slug = ?3, \
                 github_app_created_at_ms = ?4, github_app_agent = ?5, github_app_relay_slot = ?6, \
                 github_app_install_pending = ?7 \
                 WHERE credential_id = ?1",
                params![id, app_id.to_string(), slug, now, agent, slot, pending],
            )?;
            if let Some(companion) = &companion {
                if let Err(error) =
                    self.insert_new_record_in_tx(tx, &companion_id, companion, now, None)?
                {
                    return Ok(Err(error));
                }
            }
            // Service Connections mints narrowed GitHub tokens through policy_token. Use
            // the ordinary grant writer so a repeated tuple needs no new audit row.
            create_read_grant_audited_tx(
                tx,
                &self.audit_key,
                "reserved",
                "plexus",
                SelectorKind::Exact,
                &id,
                GrantOperation::PolicyToken,
                now,
                GrantProvenance::BuiltInDefault,
                AuditCtx::route_admin(AuditOp::GrantCreate, actor),
            )?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::GitHubAppCreateComplete,
                    credential_id: Some(id),
                    payload_hash: Some(payload_hash),
                    actor: actor.into(),
                    alarm: None,
                },
            )?;
            Ok(Ok(()))
        })
    }

    pub fn github_app_relay(&self, slug: &str) -> Result<GitHubAppRelay, GitHubAppRelayError> {
        use GitHubAppRelayError::{Inactive, NoRelay, NotFound, Store};
        let app = format!("github_app:{slug}");
        let companion_id = format!("{COMPANION_PREFIX}{slug}");
        let (state, app_incarnation, attested, slot, app_id) = self
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT state, incarnation, github_app_agent IS NOT NULL, \
                     github_app_relay_slot, github_app_id FROM credentials WHERE credential_id = ?1",
                    [&app],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, bool>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )
                .optional()
            })
            .map_err(|error| Store(error.into()))?
            .ok_or(NotFound)?;
        if state != "active" {
            return Err(Inactive);
        }
        let slot = slot.filter(|_| attested).ok_or(NoRelay)?;
        let app_id = app_id
            .filter(|id| {
                id.parse::<u64>()
                    .is_ok_and(|n| n > 0 && n.to_string() == *id)
            })
            .ok_or_else(|| Store(invalid_webhook_record()))?;
        // The App state is checked before opening either of the sealed records.
        let companion = self
            .get_with_stale_pending_and_digest(&companion_id)
            .map_err(Store)?;
        let webhook: WebhookRecord = serde_json::from_slice(companion.record.payload.expose())
            .map_err(|_| Store(invalid_webhook_record()))?;
        if companion.record.kind != CredentialKind::Opaque
            || webhook.current.expose().is_empty()
            || webhook.pending_put_confirmed && webhook.pending.is_none()
            || webhook
                .pending
                .as_ref()
                .is_some_and(|secret| secret.expose().is_empty())
        {
            return Err(Store(invalid_webhook_record()));
        }
        Ok(GitHubAppRelay {
            app,
            app_incarnation,
            app_id,
            slot,
            companion_id,
            companion,
            webhook,
        })
    }

    pub fn github_app_relay_oauth(
        &self,
        relay: &GitHubAppRelay,
    ) -> Result<OAuthCredential, StoreOpError> {
        let (version, envelope) =
            self.store
                .with_read(|conn| {
                    conn.query_row(
                "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1 \
                 AND incarnation = ?2 AND state = 'active' AND github_app_relay_slot = ?3",
                params![relay.app, relay.app_incarnation, relay.slot],
                |row| Ok((super::get_sql_uint(row, 0)?, row.get::<_, Vec<u8>>(1)?)),
            ).optional()
                })?
                .ok_or(StoreOpError::NotFound)?;
        self.open_github_app_material(&relay.app, version, &envelope)?
            .ok_or_else(invalid_webhook_record)
    }

    pub fn audit_github_app_relay_retry(
        &self,
        relay: &GitHubAppRelay,
        actor: &str,
    ) -> Result<(), StoreOpError> {
        let input = Zeroizing::new(
            serde_json::to_vec(&(&relay.app_id, &relay.slot, relay.current()))
                .map_err(|_| invalid_webhook_record())?,
        );
        self.append_audit(&AuditRecord {
            op: AuditOp::GitHubAppRelayRetry,
            credential_id: Some(relay.app.clone()),
            payload_hash: Some(hex32(&crate::audit::payload_fingerprint(
                &self.audit_key,
                &input,
            ))),
            actor: actor.into(),
            alarm: None,
        })?;
        Ok(())
    }

    pub fn rotate_github_app_webhook_audited(
        &self,
        relay: &mut GitHubAppRelay,
        step: WebhookRotation,
        actor: &str,
    ) -> Result<(), StoreOpError> {
        let mut webhook = relay.webhook.clone();
        match step {
            WebhookRotation::Stage(secret) if webhook.pending.is_none() => {
                webhook.pending = Some(secret);
            }
            WebhookRotation::ConfirmPut
                if webhook.pending.is_some() && !webhook.pending_put_confirmed =>
            {
                webhook.pending_put_confirmed = true;
            }
            WebhookRotation::Promote if webhook.pending_put_confirmed => {
                webhook.current = webhook.pending.take().ok_or_else(invalid_webhook_record)?;
                webhook.pending_put_confirmed = false;
            }
            _ => return Err(invalid_webhook_record()),
        }
        let mut record = relay.companion.record.clone();
        let previous_version = record.record_version;
        record.record_version = previous_version
            .checked_add(1)
            .ok_or_else(invalid_webhook_record)?;
        record.payload = serde_json::to_vec(&webhook)
            .map_err(|_| invalid_webhook_record())?
            .into();
        let blob = self.seal_record(&relay.companion_id, &record)?;
        let digest = hex32(&crate::audit::payload_fingerprint(
            &self.audit_key,
            record.payload.expose(),
        ));
        self.fenced_write_or_refuse(|tx| {
            if let Err(error) = super::agent_moves::check_app_mutation(tx, &relay.app) {
                return Ok(Err(error));
            }
            let changed = tx.execute(
                "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, updated_at_ms = ?5 \
                 WHERE credential_id = ?1 AND record_version = ?6 AND incarnation = ?7 AND state = 'active' \
                 AND EXISTS (SELECT 1 FROM credentials WHERE credential_id = ?8 AND incarnation = ?9 \
                             AND state = 'active' AND github_app_relay_slot = ?10)",
                params![
                    relay.companion_id, super::sql_i64(record.record_version)?, self.key_id.to_hex(), blob, now_ms(),
                    super::sql_i64(previous_version)?, relay.companion.incarnation, relay.app, relay.app_incarnation, relay.slot,
                ],
            )?;
            if changed != 1 {
                return Ok(Err(StoreOpError::CasMismatch));
            }
            write_token_end_tx(tx, &relay.companion_id, &record)?;
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: AuditOp::GitHubAppWebhookRotate,
                credential_id: Some(relay.app.clone()),
                payload_hash: Some(digest),
                actor: actor.into(),
                alarm: None,
            })?;
            Ok(Ok(()))
        })?;
        relay.companion.record = record;
        relay.webhook = webhook;
        Ok(())
    }
}

fn invalid_webhook_record() -> StoreOpError {
    StoreOpError::Encode("invalid GitHub App webhook state".into())
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct WebhookRecord {
    current: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<SecretString>,
    #[serde(default, skip_serializing_if = "is_false")]
    pending_put_confirmed: bool,
}

/// Relay state read under the full App ID's admin lock. Hold that lock until
/// the outbound operation and any corresponding audit or state write finish.
pub struct GitHubAppRelay {
    app: String,
    app_incarnation: String,
    pub app_id: String,
    pub slot: String,
    companion_id: String,
    companion: StoredRead,
    webhook: WebhookRecord,
}

impl GitHubAppRelay {
    pub fn current(&self) -> &SecretString {
        &self.webhook.current
    }

    pub fn pending(&self) -> Option<&SecretString> {
        self.webhook.pending.as_ref()
    }

    pub fn pending_put_confirmed(&self) -> bool {
        self.webhook.pending_put_confirmed
    }
}

pub enum GitHubAppRelayError {
    NotFound,
    Inactive,
    NoRelay,
    Store(StoreOpError),
}

/// Each transition replaces the sealed payload and appends its audit row together.
pub enum WebhookRotation {
    Stage(SecretString),
    ConfirmPut,
    Promote,
}

/// What a bot's approval card still lacks. Without a fleet
/// name or this computer's id no card can be written, so the new App would stay without
/// permission. An App that is already saved may still finish its installation.
fn card_refusal(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    machine: Option<&str>,
) -> rusqlite::Result<Option<&'static str>> {
    if machine.is_none() {
        return Ok(Some(
            "machine_id_missing: this computer has no id for an approval card yet",
        ));
    }
    let unnamed = super::fleet_records::FleetRecordTransaction::for_read(tx, store)
        .current_fleet()?
        .is_empty();
    Ok(unnamed.then_some("fleet_unnamed: Connected Devices has not named the fleet yet"))
}

fn manifest_policy_unavailable() -> StoreOpError {
    StoreOpError::Encode("policy_unavailable: could not read the serving GitHub policy".into())
}

fn github_app_manifest_permissions(kinds: &[Kind]) -> BTreeMap<&str, &str> {
    let mut permissions = BTreeMap::new();
    for credential in kinds.iter().filter_map(|kind| kind.credential.as_ref()) {
        for (name, level) in &credential.github_permissions {
            let existing = permissions.entry(name.as_str()).or_insert(level.as_str());
            if level == "admin" || (level == "write" && *existing == "read") {
                *existing = level.as_str();
            }
        }
    }
    permissions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::github_app::GithubAppIdentity;
    use crate::store::grant_provenance::{with_install_clock, writer_clock};
    use crate::store::taxonomy_tests::rig;

    #[test]
    fn github_app_installs_its_default_grant_with_the_writer_held() {
        let (root, store) = rig("github-app-new-policy-grant", 213);
        with_install_clock(writer_clock(&root.join("store.db"), 42), || {
            store.create_github_app_audited(
                GitHubAppCreation {
                    slug: "new-grant",
                    app_id: 17,
                    agent: "agent_0123456789abcdef",
                    pem: &SecretString::new("test-pem".into()),
                    client_id: "test-client",
                    relay: None,
                },
                "operator",
            )
        })
        .unwrap();
        let grant = store.with_raw_conn(|conn| {
            conn.query_row("SELECT provenance, created_at_ms FROM read_grants WHERE selector = 'github_app:new-grant'", [], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
        }).unwrap();
        assert_eq!(grant, ("built_in_default".into(), 42));
    }

    #[test]
    fn github_app_create_reuses_an_existing_service_connections_grant() {
        let (_dir, store) = rig("github-app-existing-policy-grant", 213);
        let id = "github_app:existing-grant";
        store
            .create_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Exact,
                id,
                GrantOperation::PolicyToken,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let pem = SecretString::new("test-pem".into());
        let create = || {
            store.create_github_app_audited(
                GitHubAppCreation {
                    slug: "existing-grant",
                    app_id: 17,
                    agent: "agent_0123456789abcdef",
                    pem: &pem,
                    client_id: "test-client",
                    relay: None,
                },
                "test",
            )
        };
        create().unwrap();
        assert!(matches!(create(), Err(StoreOpError::AlreadyExists)));
        let grants = store
            .list_read_grants()
            .unwrap()
            .into_iter()
            .filter(|grant| grant.selector == id)
            .count();
        assert_eq!(grants, 1);
        let grant_audits = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM audit_log WHERE op = 'grant_create'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap();
        assert_eq!(grant_audits, 1);
    }

    #[test]
    fn github_app_refresh_keeps_attested_identity_but_updates_hand_added_identity() {
        let (_dir, store) = rig("github-app-refresh-identity", 212);
        let id = "github_app:created-app";
        let agent = "agent_0123456789abcdef";
        let slot = "test-slot";
        store
            .create_visible_github_app_for_test(
                GitHubAppCreation {
                    slug: "created-app",
                    app_id: 9007199254740993,
                    agent,
                    pem: &"test-pem".to_owned().into(),
                    client_id: "test-client",
                    relay: Some((slot, &"webhook-test-secret".to_owned().into())),
                },
                "test",
            )
            .unwrap();
        let attestation = || {
            store
                .store
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT github_app_id, github_app_slug, github_app_created_at_ms, \
                                github_app_agent, github_app_relay_slot FROM credentials \
                         WHERE credential_id = ?1",
                        [id],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, String>(4)?,
                            ))
                        },
                    )
                })
                .unwrap()
        };
        let alleged_identity = GithubAppIdentity {
            app_id: "17".into(),
            slug: "other-app".into(),
        };
        let before = attestation();
        assert_eq!(before.0, "9007199254740993");
        assert_eq!(before.1, "created-app");
        assert_eq!(before.3, agent);
        assert_eq!(before.4, slot);

        let refresh = |credential_id: &str, identity: Option<&GithubAppIdentity>| {
            let mut record = store.get(credential_id).unwrap();
            let version = record.record_version;
            record.oauth.as_mut().unwrap().access_token = "new-test-token".to_owned().into();
            assert_eq!(
                store
                    .commit_refresh(
                        credential_id,
                        version,
                        &store.credential_incarnation(credential_id).unwrap(),
                        &record,
                        identity,
                    )
                    .unwrap(),
                version + 1,
            );
        };
        let different_id_only = GithubAppIdentity {
            app_id: alleged_identity.app_id.clone(),
            slug: "created-app".into(),
        };
        for identity in [None, Some(&different_id_only), Some(&alleged_identity)] {
            refresh(id, identity);
            assert_eq!(attestation(), before);
        }
        let hand_added = "github_app:hand-added";
        store.create(hand_added, &store.get(id).unwrap()).unwrap();
        assert!(store
            .list_read_grants()
            .unwrap()
            .iter()
            .all(|grant| grant.selector != hand_added));
        let hand_added_report = GithubAppIdentity {
            slug: "hand-added".into(),
            ..alleged_identity
        };
        refresh(hand_added, Some(&hand_added_report));
        let hand_added_identity = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT github_app_id, github_app_slug FROM credentials WHERE credential_id = ?1",
                    [hand_added],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
            })
            .unwrap();
        assert_eq!(hand_added_identity, ("17".into(), "hand-added".into()));
    }
}
