//! Operator answers supply defaults only for API-key services outside the catalog.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegisteredProvider {
    pub service: String,
    pub categories: Vec<String>,
    pub provider_ids: Vec<String>,
    pub created_at_ms: i64,
    pub hosts: Vec<String>,
    pub auth_header: Option<String>,
    pub auth_scheme: Option<String>,
    pub fusiform_provider_id: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct RegisteredProviderSettings {
    pub hosts: Vec<String>,
    pub auth_header: Option<String>,
    pub auth_scheme: Option<String>,
    pub fusiform_provider_id: Option<String>,
}

pub const MAX_REGISTERED_PROVIDER_HOSTS: usize = 8;

/// Lowercase HTTP token grammar shared by registry and gateway auth headers.
pub fn valid_provider_header_name(header: &str) -> bool {
    !header.is_empty()
        && header.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

/// Shared by CLI preflight and store writes. Admin ops arrive authenticated by a message
/// authentication code (MAC) over their exact bytes, so the store refuses a bad value
/// instead of normalizing it: a repaired value would no longer be the one the operator
/// authenticated.
pub fn validate_registered_provider_settings(
    settings: &RegisteredProviderSettings,
) -> Result<(), StoreOpError> {
    let invalid = |field: &str, value: String| {
        StoreOpError::Encode(format!("invalid provider {field}: {value}"))
    };
    let hosts = &settings.hosts;
    if hosts.len() > MAX_REGISTERED_PROVIDER_HOSTS {
        return Err(invalid("hosts (at most 8)", format!("{hosts:?}")));
    }
    for host in hosts {
        if host.is_empty()
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                    && label.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(invalid("host", format!("{host:?}")));
        }
    }
    if !hosts.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(invalid(
            "hosts (must be sorted and unique)",
            format!("{hosts:?}"),
        ));
    }
    match (
        hosts.is_empty(),
        &settings.auth_header,
        &settings.auth_scheme,
    ) {
        (true, None, None) => {}
        (false, Some(header), Some(scheme)) => {
            if !valid_provider_header_name(header) {
                return Err(invalid("auth_header", format!("{header:?}")));
            }
            if !matches!(scheme.as_str(), "bearer" | "raw") {
                return Err(invalid("auth_scheme", format!("{scheme:?}")));
            }
        }
        _ => {
            return Err(invalid(
                "hosts/auth (must be given together)",
                format!("{settings:?}"),
            ))
        }
    }
    if let Some(id) = &settings.fusiform_provider_id {
        if !crate::fusiform_providers::fusiform_providers()
            .iter()
            .any(|provider| provider.id == *id)
        {
            return Err(invalid("fusiform_provider_id", format!("{id:?}")));
        }
    }
    Ok(())
}

impl RegisteredProvider {
    pub fn fusiform_inventory_id<'a>(
        catalog: &crate::catalog::InventoryProvider,
        registered: Option<&'a Self>,
    ) -> Option<&'a str> {
        catalog
            .api_key
            .and_then(|key| key.fusiform_provider_id)
            .or(catalog.login_fusiform_provider_id)
            .or_else(|| registered.and_then(|provider| provider.fusiform_provider_id.as_deref()))
    }
    pub fn service_for_id<'a>(rows: &'a [Self], id: &str) -> Option<&'a str> {
        crate::catalog::provider(id)
            .or_else(|| Self::for_id(rows, id).map(|row| row.service.as_str()))
    }

    pub fn for_id<'a>(rows: &'a [Self], id: &str) -> Option<&'a Self> {
        if crate::catalog::provider(id).is_some() {
            return None;
        }
        Self::for_uncatalogued_id(rows, id)
    }

    /// Defaults for a fresh operator deposit. A gateway has its own provider
    /// settings, and only uncatalogued API keys can use a registered service.
    pub fn deposit_provider_defaults<E>(
        id: &str,
        registered: impl FnOnce() -> Result<Vec<Self>, E>,
    ) -> Result<Vec<String>, E> {
        if crate::credential_id::parse_credential_id(id)
            .provider
            .contains("-gw-")
        {
            return Ok(Vec::new());
        }
        if crate::catalog::provider(id).is_none()
            && api_key_service(id).is_some()
            && !crate::catalog::is_mcp_remote_key(id)
        {
            return Ok(Self::for_uncatalogued_id(&registered()?, id)
                .map(|row| row.provider_ids.clone())
                .unwrap_or_default());
        }
        Ok(crate::catalog::default_provider_ids(id)
            .iter()
            .map(|id| id.to_string())
            .collect())
    }

    /// Find a registered key after the caller has already checked the catalog.
    pub fn for_uncatalogued_id<'a>(rows: &'a [Self], id: &str) -> Option<&'a Self> {
        let service = api_key_service(id)?;
        if service == crate::catalog::MCP_REMOTE_SERVICE
            || crate::catalog::field_key_provider(service).is_some()
        {
            return None;
        }
        rows.iter().find(|row| row.service == service)
    }
}

pub fn api_key_service(id: &str) -> Option<&str> {
    let mut segments = id.split(':');
    (segments.next()? == "apikey")
        .then(|| segments.next())
        .flatten()
        .filter(|service| !service.is_empty())
}

/// Validate before either CLI preflight or a store write, so both routes refuse alike.
pub fn validate_registered_provider_service(service: &str) -> Result<(), StoreOpError> {
    if service.contains("-gw-") || !crate::credential_id::valid_api_key_service_name(service) {
        return Err(StoreOpError::InvalidServiceName {
            service: service.to_owned(),
        });
    }
    if service == crate::catalog::MCP_REMOTE_SERVICE
        || crate::catalog::api_key_provider(service).is_some()
        || crate::catalog::field_key_provider(service).is_some()
    {
        return Err(StoreOpError::ServiceInProviderCatalog {
            service: service.to_owned(),
        });
    }
    Ok(())
}

pub(super) fn from_conn(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<RegisteredProvider>> {
    if read_schema_version(conn)? < REGISTERED_PROVIDERS_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let descriptor_columns =
        if read_schema_version(conn)? >= REGISTERED_PROVIDER_DESCRIPTOR_SCHEMA_VERSION {
            "hosts_json, auth_header, auth_scheme, fusiform_provider_id"
        } else {
            "'[]', NULL, NULL, NULL"
        };
    let mut stmt = conn.prepare(&format!(
        "SELECT service, categories_json, provider_ids_json, created_at_ms, {descriptor_columns} \
         FROM registered_providers ORDER BY service",
    ))?;
    let rows = stmt.query_map([], |row| {
        let decode = |column| -> rusqlite::Result<Vec<String>> {
            serde_json::from_str(&row.get::<_, String>(column)?).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    column,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        };
        Ok(RegisteredProvider {
            service: row.get(0)?,
            categories: decode(1)?,
            provider_ids: decode(2)?,
            created_at_ms: row.get(3)?,
            hosts: decode(4)?,
            auth_header: row.get(5)?,
            auth_scheme: row.get(6)?,
            fusiform_provider_id: row.get(7)?,
        })
    })?;
    rows.collect()
}

/// Read metadata without a master key, migration, or writer lease.
pub fn registered_providers_read_only(
    path: &std::path::Path,
) -> Result<Vec<RegisteredProvider>, StoreOpError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| StoreOpError::Store(error.to_string()))?;
    from_conn(&conn).map_err(|error| StoreOpError::Store(error.to_string()))
}

pub(super) fn category_defaults(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Vec<String>> {
    if crate::catalog::is_mcp_remote_key(id) || crate::catalog::provider(id).is_some() {
        return Ok(crate::catalog::category_defaults(id));
    }
    if let Some(service) = api_key_service(id) {
        if let Some(row) = from_conn(conn)?
            .into_iter()
            .find(|row| row.service == service)
        {
            return Ok(row.categories);
        }
    }
    Ok(crate::catalog::category_defaults(id))
}

impl EncryptedStore {
    pub fn registered_providers(&self) -> Result<Vec<RegisteredProvider>, StoreOpError> {
        self.store.with_conn(from_conn).map_err(StoreOpError::from)
    }

    /// Change category and routing defaults for future keys, preserving the descriptor.
    pub fn set_registered_provider_audited(
        &self,
        service: &str,
        categories: &[String],
        provider_ids: &[String],
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_registered_provider_settings_audited(service, categories, provider_ids, None, ctx)
    }

    /// Categories and routes are defaults for future keys only. Hosts, auth and the
    /// Fusiform id describe the provider for all its keys, projected at read time.
    /// Absent settings preserve the descriptor for legacy callers; present settings
    /// replace it completely. The registration and audit entry commit together.
    pub fn set_registered_provider_settings_audited(
        &self,
        service: &str,
        categories: &[String],
        provider_ids: &[String],
        settings: Option<&RegisteredProviderSettings>,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_registered_provider_settings_audited_approved(
            service,
            categories,
            provider_ids,
            settings,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_registered_provider_settings_audited_approved(
        &self,
        service: &str,
        categories: &[String],
        provider_ids: &[String],
        settings: Option<&RegisteredProviderSettings>,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        validate_registered_provider_service(service)?;
        let empty = RegisteredProviderSettings::default();
        validate_registered_provider_settings(settings.unwrap_or(&empty))?;
        // `llm-gateway` is refused as a default: only gateway creation assigns it, so a
        // registered service cannot place every future ordinary key in the gateway group.
        if categories.iter().any(|category| {
            category == crate::catalog::CredentialCategory::LlmGateway.as_str()
                || !crate::catalog::CredentialCategory::ALL
                    .iter()
                    .any(|known| known.as_str() == category)
        }) {
            return Err(StoreOpError::InvalidCategoryName);
        }
        crate::provider_ids::check_provider_ids(provider_ids)?;
        crate::provider_ids::check_reserved_provider_ids(provider_ids)?;
        if provider_ids.len() > crate::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL {
            return Err(StoreOpError::InvalidProviderId {
                rule: crate::provider_ids::ProviderIdRule::Count,
                value: provider_ids[crate::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL].clone(),
            });
        }
        let categories: Vec<_> = categories
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let provider_ids: Vec<_> = provider_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let categories_json = serde_json::to_string(&categories)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        let provider_ids_json = serde_json::to_string(&provider_ids)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        let replacement = settings.unwrap_or(&empty);
        let hosts_json = serde_json::to_string(&replacement.hosts)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        self.fenced_write_approved(approval, |tx| {
            let changed = tx.execute(
                "INSERT INTO registered_providers (service, categories_json, provider_ids_json, created_at_ms, hosts_json, auth_header, auth_scheme, fusiform_provider_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(service) DO UPDATE SET \
                 categories_json = excluded.categories_json, provider_ids_json = excluded.provider_ids_json, \
                 hosts_json = CASE WHEN ?9 THEN excluded.hosts_json ELSE hosts_json END, \
                 auth_header = CASE WHEN ?9 THEN excluded.auth_header ELSE auth_header END, \
                 auth_scheme = CASE WHEN ?9 THEN excluded.auth_scheme ELSE auth_scheme END, \
                 fusiform_provider_id = CASE WHEN ?9 THEN excluded.fusiform_provider_id ELSE fusiform_provider_id END \
                 WHERE categories_json != excluded.categories_json OR provider_ids_json != excluded.provider_ids_json \
                 OR (?9 AND (hosts_json != excluded.hosts_json OR auth_header IS NOT excluded.auth_header \
                     OR auth_scheme IS NOT excluded.auth_scheme OR fusiform_provider_id IS NOT excluded.fusiform_provider_id))",
                rusqlite::params![service, categories_json, provider_ids_json, now_ms(), hosts_json,
                    replacement.auth_header, replacement.auth_scheme, replacement.fusiform_provider_id, settings.is_some()],
            )?;
            if changed > 0 {
                let (hosts, header, scheme, fusiform): (String, Option<String>, Option<String>, Option<String>) = tx.query_row(
                    "SELECT hosts_json, auth_header, auth_scheme, fusiform_provider_id FROM registered_providers WHERE service = ?1",
                    [service], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?;
                let hosts: Vec<String> = serde_json::from_str(&hosts).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
                })?;
                append_audit_tx(tx, &self.audit_key, &AuditRecord {
                    op: ctx.op,
                    credential_id: Some(format!("provider:{service}|{}|{}|{}|{}|{}|{}", categories.join(","), provider_ids.join(","), hosts.join(","), header.unwrap_or_default(), scheme.unwrap_or_default(), fusiform.unwrap_or_default())),
                    payload_hash: None,
                    actor: ctx.actor.to_owned(),
                    alarm: ctx.alarm,
                })?;
            }
            Ok(changed > 0)
        })
    }

    pub fn remove_registered_provider_audited(
        &self,
        service: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.remove_registered_provider_audited_approved(
            service,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn remove_registered_provider_audited_approved(
        &self,
        service: &str,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.fenced_write_approved(approval, |tx| {
            let changed = tx.execute(
                "DELETE FROM registered_providers WHERE service = ?1",
                [service],
            )?;
            if changed > 0 {
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &AuditRecord {
                        op: ctx.op,
                        credential_id: Some(format!("provider:{service}")),
                        payload_hash: None,
                        actor: ctx.actor.to_owned(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            Ok(changed > 0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::EXPECTED_LATEST_SCHEMA;

    fn descriptor() -> RegisteredProviderSettings {
        RegisteredProviderSettings {
            hosts: vec!["api.example.com".into()],
            auth_header: Some("authorization".into()),
            auth_scheme: Some("bearer".into()),
            fusiform_provider_id: None,
        }
    }

    #[test]
    fn registered_provider_descriptor_migration_upgrades_existing_rows() {
        let (root, sqlite) = taxonomy_tests::sqlite("registered-descriptor-migration", 194);
        migrate_through_for_test(&sqlite, REGISTERED_PROVIDER_DESCRIPTOR_SCHEMA_VERSION - 1)
            .unwrap();
        sqlite.with_conn(|conn| conn.execute(
            "INSERT INTO registered_providers VALUES ('custom', '[\"web-search\"]', '[\"custom\"]', 123)", [],
        )).unwrap();
        let path = root.join("store.db");
        let before = registered_providers_read_only(&path).unwrap();
        assert_eq!(before.len(), 1);
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([194; 32])).unwrap();
        EncryptedStore::migrate(&store.store).unwrap();
        let after = store.registered_providers().unwrap();
        assert_eq!(after, before);
        assert_eq!(after[0].categories, ["web-search"]);
        assert_eq!(after[0].provider_ids, ["custom"]);
        assert_eq!(after[0].created_at_ms, 123);
        assert!(after[0].hosts.is_empty());
        assert_eq!(after[0].auth_header, None);
        assert_eq!(after[0].auth_scheme, None);
        assert_eq!(after[0].fusiform_provider_id, None);
        assert_eq!(registered_providers_read_only(&path).unwrap(), after);
        let columns = store
            .store
            .with_conn(|conn| {
                let mut stmt = conn.prepare("PRAGMA table_info(registered_providers)")?;
                let columns = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, bool>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(columns)
            })
            .unwrap();
        assert_eq!(
            columns,
            vec![
                ("service".into(), "TEXT".into(), false, None),
                ("categories_json".into(), "TEXT".into(), true, None),
                ("provider_ids_json".into(), "TEXT".into(), true, None),
                ("created_at_ms".into(), "INTEGER".into(), true, None),
                (
                    "hosts_json".into(),
                    "TEXT".into(),
                    true,
                    Some("'[]'".into())
                ),
                (
                    "auth_header".into(),
                    "TEXT".into(),
                    false,
                    Some("NULL".into())
                ),
                (
                    "auth_scheme".into(),
                    "TEXT".into(),
                    false,
                    Some("NULL".into())
                ),
                (
                    "fusiform_provider_id".into(),
                    "TEXT".into(),
                    false,
                    Some("NULL".into())
                ),
            ]
        );
    }

    /// The upgrade a vault already at the GitHub manifest step takes: the descriptor
    /// step runs after it, adds its four columns, and leaves every existing row alone.
    #[test]
    fn store_at_manifest_schema_upgrades_to_descriptors_and_conserves_every_row() {
        assert_eq!(GH_MANIFEST_SCHEMA_VERSION, 41);
        assert_eq!(REGISTERED_PROVIDER_DESCRIPTOR_SCHEMA_VERSION, 42);
        let (root, sqlite) = taxonomy_tests::sqlite("registered-descriptor-upgrade", 196);
        migrate_through_for_test(&sqlite, GH_MANIFEST_SCHEMA_VERSION).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([196; 32])).unwrap();
        assert_eq!(store.store.with_conn(read_schema_version).unwrap(), 41);
        store
            .create_audited(
                "apikey:custom:existing",
                &taxonomy_tests::api_record(),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
        store
            .create_pre_provenance_grant_for_test(
                "reserved",
                "existing-consumer",
                SelectorKind::Exact,
                "apikey:custom:existing",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        // Seeded with plain SQL because at step 41 the table has only its four
        // original columns, which is the shape the live vault holds.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO registered_providers VALUES \
                     ('custom', '[\"web-search\"]', '[\"custom\"]', 123)",
                    [],
                )
            })
            .unwrap();
        let rows = |conn: &rusqlite::Connection, table: &str| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let count = stmt.column_count();
            let rows = stmt
                .query_map([], |row| {
                    (0..count)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        };
        let snapshot = |store: &EncryptedStore| {
            store
                .store
                .with_conn(|conn| {
                    Ok((
                        rows(conn, "credentials")?,
                        rows(conn, "read_grants")?,
                        rows(conn, "audit_log")?,
                        rows(conn, "registered_providers")?,
                    ))
                })
                .unwrap()
        };
        let before = snapshot(&store);
        assert_eq!(before.0.len(), 1);
        assert_eq!(before.1.len(), 1);
        assert_eq!(before.2.len(), 2, "the put and the grant each audit once");
        assert_eq!(before.3.len(), 1);
        let path = root.join("store.db");
        let providers_before = registered_providers_read_only(&path).unwrap();
        let grants_before = store.list_read_grants().unwrap();
        let meta_before = store.list_meta().unwrap();
        drop(store);

        // Reopen from disk the way the daemon does after an upgrade.
        use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
        let descriptor = StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        let sqlite = open_sqlite(&descriptor).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([196; 32])).unwrap();
        EncryptedStore::migrate(&store.store).unwrap();
        // The daemon migrates through the nullable App metadata columns too.
        assert_eq!(
            store.store.with_conn(read_schema_version).unwrap(),
            newest_migration_version()
        );
        assert_eq!(newest_migration_version(), EXPECTED_LATEST_SCHEMA);
        let mut after = snapshot(&store);
        assert_eq!(
            after.0.len(),
            before.0.len(),
            "no credential rows were added or removed"
        );
        for (after, before) in after.0.iter_mut().zip(&before.0) {
            for column in [
                "Copilot usage attempt time",
                "sign-in name",
                "renewal adapter",
                "sign-in time",
                "MCP granted scopes",
            ] {
                assert_eq!(after.pop(), Some(rusqlite::types::Value::Null), "{column}");
            }
            assert_eq!(
                &after[..before.len()],
                before,
                "sealed credential columns stay byte-identical"
            );
            assert_eq!(
                after[before.len()..after.len() - 5],
                [const { rusqlite::types::Value::Null }; 5]
            );
            assert_eq!(after[after.len() - 5], rusqlite::types::Value::Integer(0));
            assert_eq!(
                after[after.len() - 4..after.len() - 1],
                [const { rusqlite::types::Value::Null }; 3],
                "resource, own-client scopes and own-client fingerprint"
            );
            assert_eq!(
                after.last(),
                Some(&rusqlite::types::Value::Integer(0)),
                "this-computer-only mark"
            );
        }
        for grant in &mut after.1 {
            assert_eq!(
                grant.pop(),
                Some(rusqlite::types::Value::Text("operator".into())),
                "a grant made at the command line"
            );
        }
        assert_eq!(
            after.1, before.1,
            "original grant columns stay byte-identical"
        );
        assert_eq!(after.2, before.2, "no audit row is added or changed");
        assert_eq!(after.3.len(), 1);
        assert_eq!(
            after.3[0][..4],
            before.3[0][..],
            "the provider row keeps its original four columns"
        );
        assert_eq!(
            after.3[0][4..],
            [
                rusqlite::types::Value::Text("[]".into()),
                rusqlite::types::Value::Null,
                rusqlite::types::Value::Null,
                rusqlite::types::Value::Null,
            ],
            "the new descriptor columns take their defaults"
        );
        let names = store
            .store
            .with_conn(|conn| {
                let mut stmt =
                    conn.prepare("SELECT name FROM pragma_table_info('registered_providers')")?;
                let names = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>();
                names
            })
            .unwrap();
        assert_eq!(
            names,
            [
                "service",
                "categories_json",
                "provider_ids_json",
                "created_at_ms",
                "hosts_json",
                "auth_header",
                "auth_scheme",
                "fusiform_provider_id",
            ]
        );
        assert_eq!(store.list_meta().unwrap(), meta_before);
        assert_eq!(store.list_read_grants().unwrap(), grants_before);
        let providers_after = store.registered_providers().unwrap();
        assert_eq!(providers_after, providers_before);
        assert_eq!(
            registered_providers_read_only(&path).unwrap(),
            providers_after
        );
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn registered_provider_descriptor_changes_write_and_audit_every_column() {
        let (_root, store) = taxonomy_tests::rig("registered-descriptor-audit", 195);
        let mut settings = descriptor();
        let set = |settings: &RegisteredProviderSettings, categories: &[String], ids: &[String]| {
            store
                .set_registered_provider_settings_audited(
                    "custom",
                    categories,
                    ids,
                    Some(settings),
                    AuditCtx::admin(AuditOp::ProviderSet),
                )
                .unwrap()
        };
        assert!(set(&settings, &["web-search".into()], &["custom".into()]));
        settings.hosts = vec!["other.example.com".into()];
        assert!(set(&settings, &["web-search".into()], &["custom".into()]));
        assert_eq!(
            store
                .read_audit(None)
                .unwrap()
                .last()
                .unwrap()
                .credential_id
                .as_deref(),
            Some("provider:custom|web-search|custom|other.example.com|authorization|bearer|")
        );
        let tip = store.audit_tip().unwrap();
        assert!(!set(&settings, &["web-search".into()], &["custom".into()]));
        assert_eq!(store.audit_tip().unwrap(), tip);
        settings.auth_header = Some("x-api-key".into());
        assert!(set(&settings, &["web-search".into()], &["custom".into()]));
        settings.auth_scheme = Some("raw".into());
        assert!(set(&settings, &["web-search".into()], &["custom".into()]));
        assert!(set(
            &settings,
            &["media-provider".into()],
            &["custom".into()]
        ));
        assert!(set(
            &settings,
            &["media-provider".into()],
            &["other".into()]
        ));
        // A future binary may have stored an id; the legacy path must keep it,
        // and a complete replacement must be able to clear it.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE registered_providers SET fusiform_provider_id = 'future'",
                    [],
                )
            })
            .unwrap();
        store
            .set_registered_provider_audited(
                "custom",
                &[],
                &[],
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap();
        assert_eq!(
            store.registered_providers().unwrap()[0]
                .fusiform_provider_id
                .as_deref(),
            Some("future")
        );
        assert!(set(&settings, &[], &[]));
        assert_eq!(
            store.registered_providers().unwrap()[0].fusiform_provider_id,
            None
        );
        assert!(set(&RegisteredProviderSettings::default(), &[], &[]));
        assert_eq!(
            store
                .read_audit(None)
                .unwrap()
                .last()
                .unwrap()
                .credential_id
                .as_deref(),
            Some("provider:custom||||||")
        );
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn registered_provider_hosts_accept_eight_and_refuse_nine() {
        let (_root, store) = taxonomy_tests::rig("registered-host-cap", 196);
        let mut settings = descriptor();
        settings.hosts = (0..8).map(|i| format!("h{i}.example.com")).collect();
        let set = |s: &RegisteredProviderSettings| {
            store.set_registered_provider_settings_audited(
                "custom",
                &[],
                &[],
                Some(s),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
        };
        assert!(set(&settings).unwrap());
        let before = store.registered_providers().unwrap();
        let tip = store.audit_tip().unwrap();
        settings.hosts.push("h8.example.com".into());
        assert!(set(&settings)
            .unwrap_err()
            .to_string()
            .contains("h8.example.com"));
        assert_eq!(store.registered_providers().unwrap(), before);
        assert_eq!(store.audit_tip().unwrap(), tip);
    }

    #[test]
    fn registered_provider_descriptor_refusals_name_values_and_do_not_write() {
        let (_root, store) = taxonomy_tests::rig("registered-descriptor-invalid", 197);
        let set = |s: &RegisteredProviderSettings| {
            store.set_registered_provider_settings_audited(
                "custom",
                &[],
                &[],
                Some(s),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
        };
        let mut bad = Vec::new();
        for host in [
            "",
            "API.example.com",
            "https://api.example.com",
            "api.example.com:443",
            "api.example.com/path",
            "*.example.com",
            "api.example.com.",
            "api..example.com",
            "-api.example.com",
            "api-.example.com",
            "é.example.com",
        ] {
            let mut s = descriptor();
            s.hosts = vec![host.into()];
            bad.push((s, format!("{host:?}")));
        }
        for hosts in [
            vec!["b.example.com", "a.example.com"],
            vec!["a.example.com", "a.example.com"],
        ] {
            let mut s = descriptor();
            s.hosts = hosts.into_iter().map(str::to_owned).collect();
            bad.push((s, "a.example.com".into()));
        }
        for header in [
            "",
            "Authorization",
            "x api key",
            "x-api-key:",
            "x-api-key\n",
        ] {
            let mut s = descriptor();
            s.auth_header = Some(header.into());
            bad.push((s, format!("{header:?}")));
        }
        for scheme in ["", "Bearer", "basic"] {
            let mut s = descriptor();
            s.auth_scheme = Some(scheme.into());
            bad.push((s, format!("{scheme:?}")));
        }
        for missing in 0..4 {
            let mut s = descriptor();
            match missing {
                0 => s.hosts.clear(),
                1 => s.auth_header = None,
                2 => s.auth_scheme = None,
                _ => {
                    s.auth_header = None;
                    s.auth_scheme = None;
                }
            }
            bad.push((
                s,
                if missing == 0 {
                    "authorization"
                } else {
                    "api.example.com"
                }
                .into(),
            ));
        }
        let tip = store.audit_tip().unwrap();
        for (s, value) in bad {
            let preflight = validate_registered_provider_settings(&s)
                .unwrap_err()
                .to_string();
            assert!(preflight.contains(&value), "{preflight} must name {value}");
            assert_eq!(set(&s).unwrap_err().to_string(), preflight);
        }
        assert!(store.registered_providers().unwrap().is_empty());
        assert_eq!(store.audit_tip().unwrap(), tip);
    }

    #[test]
    fn registered_provider_defaults_refuse_the_gateway_group_and_write_nothing() {
        let (_root, store) = taxonomy_tests::rig("registered-gateway-group", 199);
        let tip = store.audit_tip().unwrap();
        for categories in [
            vec!["llm-gateway".to_string()],
            vec!["llm-provider".into(), "llm-gateway".into()],
        ] {
            let error = store
                .set_registered_provider_audited(
                    "custom",
                    &categories,
                    &[],
                    AuditCtx::admin(AuditOp::ProviderSet),
                )
                .unwrap_err();
            assert!(
                matches!(error, StoreOpError::InvalidCategoryName),
                "{error}"
            );
        }
        assert!(store.registered_providers().unwrap().is_empty());
        assert_eq!(store.audit_tip().unwrap(), tip);
        assert!(store
            .set_registered_provider_audited(
                "custom",
                &["llm-provider".into()],
                &[],
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap());
    }

    #[test]
    fn registered_provider_fusiform_ids_accept_published_values_and_refuse_unknown_unchanged() {
        let (_root, store) = taxonomy_tests::rig("registered-fusiform", 198);
        let set = |settings: &RegisteredProviderSettings| {
            store.set_registered_provider_settings_audited(
                "custom",
                &[],
                &[],
                Some(settings),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
        };
        let mut settings = RegisteredProviderSettings::default();
        for provider in crate::fusiform_providers::fusiform_providers() {
            settings.fusiform_provider_id = Some(provider.id.clone());
            validate_registered_provider_settings(&settings).unwrap();
        }
        settings.fusiform_provider_id = Some("openai".into());
        assert!(set(&settings).unwrap());
        assert_eq!(
            store.registered_providers().unwrap()[0]
                .fusiform_provider_id
                .as_deref(),
            Some("openai")
        );
        assert!(!set(&settings).unwrap());
        settings.fusiform_provider_id = Some("anthropic".into());
        assert!(set(&settings).unwrap(), "an id-only change must write");
        let before = store.registered_providers().unwrap();
        let tip = store.audit_tip().unwrap();
        for id in ["unavailable-provider", "", "OpenAI", " openai "] {
            settings.fusiform_provider_id = Some(id.into());
            let preflight = validate_registered_provider_settings(&settings)
                .unwrap_err()
                .to_string();
            assert!(preflight.contains(&format!("{id:?}")), "{preflight}");
            assert_eq!(set(&settings).unwrap_err().to_string(), preflight);
            assert_eq!(store.registered_providers().unwrap(), before);
        }
        assert_eq!(store.audit_tip().unwrap(), tip);
        settings.fusiform_provider_id = None;
        assert!(set(&settings).unwrap());
        assert_eq!(
            store.registered_providers().unwrap()[0].fusiform_provider_id,
            None
        );
    }

    #[test]
    fn registered_provider_migration_preserves_records_and_behind_readers_are_lease_free() {
        let (root, sqlite) = taxonomy_tests::sqlite("registered-migration", 191);
        migrate_through_for_test(&sqlite, REGISTERED_PROVIDERS_SCHEMA_VERSION - 1).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([191; 32])).unwrap();
        store
            .create("apikey:custom:existing", &taxonomy_tests::api_record())
            .unwrap();
        let meta = store.list_meta().unwrap();
        let audit = store.read_audit(None).unwrap();
        let path = root.join("store.db");
        assert!(registered_providers_read_only(&path).unwrap().is_empty());
        EncryptedStore::migrate(&store.store).unwrap();
        assert_eq!(store.list_meta().unwrap(), meta);
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert!(store.registered_providers().unwrap().is_empty());
        // The migrate above runs to the newest step, so it must cross the descriptor
        // step this module adds. Later steps may follow it.
        assert_eq!(newest_migration_version(), EXPECTED_LATEST_SCHEMA);
        assert!(newest_migration_version() >= REGISTERED_PROVIDER_DESCRIPTOR_SCHEMA_VERSION);
    }

    #[test]
    fn registered_provider_answer_and_audit_roll_back_together() {
        let (_root, store) = taxonomy_tests::rig("registered-atomic", 192);
        let set = |categories: &[String]| {
            store.set_registered_provider_audited(
                "custom",
                categories,
                &[],
                AuditCtx::admin(AuditOp::ProviderSet),
            )
        };
        let before = store.audit_tip().unwrap();
        store.store.with_conn(|conn| conn.execute_batch(
            "CREATE TRIGGER fail_provider_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
        )).unwrap();
        assert!(set(&["web-search".into()]).is_err());
        assert!(store.registered_providers().unwrap().is_empty());
        assert_eq!(store.audit_tip().unwrap(), before);
        store
            .store
            .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_provider_audit;"))
            .unwrap();
        assert!(set(&["web-search".into()]).unwrap());
        let answer = store.registered_providers().unwrap();
        let before = store.audit_tip().unwrap();
        store.store.with_conn(|conn| conn.execute_batch(
            "CREATE TRIGGER fail_provider_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
        )).unwrap();
        assert!(set(&["media-provider".into()]).is_err());
        assert!(store
            .remove_registered_provider_audited("custom", AuditCtx::admin(AuditOp::ProviderRemove))
            .is_err());
        assert_eq!(store.registered_providers().unwrap(), answer);
        assert_eq!(store.audit_tip().unwrap(), before);
        assert!(!set(&["web-search".into()]).unwrap());
    }

    /// An older vault let a person register any service, also one that the catalog has by now.
    #[test]
    fn a_service_registered_before_it_was_a_chat_bot_decides_nothing() {
        let row = |service: &str| RegisteredProvider {
            service: service.into(),
            categories: vec!["llm-provider".into()],
            provider_ids: Vec::new(),
            created_at_ms: 0,
            hosts: Vec::new(),
            auth_header: None,
            auth_scheme: None,
            fusiform_provider_id: None,
        };
        let rows = [row("telegram-bot"), row("custom")];
        let found =
            |id| RegisteredProvider::for_uncatalogued_id(&rows, id).map(|row| &*row.service);
        assert_eq!(found("apikey:telegram-bot:clio"), None);
        assert_eq!(found("apikey:custom:clio"), Some("custom"));
    }

    #[test]
    fn registered_provider_validation_and_catalog_precedence_apply_before_writes() {
        let (_root, store) = taxonomy_tests::rig("registered-validation", 193);
        let set = |service, categories: &[String], ids: &[String]| {
            store.set_registered_provider_audited(
                service,
                categories,
                ids,
                AuditCtx::admin(AuditOp::ProviderSet),
            )
        };
        let before = store.audit_tip().unwrap();
        for service in [
            "",
            "has space",
            "has:colon",
            "has|separator",
            "has\nnewline",
            "has\u{1b}control",
        ] {
            let error = set(service, &[], &[]).unwrap_err();
            assert!(
                matches!(&error, StoreOpError::InvalidServiceName { service: invalid } if invalid == service)
            );
            assert_eq!(error.wire_code(), Some("invalid_service_name"));
            assert_eq!(error.wire_class(), Some("permanent"));
            assert!(error.to_string().contains(&format!("{service:?}")));
            assert!(!error.to_string().contains("storage error"));
        }
        for key in crate::catalog::API_KEY_PROVIDERS
            .iter()
            .map(|row| row.key)
            .chain([crate::catalog::MCP_REMOTE_SERVICE])
            .chain(
                crate::catalog::FIELD_KEY_PROVIDERS
                    .iter()
                    .map(|row| row.key),
            )
        {
            let error = set(key, &[], &[]).unwrap_err();
            assert!(
                matches!(&error, StoreOpError::ServiceInProviderCatalog { service } if service == key)
            );
            assert_eq!(error.wire_code(), Some("service_in_provider_catalog"));
            assert_eq!(error.wire_class(), Some("permanent"));
            assert!(error.to_string().contains(key));
            assert!(!error.to_string().contains("storage error"));
        }
        assert!(set("custom", &["unknown-group".into()], &[]).is_err());
        assert!(set("custom", &[], &["BAD".into()]).is_err());
        assert!(store.registered_providers().unwrap().is_empty());
        assert_eq!(store.audit_tip().unwrap(), before);
        for service in ["CUSTOM", "custom.vendor", "éclair"] {
            assert!(set(service, &[], &[]).unwrap());
            let id = format!("apikey:{service}");
            store.create(&id, &taxonomy_tests::api_record()).unwrap();
            assert!(store.meta(&id).is_ok());
        }
        assert!(set("custom", &["web-search".into(), "llm-provider".into()], &[]).unwrap());
        let tip = store.audit_tip().unwrap();
        assert!(!set("custom", &["llm-provider".into(), "web-search".into()], &[]).unwrap());
        assert_eq!(store.audit_tip().unwrap(), tip);
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }
}
