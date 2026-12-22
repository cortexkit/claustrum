//! Read-only planning of the access changes made by an admin operation.
//!
//! An effect identifies what is approved, not its display text. A writer can
//! recompute the same effects on its own connection and compare them as sets.

use super::{DeclaredGrantSet, EncryptedStore, GrantOperation, SetCategoryMode};
use crate::admin_ops::{AdminOpBody, GitHubBindingChange, SecretHomeTarget, StoreMode};
use crate::charge_basis::ChargeAllowance;
use crate::federation::{MemberGrantSelector, MEMBER_MAPPING_SETTING, VAULT_TRANSFER_ID};
use crate::record::{AgentSshTarget, CredentialKind};
use std::collections::BTreeSet;

#[path = "admin_widening_lookup.rs"]
mod lookup;
#[path = "admin_widening_summary.rs"]
mod summary;
#[cfg(test)]
#[path = "admin_widening_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WideningClass {
    Never,
    Always,
    Conditional,
    Reach,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Principal {
    pub kind: String,
    pub id: String,
}

impl Principal {
    fn new(kind: &str, id: &str) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WideningEffect {
    Access {
        principal: Principal,
        id: String,
        operation: GrantOperation,
    },
    Grant {
        principal: Principal,
        selector_kind: &'static str,
        selector: String,
        operation: &'static str,
        may_activate: bool,
    },
    Revive(String),
    Switch {
        name: &'static str,
        enabled: bool,
    },
    Descriptor {
        service: String,
        field: &'static str,
    },
    DropDescriptor(String),
    SshTarget {
        id: String,
        user: Option<String>,
        host: String,
        port: Option<u16>,
    },
    Item {
        action: &'static str,
        names: Vec<String>,
        credential_id: Option<String>,
    },
    /// Keep a key on this computer only and delete it from the other computers.
    KeepOnlyHere(String),
    Incomplete {
        op: &'static str,
        ids: BTreeSet<String>,
    },
}

pub type WideningEffects = BTreeSet<WideningEffect>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WideningPlan {
    pub effects: WideningEffects,
    pub summary: Option<String>,
}

fn item(action: &'static str, names: &[&str], id: Option<&str>) -> WideningEffect {
    WideningEffect::Item {
        action,
        names: names.iter().map(|name| (*name).into()).collect(),
        credential_id: id.map(str::to_owned),
    }
}

fn member_grant(
    member: &str,
    selector: &MemberGrantSelector,
    operation: &'static str,
    may_activate: bool,
) -> WideningEffect {
    WideningEffect::Grant {
        principal: Principal::new("member", member),
        selector_kind: selector.kind_str(),
        selector: selector.selector_str().into(),
        operation,
        may_activate,
    }
}

enum Classification<'a> {
    Never,
    Always(WideningEffect),
    EnrollReissue(&'a str),
    ModuleSecretMove { from: &'a str, to: &'a str },
    Conditional(Predicate<'a>),
    Reach(Change<'a>),
}

enum Predicate<'a> {
    ClearThisComputerOnly(&'a str),
    KeepOnlyHere(&'a str),
    ClearSecretThisComputerOnly(&'a str),
    KeepSecretOnlyHere(&'a str),
    ChargeAllowance {
        id: &'a str,
        incarnation: Option<&'a str>,
        allowance: ChargeAllowance,
    },
    Reactivate(&'a str),
    Switch {
        setting: &'static str,
        name: &'static str,
        enabled: bool,
        both_ways: bool,
    },
    TransferInit,
    ProviderSet {
        service: &'a str,
        descriptor: Option<DescriptorInput<'a>>,
    },
    ProviderRemove(&'a str),
    SshAllow {
        id: &'a str,
        targets: &'a [AgentSshTarget],
    },
    GitHubBinding(&'a GitHubBindingChange),
    SecretPut {
        name: &'a str,
        kind: &'a str,
    },
    SecretHome(&'a SecretHomeTarget),
}

struct DescriptorInput<'a> {
    hosts: Option<&'a serde_json::Value>,
    auth_header: Option<&'a serde_json::Value>,
    auth_scheme: Option<&'a serde_json::Value>,
    fusiform_provider_id: Option<&'a serde_json::Value>,
}

enum Categories<'a> {
    Defaults(Option<bool>),
    Explicit(&'a [String]),
    Gateway,
}

enum Change<'a> {
    Store {
        id: &'a str,
        kind: CredentialKind,
        categories: Categories<'a>,
    },
    Replace {
        id: &'a str,
        kind: CredentialKind,
    },
    Category {
        id: &'a str,
        mode: &'a SetCategoryMode,
        categories: &'a [String],
    },
    Providers,
    Reclassify {
        force: bool,
    },
}

fn classify(op: &AdminOpBody) -> Classification<'_> {
    use super::store_agent_secrets::phone::{
        BASIC_AUTH_SETTING, DESKTOP_CONFIRM_SETTING, DEV_DESKTOP_APPROVALS_SETTING,
        LOCAL_PROGRAMS_SETTING, MULTI_HOST_SETTING, PHONE_MAPPING_SETTING,
    };
    use super::MANIFEST_ONE_TAP_SETTING;
    use AdminOpBody::*;
    use Classification::*;
    let switch = |setting, name, enabled, both_ways| {
        Conditional(Predicate::Switch {
            setting,
            name,
            enabled,
            both_ways,
        })
    };
    let store = |id, record: &crate::VaultRecord, categories| {
        Reach(Change::Store {
            id,
            kind: record.kind,
            categories,
        })
    };
    let replace = |id, record: &crate::VaultRecord| {
        Reach(Change::Replace {
            id,
            kind: record.kind,
        })
    };
    match op {
        Status { .. }
        | ApprovalPreview { .. }
        | SigningPublicKey { .. }
        | ManifestExport { .. }
        | ManifestList { .. }
        | ManifestOneTapStatus { .. }
        | PolicyRootShow { .. }
        | AgentPolicyList { .. }
        | AgentPolicyMigrateDryRun(_)
        | AgentPolicyMigrateStatus(_)
        | AgentPolicyMigrateStart(_)
        | AgentPolicyMigrateCancel(_)
        | SecretSwitchDryRun(_)
        | SecretSwitchStatus(_)
        | SecretSwitchStart(_)
        | AgentPolicyExport { .. }
        | AgentPolicyDerive { .. }
        | GitHubBindingPreview { .. }
        | ModuleSecretList { .. }
        | RemoteList { .. }
        | MemberList { .. }
        | Invalidate { .. }
        | Logout { .. }
        | Remove { .. }
        | RevokeHandle { .. }
        | RevokeHandleByHash { .. }
        | RevokeAllHandles { .. }
        | GrantRevokeV2 { .. }
        | EnrollDeny { .. }
        | EnrollRevoke { .. }
        | SshKeyAgentDeny { .. }
        | SecretDelete { .. }
        | ModuleSecretDelete { .. }
        | SecretRevokeGrant { .. }
        | RemoteRemove { .. }
        | MemberRevoke { .. }
        | ManifestRetireMachine { .. }
        | TransferReject { .. }
        | EnrollLabel { .. }
        | SetIdentity { .. }
        | SetPlan { .. }
        | ClearCondition { .. }
        | SyncResolve { .. }
        | SyncClearCondition { .. }
        | OperatorSign { .. }
        | PolicyRootInit { .. }
        | FederationSelfSet { .. }
        | TransferSend { .. }
        | TransferResume { .. }
        | TransferReceive { .. }
        | GitHubAppManifestPrepare { .. }
        | GitHubAppInstallCheck { .. }
        | GitHubAppRelaySlotOpen { .. }
        | GitHubAppRelayRetry { .. }
        | GitHubAppWebhookRotate { .. }
        // The signed policy already lets the recorded Fonso use the App.
        | GitHubAppRecordFonsos { .. }
        | RecoveryPasskeyPhoneRequest { .. }
        | RecoveryPasskeyPhoneStatus { .. }
        | RecoveryKeyCreatePrepare { .. }
        | RecoveryPasswordFileCreate { .. }
        | RecoveryKeyCreateConfirm { .. }
        | GrantCreate { .. }
        | GrantRevoke { .. } => Never,
        SetThisComputerOnly {
            v: crate::admin_ops::ADMIN_OP_SCHEMA_V2,
            credential_id,
            this_computer_only: true,
            ..
        } => Conditional(Predicate::KeepOnlyHere(credential_id)),
        SetThisComputerOnly {
            this_computer_only: true,
            ..
        } => Never,
        SetThisComputerOnly {
            credential_id,
            this_computer_only: false,
            ..
        } => Conditional(Predicate::ClearThisComputerOnly(credential_id)),
        SecretSetThisComputerOnly {
            name,
            this_computer_only: true,
            ..
        } => Conditional(Predicate::KeepSecretOnlyHere(name)),
        SecretSetThisComputerOnly {
            name,
            this_computer_only: false,
            ..
        } => Conditional(Predicate::ClearSecretThisComputerOnly(name)),
        SetChargeBasis {
            credential_id,
            charge_basis,
            incarnation,
            ..
        } => {
            use crate::charge_basis::ChargeBasis;
            if let Ok(Some(allowance)) = op.charge_allowance() {
                return Conditional(Predicate::ChargeAllowance {
                    id: credential_id,
                    incarnation: incarnation.as_deref(),
                    allowance,
                });
            }
            if *charge_basis != Some(ChargeBasis::SubscriptionIncluded) {
                return Never;
            }
            let label = crate::credential_id::parse_credential_id(credential_id).account;
            let mut names = vec![ChargeBasis::SubscriptionIncluded.as_str(), "for"];
            names.extend(label.as_deref());
            Always(item("Set charge basis to", &names, Some(credential_id)))
        }
        GrantCreateV2 {
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            ..
        } => Always(WideningEffect::Grant {
            principal: Principal::new(principal_kind, principal_id),
            selector_kind: selector_kind.as_str(),
            selector: selector.clone(),
            operation: operation.as_str(),
            may_activate: false,
        }),
        EnrollApprove {
            request_id,
            final_name,
            ..
        } => Always(item("Approve enrollment", &[request_id, final_name], None)),
        AdminOpBody::EnrollReissue { name, .. } => Classification::EnrollReissue(name),
        MintHandle { id, .. } => Always(item("Mint an access handle for", &[], Some(id))),
        ManifestImport { .. } => Always(item("Import a signed manifest", &[], None)),
        ManifestSign { .. } => Always(item("Sign a manifest", &[], None)),
        AgentPolicySign { .. } => Always(item("Sign an agent policy", &[], None)),
        Approval { credential_id, .. } => {
            Always(item("Approve signing with", &[], Some(credential_id)))
        }
        GitHubAppCreateComplete { agent, .. } => {
            Always(item("Create a GitHub App for", &[agent], None))
        }
        TransferAccept {
            transfer_id, from, ..
        } => Always(item("Accept key transfer", &[transfer_id, from], None)),
        TransferRecover { .. } => Always(item(
            "Recover and share the transfer key",
            &[],
            Some(VAULT_TRANSFER_ID),
        )),
        RemoteAdd {
            credential_id,
            home,
            ..
        } => Always(item("Add a remote key from", &[home], Some(credential_id))),
        MemberGrant {
            member,
            operation,
            selector,
            ..
        } => Always(member_grant(member, selector, operation.as_str(), false)),
        AdminOpBody::ModuleSecretMove { from, to, .. } => {
            Classification::ModuleSecretMove { from, to }
        }
        Reactivate { id, .. } => Conditional(Predicate::Reactivate(id)),
        ManifestOneTapSet { enabled, .. } => switch(
            MANIFEST_ONE_TAP_SETTING,
            "one-tap approvals",
            *enabled,
            false,
        ),
        SecretMultiHostSet { enabled, .. } => {
            switch(MULTI_HOST_SETTING, "multi-host secrets", *enabled, false)
        }
        SecretBasicAuthSet { enabled, .. } => {
            switch(BASIC_AUTH_SETTING, "Basic sign-in", *enabled, false)
        }
        SecretLocalProgramsSet { enabled, .. } => switch(
            LOCAL_PROGRAMS_SETTING,
            "local-program secrets",
            *enabled,
            false,
        ),
        SecretDevDesktopApprovalsSet { enabled, .. } => switch(
            DEV_DESKTOP_APPROVALS_SETTING,
            "developer desktop approvals",
            *enabled,
            false,
        ),
        SecretDesktopConfirmSet { enabled, .. } => switch(
            DESKTOP_CONFIRM_SETTING,
            "desktop confirmation",
            *enabled,
            false,
        ),
        SecretPhoneGateSet { enabled, .. } => {
            switch(PHONE_MAPPING_SETTING, "the phone gate", *enabled, true)
        }
        FederationGateSet { enabled, .. } => switch(
            MEMBER_MAPPING_SETTING,
            "the federation gate",
            *enabled,
            true,
        ),
        TransferInit { .. } => Conditional(Predicate::TransferInit),
        ProviderSet {
            v,
            service,
            hosts,
            auth_header,
            auth_scheme,
            fusiform_provider_id,
            ..
        } => Conditional(Predicate::ProviderSet {
            service,
            descriptor: (*v == crate::admin_ops::ADMIN_OP_SCHEMA_V3).then_some(DescriptorInput {
                hosts: hosts.as_ref(),
                auth_header: auth_header.as_ref(),
                auth_scheme: auth_scheme.as_ref(),
                fusiform_provider_id: fusiform_provider_id.as_ref(),
            }),
        }),
        ProviderRemove { service, .. } => Conditional(Predicate::ProviderRemove(service)),
        SshKeyAgentAllow { id, targets, .. } => Conditional(Predicate::SshAllow { id, targets }),
        GitHubBindingCommit { change, .. } => Conditional(Predicate::GitHubBinding(change)),
        SecretPut { name, kind, .. } => Conditional(Predicate::SecretPut { name, kind }),
        SecretHomeSet { home, .. } => Conditional(Predicate::SecretHome(home)),
        Store {
            id,
            record,
            mode: StoreMode::Create,
            ..
        } => store(id, record, Categories::Defaults(None)),
        Store {
            id,
            record,
            mode: StoreMode::ReplaceUnconditional | StoreMode::ReplaceCas { .. },
            ..
        }
        | StoreWithIdentityPolicy { id, record, .. } => replace(id, record),
        StoreWithMediaChoice {
            id, record, media, ..
        } => store(id, record, Categories::Defaults(Some(*media))),
        StoreWithCategories {
            id,
            record,
            categories,
            ..
        } => store(id, record, Categories::Explicit(categories)),
        GatewayCreate { id, record, .. } => store(id, record, Categories::Gateway),
        SetCategory {
            credential_id,
            mode,
            categories,
            ..
        } => Reach(Change::Category {
            id: credential_id,
            mode,
            categories,
        }),
        SetProviders { .. } => Reach(Change::Providers),
        Reclassify { force, .. } => Reach(Change::Reclassify { force: *force }),
    }
}

impl AdminOpBody {
    pub fn widening_class(&self) -> WideningClass {
        match classify(self) {
            Classification::Never => WideningClass::Never,
            Classification::Always(_)
            | Classification::EnrollReissue(_)
            | Classification::ModuleSecretMove { .. } => WideningClass::Always,
            Classification::Conditional(_) => WideningClass::Conditional,
            Classification::Reach(_) => WideningClass::Reach,
        }
    }

    /// Make the advisory request without sending material that only the commit needs.
    pub fn approval_preview(&self) -> Option<Self> {
        use zeroize::Zeroize;
        use AdminOpBody::*;

        if self.widening_class() == WideningClass::Never {
            return None;
        }
        fn blank_record(record: &mut crate::VaultRecord) {
            record.payload = Vec::new().into();
            if let Some(oauth) = &mut record.oauth {
                oauth.access_token = String::new().into();
                oauth.refresh_token = String::new().into();
                if let Some(secret) = &mut oauth.client_secret {
                    *secret = String::new().into();
                }
            }
        }

        let mut body = self.clone();
        match &mut body {
            SecretPut {
                material_b64url, ..
            } => material_b64url.zeroize(),
            RecoveryPasswordFileCreate { password, .. } => password.zeroize(),
            GitHubAppCreateComplete { code, .. } => code.zeroize(),
            Store { record, .. }
            | StoreWithCategories { record, .. }
            | StoreWithMediaChoice { record, .. }
            | StoreWithIdentityPolicy { record, .. } => blank_record(record),
            GatewayCreate {
                record, headers, ..
            } => {
                blank_record(record);
                for header in headers {
                    header.value.zeroize();
                }
            }
            ApprovalPreview { .. } => return None,
            Status { .. }
            | SigningPublicKey { .. }
            | ManifestExport { .. }
            | ManifestList { .. }
            | ManifestOneTapStatus { .. }
            | PolicyRootShow { .. }
            | AgentPolicyList { .. }
            | AgentPolicyMigrateDryRun(_)
            | AgentPolicyMigrateStatus(_)
            | AgentPolicyMigrateStart(_)
            | AgentPolicyMigrateCancel(_)
            | SecretSwitchDryRun(_)
            | SecretSwitchStatus(_)
            | SecretSwitchStart(_)
            | AgentPolicyExport { .. }
            | AgentPolicyDerive { .. }
            | GitHubBindingPreview { .. }
            | ModuleSecretList { .. }
            | RemoteList { .. }
            | MemberList { .. }
            | Invalidate { .. }
            | Logout { .. }
            | Remove { .. }
            | RevokeHandle { .. }
            | RevokeHandleByHash { .. }
            | RevokeAllHandles { .. }
            | GrantRevokeV2 { .. }
            | EnrollDeny { .. }
            | EnrollRevoke { .. }
            | SshKeyAgentDeny { .. }
            | SecretDelete { .. }
            | ModuleSecretDelete { .. }
            | SecretRevokeGrant { .. }
            | RemoteRemove { .. }
            | MemberRevoke { .. }
            | ManifestRetireMachine { .. }
            | TransferReject { .. }
            | EnrollLabel { .. }
            | SetIdentity { .. }
            | SetPlan { .. }
            | SetChargeBasis { .. }
            | SetThisComputerOnly { .. }
            | SecretSetThisComputerOnly { .. }
            | ClearCondition { .. }
            | SyncResolve { .. }
            | SyncClearCondition { .. }
            | OperatorSign { .. }
            | PolicyRootInit { .. }
            | FederationSelfSet { .. }
            | TransferSend { .. }
            | TransferResume { .. }
            | TransferReceive { .. }
            | GitHubAppManifestPrepare { .. }
            | GitHubAppInstallCheck { .. }
            | GitHubAppRelaySlotOpen { .. }
            | RecoveryPasskeyPhoneRequest { .. }
            | RecoveryPasskeyPhoneStatus { .. }
            | RecoveryKeyCreatePrepare { .. }
            | RecoveryKeyCreateConfirm { .. }
            | GitHubAppRelayRetry { .. }
            | GitHubAppWebhookRotate { .. }
            | GitHubAppRecordFonsos { .. }
            | GrantCreate { .. }
            | GrantRevoke { .. }
            | GrantCreateV2 { .. }
            | EnrollApprove { .. }
            | EnrollReissue { .. }
            | MintHandle { .. }
            | ManifestImport { .. }
            | ManifestSign { .. }
            | AgentPolicySign { .. }
            | Approval { .. }
            | TransferAccept { .. }
            | TransferRecover { .. }
            | RemoteAdd { .. }
            | MemberGrant { .. }
            | ModuleSecretMove { .. }
            | Reactivate { .. }
            | ManifestOneTapSet { .. }
            | SecretMultiHostSet { .. }
            | SecretBasicAuthSet { .. }
            | SecretLocalProgramsSet { .. }
            | SecretDevDesktopApprovalsSet { .. }
            | SecretDesktopConfirmSet { .. }
            | SecretPhoneGateSet { .. }
            | FederationGateSet { .. }
            | TransferInit { .. }
            | ProviderSet { .. }
            | ProviderRemove { .. }
            | SshKeyAgentAllow { .. }
            | GitHubBindingCommit { .. }
            | SecretHomeSet { .. }
            | SetCategory { .. }
            | SetProviders { .. }
            | Reclassify { .. } => {}
        }
        Some(ApprovalPreview {
            v: crate::admin_ops::ADMIN_OP_SCHEMA_V2,
            body: Box::new(body),
        })
    }
}

impl EncryptedStore {
    /// Advisory plan. Pass one set per live connection: its approved declarations
    /// plus the credential ids the daemon vouched for in that connection's settings.
    /// Offline, pass an empty slice. The stored declaration and settings-reference
    /// inventories are compared separately from each other and from live grants.
    pub fn plan_admin_widening(&self, op: &AdminOpBody, live: &[DeclaredGrantSet]) -> WideningPlan {
        self.plan_admin_widening_with_flow_pins(op, live, 0)
    }

    pub fn plan_admin_widening_with_flow_pins(
        &self,
        op: &AdminOpBody,
        live: &[DeclaredGrantSet],
        automations: usize,
    ) -> WideningPlan {
        let result = self.store.with_read(|conn| {
            let plan = lookup::effects(self, conn, op, live);
            let display_names = lookup::display_names(conn, &plan);
            Ok(plan.finish(&display_names, automations))
        });
        result
            .unwrap_or_else(|_| lookup::unread_effects(op).finish(&Default::default(), automations))
    }

    /// Recompute effects on the connection that will make the guarded write.
    pub fn admin_widening_effects_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        op: &AdminOpBody,
        live: &[DeclaredGrantSet],
    ) -> WideningEffects {
        lookup::effects(self, tx, op, live).into_effects()
    }
}
