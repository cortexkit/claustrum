//! Read-only planning of the access changes made by an admin operation.
//!
//! An effect identifies what is approved, not its display text. A writer can
//! recompute the same effects on its own connection and compare them as sets.

use super::{
    module_secrets::{ModuleSecretPutBackRevision, ModuleSecretSetAsideRevision},
    DeclaredGrantSet, EncryptedStore, GrantOperation, SetCategoryMode,
};
use crate::admin_ops::{AdminOpBody, SecretHomeTarget, StoreMode};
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
    ModuleSecretPutBack {
        module: String,
        name: String,
        revision: Option<ModuleSecretPutBackRevision>,
    },
    ModuleSecretSetAside {
        module: String,
        name: String,
        revision: ModuleSecretSetAsideRevision,
    },
    /// Keep a key on this computer only and delete it from the other computers.
    KeepOnlyHere(String),
    /// Another of the person's computers holds this login from now on.
    MoveLogin {
        to: String,
        id: String,
    },
    /// As `KeepOnlyHere`, for a name whose values differ: the others keep theirs.
    KeepOwnValueHere(String),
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

const ENROLL_ACTION: &str = "Approve enrollment";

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
    Enrollment(EnrollApproval<'a>),
    EnrollReissue(&'a str),
    ModuleSecretMove {
        from: &'a str,
        to: &'a str,
    },
    ModuleSecretPutBack {
        module: &'a str,
        name: &'a str,
    },
    ModuleSecretSetAside {
        module: &'a str,
        name: &'a str,
        expected_version: u64,
    },
    Conditional(Predicate<'a>),
    Reach(Change<'a>),
}

struct EnrollApproval<'a> {
    request_id: &'a str,
    final_name: &'a str,
    keep_grants: bool,
    grant_requested: bool,
}

impl EnrollApproval<'_> {
    fn effect(&self) -> WideningEffect {
        item(ENROLL_ACTION, &[self.request_id, self.final_name], None)
    }

    /// Whether the approval can give the plugin grants besides its name.
    fn gives_grants(&self) -> bool {
        self.keep_grants || self.grant_requested
    }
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
        BASIC_AUTH_SETTING, DESKTOP_CONFIRM_SETTING, LOCAL_PROGRAMS_SETTING, MULTI_HOST_SETTING,
        PHONE_MAPPING_SETTING,
    };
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
        | PolicyRootShow { .. }
        | SecretSwitchDryRun(_)
        | SecretSwitchStatus(_)
        | SecretSwitchStart(_)
        // The daemon reviews and confirms edits directly, regardless of terminal safety settings.
        | SecretEdit(_)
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
        // A shown revoke also only removes access. It does not need a widening approval.
        | SecretRevokeGrant { .. }
        | RemoteRemove { .. }
        | MemberRevoke { .. }
        | TransferReject { .. }
        | EnrollLabel { .. }
        | SetIdentity { .. }
        | SetPlan { .. }
        | ClearCondition { .. }
        | LostLoginDrop { .. }
        | SyncResolve { .. }
        | SyncClearCondition { .. }
        | OperatorSign { .. }
        | FederationSelfSet { .. }
        | LoginMoveCancel { .. }
        | TransferResume { .. }
        | TransferReceive { .. }
        | GitHubAppManifestPrepare { .. }
        | GitHubAppInstallCheck { .. }
        // It only asks. The effect belongs to the completion, which is checked for itself.
        | GitHubAppCreateApprove { .. }
        | GitHubAppRelaySlotOpen { .. }
        | RelayKey(_)
        | GitHubAppRelayRetry { .. }
        | GitHubAppWebhookRotate { .. }
        | RecoveryPasskeyPhoneRequest { .. }
        | RecoveryPasskeyPhoneStatus { .. }
        | RecoveryKeyCreatePrepare { .. }
        | RecoveryPasswordFileCreate { .. }
        | RecoveryKeyCreateConfirm { .. }
        | RecoveryTransferStatus(_)
        | RecoveryTransferCancel(_)
        | RecoveryTransferStart(_)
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
            keep_grants,
            grant_requested,
            ..
        } => Classification::Enrollment(EnrollApproval {
            request_id,
            final_name,
            keep_grants: *keep_grants,
            grant_requested: *grant_requested,
        }),
        AdminOpBody::EnrollReissue { name, .. } => Classification::EnrollReissue(name),
        MintHandle { id, .. } => Always(item("Mint an access handle for", &[], Some(id))),
        Approval { credential_id, .. } => {
            Always(item("Approve signing with", &[], Some(credential_id)))
        }
        GitHubAppCreateComplete { agent, .. } => {
            Always(item("Create a GitHub App for", &[agent], None))
        }
        // The other computer gets the key itself and keeps it. A resume only delivers again
        // what was approved here.
        TransferSend {
            credential_id, to, ..
        } => Always(item("Give", &[to, "its own copy of"], Some(credential_id))),
        TransferAccept {
            transfer_id, from, ..
        } => Always(item("Accept key transfer", &[transfer_id, from], None)),
        LoginMove {
            credential_id, to, ..
        } => Always(WideningEffect::MoveLogin {
            to: to.clone(),
            id: credential_id.clone(),
        }),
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
        AdminOpBody::ModuleSecretPutBack { module, name, .. } => {
            Classification::ModuleSecretPutBack { module, name }
        }
        AdminOpBody::ModuleSecretSetAside { module, name, expected_version, .. } => {
            Classification::ModuleSecretSetAside { module, name, expected_version: *expected_version }
        }
        Reactivate { id, .. } => Conditional(Predicate::Reactivate(id)),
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
        SecretPut(body) => Conditional(Predicate::SecretPut {
            name: body.name(),
            kind: body.kind(),
        }),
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
            | Classification::Enrollment(_)
            | Classification::EnrollReissue(_)
            | Classification::ModuleSecretMove { .. }
            | Classification::ModuleSecretPutBack { .. }
            | Classification::ModuleSecretSetAside { .. } => WideningClass::Always,
            Classification::Conditional(_) => WideningClass::Conditional,
            Classification::Reach(_) => WideningClass::Reach,
        }
    }

    /// Make the advisory request without sending material that only the commit needs.
    pub fn approval_preview(&self) -> Option<Self> {
        use zeroize::Zeroize;
        use AdminOpBody::*;

        if self.widening_class() == WideningClass::Never
            && self.account_approval_summary().is_none()
        {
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
            SecretPut(body) => body.erase_material(),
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
            ApprovalPreview { .. } | SecretEdit(_) | ModuleSecretSetAside { .. } => return None,
            Status { .. }
            | SigningPublicKey { .. }
            | PolicyRootShow { .. }
            | SecretSwitchDryRun(_)
            | SecretSwitchStatus(_)
            | SecretSwitchStart(_)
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
            | TransferReject { .. }
            | EnrollLabel { .. }
            | SetIdentity { .. }
            | SetPlan { .. }
            | SetChargeBasis { .. }
            | SetThisComputerOnly { .. }
            | SecretSetThisComputerOnly { .. }
            | ClearCondition { .. }
            | LostLoginDrop { .. }
            | SyncResolve { .. }
            | SyncClearCondition { .. }
            | OperatorSign { .. }
            | FederationSelfSet { .. }
            | TransferSend { .. }
            | LoginMove { .. }
            | LoginMoveCancel { .. }
            | TransferResume { .. }
            | TransferReceive { .. }
            | GitHubAppManifestPrepare { .. }
            | GitHubAppInstallCheck { .. }
            | GitHubAppCreateApprove { .. }
            | GitHubAppRelaySlotOpen { .. }
            | RelayKey(_)
            | RecoveryPasskeyPhoneRequest { .. }
            | RecoveryPasskeyPhoneStatus { .. }
            | RecoveryKeyCreatePrepare { .. }
            | RecoveryKeyCreateConfirm { .. }
            | RecoveryTransferStatus(_)
            | RecoveryTransferCancel(_)
            | RecoveryTransferStart(_)
            | GitHubAppRelayRetry { .. }
            | GitHubAppWebhookRotate { .. }
            | GrantCreate { .. }
            | GrantRevoke { .. }
            | GrantCreateV2 { .. }
            | EnrollApprove { .. }
            | EnrollReissue { .. }
            | MintHandle { .. }
            | Approval { .. }
            | TransferAccept { .. }
            | TransferRecover { .. }
            | RemoteAdd { .. }
            | MemberGrant { .. }
            | ModuleSecretMove { .. }
            | ModuleSecretPutBack { .. }
            | Reactivate { .. }
            | SecretMultiHostSet { .. }
            | SecretBasicAuthSet { .. }
            | SecretLocalProgramsSet { .. }
            | SecretDesktopConfirmSet { .. }
            | SecretPhoneGateSet { .. }
            | FederationGateSet { .. }
            | TransferInit { .. }
            | ProviderSet { .. }
            | ProviderRemove { .. }
            | SshKeyAgentAllow { .. }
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
            let mut plan = plan.finish(&display_names, automations);
            // The effects name programs and a key, but the person chose a group.
            if plan.summary.is_some() {
                if let Some(question) = lookup::added_groups(conn, op).and_then(|(id, groups)| {
                    summary::added_groups(id, &groups, &plan.effects, &display_names)
                }) {
                    plan.summary = Some(question);
                }
            }
            Ok(plan)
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
