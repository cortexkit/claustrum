//! Ask about media defaults before collecting key material. The store decides
//! which defaults apply at commit; the CLI only supplies the operator's choice.

use std::io::{self, Write};

use credentials_core::catalog::{self, CredentialCategory};
use credentials_core::settings::MediaKeysForNewKeys;
use credentials_core::store::{
    api_key_service, registered_providers_read_only, validate_deposit_credential_id,
    RegisteredProvider,
};
use credentials_core::usable::open_store_read_only;
use serde_json::Value;

use super::{
    put_prompt, store_op, store_path, AdminAuditOp, AdminOpBody, CliError, GlobalArgs, StoreMode,
    VaultRecord, ADMIN_OP_SCHEMA_V2,
};

#[derive(Default)]
pub(super) enum MediaChoice {
    #[default]
    Unasked,
    ProviderPick,
    Unanswered,
    Answered(bool),
}

pub(super) enum Question {
    Key,
    Import,
}

impl MediaChoice {
    pub(super) fn for_create(
        global: &GlobalArgs,
        id: &str,
        question: Question,
        media_picked: bool,
    ) -> Result<Self, CliError> {
        if validate_deposit_credential_id(id).is_err()
            || api_key_service(id).is_some_and(|service| service.contains("-gw-"))
        {
            return Ok(Self::Unasked);
        }

        // Read directly even for routed writes. This needs neither the master key nor
        // the writer lease, and ignores local edits to the configuration file.
        let db = store_path(global);
        let conn = open_store_read_only(&db).ok();
        let setting = conn
            .as_ref()
            .and_then(|conn| MediaKeysForNewKeys::read(conn).ok())
            .unwrap_or(MediaKeysForNewKeys::Ask);
        if setting == MediaKeysForNewKeys::Automatic {
            return Ok(Self::Unasked);
        }

        let media = CredentialCategory::MediaProvider.as_str();
        let defaults_have_media = if catalog::provider(id).is_some() {
            catalog::category_defaults(id)
                .iter()
                .any(|group| group == media)
        } else if api_key_service(id).is_some() {
            registered_providers_read_only(&db)
                .ok()
                .and_then(|rows| {
                    RegisteredProvider::for_uncatalogued_id(&rows, id)
                        .map(|row| row.categories.iter().any(|group| group == media))
                })
                .unwrap_or(false)
        } else {
            false
        };
        if !defaults_have_media {
            return Ok(Self::Unasked);
        }

        // Avoid asking about an id that already exists. The create still goes through
        // the existing store path so its refusal and race handling stay unchanged.
        if conn.as_ref().is_some_and(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id=?1)",
                [id],
                |row| row.get::<_, bool>(0),
            )
            .unwrap_or(false)
        }) {
            return Ok(Self::Unasked);
        }

        if media_picked {
            return Ok(Self::ProviderPick);
        }
        if !put_prompt::is_terminal() {
            return Ok(Self::Unanswered);
        }

        let target = match question {
            Question::Key => "this key",
            Question::Import => id,
        };
        let mut stderr = io::stderr().lock();
        write!(
            stderr,
            "Let voice and media use {target}? They are billed to it. [y/N] "
        )
        .and_then(|()| stderr.flush())
        .map_err(|error| CliError::Io(format!("writing media choice: {error}")))?;
        drop(stderr);
        let mut answer = String::new();
        let read = io::stdin()
            .read_line(&mut answer)
            .map_err(|error| CliError::Io(format!("reading media choice: {error}")))?;
        if read == 0 {
            return Ok(Self::Unanswered);
        }
        let answer = answer.trim();
        Ok(Self::Answered(
            answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
        ))
    }

    /// Whether voice and media may use the new key, or `None` when its default groups
    /// decide. No answer counts as no.
    pub(super) fn answer(&self) -> Option<bool> {
        match self {
            Self::Unasked => None,
            Self::ProviderPick => Some(true),
            Self::Unanswered => Some(false),
            Self::Answered(answer) => Some(*answer),
        }
    }

    pub(super) fn create_op(
        &self,
        id: &str,
        record: VaultRecord,
        audit_op: AdminAuditOp,
    ) -> AdminOpBody {
        let Some(media) = self.answer() else {
            return store_op(id, record, audit_op, StoreMode::Create);
        };
        AdminOpBody::StoreWithMediaChoice {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V2,
            id: id.to_owned(),
            record: Box::new(record),
            audit_op,
            mode: StoreMode::Create,
            media,
        }
    }

    pub(super) fn print_hint(&self, id: &str, result: &Value) {
        if !matches!(self, Self::Answered(_)) && result["media_dropped"].as_bool() == Some(true) {
            eprintln!("voice and media can't use this key; to allow it: ck auth set-category {id} --add media-provider");
        }
    }
}
