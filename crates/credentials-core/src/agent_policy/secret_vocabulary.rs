//! Loader for the vault's published secret action vocabulary.

use cingulate_grant::{Action, Effect};
use serde::{Deserialize, Serialize};

use super::{definition_digest, parse_canonical, PolicyError};

const KIND: &str = "secret-vocabulary/v1";
const PUBLISHED: &[u8] =
    include_bytes!("../../../../test-vectors/secret-vocabulary-v1/secret-vocabulary.json");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Vocabulary {
    kind: String,
    actions: [VocabularyAction; 1],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VocabularyAction {
    definition: Vec<String>,
    definition_digest: String,
    effect: String,
    id: String,
    label: String,
}

/// Load the published action after checking the canonical file and its definition digest.
pub fn load() -> Result<Action, PolicyError> {
    parse(PUBLISHED)
}

fn parse(bytes: &[u8]) -> Result<Action, PolicyError> {
    let Vocabulary { kind, actions } = parse_canonical(bytes)?;
    if kind != KIND {
        return Err(PolicyError::WrongSchema);
    }
    let [VocabularyAction {
        definition,
        definition_digest: pinned_digest,
        effect,
        id,
        label,
    }] = actions;
    if effect != Effect::Send.as_str() || definition_digest(&definition, None)? != pinned_digest {
        return Err(PolicyError::InvalidShape);
    }
    Ok(Action {
        id,
        definition_digest: pinned_digest,
        label,
        effect: Effect::Send,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_policy::{encode_jcs, policy_sha256};

    const SUMS: &str = include_str!("../../../../test-vectors/secret-vocabulary-v1/SHA256SUMS");

    #[test]
    fn published_secret_vocabulary_pins_definition_and_card_display() {
        let action = load().unwrap();
        assert_eq!(action.id, "use");
        assert_eq!(action.label, "Use this secret");
        assert_eq!(action.effect, Effect::Send);
        assert_eq!(
            action.definition_digest,
            "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
        );

        let definition = vec!["secret.use".into()];
        let generated = Vocabulary {
            kind: KIND.into(),
            actions: [VocabularyAction {
                definition_digest: definition_digest(&definition, None).unwrap(),
                definition,
                effect: Effect::Send.as_str().into(),
                id: "use".into(),
                label: "Use this secret".into(),
            }],
        };
        let generated = encode_jcs(&generated).unwrap();
        assert_eq!(generated, PUBLISHED);
        assert_eq!(
            SUMS,
            format!("{}  secret-vocabulary.json\n", policy_sha256(&generated))
        );
    }

    #[test]
    fn secret_vocabulary_loader_rejects_a_changed_definition_with_the_old_digest() {
        let mut vocabulary: Vocabulary = parse_canonical(PUBLISHED).unwrap();
        vocabulary.actions[0].definition = vec!["secret.ssh_sign".into()];
        let modified = encode_jcs(&vocabulary).unwrap();
        assert!(matches!(parse(&modified), Err(PolicyError::InvalidShape)));
    }
}
