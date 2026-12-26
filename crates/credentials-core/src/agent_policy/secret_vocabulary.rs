//! Loader for the vault's published vocabulary of secret actions.

use cingulate_grant::{Action, Effect};
use serde::{Deserialize, Serialize};

use super::{definition_digest, parse_canonical, PolicyError};

const KIND: &str = "secret-vocabulary/v1.1";
const PUBLISHED: &[u8] =
    include_bytes!("../../../../test-vectors/secret-vocabulary-v1.1/secret-vocabulary.json");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Vocabulary {
    kind: String,
    /// Sorted by id: `sign_in`, then `use`.
    actions: [VocabularyAction; 2],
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

/// The two actions that a row of a secret can have. It always has exactly one of them.
pub struct SecretActions {
    /// Use the secret. Before the browser presses a website's sign-in button, it asks again.
    pub only_use: Action,
    /// Use a saved login and press the website's sign-in button too, without asking again.
    pub sign_in: Action,
}

/// Load the published actions after checking the canonical file and the definition digests.
pub fn load() -> Result<SecretActions, PolicyError> {
    parse(PUBLISHED)
}

fn parse(bytes: &[u8]) -> Result<SecretActions, PolicyError> {
    let Vocabulary { kind, actions } = parse_canonical(bytes)?;
    if kind != KIND {
        return Err(PolicyError::WrongSchema);
    }
    let [sign_in, only_use] = actions;
    Ok(SecretActions {
        only_use: checked(only_use, "use")?,
        sign_in: checked(sign_in, "sign_in")?,
    })
}

fn checked(action: VocabularyAction, expected_id: &str) -> Result<Action, PolicyError> {
    let VocabularyAction {
        definition,
        definition_digest: pinned_digest,
        effect,
        id,
        label,
    } = action;
    if id != expected_id
        || effect != Effect::Send.as_str()
        || definition_digest(&definition, None)? != pinned_digest
    {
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

    const SUMS: &str = include_str!("../../../../test-vectors/secret-vocabulary-v1.1/SHA256SUMS");
    /// Version 1 had only `use`. Apps and guards still pin its exact bytes.
    const VERSION_1: &[u8] =
        include_bytes!("../../../../test-vectors/secret-vocabulary-v1/secret-vocabulary.json");
    const VERSION_1_SHA256: &str =
        "a713a3083f7b32f21d42a5216f7329532b24b7ab5804b03ee2f83dd10bb80ec0";

    fn written(id: &str, label: &str, operations: &[&str]) -> VocabularyAction {
        let definition: Vec<String> = operations.iter().map(|op| (*op).into()).collect();
        VocabularyAction {
            definition_digest: definition_digest(&definition, None).unwrap(),
            definition,
            effect: Effect::Send.as_str().into(),
            id: id.into(),
            label: label.into(),
        }
    }

    #[test]
    fn published_secret_vocabulary_pins_definitions_and_card_display() {
        let SecretActions { only_use, sign_in } = load().unwrap();
        for (action, id, label, digest) in [
            (
                only_use,
                "use",
                "Use this secret",
                "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe",
            ),
            (
                sign_in,
                "sign_in",
                "Sign in with this login",
                "18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630",
            ),
        ] {
            assert_eq!(action.id, id);
            assert_eq!(action.label, label);
            assert_eq!(action.effect, Effect::Send);
            assert_eq!(action.definition_digest, digest);
        }

        let generated = encode_jcs(&Vocabulary {
            kind: KIND.into(),
            actions: [
                written(
                    "sign_in",
                    "Sign in with this login",
                    &["browser.sign_in", "secret.use"],
                ),
                written("use", "Use this secret", &["secret.use"]),
            ],
        })
        .unwrap();
        assert_eq!(generated, PUBLISHED);
        assert_eq!(
            SUMS,
            format!("{}  secret-vocabulary.json\n", policy_sha256(&generated))
        );
    }

    #[test]
    fn version_1_keeps_its_bytes_and_its_action_is_still_the_same() {
        assert_eq!(policy_sha256(VERSION_1), VERSION_1_SHA256);
        let version_1: serde_json::Value = serde_json::from_slice(VERSION_1).unwrap();
        let current: serde_json::Value = serde_json::from_slice(PUBLISHED).unwrap();
        assert_eq!(version_1["actions"].as_array().unwrap().len(), 1);
        assert_eq!(version_1["actions"][0], current["actions"][1]);
    }

    #[test]
    fn secret_vocabulary_loader_rejects_a_changed_definition_with_the_old_digest() {
        for changed in 0..2 {
            let mut vocabulary: Vocabulary = parse_canonical(PUBLISHED).unwrap();
            vocabulary.actions[changed].definition = vec!["secret.ssh_sign".into()];
            let modified = encode_jcs(&vocabulary).unwrap();
            assert!(matches!(parse(&modified), Err(PolicyError::InvalidShape)));
        }
    }

    #[test]
    fn secret_vocabulary_loader_does_not_take_one_action_for_the_other() {
        let mut vocabulary: Vocabulary = parse_canonical(PUBLISHED).unwrap();
        vocabulary.actions.swap(0, 1);
        let swapped = encode_jcs(&vocabulary).unwrap();
        assert!(matches!(parse(&swapped), Err(PolicyError::InvalidShape)));
    }
}
