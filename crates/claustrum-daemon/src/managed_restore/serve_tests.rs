use std::sync::Mutex;

use cortexkit_restore::{
    answer::AnswerResult,
    run::{Phase, RestoreRunReply},
};

use super::{
    super::test_support::{
        Fixture, ACCOUNT, BACKUP_DEVICE, COMMIT_HASH, ITEM, MACHINE, MANIFEST_ID,
    },
    *,
};

/// Gives one answer after the other; the last one stays.
struct Replies(Mutex<Vec<Option<Vec<u8>>>>);

#[async_trait::async_trait]
impl Service for Replies {
    async fn ask(&self, _: &str) -> Option<Vec<u8>> {
        let mut replies = self.0.lock().unwrap();
        if replies.len() > 1 {
            replies.remove(0)
        } else {
            replies[0].clone()
        }
    }
}

struct Rig {
    fixture: Fixture,
    store: Arc<EncryptedStore>,
    steps: Steps,
}

impl Rig {
    fn new() -> Self {
        let fixture = Fixture::new();
        let store = fixture.live.share_store();
        Self {
            fixture,
            store,
            steps: Steps::default(),
        }
    }

    fn reply(&self, phase: Phase) -> RestoreRunReply {
        let mut reply = self.fixture.reply(phase, &self.fixture.live);
        reply.step.as_mut().unwrap().undo = Some(self.fixture.scratch.clone());
        reply
    }

    async fn step(&self, phase: Phase, key: bool, replies: Vec<Option<RestoreRunReply>>) -> Answer {
        let held = key.then(|| Material {
            key: RecoveryKey::new([63; 32]),
            earlier: None,
            device: BACKUP_DEVICE.into(),
            manifest_id: MANIFEST_ID.into(),
            commit_hash: COMMIT_HASH.into(),
        });
        self.step_with(phase, Ok(held), replies).await
    }

    async fn step_with(
        &self,
        phase: Phase,
        material: Result<Option<Material>, Refusal>,
        replies: Vec<Option<RestoreRunReply>>,
    ) -> Answer {
        let replies = replies
            .into_iter()
            .map(|reply| reply.map(|reply| serde_json::to_vec(&reply).unwrap()))
            .collect();
        let vault = Vault {
            store: Arc::clone(&self.store),
            descriptor: self.fixture.live.descriptor().clone(),
            machine_id: MACHINE.into(),
            account_id: ACCOUNT.into(),
        };
        // The same way that the program's own arguments take.
        let params = Params::from_call(&self.fixture.call(phase)).unwrap();
        let params: Params = serde_json::from_value(serde_json::to_value(params).unwrap()).unwrap();
        let answer = run(
            &self.steps,
            vault,
            params.into_call(),
            Arc::new(Replies(Mutex::new(replies))),
            move |_, _| material,
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_dir(&self.fixture.scratch).unwrap().count(),
            0,
            "the working copy is gone before the answer"
        );
        answer
    }

    fn restored(&self) -> bool {
        self.store.get(ITEM).is_ok()
    }
}

#[tokio::test]
async fn a_running_vault_checks_and_places_and_answers_a_repeat_without_the_key() {
    let rig = Rig::new();
    for _ in 0..2 {
        let answer = rig
            .step(Phase::Check, true, vec![Some(rig.reply(Phase::Check))])
            .await;
        assert_eq!(answer.result, AnswerResult::WouldPlace, "{answer:?}");
        assert!(!rig.restored());
    }
    let place = || vec![Some(rig.reply(Phase::Place))];
    let answer = rig.step(Phase::Place, true, place()).await;
    assert_eq!(answer.result, AnswerResult::Placed, "{answer:?}");
    assert!(rig.restored());
    let repeated = rig.step(Phase::Place, false, place()).await;
    assert_eq!(repeated, answer);
}

#[tokio::test]
async fn a_vault_that_restarted_asks_for_the_key_and_then_goes_on() {
    let rig = Rig::new();
    let answer = rig
        .step(Phase::Place, false, vec![Some(rig.reply(Phase::Place))])
        .await;
    assert_eq!(answer.code, "needs_recovery_key");
    assert!(!rig.restored());
    let answer = rig
        .step(Phase::Place, true, vec![Some(rig.reply(Phase::Place))])
        .await;
    assert_eq!(answer.result, AnswerResult::Placed, "{answer:?}");
}

/// The restore that is already finished would answer even without a key, so the refusal can only
/// come from the key.
#[tokio::test]
async fn a_key_entered_for_another_backup_stops_every_step() {
    let rig = Rig::new();
    let place = || vec![Some(rig.reply(Phase::Place))];
    let placed = rig.step(Phase::Place, true, place()).await;
    assert_eq!(placed.result, AnswerResult::Placed, "{placed:?}");
    let answer = rig
        .step_with(Phase::Place, Err(Refusal::binding_changed()), place())
        .await;
    assert_eq!(answer.result, AnswerResult::Refused);
    assert_eq!(answer.code, "plan_changed");
}

#[tokio::test]
async fn nothing_is_placed_unless_the_service_confirms_the_same_step_twice() {
    let rig = Rig::new();
    let place = rig.reply(Phase::Place);
    let mut over = place.clone();
    over.state = cortexkit_restore::run::RunState::Stopped;
    let mut other_plan = place.clone();
    let plan = other_plan.plan.as_mut().unwrap();
    plan.secrets.clear();
    other_plan.plan_sha256 = Some(plan.canonical_digest().unwrap());
    for (replies, code) in [
        (vec![None], "run_unknown"),
        (vec![Some(over.clone())], "run_unknown"),
        (vec![Some(rig.reply(Phase::Check))], "plan_changed"),
        // The run ended, or changed, while the vault prepared its copy.
        (vec![Some(place.clone()), None], "run_unknown"),
        (vec![Some(place.clone()), Some(over)], "run_unknown"),
        (vec![Some(place.clone()), Some(other_plan)], "plan_changed"),
    ] {
        let answer = rig.step(Phase::Place, true, replies).await;
        assert_eq!(answer.code, code, "{answer:?}");
        assert!(!rig.restored());
    }
}

#[tokio::test]
async fn a_place_of_another_plan_than_the_checked_one_is_refused() {
    let rig = Rig::new();
    let answer = rig
        .step(Phase::Check, true, vec![Some(rig.reply(Phase::Check))])
        .await;
    assert_eq!(answer.result, AnswerResult::WouldPlace);
    let mut place = rig.reply(Phase::Place);
    let plan = place.plan.as_mut().unwrap();
    plan.secrets.clear();
    place.plan_sha256 = Some(plan.canonical_digest().unwrap());
    // A refusal doesn't make the vault forget what it checked, so asking again doesn't help.
    for _ in 0..2 {
        let answer = rig
            .step(Phase::Place, true, vec![Some(place.clone())])
            .await;
        assert_eq!(answer.code, "plan_changed");
        assert!(!rig.restored());
    }
    // The check still counts for the plan that it was made for.
    let answer = rig
        .step(Phase::Place, true, vec![Some(rig.reply(Phase::Place))])
        .await;
    assert_eq!(answer.result, AnswerResult::Placed, "{answer:?}");
}

#[test]
fn only_a_check_or_a_place_with_a_run_goes_to_the_running_vault() {
    for args in [
        &["/f", "--check"][..],
        &["/f"][..],
        &["/f", "--replace"][..],
        &["--undo", "/f", "--run", "r"][..],
        &["--here", "--run", "r"][..],
    ] {
        assert!(Params::from_call(&Call::parse(args.iter().copied()).unwrap()).is_none());
    }
    for unknown in [
        json!({"run":"r","folder":"/f","check":true,"replace":true}),
        json!({"run":"r","folder":"/f"}),
    ] {
        assert!(Params::deserialize(unknown).is_err());
    }
}
