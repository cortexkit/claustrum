//! A lasting "Don't allow" that a person takes back: the vault signs its lift only with
//! exactly the denies that the lift names, and asks about what they forbid.

use super::*;
use crate::store::approver_key::LiftedDocuments;
use cingulate_grant::{
    render_deny, DenyComputers, DenyHolder, DenyInput, DenyPayload, Names, ResourceKind,
    SubjectKind,
};
use cortexkit_fleet_records::{denies_in_force, encode_container, signing_input, Record, Signer};

const NOW_MS: u64 = NOW as u64;
const GMAIL: (SubjectKind, &str) = (SubjectKind::Connection, "gmail");
const BROWSER: (SubjectKind, &str) = (SubjectKind::Ability, "browser");

fn agent() -> DenyHolder {
    DenyHolder::Agent {
        agent_id: AGENT.into(),
    }
}

/// One deny for each address, for all computers.
fn no_email(addresses: &[&str]) -> Vec<LiftedDocuments> {
    (1..)
        .zip(addresses)
        .map(|(n, address)| {
            let rows = vec![texts::no_email_to(address)];
            texts::denied(texts::deny_of(n, rows), NOW_MS)
        })
        .collect()
}

impl Rig {
    fn lift(&self, denies: Vec<LiftedDocuments>) -> ApproverText {
        texts::lift(&self.fingerprint, denies)
    }

    /// The question about a lift of one deny, when the Fonso is known as Cedar.
    fn lift_question(&self, input: DenyInput) -> Result<String, TextNotSignable> {
        let text = self.lift(vec![texts::denied(input, NOW_MS)]);
        let cedar = |_: &str| Some("Cedar".to_owned());
        self.read_named(&text, NOW_MS, &cedar)
            .map(|read| read.question().to_owned())
    }

    fn refuses_entry(&self, text: &ApproverText, index: usize, why: &str) {
        self.refuses_part(text, Some(FaultyPart::Record(index)), why);
    }
}

// ---- the question ------------------------------------------------------------------------

/// Who may do what again, where, and on which computers. All of it comes from the denies.
#[test]
fn approver_lift_question_names_who_what_and_where() {
    let rig = Rig::new("approver-lift-question");
    let project = DenyHolder::Project {
        project_root: "/work/garden".into(),
    };
    let email = |key| Some((ResourceKind::Email, key));
    let website = |key| Some((ResourceKind::Website, key));
    let cedar = "Cedar (agent …4444)";
    for (row, expected) in [
        (
            texts::no_email_to("press@example.com"),
            format!("{cedar} may send email with the connection gmail to press@example.com"),
        ),
        (
            texts::deny_row(
                DenyHolder::EveryAgent,
                GMAIL,
                email("domain:example.com"),
                &["Send email"],
            ),
            "every Fonso may send email with the connection gmail to anyone at example.com".into(),
        ),
        (
            texts::deny_row(project.clone(), GMAIL, email("anyone"), &["Send email"]),
            "every Fonso in the project /work/garden may send email with the connection gmail to \
             anyone"
                .into(),
        ),
        (
            texts::deny_row(
                DenyHolder::Project {
                    project_root: r"C:\work\garden".into(),
                },
                GMAIL,
                None,
                &[],
            ),
            r"every Fonso in the project C:\work\garden may use the connection gmail".into(),
        ),
        (
            texts::deny_row(agent(), GMAIL, email("exact:press@example.com"), &[]),
            format!("{cedar} may use the connection gmail for press@example.com"),
        ),
        (
            texts::deny_row(
                agent(),
                GMAIL,
                None,
                &["Send email", "Read email", "Archive"],
            ),
            // In the payload's order, which is by id.
            format!("{cedar} may archive, read email and send email with the connection gmail"),
        ),
        (
            texts::deny_row(agent(), GMAIL, None, &[]),
            format!("{cedar} may use the connection gmail"),
        ),
        (
            texts::deny_row(
                agent(),
                BROWSER,
                website("site:https://www.example.com"),
                &[],
            ),
            format!("{cedar} may open www.example.com"),
        ),
        (
            texts::deny_row(
                agent(),
                BROWSER,
                website("site:http://www.example.com:8080"),
                &[],
            ),
            format!("{cedar} may open www.example.com"),
        ),
        (
            texts::deny_row(agent(), BROWSER, website("domain:example.com"), &["Buy"]),
            format!("{cedar} may buy on example.com and everything below it"),
        ),
        (
            texts::deny_row(DenyHolder::EveryAgent, BROWSER, website("public"), &[]),
            "every Fonso may open any public website".into(),
        ),
        (
            texts::deny_row(agent(), BROWSER, None, &[]),
            format!("{cedar} may use Browser"),
        ),
        (
            texts::deny_row(
                agent(),
                (SubjectKind::Package, "sample"),
                website("site:https://www.example.com"),
                &[],
            ),
            format!("{cedar} may open www.example.com with the plugin sample"),
        ),
        (
            texts::deny_row(
                agent(),
                (SubjectKind::Bot, "github_app:20418"),
                Some((ResourceKind::Repository, "github:example-org/demo")),
                &["Merge"],
            ),
            format!("{cedar} may merge with the bot github_app:20418 in example-org/demo"),
        ),
        (
            texts::deny_row(agent(), (SubjectKind::Secret, "hetzner"), None, &[]),
            format!("{cedar} may use the secret hetzner"),
        ),
    ] {
        assert_eq!(
            rig.lift_question(texts::deny_of(1, vec![row])).unwrap(),
            format!("Allow again: {expected} on all your computers.")
        );
    }

    // Without a usable name the whole id stands there.
    assert_eq!(
        rig.question(&rig.lift(no_email(&["press@example.com"]))),
        format!(
            "Allow again: Fonso {AGENT} may send email with the connection gmail to \
             press@example.com on all your computers."
        )
    );
    // Nothing is said for this computer alone, as for permissions.
    let on = |computers: &[&str]| {
        let mut input = texts::deny_of(1, vec![texts::deny_row(agent(), GMAIL, None, &[])]);
        input.computers = DenyComputers::Listed(computers.iter().map(|&id| id.into()).collect());
        let question = rig.lift_question(input).unwrap();
        let start = "Allow again: Cedar (agent …4444) may use the connection gmail";
        question.strip_prefix(start).unwrap().to_owned()
    };
    assert_eq!(on(&[MACHINE]), ".");
    assert_eq!(on(&[OTHER_MACHINE]), " on the computer 00000000.");
    assert_eq!(on(&[MACHINE, OTHER_MACHINE]), " on 2 computers.");
}

/// The question names an address or a website in the words that the library's own sentence
/// about the deny has.
#[test]
fn approver_lift_question_names_places_as_the_library_does() {
    let rig = Rig::new("approver-lift-places");
    for (kind, key, leading) in [
        (ResourceKind::Email, "exact:press@example.com", " to "),
        (ResourceKind::Email, "domain:example.com", " to "),
        (ResourceKind::Email, "anyone", " to "),
        (
            ResourceKind::Website,
            "site:https://www.example.com",
            " on ",
        ),
        (ResourceKind::Website, "site:http://www.example.com", " on "),
        (
            ResourceKind::Website,
            "site:https://www.example.com:8443",
            " on ",
        ),
        (ResourceKind::Website, "domain:example.com", " on "),
        (ResourceKind::Website, "public", " on "),
    ] {
        let row = texts::deny_row(agent(), GMAIL, Some((kind, key)), &["Send"]);
        let input = texts::deny_of(1, vec![row]);
        let payload = DenyPayload::encode(input.clone()).unwrap();
        let line = render_deny(&payload, &Names::default()).rows.remove(0).line;
        let (_, place) = line.split_once(&format!(" with gmail{leading}")).unwrap();
        let place = place.strip_suffix('.').unwrap();
        let question = rig.lift_question(input).unwrap();
        assert!(
            question.ends_with(&format!(" gmail{leading}{place} on all your computers.")),
            "{line} / {question}"
        );
    }
}

/// With several, the question has the first one and the number of all rows of all denies.
#[test]
fn approver_lift_question_counts_every_row_of_every_deny() {
    let rig = Rig::new("approver-lift-count");
    let two_rows = texts::deny_of(
        1,
        vec![
            texts::no_email_to("press@example.com"),
            texts::no_email_to("sales@example.com"),
        ],
    );
    let mut second = texts::deny_of(2, vec![texts::no_email_to("boss@example.com")]);
    let first = "Allow again: Cedar (agent …4444) may send email with the connection gmail to \
                 press@example.com on all your computers, and";
    assert_eq!(
        rig.lift_question(two_rows.clone()).unwrap(),
        format!("{first} 1 more. 2 permissions, listed in Alfonso.")
    );
    let cedar = |_: &str| Some("Cedar".to_owned());
    let ask = |inputs: &[&DenyInput]| {
        let denies = inputs
            .iter()
            .map(|&input| texts::denied(input.clone(), NOW_MS));
        let read = rig.read_named(&rig.lift(denies.collect()), NOW_MS, &cedar);
        read.unwrap().question().to_owned()
    };
    assert_eq!(
        ask(&[&two_rows, &second]),
        format!("{first} 2 more. 3 permissions, listed in Alfonso.")
    );
    // The first deny is the one that the lift names first.
    second.deny_id = "0".repeat(32);
    assert!(ask(&[&second, &two_rows]).contains(" to boss@example.com on all"));
}

/// Names give way, and never the action, the computers or how many more there are.
#[test]
fn approver_lift_question_fits_and_keeps_what_is_allowed_where() {
    let rig = Rig::new("approver-lift-long");
    let long = |letter: &str| {
        let key = format!("domain:{}.example", vec![letter.repeat(60); 3].join("."));
        let holder = DenyHolder::Project {
            project_root: format!("/work/{}", letter.repeat(300)),
        };
        let subject = letter.repeat(100);
        texts::deny_row(
            holder,
            (SubjectKind::Connection, &subject),
            Some((ResourceKind::Email, &key)),
            &["Send email"],
        )
    };
    let one = rig
        .lift_question(texts::deny_of(1, vec![long("a")]))
        .unwrap();
    let several = rig
        .lift_question(texts::deny_of(1, ["a", "b", "c"].map(long).into()))
        .unwrap();
    for (question, end) in [
        (&one, " on all your computers."),
        (&several, " on all your computers, and 2 more."),
    ] {
        assert_eq!(question.chars().count(), 200, "{question}");
        assert!(question.ends_with(end), "{question}");
        for words in [
            "Allow again: every Fonso in the project /work/a",
            " may send email with the connection aaaa",
            " to anyone at aaaa",
        ] {
            assert!(question.contains(words), "{question}");
        }
    }

    // Forbidden actions that don't fit are counted.
    let labels: Vec<_> = (10..42).map(|n| format!("Do thing {n}")).collect();
    let labels: Vec<_> = labels.iter().map(String::as_str).collect();
    let row = texts::deny_row(agent(), GMAIL, None, &labels);
    let question = rig.lift_question(texts::deny_of(1, vec![row])).unwrap();
    assert!(question.chars().count() <= 200, "{question}");
    assert_eq!(
        question,
        "Allow again: Cedar (agent …4444) may do thing 10, do thing 11, do thing 12, do thing \
         13, do thing 14, do thing 15, do thing 16, do thing 17 and 24 more with the connection \
         gmail on all your computers."
    );

    // A label that can't be shown as it is.
    let hidden = texts::deny_row(agent(), GMAIL, None, &["Send\u{200b} email"]);
    assert_eq!(
        rig.lift_question(texts::deny_of(1, vec![hidden])),
        Err(TextNotSignable::default())
    );
}

// ---- which denies ------------------------------------------------------------------------

#[test]
fn approver_lift_takes_exactly_the_denies_it_names_in_their_order() {
    let rig = Rig::new("approver-lift-denies");
    let text = rig.lift(no_email(&[
        "one@example.com",
        "two@example.com",
        "tre@example.com",
    ]));
    assert!(rig.read(&text).is_ok());
    let with = |change: &dyn Fn(&mut Vec<LiftedDocuments>)| {
        let mut changed = text.clone();
        change(changed.denies.as_mut().unwrap());
        changed
    };

    let mut missing = text.clone();
    missing.denies = None;
    for (why, wrong) in [
        ("no denies", missing),
        ("an empty list", with(&|denies| denies.clear())),
        ("too short", with(&|denies| drop(denies.pop()))),
        ("too long", with(&|denies| denies.push(denies[2].clone()))),
    ] {
        rig.refuses_part(&wrong, None, why);
    }
    rig.refuses_entry(&with(&|denies| denies.swap(1, 2)), 1, "another order");
    rig.refuses_entry(&with(&|denies| denies.reverse()), 0, "another order");

    // Complete and consistent by itself, but not what the lift names.
    let other = |input: DenyInput, at| texts::denied(input, at);
    let same_id = other(
        texts::deny_of(2, vec![texts::no_email_to("x@example.com")]),
        NOW_MS,
    );
    rig.refuses_entry(
        &with(&|denies| denies[1] = same_id.clone()),
        1,
        "another deny with the same id",
    );
    let earlier = other(
        texts::deny_of(2, vec![texts::no_email_to("two@example.com")]),
        NOW_MS - 1,
    );
    rig.refuses_entry(
        &with(&|denies| denies[1] = earlier.clone()),
        1,
        "the same words in another record",
    );
    // The digest fits, and the id is another one.
    let mut renamed = no_email(&["one@example.com"]);
    let wrong_id = texts::changed_lift(&rig.fingerprint, renamed.clone(), |lift| {
        lift.lifts[0].deny_id = "f".repeat(32);
    });
    rig.refuses_entry(&wrong_id, 0, "another id");

    // The bytes are not the canonical ones, though the lift names their digest.
    renamed[0].record.push(b' ');
    let digest = fingerprint(&renamed[0].record);
    let mut spaced =
        texts::changed_lift(&rig.fingerprint, no_email(&["one@example.com"]), |lift| {
            lift.lifts[0].deny_digest = digest
        });
    spaced.denies = Some(renamed);
    rig.refuses_entry(&spaced, 0, "a record that isn't canonical");
}

#[test]
fn approver_lift_refuses_a_payload_of_another_deny() {
    let rig = Rig::new("approver-lift-payloads");
    let text = rig.lift(no_email(&["one@example.com", "two@example.com"]));
    let with_payload = |payload: Vec<u8>| {
        let mut changed = text.clone();
        changed.denies.as_mut().unwrap()[1].payload = payload;
        changed
    };
    let entries = text.denies.as_ref().unwrap();
    // The same id, issuer and computers, so that only the digest tells them apart.
    let milder = texts::deny_of(2, vec![texts::no_email_to("nobody@example.com")]);
    let mut spaced = entries[1].payload.clone();
    spaced.push(b' ');
    for (why, payload) in [
        ("the first deny's payload", entries[0].payload.clone()),
        (
            "a payload with other words",
            texts::denied(milder, NOW_MS).payload,
        ),
        ("a payload that isn't canonical", spaced),
        ("no payload", Vec::new()),
    ] {
        rig.refuses_entry(&with_payload(payload), 1, why);
    }

    // The record names the payload's digest, but the library can't read the payload.
    let mut deny: Value = serde_json::from_slice(&entries[0].record).unwrap();
    let mut payload: Value = serde_json::from_slice(&entries[0].payload).unwrap();
    payload["also"] = json!("something else");
    let payload = texts::jcs(&payload);
    deny["payload_digest"] = json!(fingerprint(&payload));
    let unread = LiftedDocuments {
        record: texts::jcs(&deny),
        payload,
    };
    rig.refuses_entry(
        &rig.lift(vec![unread]),
        0,
        "a payload with an unknown member",
    );
}

#[test]
fn approver_lift_refuses_another_fleet_issuer_or_set_of_computers() {
    let rig = Rig::new("approver-lift-facts");
    let changed = |change: &dyn Fn(&mut cortexkit_fleet_records::DenyLift)| {
        let denies = no_email(&["one@example.com"]);
        texts::changed_lift(&rig.fingerprint, denies, change)
    };
    use cortexkit_fleet_records::Computers::Listed;
    for (why, text) in [
        ("fleet", changed(&|lift| lift.fleet_id = "bb".repeat(16))),
        ("issuer", changed(&|lift| lift.issuer = "cerebellum".into())),
        (
            "computers",
            changed(&|lift| lift.computers = Listed(vec![MACHINE.into()])),
        ),
    ] {
        rig.refuses_entry(&text, 0, why);
    }
    // One of two denies counts elsewhere than the other.
    let mut here = texts::deny_of(2, vec![texts::no_email_to("two@example.com")]);
    here.computers = DenyComputers::Listed(vec![MACHINE.into()]);
    let mut mixed = no_email(&["one@example.com"]);
    mixed.push(texts::denied(here, NOW_MS));
    rig.refuses_entry(&rig.lift(mixed), 1, "computers of the second deny");
}

/// The last accepted and the first refused date, beside the library's own answer.
#[test]
fn approver_lift_refuses_a_date_before_a_deny_or_ahead_of_the_clock() {
    let rig = Rig::new("approver-lift-dates");
    let mut denies = no_email(&["one@example.com"]);
    let later = texts::deny_of(2, vec![texts::no_email_to("two@example.com")]);
    denies.push(texts::denied(later, NOW_MS + 5));
    let dated = |at| {
        texts::changed_lift(&rig.fingerprint, denies.clone(), |lift| {
            lift.issued_at_ms = at;
        })
    };
    let counts = |text: &ApproverText| {
        let Record::DenyLift(lift) = Record::decode(&text.statements[0]).unwrap() else {
            panic!("a lift");
        };
        let deny = |deny: &LiftedDocuments| match Record::decode(&deny.record).unwrap() {
            Record::Deny(deny) => deny,
            _ => panic!("a deny"),
        };
        denies_in_force(&denies.iter().map(deny).collect::<Vec<_>>(), &[lift]).is_empty()
    };
    let same = dated(NOW_MS + 5);
    assert!(counts(&same) && rig.read(&same).is_ok());
    let before = dated(NOW_MS + 4);
    assert!(!counts(&before));
    rig.refuses_entry(&before, 1, "dated before the second deny");

    let skew = crate::agent_secret::SECRET_ISSUE_SKEW_LIMIT_MS as u64;
    assert!(rig.read_at(&same, NOW_MS + 5 - skew).is_ok());
    assert_eq!(
        rig.read_at(&same, NOW_MS + 4 - skew).err(),
        Some(TextNotSignable::default())
    );
}

// ---- nothing beside it -------------------------------------------------------------------

#[test]
fn approver_lift_goes_alone() {
    let rig = Rig::new("approver-lift-alone");
    let fp = rig.fingerprint.as_str();
    let tap = NewApproverKey::from_scalar_for_test(&[0x44; 32]);
    let tap = rig.store.keep_approver_tap_key(MACHINE, tap).unwrap();
    let text = rig.lift(no_email(&["one@example.com"]));
    assert!(rig.read(&text).is_ok());

    let payload = text.denies.as_ref().unwrap()[0].payload.clone();
    let mut with_payload = text.clone();
    with_payload.payloads = Some(vec![payload]);
    let mut without_payloads = text.clone();
    without_payloads.payloads = Some(Vec::new());
    let mut with_envelope = text.clone();
    with_envelope.envelope = texts::keys_and_connection(fp).envelope;
    let mut with_tap = text.clone();
    with_tap.tap_statement = Some(tap_key_statement(fp, &tap));
    // The statement is a good one: beside a permission it is signed.
    let mut permission = texts::permission(fp, texts::one_bot());
    permission.tap_statement = with_tap.tap_statement.clone();
    assert!(rig.read(&permission).is_ok());
    let mut twice = text.clone();
    twice.statements.push(text.statements[0].clone());
    let mut listed = text.clone();
    texts::relist(fp, &mut listed);
    let mut card = texts::card(fp, texts::automation_grants(1), None);
    card.statements.push(text.statements[0].clone());
    card.denies = text.denies.clone();
    card.payloads.as_mut().unwrap().push(Vec::new());
    texts::relist(fp, &mut card);
    let spaced = ApproverText {
        input: [text.input.as_slice(), b" "].concat(),
        ..text.clone()
    };
    for (why, wrong) in [
        ("payloads", with_payload),
        ("an empty list of payloads", without_payloads),
        ("an envelope", with_envelope),
        ("the second key's statement", with_tap),
        ("the record twice", twice),
        ("a list with one lift", listed),
        ("a card with a lift", card),
        ("another input", spaced),
        (
            "another key",
            texts::lift(&"cd".repeat(32), no_email(&["one@example.com"])),
        ),
    ] {
        rig.refuses_part(&wrong, None, why);
    }

    // No other text takes denies.
    let mut others = texts::every_kind(fp);
    let statement = tap_key_statement(fp, &tap);
    others.push((
        "tap-key",
        ApproverText {
            input: statement.clone(),
            statements: vec![statement],
            ..ApproverText::default()
        },
    ));
    for (kind, mut other) in others {
        assert!(rig.read(&other).is_ok(), "{kind}");
        for denies in [text.denies.clone(), Some(Vec::new())] {
            other.denies = denies;
            rig.refuses_part(&other, None, kind);
        }
    }

    // A deny isn't signable: the person's own key only takes one back.
    let deny = Record::decode(&text.denies.as_ref().unwrap()[0].record).unwrap();
    let signer = Signer::Device {
        fingerprint: fp.into(),
    };
    let mut deny_text = text.clone();
    deny_text.input = signing_input(&deny, &signer);
    deny_text.statements = vec![deny.canonical_bytes().unwrap()];
    rig.refuses_part(&deny_text, None, "a deny");
}

/// Even a lift that the first key would sign.
#[test]
fn approver_tap_key_never_signs_a_lift() {
    let rig = Rig::new("approver-lift-tap");
    let tap = NewApproverKey::from_scalar_for_test(&[0x44; 32]);
    let tap = rig.store.keep_approver_tap_key(MACHINE, tap).unwrap();
    let text = texts::lift(&fingerprint(&tap), no_email(&["one@example.com"]));
    let deny = &text.denies.as_ref().unwrap()[0];
    let grant = texts::permission(&fingerprint(&tap), texts::one_bot());
    for payload in [
        deny.payload.clone(),
        grant.payloads.unwrap().remove(0),
        Vec::new(),
    ] {
        let tapped = TapText {
            input: text.input.clone(),
            statement: text.statements[0].clone(),
            payload,
        };
        // Also if the library called everything everyday.
        let signed = rig
            .store
            .sign_if_everyday(MACHINE, NOW_MS, &tapped, |_| true);
        assert_eq!(signed.unwrap(), Err(TapRefusal::NotSignable));
    }
    let audit = rig.store.read_audit(None).unwrap();
    assert!(audit.iter().all(|row| row.op != "approver_tap_signed"));
}

// ---- the signature -----------------------------------------------------------------------

/// The question was about these denies. If one is another one by the time of the answer, the
/// vault signs nothing, although the lift itself is still the same.
#[test]
fn approver_lift_is_not_signed_when_a_deny_changed_after_the_question() {
    let rig = Rig::new("approver-lift-changed");
    let text = rig.lift(texts::three_denies());
    let sign = |change: &dyn Fn(&mut Vec<LiftedDocuments>)| {
        let mut read = rig.read(&text).unwrap();
        change(read.denies_for_test());
        rig.store.sign_approver_text(MACHINE, read).unwrap()
    };
    let before = rig.audit().len();
    assert!(sign(&|denies| denies[1].record = denies[0].record.clone()).is_none());
    assert!(sign(&|denies| denies[2].payload = denies[0].payload.clone()).is_none());
    assert!(sign(&|denies| denies.swap(0, 1)).is_none());
    assert!(sign(&|denies| drop(denies.pop())).is_none());
    assert_eq!(rig.audit().len(), before);
    assert!(sign(&|_| ()).is_some());
}

/// One signature and one audit row, and every other computer takes the lift.
#[test]
fn approver_lift_signature_ends_the_denies_on_other_computers() {
    use cortexkit_fleet_records::{self as records, DeviceKey, Kind};
    struct Book<'a>(&'a Rig);
    impl records::KeyBook for Book<'_> {
        fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
            (fingerprint == self.0.fingerprint).then(|| DeviceKey {
                public_key: self.0.public_key.clone(),
                registered_at_ms: 10,
                removed_after: None,
            })
        }
        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }
    let rig = Rig::new("approver-lift-signature");
    let text = rig.lift(texts::three_denies());
    let before = rig.audit().len();
    let read = rig.read(&text).unwrap();
    let signed = rig
        .store
        .sign_approver_text(MACHINE, read)
        .unwrap()
        .unwrap();
    assert_eq!(signed.tap_statement, None);
    let row = (
        "approver_key_sign".to_owned(),
        Some(fingerprint(&text.input)),
    );
    assert_eq!(rig.audit().split_off(before), [row]);

    let record = Record::decode(&text.statements[0]).unwrap();
    let signer = Signer::Device {
        fingerprint: rig.fingerprint.clone(),
    };
    let container = encode_container(&record, &signer, &signed.input, None).unwrap();
    let context = records::Context {
        expected_kinds: &[Kind::DenyLift],
        fleet_id: FLEET,
        machine_id: OTHER_MACHINE,
        now_ms: NOW_MS,
        keys: &Book(&rig),
        first_apply: true,
    };
    records::verify(&container, &context).unwrap();
}
