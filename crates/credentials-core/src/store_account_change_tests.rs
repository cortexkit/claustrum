use super::*;

const PERSON: &str = "11111111-1111-4111-8111-111111111111";
const ORG: &str = "33333333-3333-4333-8333-333333333333";
const OTHER_ORG: &str = "44444444-4444-4444-8444-444444444444";

fn account(adapter: &str, id: &str, person: Option<&str>) -> Account {
    Account::new(Some(adapter), Some(id), person.map(str::to_owned)).unwrap()
}

#[test]
fn two_logins_are_the_same_only_when_nothing_else_could_be_meant() {
    use AccountDifference::*;
    use Compared::{Other, Same, Unsure};

    let here = format!("{PERSON}:{ORG}");
    let elsewhere = format!("{PERSON}:{OTHER_ORG}");
    let somebody = format!("22222222-2222-4222-8222-222222222222:{ORG}");
    let claude = |id: &str| account("anthropic", id, None);
    let seat = |workspace: &str, person: Option<&str>| account(CHATGPT, workspace, person);
    let xai = |id: &str| account("xai", id, None);
    for (one, two, expected) in [
        (claude(&here), claude(&here), Same),
        (claude(PERSON), claude(PERSON), Same),
        (claude(&here), claude(PERSON), Unsure),
        (claude(&here), claude(&elsewhere), Other(Organization)),
        (claude(&here), claude(&somebody), Other(Account)),
        (claude(PERSON), claude(&somebody), Other(Account)),
        (seat("w", Some("a")), seat("w", Some("a")), Same),
        (seat("w", Some("a")), seat("w", Some("b")), Other(Person)),
        (seat("w", Some("a")), seat("w", None), Unsure),
        (seat("w", None), seat("w", None), Unsure),
        (seat("w", Some("a")), seat("v", Some("a")), Other(Workspace)),
        (xai("a"), xai("a"), Same),
        (xai("a"), xai("b"), Other(Account)),
        (xai("a"), claude("a"), Unsure),
    ] {
        assert_eq!(one.compare(&two), expected, "{one:?} {two:?}");
        assert_eq!(two.compare(&one), expected, "{two:?} {one:?}");
    }
}

#[test]
fn the_question_names_what_differs_and_never_an_id() {
    use AccountDifference::*;

    let text = |difference, saved: Option<&str>, new: Option<&str>, imported| {
        AccountChange {
            credential_id: "oauth:example".into(),
            difference,
            saved: saved.map(str::to_owned),
            new: new.map(str::to_owned),
            imported,
        }
        .text()
    };
    for (actual, expected) in [
        (
            text(
                Account,
                Some("anna@example.com"),
                Some("ben@example.com"),
                false,
            ),
            "'oauth:example' belongs to anna@example.com, but you signed in as ben@example.com.",
        ),
        (
            text(
                Account,
                Some("anna@example.com"),
                Some("ben@example.com"),
                true,
            ),
            "'oauth:example' belongs to anna@example.com, but the login you import belongs to \
             ben@example.com.",
        ),
        (
            text(Account, None, None, false),
            "'oauth:example' belongs to another account than the one you signed in with.",
        ),
        (
            text(Organization, Some("Acme"), Some("Private"), false),
            "'oauth:example' belongs to the organization Acme, but you signed in for Private.",
        ),
        (
            text(Organization, Some("Acme"), Some("Acme"), false),
            "'oauth:example' belongs to another organization than the one you signed in for. \
             Both have the name Acme.",
        ),
        (
            text(Workspace, Some("Acme"), None, false),
            "'oauth:example' belongs to another workspace than the one you signed in for. The \
             saved one belongs to the workspace Acme.",
        ),
        (
            text(Workspace, None, None, false),
            "'oauth:example' belongs to another workspace than the one you signed in for.",
        ),
        (
            text(
                Person,
                Some("anna@example.com"),
                Some("ben@example.com"),
                false,
            ),
            "'oauth:example' belongs to anna@example.com, but you signed in as \
             ben@example.com. Both are in the same workspace.",
        ),
        (
            text(Person, Some("anna@example.com"), None, false),
            "'oauth:example' belongs to another person in the same workspace. The saved one \
             belongs to anna@example.com.",
        ),
        (
            text(SavedUnknown, None, Some("ben@example.com"), false),
            "The saved login doesn't say which account it belongs to. You signed in as \
             ben@example.com.",
        ),
        (
            text(SavedUnknown, None, None, true),
            "The saved login doesn't say which account it belongs to.",
        ),
    ] {
        assert_eq!(actual, expected);
    }

    let identity = RecordIdentity {
        account_id: Some(format!("{PERSON}:{ORG}")),
        person_id: Some(PERSON.into()),
        ..Default::default()
    };
    for difference in [Account, Organization, Workspace, Person, SavedUnknown] {
        assert_eq!(account_name(&identity, difference), None);
    }
    // Some providers use the address as the account's id.
    let identity = RecordIdentity {
        account_id: Some("anna@example.com".into()),
        ..Default::default()
    };
    assert_eq!(
        account_name(&identity, Account).as_deref(),
        Some("anna@example.com")
    );
}
