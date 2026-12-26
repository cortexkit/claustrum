//! Which permissions a person may give with a tap.
//!
//! A device can have a second key that signs without asking the person to verify
//! that it's them. The key is worth something only because it can do so little, so
//! whoever signs with it and whoever accepts it have to agree on what it may sign.
//! Both ask this function.

use crate::{
    place::{self, Place},
    Decision, GrantPayload, Holder, Resource, ResourceKind, Row, SubjectKind,
};

/// Whether a signature without a check of the person is enough for this permission,
/// if the person's setting allows a tap at all.
///
/// True only if every row lets an agent or a project use one of these:
///
/// - a plugin;
/// - an account that is connected through a plugin, or a place in it;
/// - websites in the agent's browser: one of them, a domain with everything below
///   it, or all public ones.
///
/// Everything else needs the check: secrets, saved keys, bots, emails, folders, other
/// abilities, automations, and the card that keeps permissions as they are. If in
/// doubt, the answer is no.
///
/// The payload doesn't say what an action does beyond its label. So a guard, the
/// program that enforces permissions, must refuse one for an action that sends email
/// if it names no address: such a row would pass here and allow the most.
///
/// A later version may say yes to more. A guard with an older version then answers
/// no for a permission that was signed with a tap, and should keep it until it is
/// updated instead of refusing it for good.
pub fn everyday(payload: &GrantPayload) -> bool {
    payload.decision() == Decision::Use && payload.rows().iter().all(everyday_row)
}

fn everyday_row(row: &Row) -> bool {
    let holder = match row.holder() {
        Holder::Agent { .. } | Holder::Project { .. } => true,
        Holder::Package { .. } | Holder::Computer | Holder::Flow { .. } => false,
    };
    let resource = row.resource();
    holder
        && match row.subject().kind {
            SubjectKind::Package => resource.is_none(),
            SubjectKind::Connection => resource.is_none_or(place_in_an_account),
            SubjectKind::Ability => row.subject().id == "browser" && resource.is_some_and(websites),
            SubjectKind::Bot | SubjectKind::Credential | SubjectKind::Secret => false,
        }
}

fn place_in_an_account(resource: &Resource) -> bool {
    match resource.kind {
        ResourceKind::Account | ResourceKind::Target => true,
        ResourceKind::Repository
        | ResourceKind::MailDomain
        | ResourceKind::Host
        | ResourceKind::Folder
        | ResourceKind::Email
        | ResourceKind::Website => false,
    }
}

fn websites(resource: &Resource) -> bool {
    match place::parse(resource.kind, &resource.key) {
        Some(Place::Site { .. } | Place::WebsiteDomain(_) | Place::Public) => true,
        Some(Place::Address(_) | Place::EmailDomain(_) | Place::Anyone) | None => false,
    }
}
