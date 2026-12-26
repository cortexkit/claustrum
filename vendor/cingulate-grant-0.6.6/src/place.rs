//! The keys of the resource kinds `email` and `website`: their grammar, their
//! text for people, and whether a refused place contains a requested one.
//!
//! The grammar repairs nothing. A browser or a mail program also accepts other
//! spellings, so a key that isn't already in its one canonical form is refused.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::{Covers, ResourceKind};

const MAX_ADDRESS_BYTES: usize = 254;
const MAX_DOMAIN_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// A valid key of one of the two kinds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Place<'a> {
    Address(&'a str),
    EmailDomain(&'a str),
    Anyone,
    Site {
        origin: &'a str,
        host: &'a str,
        /// Scheme `https` without a port. The text then names only the host.
        plain: bool,
    },
    WebsiteDomain(&'a str),
    Public,
}

/// Reads a key of the kinds `email` and `website`. Every other kind is `None`.
pub(crate) fn parse(kind: ResourceKind, key: &str) -> Option<Place<'_>> {
    match kind {
        ResourceKind::Email => {
            if key == "anyone" {
                Some(Place::Anyone)
            } else if let Some(name) = key.strip_prefix("domain:") {
                domain(name).then_some(Place::EmailDomain(name))
            } else {
                let address = key.strip_prefix("exact:")?;
                split_address(address)
                    .is_some_and(|(_, name)| domain(name))
                    .then_some(Place::Address(address))
            }
        }
        ResourceKind::Website => {
            if key == "public" {
                Some(Place::Public)
            } else if let Some(name) = key.strip_prefix("domain:") {
                domain(name).then_some(Place::WebsiteDomain(name))
            } else {
                site(key.strip_prefix("site:")?)
            }
        }
        _ => None,
    }
}

/// The text that people read for an `email` or `website` key, such as "anyone
/// at example.com". A payload's `label` has to equal it, so take the label from
/// here and never write it yourself.
///
/// `None` for a key that the grammar refuses, and for every other kind: there
/// the guard that issues the permission writes the label.
pub fn resource_label(kind: ResourceKind, key: &str) -> Option<String> {
    Some(match parse(kind, key)? {
        Place::Address(address) => address.into(),
        Place::EmailDomain(name) => format!("anyone at {name}"),
        Place::Anyone => "anyone".into(),
        Place::Site {
            host, plain: true, ..
        } => format!("{host} only"),
        Place::Site { origin, .. } => format!("{origin} only"),
        Place::WebsiteDomain(name) => format!("{name} and everything below it"),
        Place::Public => "all public websites".into(),
    })
}

/// How the sentence of a refusal names a website. "may not open www.example.com
/// only" and "may not open all public websites" could both be read as if other
/// websites were the forbidden ones, so these two differ from the label. A
/// refused site counts for every scheme and port, so its sentence names the host.
pub(crate) fn refused_website(key: &str) -> Option<String> {
    match parse(ResourceKind::Website, key)? {
        Place::Site { host, .. } => Some(host.into()),
        Place::Public => Some("any public website".into()),
        _ => resource_label(ResourceKind::Website, key),
    }
}

/// Splits an address with an acceptable part before the `@`. The domain is left
/// for the caller to check.
fn split_address(address: &str) -> Option<(&str, &str)> {
    split_any_address(address).filter(|_| address.is_ascii())
}

/// The same, but the part before the `@` may also have letters of other scripts.
/// They separate nothing, so what follows the `@` is certain.
fn split_any_address(address: &str) -> Option<(&str, &str)> {
    let readable = address.chars().all(|c| {
        if c.is_ascii() {
            c.is_ascii_graphic() && !matches!(c, '"' | ',' | ';' | '<' | '>')
        } else {
            c.is_alphabetic()
        }
    });
    if !readable || !(3..=MAX_ADDRESS_BYTES).contains(&address.len()) {
        return None;
    }
    address
        .split_once('@')
        .filter(|(local, domain)| !local.is_empty() && !domain.contains('@'))
}

fn dns_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Browsers read a host whose last label is a number, also a hexadecimal one,
/// as an IP address: `127.1` and `0x7f.1` both mean 127.0.0.1.
fn number(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Whether `name` consists of host name labels, and its last label.
fn last_label(name: &str) -> Option<&str> {
    (name.len() <= MAX_DOMAIN_BYTES && name.split('.').all(dns_label))
        .then(|| name.rsplit('.').next())
        .flatten()
}

fn domain(name: &str) -> bool {
    name.contains('.') && last_label(name).is_some_and(|last| !number(last) && last != "localhost")
}

fn port(digits: &str) -> Option<u16> {
    (!digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

/// Splits an origin into its default port and what follows the scheme.
fn split_scheme(origin: &str) -> Option<(u16, &str)> {
    if let Some(rest) = origin.strip_prefix("https://") {
        Some((443, rest))
    } else {
        Some((80, origin.strip_prefix("http://")?))
    }
}

fn site(origin: &str) -> Option<Place<'_>> {
    let (default_port, rest) = split_scheme(origin)?;
    let (host, port) = match rest.split_once(':') {
        Some((host, digits)) => (
            host,
            Some(port(digits).filter(|port| *port != default_port)?),
        ),
        None => (rest, None),
    };
    domain(host).then_some(Place::Site {
        origin,
        host,
        plain: default_port == 443 && port.is_none(),
    })
}

/// The host that a requested site opens.
#[derive(Debug, Eq, PartialEq)]
enum Host {
    Domain(String),
    /// This computer itself, which is never a public website.
    Loopback,
    /// Another IP address, or a name without a dot such as `router`. It lies
    /// below no domain, but it could be a public website.
    Other,
}

/// Reads a requested site. Upper case and one dot at the end of the host mean
/// the same host to a browser, so they are taken away first. The port doesn't
/// matter, so the scheme's own port may be written out. Everything else that
/// isn't an origin is `None`.
fn requested_host(key: &str) -> Option<Host> {
    let origin = key.strip_prefix("site:")?.to_ascii_lowercase();
    let (_, rest) = split_scheme(&origin)?;
    let (host, after) = match rest.strip_prefix('[') {
        Some(rest) => {
            let (address, after) = rest.split_once(']')?;
            let address: Ipv6Addr = address.parse().ok()?;
            let loopback = address.to_canonical().is_loopback();
            (
                if loopback {
                    Host::Loopback
                } else {
                    Host::Other
                },
                after,
            )
        }
        None => {
            let end = rest.find(':').unwrap_or(rest.len());
            let (name, after) = rest.split_at(end);
            (named_host(name.strip_suffix('.').unwrap_or(name))?, after)
        }
    };
    if !after.is_empty() {
        port(after.strip_prefix(':')?)?;
    }
    Some(host)
}

fn named_host(name: &str) -> Option<Host> {
    if let Ok(address) = name.parse::<Ipv4Addr>() {
        return Some(if address.is_loopback() {
            Host::Loopback
        } else {
            Host::Other
        });
    }
    let last = last_label(name)?;
    if last == "localhost" {
        Some(Host::Loopback)
    } else if number(last) {
        None
    } else if domain(name) {
        Some(Host::Domain(name.into()))
    } else {
        Some(Host::Other)
    }
}

/// Whether `name` is `parent` or lies below it.
fn within(name: &str, parent: &str) -> bool {
    name.strip_suffix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

#[rustfmt::skip]
const YANDEX_DOMAINS: &[&str] = &[
    "ya.ru", "yandex.az", "yandex.by", "yandex.co.il", "yandex.com", "yandex.com.am",
    "yandex.com.ge", "yandex.com.tr", "yandex.ee", "yandex.fr", "yandex.kg", "yandex.kz",
    "yandex.lt", "yandex.lv", "yandex.md", "yandex.pl", "yandex.ru", "yandex.tj",
    "yandex.tm", "yandex.ua", "yandex.uz",
];

/// Gmail, iCloud, Proton and Yandex deliver mail for several domains to the same
/// mailboxes. Each of these is read as one domain of the provider here.
fn mail_domain(domain: &str) -> &str {
    match domain {
        "googlemail.com" => "gmail.com",
        "me.com" | "mac.com" => "icloud.com",
        "protonmail.com" | "protonmail.ch" | "pm.me" => "proton.me",
        _ if YANDEX_DOMAINS.contains(&domain) => "yandex.ru",
        _ => domain,
    }
}

/// Two addresses with the same result may be the same mailbox. `domain` is
/// lowercase already.
fn mailbox<'a>(local: &str, domain: &'a str) -> (String, &'a str) {
    let domain = mail_domain(domain);
    let mut name = local
        .split('+')
        .next()
        .unwrap_or(local)
        .to_ascii_lowercase();
    match domain {
        // These characters are passed over when the provider looks for the mailbox.
        "gmail.com" => name.retain(|c| c != '.'),
        "proton.me" => name.retain(|c| !".-_".contains(c)),
        // Yandex takes a dot and a hyphen for the same.
        "yandex.ru" => name = name.replace('.', "-"),
        _ => {}
    }
    (name, domain)
}

/// Whether mail to both addresses may arrive in the same mailbox, as far as the way in
/// which common providers read an address tells. It is the rule by which a refusal
/// for one address also covers its other spellings; a permission counts for exactly its
/// own address. At another provider, both can be two people.
///
/// Letters outside ASCII are compared as they are. A guard that reads its own refusals
/// like shared ones uses [`resource_covers`](crate::resource_covers) instead, which also
/// says when it can't tell.
pub fn may_be_one_mailbox(first: &str, second: &str) -> bool {
    let [Some(first), Some(second)] = [first, second].map(|address| {
        let (local, domain) = address.rsplit_once('@')?;
        Some((local, domain.to_ascii_lowercase()))
    }) else {
        return false;
    };
    mailbox(first.0, &first.1) == mailbox(second.0, &second.1)
}

/// Whether the refused place contains the place that the request names. The
/// request has to name one address or one site: a wider key and a key that
/// can't be read are `CannotTell`, whatever is refused.
pub(crate) fn covers(refused: Place<'_>, requested: &str) -> Covers {
    match refused {
        Place::Address(_) | Place::EmailDomain(_) | Place::Anyone => {
            covers_email(refused, requested)
        }
        Place::Site { .. } | Place::WebsiteDomain(_) | Place::Public => {
            covers_website(refused, requested)
        }
    }
}

fn covers_email(refused: Place<'_>, requested: &str) -> Covers {
    let Some((local, name)) = requested.strip_prefix("exact:").and_then(split_any_address) else {
        return Covers::CannotTell;
    };
    let name = name.to_ascii_lowercase();
    if !domain(&name) {
        return Covers::CannotTell;
    }
    Covers::certain(match refused {
        Place::Address(address) => {
            let Some((refused, domain)) = split_address(address) else {
                return Covers::CannotTell;
            };
            // A mail server may read a letter of another script like a plain one,
            // but another domain is another mailbox in any case.
            if !local.is_ascii() && mail_domain(domain) == mail_domain(&name) {
                return Covers::CannotTell;
            }
            mailbox(refused, domain) == mailbox(local, &name)
        }
        Place::EmailDomain(parent) => {
            within(&name, parent) || within(mail_domain(&name), mail_domain(parent))
        }
        _ => true,
    })
}

fn covers_website(refused: Place<'_>, requested: &str) -> Covers {
    let Some(requested) = requested_host(requested) else {
        return Covers::CannotTell;
    };
    match (refused, requested) {
        (Place::Site { host, .. }, Host::Domain(name)) => Covers::certain(name == host),
        (Place::WebsiteDomain(parent), Host::Domain(name)) => {
            Covers::certain(within(&name, parent))
        }
        (Place::Public, Host::Domain(_)) => Covers::Yes,
        (Place::Public, Host::Other) => Covers::CannotTell,
        _ => Covers::No,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse, requested_host, resource_label, Host};
    use crate::ResourceKind::{self, Email, Folder, Website};

    fn text(kind: ResourceKind, key: &str) -> Option<String> {
        resource_label(kind, key)
    }

    #[test]
    fn every_key_form_has_its_one_text() {
        for (kind, key, expected) in [
            (Email, "exact:anna@example.com", "anna@example.com"),
            (Email, "exact:Anna.B+x@example.com", "Anna.B+x@example.com"),
            (Email, "exact:o'brien@example.com", "o'brien@example.com"),
            (Email, "domain:example.com", "anyone at example.com"),
            (Email, "anyone", "anyone"),
            (
                Website,
                "site:https://www.example.com",
                "www.example.com only",
            ),
            (
                Website,
                "site:http://www.example.com",
                "http://www.example.com only",
            ),
            (
                Website,
                "site:https://www.example.com:8443",
                "https://www.example.com:8443 only",
            ),
            (
                Website,
                "site:http://www.example.com:443",
                "http://www.example.com:443 only",
            ),
            (
                Website,
                "domain:xn--bcher-kva.example",
                "xn--bcher-kva.example and everything below it",
            ),
            (Website, "public", "all public websites"),
        ] {
            assert_eq!(text(kind, key).as_deref(), Some(expected), "{key}");
        }
        assert_eq!(text(Folder, "anyone"), None);
    }

    #[test]
    fn a_domain_has_its_limits() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(parse(Website, &format!("domain:{longest}")).is_some());
        assert!(parse(Website, &format!("domain:{longest}b")).is_none());
        assert!(parse(Website, &format!("domain:{label}a.example")).is_none());

        let local = "a".repeat(254 - "@example.com".len());
        assert!(parse(Email, &format!("exact:{local}@example.com")).is_some());
        assert!(parse(Email, &format!("exact:{local}a@example.com")).is_none());
    }

    // A browser-style parser opens most of these. A key has one spelling, so
    // every one of them is refused.
    #[test]
    fn spellings_that_a_browser_would_repair_are_refused() {
        for name in [
            "",
            "example",
            "localhost",
            "app.localhost",
            "example.com.",
            ".example.com",
            "www..example.com",
            "Example.com",
            "exam ple.com",
            " example.com",
            "example.com\n",
            "bücher.example",
            "exam_ple.com",
            "-www.example.com",
            "www-.example.com",
            "*.example.com",
            "%65xample.com",
            "1.2.3.4",
            "127.1",
            "0x7f.1",
            "example.0x",
            "example.1",
            "[::1]",
            "user@example.com",
            "example.com/",
            "example.com\\",
            "example.com?x",
            "example.com#x",
        ] {
            for (kind, key) in [
                (Website, format!("domain:{name}")),
                (Website, format!("site:https://{name}")),
                (Email, format!("domain:{name}")),
                (Email, format!("exact:anna@{name}")),
            ] {
                assert_eq!(parse(kind, &key), None, "{key}");
            }
        }
        for origin in [
            "https:/www.example.com",
            "https:www.example.com",
            "https:\\\\www.example.com",
            "https:///www.example.com",
            "//www.example.com",
            "www.example.com",
            "HTTPS://www.example.com",
            "ftp://www.example.com",
            " https://www.example.com",
            "https://www.example.com:443",
            "http://www.example.com:80",
            "https://www.example.com:",
            "https://www.example.com:0",
            "https://www.example.com:08443",
            "https://www.example.com:65536",
            "https://www.example.com:+8443",
            "https://www.example.com:8443/",
            "https://user:pass@www.example.com",
        ] {
            assert_eq!(parse(Website, &format!("site:{origin}")), None, "{origin}");
        }
        for key in ["Public", "anyone", "exact:https://www.example.com", "site:"] {
            assert_eq!(parse(Website, key), None, "{key}");
        }
        for address in [
            "@example.com",
            "anna",
            "anna@",
            "anna@b@example.com",
            "\"anna b\"@example.com",
            "\"anna\"@example.com",
            "an na@example.com",
            "änna@example.com",
            "anna,b@example.com",
            "anna;b@example.com",
            "<anna@example.com>",
            "Anna <anna@example.com>",
            "anna@Example.com",
        ] {
            assert_eq!(parse(Email, &format!("exact:{address}")), None, "{address}");
        }
    }

    #[test]
    fn a_requested_host_is_read_strictly() {
        let domain = |name: &str| Some(Host::Domain(name.into()));
        for (origin, expected) in [
            ("HTTPS://WWW.Example.COM.", domain("www.example.com")),
            ("https://www.example.com:443", domain("www.example.com")),
            ("http://www.example.com.:8080", domain("www.example.com")),
            ("http://localhost:3000", Some(Host::Loopback)),
            ("http://app.localhost.", Some(Host::Loopback)),
            ("http://127.0.0.1:3000", Some(Host::Loopback)),
            ("http://127.9.8.7", Some(Host::Loopback)),
            ("http://[::1]:3000", Some(Host::Loopback)),
            ("http://[::ffff:127.0.0.1]", Some(Host::Loopback)),
            ("http://192.168.1.5", Some(Host::Other)),
            ("http://[2001:DB8::1]", Some(Host::Other)),
            ("http://router", Some(Host::Other)),
            ("https://www.example.com..", None),
            ("https://.", None),
            ("https://", None),
            ("https://www.example.com/", None),
            ("https://www.example.com:", None),
            ("https://www.example.com:0", None),
            ("https://www.example.com:99999", None),
            ("https://www.example.com\\@example.org", None),
            ("https://user@www.example.com", None),
            ("https:\\\\www.example.com", None),
            ("https://www.exa mple.com", None),
            ("http://0x7f.1", None),
            ("http://127.1", None),
            ("http://2130706433", None),
            ("http://127.0.0.01", None),
            ("http://[::1", None),
            ("http://[::1]x", None),
            ("http://[127.0.0.1]", None),
            ("ftp://www.example.com", None),
        ] {
            assert_eq!(
                requested_host(&format!("site:{origin}")),
                expected,
                "{origin}"
            );
        }
    }
}
