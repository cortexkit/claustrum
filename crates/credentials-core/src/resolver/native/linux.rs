//! Minimal synchronous Secret Service protocol. Never call Unlock or Prompt, even
//! if a collection locks between the preflight and a write/delete. All bus calls
//! have a bounded timeout, and a returned prompt path is rejected, not executed.

use super::*;
use std::{collections::HashMap, time::Duration};
use zbus::{
    blocking::{connection::Builder, Connection, Proxy},
    proxy::CacheProperties,
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};
use zeroize::Zeroizing;

const DESTINATION: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// How long one bus call may take before the store is reported unavailable. A write
/// makes the keyring daemon re-encrypt and save its whole keyring file, which has taken
/// over 5 seconds on a busy machine (a first `CreateItem` on a hosted CI runner timed
/// out at 5). The bound exists only for a keyring daemon that stops answering: a locked
/// collection is refused before any call is made, and when a call answers that the
/// person must unlock or confirm something, the vault refuses instead of waiting.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

fn bus_error(e: impl ToString) -> MasterKeyError {
    unavailable("secret-service", e)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::resolver) enum LookupFailure {
    Unavailable,
    CollectionLocked,
    NoReply,
    Unclear,
}

use LookupFailure::{CollectionLocked, NoReply, Unavailable, Unclear};

pub(in crate::resolver) struct LookupError(pub LookupFailure, pub MasterKeyError);

impl From<MasterKeyError> for LookupError {
    fn from(error: MasterKeyError) -> Self {
        Self(Unclear, error)
    }
}

fn is_no_reply(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::InputOutput(io) if io.kind() == std::io::ErrorKind::TimedOut)
        || matches!(error, zbus::Error::MethodError(name, ..) if matches!(name.as_str(),
            "org.freedesktop.DBus.Error.NoReply" | "org.freedesktop.DBus.Error.Timeout" | "org.freedesktop.DBus.Error.TimedOut"))
}

fn bus_lookup_error(error: zbus::Error) -> LookupError {
    LookupError(
        if is_no_reply(&error) {
            NoReply
        } else {
            Unclear
        },
        bus_error(error),
    )
}

fn connecting(error: zbus::Error) -> LookupError {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    let no_socket = matches!(&error, zbus::Error::InputOutput(io) if matches!(io.kind(), NotFound | ConnectionRefused));
    // zbus can also flatten a transport's IO error into the address failure.
    // Match only the final OS reason of that connect error, not the address,
    // and don't apply this rule to a refusal sent by a connected service.
    let message = error.to_string();
    let no_address = message
        .strip_prefix("Failed to connect to address `")
        .and_then(|message| message.rsplit_once("`: "))
        .is_some_and(|(_, reason)| {
            [rustix::io::Errno::NOENT, rustix::io::Errno::CONNREFUSED]
                .into_iter()
                .any(|errno| {
                    reason == std::io::Error::from_raw_os_error(errno.raw_os_error()).to_string()
                })
        });
    if no_socket || no_address {
        return LookupError(Unavailable, bus_error(error));
    }
    bus_lookup_error(error)
}

fn read_alias(error: zbus::Error) -> LookupError {
    if matches!(&error, zbus::Error::MethodError(name, ..) if matches!(name.as_str(),
        "org.freedesktop.DBus.Error.ServiceUnknown" | "org.freedesktop.DBus.Error.NameHasNoOwner"))
    {
        return LookupError(Unavailable, bus_error(error));
    }
    bus_lookup_error(error)
}

fn no_prompt(path: &OwnedObjectPath) -> Result<(), MasterKeyError> {
    refuse_prompt_path(path.as_str())
}

struct Session {
    connection: Connection,
    path: OwnedObjectPath,
    collection: OwnedObjectPath,
}

impl Session {
    fn proxy<'a>(&'a self, path: &'a str, interface: &'a str) -> Result<Proxy<'a>, MasterKeyError> {
        zbus::blocking::proxy::Builder::<Proxy<'a>>::new(&self.connection)
            .destination(DESTINATION)
            .map_err(bus_error)?
            .path(path)
            .map_err(bus_error)?
            .interface(interface)
            .map_err(bus_error)?
            .cache_properties(CacheProperties::No)
            .build()
            .map_err(bus_error)
    }

    fn connect() -> Result<Self, LookupError> {
        let connection = Builder::session()
            .map_err(connecting)?
            .method_timeout(CALL_TIMEOUT)
            .build()
            .map_err(connecting)?;
        let service =
            Proxy::new(&connection, DESTINATION, ROOT, SERVICE).map_err(bus_lookup_error)?;
        let collection: OwnedObjectPath = service
            .call("ReadAlias", &("default",))
            .map_err(read_alias)?;
        if collection.as_str() == "/" {
            return Err(LookupError(
                Unavailable,
                bus_error("no default collection is provisioned"),
            ));
        }
        let collection_proxy =
            Proxy::new(&connection, DESTINATION, collection.as_str(), COLLECTION)
                .map_err(bus_lookup_error)?;
        if collection_proxy
            .get_property::<bool>("Locked")
            .map_err(bus_lookup_error)?
        {
            return Err(LookupError(
                CollectionLocked,
                bus_error("default collection is locked"),
            ));
        }
        // The authenticated per-user session bus carries the secret. The Plain
        // session avoids hand-written cryptography; custody at rest remains in the
        // keyring, and another process running as this user can access it regardless.
        let (_, path): (OwnedValue, OwnedObjectPath) = service
            .call("OpenSession", &("plain", Value::from("")))
            .map_err(bus_lookup_error)?;
        drop(collection_proxy);
        drop(service);
        Ok(Self {
            connection,
            path,
            collection,
        })
    }

    fn items(&self, service: &str, account: &str) -> Result<Vec<OwnedObjectPath>, LookupError> {
        let collection = self.proxy(self.collection.as_str(), COLLECTION)?;
        if collection
            .get_property::<bool>("Locked")
            .map_err(bus_lookup_error)?
        {
            return Err(LookupError(
                CollectionLocked,
                bus_error("default collection is locked"),
            ));
        }
        collection
            .call("SearchItems", &(attributes(service, account),))
            .map_err(bus_lookup_error)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(proxy) = self.proxy(self.path.as_str(), "org.freedesktop.Secret.Session") {
            let _: Result<(), _> = proxy.call("Close", &());
        }
    }
}

fn attributes<'a>(service: &'a str, account: &'a str) -> HashMap<&'a str, &'a str> {
    // The schema attribute keeps another application's generic service/account item
    // from ever matching a vault slot.
    HashMap::from([
        ("xdg:schema", "io.cortexkit.claustrum.MasterKey"),
        ("service", service),
        ("account", account),
    ])
}

impl SecretService {
    pub(in crate::resolver) fn look_slot(
        &self,
        dir: &Path,
        slot: KeySlot,
    ) -> Result<Option<MasterKey>, LookupError> {
        let service = self.0.service(dir)?;
        let session = Session::connect()?;
        let items = session.items(&service, &KeychainCli::account_for(slot))?;
        if items.len() > 1 {
            return Err(bus_error(
                "multiple items match the vault slot; remove duplicates before retrying",
            )
            .into());
        }
        let Some(path) = items.first() else {
            return Ok(None);
        };
        let item = session.proxy(path.as_str(), ITEM)?;
        if item
            .get_property::<bool>("Locked")
            .map_err(bus_lookup_error)?
        {
            return Err(bus_error("master-key item is locked").into());
        }
        self.0.check(dir)?;
        let (secret_session, parameters, bytes, content_type): Secret = item
            .call("GetSecret", &(&session.path,))
            .map_err(bus_lookup_error)?;
        let bytes = Zeroizing::new(bytes);
        if secret_session != session.path || !parameters.is_empty() || content_type != "text/plain"
        {
            return Err(bus_error("invalid plain-session secret response").into());
        }
        decode_secret(&bytes).map(Some).map_err(Into::into)
    }
}

impl MasterKeyStore for SecretService {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.look_slot(dir, slot).map_err(|error| error.1)
    }

    fn store_slot(&self, dir: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        write_slot(&self.0, dir, slot, key, |service, account, encoded| {
            let session = Session::connect().map_err(|error| error.1)?;
            let collection = session.proxy(session.collection.as_str(), COLLECTION)?;
            let properties = HashMap::from([
                (
                    "org.freedesktop.Secret.Item.Label",
                    Value::from(format!("{service}/{account}")),
                ),
                (
                    "org.freedesktop.Secret.Item.Attributes",
                    Value::from(attributes(service, account)),
                ),
            ]);
            let secret = (
                &session.path,
                Vec::<u8>::new(),
                encoded.as_bytes(),
                "text/plain",
            );
            self.0.check(dir)?;
            let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = collection
                .call("CreateItem", &(properties, secret, true))
                .map_err(bus_error)?;
            no_prompt(&prompt)?;
            if item.as_str() == "/" {
                return Err(bus_error("store did not return an item"));
            }
            Ok(())
        })
    }

    fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        let service = self.0.service(dir)?;
        let session = Session::connect().map_err(|error| error.1)?;
        for path in session
            .items(&service, &KeychainCli::account_for(slot))
            .map_err(|error| error.1)?
        {
            self.0.check(dir)?;
            let item = session.proxy(path.as_str(), ITEM)?;
            let prompt: OwnedObjectPath = item.call("Delete", &()).map_err(bus_error)?;
            no_prompt(&prompt)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_session_socket_and_a_bad_address_are_different_failures() {
        let root = crate::test_support::TestTempDir::new(format!(
            "secret-service-absent-bus-{}",
            std::process::id()
        ));
        let missing = format!("unix:path={}", root.join("no-session-socket").display());
        let error = Builder::address(missing.as_str())
            .unwrap()
            .build()
            .err()
            .unwrap();
        assert_eq!(connecting(error).0, Unavailable);
        assert_eq!(
            connecting(Builder::address("not-an-address").err().unwrap()).0,
            Unclear
        );
    }

    #[test]
    fn only_a_missing_service_is_unavailable_after_connecting_to_the_bus() {
        let reply = |name: &str| {
            let call = zbus::Message::method_call(ROOT, "ReadAlias")
                .unwrap()
                .build(&("default",))
                .unwrap();
            zbus::Error::MethodError(name.to_owned().try_into().unwrap(), None, call)
        };
        for (code, expected) in [
            ("ServiceUnknown", Unavailable),
            ("NameHasNoOwner", Unavailable),
            ("NoReply", NoReply),
            ("Timeout", NoReply),
            ("TimedOut", NoReply),
            ("AccessDenied", Unclear),
        ] {
            let error = read_alias(reply(&format!("org.freedesktop.DBus.Error.{code}")));
            assert_eq!(error.0, expected, "wrong classification for {code}");
        }
    }
}
