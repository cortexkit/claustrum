use std::{collections::BTreeSet, sync::Arc};

use cortexkit_bus_naming::AccountNames;
use credentials_core::{store::grant_revoke::RevokeConfirmation, EncryptedStore};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

use super::grant_revoke_consumer::{
    Acknowledge, Connection, Consumer, Delivery, InvalidCounts, Reader, DURABLE,
};

pub(super) const A: &str = "box_11111111111111111111111111111111";
pub(super) const B: &str = "box_22222222222222222222222222222222";
pub(super) const SUBJECT: &str = "event.cingulate.grant_revoke.v1.claustrum";

#[derive(Clone)]
pub(super) struct Client {
    account: Option<&'static str>,
    changes: watch::Receiver<u64>,
    commands: mpsc::UnboundedSender<Command>,
}

impl Client {
    async fn call<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Result<T, ()> {
        let (reply, result) = oneshot::channel();
        self.commands.send(command(reply)).map_err(|_| ())?;
        result.await.map_err(|_| ())
    }
}

pub(super) enum Command {
    Catalog(oneshot::Sender<Result<serde_json::Value, ()>>),
    Connect(oneshot::Sender<Option<Client>>),
    Attach(&'static str, String, oneshot::Sender<bool>),
    Pending(&'static str, oneshot::Sender<Result<bool, ()>>),
    Pull(&'static str, oneshot::Sender<Delivery<Ack>>),
    Publish(&'static str, RevokeConfirmation, oneshot::Sender<String>),
    Ack(&'static str, u64, oneshot::Sender<()>),
}

impl Connection for Client {
    type Reader = Self;

    fn account(&self) -> Option<&str> {
        self.account
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.clone()
    }
    async fn attach(&self, durable: &str) -> Result<Self, ()> {
        self.call(|reply| Command::Attach(self.account.unwrap(), durable.into(), reply))
            .await?
            .then(|| self.clone())
            .ok_or(())
    }
    async fn publish(&self, confirmation: RevokeConfirmation) -> Result<String, ()> {
        self.call(|reply| Command::Publish(self.account.unwrap(), confirmation, reply))
            .await
    }
}

impl Reader for Client {
    type Ack = Ack;

    async fn is_drained(&mut self) -> Result<bool, ()> {
        self.call(|reply| Command::Pending(self.account.unwrap(), reply))
            .await?
    }
    async fn next(&mut self) -> Result<Delivery<Ack>, ()> {
        self.call(|reply| Command::Pull(self.account.unwrap(), reply))
            .await
    }
}

pub(super) struct Ack(Client, u64);

impl Acknowledge for Ack {
    async fn ack(self) -> Result<(), ()> {
        self.0
            .call(|reply| Command::Ack(self.0.account.unwrap(), self.1, reply))
            .await
    }
}

pub(super) struct Peer {
    commands: mpsc::UnboundedSender<Command>,
    received: mpsc::UnboundedReceiver<Command>,
}

pub(super) struct Running(oneshot::Sender<()>, JoinHandle<()>);

impl Running {
    pub(super) async fn stop(self) {
        self.0.send(()).unwrap();
        self.1.await.unwrap();
    }
}

impl Peer {
    pub(super) fn new() -> Self {
        let (commands, received) = mpsc::unbounded_channel();
        Self { commands, received }
    }

    pub(super) fn start(&self, store: Arc<EncryptedStore>, counts: Arc<InvalidCounts>) -> Running {
        self.start_with_machine(store, counts, || None)
    }

    pub(super) fn start_with_machine(
        &self,
        store: Arc<EncryptedStore>,
        counts: Arc<InvalidCounts>,
        machine: impl Fn() -> Option<String> + Send + Sync + 'static,
    ) -> Running {
        self.start_worker(store, counts, machine, false)
    }

    pub(super) fn start_with_catalog(
        &self,
        store: Arc<EncryptedStore>,
        counts: Arc<InvalidCounts>,
    ) -> Running {
        self.start_worker(store, counts, || None, true)
    }

    fn start_worker(
        &self,
        store: Arc<EncryptedStore>,
        counts: Arc<InvalidCounts>,
        machine: impl Fn() -> Option<String> + Send + Sync + 'static,
        script_catalog: bool,
    ) -> Running {
        let worker = Consumer::new(store, counts);
        let commands = self.commands.clone();
        let catalogs = self.commands.clone();
        let (stop, cancelled) = oneshot::channel();
        let catalog = async move || {
            if !script_catalog {
                return Err(());
            }
            let (reply, result) = oneshot::channel();
            catalogs.send(Command::Catalog(reply)).map_err(|_| ())?;
            result.await.map_err(|_| ())?
        };
        let connected = async move || {
            let (reply, result) = oneshot::channel();
            commands.send(Command::Connect(reply)).map_err(|_| ())?;
            result.await.map_err(|_| ())?.ok_or(())
        };
        Running(
            stop,
            tokio::spawn(worker.run(catalog, connected, machine, cancelled)),
        )
    }

    pub(super) async fn next(&mut self) -> Command {
        // Bound hangs if a regression stops issuing the expected operations.
        tokio::time::timeout(std::time::Duration::from_secs(120), self.received.recv())
            .await
            .expect("worker did not issue another bus operation")
            .unwrap()
    }

    pub(super) async fn connect(&mut self, account: Option<&'static str>) -> Session {
        let Command::Connect(reply) = self.next().await else {
            panic!("expected a fresh client")
        };
        let (changes, subscription) = watch::channel(0);
        let client = Client {
            account,
            changes: subscription,
            commands: self.commands.clone(),
        };
        assert!(reply.send(Some(client.clone())).is_ok());
        Session { changes, client }
    }

    pub(super) async fn catalog(&mut self, value: Result<serde_json::Value, ()>) {
        let Command::Catalog(reply) = self.next().await else {
            panic!("expected a fresh supervisor catalog read");
        };
        reply.send(value).unwrap();
    }

    pub(super) async fn attach(&mut self, account: &str, exists: bool) {
        let Command::Attach(actual, durable, reply) = self.next().await else {
            panic!("expected durable bind")
        };
        assert_eq!((actual, durable.as_str()), (account, DURABLE));
        reply.send(exists).unwrap();
    }

    pub(super) async fn pull(&mut self, account: &str) -> oneshot::Sender<Delivery<Ack>> {
        let Command::Pull(actual, reply) = self.next().await else {
            panic!("expected pull without acknowledging prior delivery")
        };
        assert_eq!(actual, account);
        reply
    }

    pub(super) async fn publish(
        &mut self,
        account: &str,
    ) -> (RevokeConfirmation, oneshot::Sender<String>) {
        let Command::Publish(actual, confirmation, reply) = self.next().await else {
            panic!("expected confirmation publish")
        };
        assert_eq!(actual, account);
        (confirmation, reply)
    }
}

pub(super) struct Session {
    pub(super) changes: watch::Sender<u64>,
    client: Client,
}

impl Session {
    pub(super) fn event(&self, subject: &str, body: Vec<u8>, sequence: u64) -> Delivery<Ack> {
        let account = self.client.account.unwrap();
        let subject = AccountNames::derive(account)
            .unwrap()
            .parse_event_subject(&format!("ck.{account}.{subject}"))
            .unwrap();
        Delivery::Event {
            subject,
            body,
            ack: Ack(self.client.clone(), sequence),
        }
    }
}

// Test-side broker state: each sequence occupies one ack-pending slot until explicitly
// acknowledged. Redelivery of an admitted sequence works even when the window is full.
#[derive(Default)]
pub(super) struct Durable {
    unread: usize,
    outstanding: BTreeSet<u64>,
}

impl Durable {
    pub(super) fn enqueue(&mut self, count: usize) {
        self.unread += count;
    }

    pub(super) fn admit(&mut self, sequence: u64) {
        if !self.outstanding.contains(&sequence) {
            assert!(
                self.outstanding.len() < 2,
                "script exceeded the broker's ack-pending window"
            );
            self.unread -= 1;
            self.outstanding.insert(sequence);
        }
    }

    pub(super) fn remediate(&mut self, sequence: u64) {
        assert!(self.outstanding.remove(&sequence));
    }

    pub(super) async fn pending(&self, peer: &mut Peer, account: &str) {
        let Command::Pending(actual, reply) = peer.next().await else {
            panic!("expected authoritative pending query")
        };
        assert_eq!(actual, account);
        reply
            .send(Ok(self.unread == 0 && self.outstanding.is_empty()))
            .unwrap();
    }

    pub(super) async fn ack(&mut self, peer: &mut Peer, account: &str, sequence: u64) {
        let Command::Ack(actual, received, reply) = peer.next().await else {
            panic!("expected acknowledgement after receipt")
        };
        assert_eq!((actual, received), (account, sequence));
        assert!(self.outstanding.remove(&sequence));
        reply.send(()).unwrap();
    }
}
