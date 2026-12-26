//! An authenticated fake SUBC daemon for tests that drive `ck auth` over a route.

use std::future::Future;
use std::path::{Path, PathBuf};

/// Ends a wait that would never end. It isn't a measurement: a machine that runs two test
/// programs at once may take seconds to start one more process.
const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(60);

/// A running fake daemon. Dropping it stops its thread and surfaces handler failures.
pub struct TestDaemon {
    pub connection: PathBuf,
    pub shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    pub join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(join) = self.join.take() {
            let ended = join.join();
            // A second panic while a failed test unwinds would end the whole run.
            if !std::thread::panicking() {
                ended.expect("fake daemon thread panicked");
            }
        }
    }
}

/// Serve one authenticated test client, leaving the routed methods to the handler.
pub fn spawn_route_server<Fut>(
    root: &Path,
    handler: impl FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
) -> TestDaemon
where
    Fut: Future<Output = ()>,
{
    let mut handler = Some(handler);
    spawn_route_server_for(root, 1, move |stream| {
        handler.take().expect("one client")(stream)
    })
}

/// Serve up to `clients` authenticated test clients, one after the other.
pub fn spawn_route_server_for<Fut>(
    root: &Path,
    clients: usize,
    mut handler: impl FnMut(tokio::net::TcpStream) -> Fut + Send + 'static,
) -> TestDaemon
where
    Fut: Future<Output = ()>,
{
    use subc_transport::{authenticate_server, connection_file, ConnectionInfo, Endpoint};

    let listener =
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let key = vec![9; 32];
    let daemon_id = [4; 16];
    let conn = root.join("subc-connection.json");
    connection_file::write_atomic(
        &conn,
        &ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port,
            }],
            key: key.clone(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "test".into(),
        },
    )
    .expect("connection file");

    let (shutdown, mut stopped) = tokio::sync::oneshot::channel();
    let join = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            for _ in 0..clients {
                let (mut stream, _) = tokio::select! {
                    _ = &mut stopped => return,
                    accepted = listener.accept() => accepted.expect("accept"),
                };
                authenticate_server(&mut stream, &key, &daemon_id, "test", HANG_GUARD)
                    .await
                    .expect("handshake");
                handler(stream).await;
            }
        });
    });
    TestDaemon {
        connection: conn,
        shutdown: Some(shutdown),
        join: Some(join),
    }
}
