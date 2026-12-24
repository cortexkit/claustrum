//! A stand-in CortexKit service without the vault module. It runs only the module that
//! installs chat programs, such as Claude Code, which some subscription plans need.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};

/// This only stops a real hang; it isn't a speed check.
const AUTHENTICATION_HANG_GUARD: Duration = Duration::from_secs(120);

/// A recorded reply of the module that runs those programs.
pub fn sample(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/thalamus-harness/thalamus-harness-install-v1.1")
        .join(format!("{name}.reply.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub struct Service {
    pub connection: PathBuf,
    /// The methods that reached the module, in order.
    methods: Arc<Mutex<Vec<String>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl Service {
    /// Answer each method call with the next of `replies`. `None` stands for a service
    /// without the module.
    pub fn start(root: &Path, replies: Option<Vec<Value>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let connection = root.join("subc-connection.json");
        let info = ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![9; 32],
            daemon_id: [4; 16],
            pid: std::process::id(),
            daemon_ver: "test".into(),
        };
        connection_file::write_atomic(&connection, &info).unwrap();
        let methods = Arc::<Mutex<Vec<String>>>::default();
        let seen = methods.clone();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let join = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let available = replies.is_some();
                let mut replies = replies.unwrap_or_default().into_iter();
                // The CLI opens one connection after the other.
                loop {
                    let (mut stream, _) = tokio::select! {
                        _ = &mut stopped => return,
                        accepted = listener.accept() => accepted.unwrap(),
                    };
                    authenticate_server(
                        &mut stream,
                        &info.key,
                        &info.daemon_id,
                        &info.daemon_ver,
                        AUTHENTICATION_HANG_GUARD,
                    )
                    .await
                    .unwrap();
                    while let Ok(Some(request)) = read_frame(&mut stream).await {
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        let reply = if let Some(method) = body["method"].as_str() {
                            seen.lock().unwrap().push(method.to_owned());
                            replies.next().expect("one reply for each request")
                        } else if body["op"] == "catalog.list" {
                            json!({ "modules": [] })
                        } else if available && body["target"]["module_id"] == "thalamus-harness" {
                            assert_eq!(body["op"], "route.open");
                            json!({ "route_channel": 7, "route_epoch": 3 })
                        } else {
                            json!({ "code": "module_unavailable", "message": "raw text" })
                        };
                        let ty = if reply.get("code").is_some() {
                            FrameType::Error
                        } else {
                            FrameType::Response
                        };
                        let frame = Frame::build(
                            ty,
                            Flags::new(false, Priority::Passive, false),
                            request.header.channel,
                            request.header.epoch,
                            request.header.corr,
                            serde_json::to_vec(&reply).unwrap(),
                        )
                        .unwrap();
                        // After Ctrl-C the CLI is gone before its last answer.
                        let _ = write_frame(&mut stream, &frame).await;
                    }
                }
            });
        });
        Self {
            connection,
            methods,
            stop: Some(stop),
            join: Some(join),
        }
    }

    pub fn finish(mut self) -> Vec<String> {
        let _ = self.stop.take().unwrap().send(());
        self.join.take().unwrap().join().unwrap();
        let methods = self.methods.lock().unwrap().clone();
        methods
    }
}
