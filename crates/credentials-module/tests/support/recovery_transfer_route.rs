use credentials_core::contract::MODULE_ID;
use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{read_frame, write_frame};

#[allow(dead_code)] // Not every scenario exercises broken or unsupported routes.
pub enum TransferReply {
    Answer(Value),
    Refused,
    Lost,
}

pub async fn serve_status_op(
    mut stream: tokio::net::TcpStream,
    op: Value,
    result: TransferReply,
    key_id: String,
    vault_id: String,
    before_reply: impl FnOnce(),
) {
    let mut before_reply = Some(before_reply);
    while let Some(request) = read_frame(&mut stream).await.unwrap() {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let mut frame_type = FrameType::Response;
        let reply = match (body["op"].as_str(), body["method"].as_str()) {
            (Some("catalog.list"), _) => json!({"modules": [{"module_id": MODULE_ID}]}),
            (Some("route.open"), _) => json!({"route_channel":7,"route_epoch":3}),
            (_, Some("admin.challenge")) => json!({"result": {
                "nonce_hex": "00".repeat(credentials_core::admin_auth::ADMIN_NONCE_LEN),
                "key_id_hex": key_id,
                "vault_id_hex": vault_id,
            }}),
            (_, Some("admin.op")) => {
                let mut sent: Value =
                    serde_json::from_str(body["params"]["op_body"].as_str().unwrap()).unwrap();
                if op["op"] == "recovery.transfer_start" {
                    let start_id = sent.as_object_mut().unwrap().remove("start_id").unwrap();
                    assert_eq!(start_id.as_str().unwrap().len(), 32);
                }
                assert_eq!(sent, op);
                before_reply.take().unwrap()();
                match result {
                    TransferReply::Answer(ref result) => json!({"result": result}),
                    TransferReply::Refused => {
                        frame_type = FrameType::Error;
                        json!({"code":"admin_refused","message":"unsupported operation"})
                    }
                    TransferReply::Lost => return,
                }
            }
            _ => panic!("unexpected status route request"),
        };
        let response = Frame::build(
            frame_type,
            Flags::new(false, Priority::Passive, false),
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            serde_json::to_vec(&reply).unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &response).await.unwrap();
        if body["method"] == "admin.op" {
            return;
        }
    }
    panic!("status did not request {op}");
}
