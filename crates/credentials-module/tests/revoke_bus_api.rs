use std::sync::Arc;

use cortexkit_bus_client::{BusClient, BusClientOptions, EventItem, EventReader};
use subc_client_rs::SubcConsumer;

#[test]
fn published_revoke_bus_api_uses_the_locked_connection_types() {
    // Compile the actual connect/pull/publish/ack calls without polling the
    // future. This test never contacts a daemon, an account, or a broker.
    let _typecheck = async |subc: Arc<SubcConsumer>| -> cortexkit_bus_client::Result<()> {
        let client = BusClient::connect(subc, BusClientOptions::new("claustrum")?).await?;
        let connection: cortexkit_bus_nats::NatsConnection = client.connection();
        let _: async_nats::Client = connection.client();
        let _: &str = client.acct();
        let _: Option<cortexkit_bus_naming::federation::BoxId> = client.box_id();
        let _: tokio::sync::watch::Receiver<u64> = client.connection_changes();

        let mut reader: EventReader = client.event_reader("m_claustrum_revokes").await?;
        let _: bool = reader.pending().await?.is_drained();
        if let EventItem::Delivery(delivery) = reader.next().await? {
            let receipt = client
                .publish_event(
                    "grant_revoke_applied",
                    1,
                    Some("cingulate"),
                    "synthetic-publish-id",
                    Vec::<u8>::new(),
                )
                .await?;
            let _: bool = receipt.duplicate();
            delivery.ack().await?;
        }
        Ok(())
    };
}
