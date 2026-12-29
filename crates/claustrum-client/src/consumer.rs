use super::transport::{CredentialTransport, WatchFrame};
use super::*;
use subc_client_rs::{
    CallError, CallOptions, CloseRouteOptions, NotSentCause, SubcConsumer, SubscribeOptions,
    Subscription, SubscriptionEnd,
};
use subc_protocol::error_codes::ROUTE_BUSY;
use subc_protocol::{BindIdentity, RouteTarget};

pub(super) struct ConsumerConnector(pub Arc<SubcConsumer>);
pub(super) struct ModuleSecretConnector(pub Arc<SubcConsumer>);

impl CredentialConsumerConnector for ModuleSecretConnector {
    fn connect(
        &self,
    ) -> CredentialResolverFuture<
        '_,
        Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
    > {
        connect(
            Arc::clone(&self.0),
            BindIdentity::new("callosum-self".to_owned(), "credential-resolver".to_owned()),
        )
    }
}

async fn open_route(
    consumer: &SubcConsumer,
    identity: &BindIdentity,
) -> Result<subc_client_rs::RouteHandle, CredentialResolverError> {
    consumer
        .open_route(target(), identity.clone(), options())
        .await
        .map_err(decode_open_error)
}

fn connect(
    consumer: Arc<SubcConsumer>,
    identity: BindIdentity,
) -> CredentialResolverFuture<
    'static,
    Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
> {
    Box::pin(async move {
        let handle = open_route(&consumer, &identity).await?;
        Ok(Box::new(ConsumerConnection {
            consumer,
            identity,
            handle,
            subscription: None,
        }) as Box<dyn CredentialConsumerConnection>)
    })
}

impl CredentialConsumerConnector for ConsumerConnector {
    fn connect(
        &self,
    ) -> CredentialResolverFuture<
        '_,
        Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
    > {
        connect(Arc::clone(&self.0), identity())
    }
}

struct ConsumerConnection {
    consumer: Arc<SubcConsumer>,
    identity: BindIdentity,
    handle: subc_client_rs::RouteHandle,
    subscription: Option<Subscription>,
}

fn target() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: CREDENTIAL_MODULE_ID.to_owned(),
    }
}

fn identity() -> BindIdentity {
    BindIdentity::new(
        "claustrum-client".to_owned(),
        "credential-resolver".to_owned(),
    )
}

fn options() -> CallOptions {
    CallOptions {
        timeout: CREDENTIAL_CALL_DEADLINE,
        consumer_identity: None,
        ..Default::default()
    }
}

fn decode_open_error(error: CallError) -> CredentialResolverError {
    if let CallError::Module(body) = error {
        return classify_route_open_error(body);
    }
    decode_sdk_error(error)
}

fn decode_sdk_error(error: CallError) -> CredentialResolverError {
    if let Some(body) = error.route_open_refusal() {
        return classify_route_open_error(body.clone());
    }
    if let Some(code) = error.code() {
        return classify_route_open_error(ErrorBody {
            code: code.to_owned(),
            message: "credential SDK request refused".to_owned(),
            detail: None,
        });
    }
    CredentialResolverError::transport("credential SDK connection failed")
}

fn classify_route_credit_exhausted(
    code: &str,
    message: impl Into<String>,
) -> CredentialResolverError {
    CredentialResolverError {
        class: CredentialErrorClass::Transient,
        code: code.to_owned(),
        refusal: None,
        safe_message: message.into(),
        retry_after_ms: None,
        reason: None,
        missing: None,
        established_route_dead: false,
        sdk_route_credit_exhausted: true,
        wire_class: None,
    }
}

fn is_proven_route_busy(error: &CallError) -> bool {
    // The SDK emits this verdict for route_busy only after checking daemon
    // origin and negotiated credit. A Module error with the same code isn't proof.
    error.never_forwarded() == Some(true)
        && matches!(error.not_sent_cause(), Some(NotSentCause::DaemonRefusedBeforeForward { code }) if code == ROUTE_BUSY)
}

fn decode_route_admission_error(error: CallError) -> CredentialResolverError {
    // SDK 0.43 groups route-credit deadlines with other failures before queueing.
    // Match its exact local reason at admission so those other failures stay unchanged.
    if error.never_forwarded() == Some(true)
        && error.not_sent_cause() == Some(NotSentCause::BeforeQueue)
        && matches!(&error, CallError::NotSent(source) if source.to_string() == "call deadline elapsed waiting for route flow-control")
    {
        return classify_route_credit_exhausted(
            CredentialErrorClass::Transient.classifier_code(),
            "credential request deadline elapsed waiting for route credit",
        );
    }
    decode_sdk_error(error)
}

fn decode_established_call_error(error: CallError) -> CredentialResolverError {
    let route_dead = error.is_route_dead();
    match error {
        CallError::Module(body) => classify_established_route_verdict(body, route_dead),
        CallError::RouteDead(body) => classify_established_route_verdict(*body, route_dead),
        error if is_proven_route_busy(&error) => {
            classify_route_credit_exhausted(ROUTE_BUSY, "credential SDK request refused")
        }
        error => decode_sdk_error(error),
    }
}

fn decode_subscription_end(end: SubscriptionEnd) -> Result<WatchFrame, CredentialResolverError> {
    let route_dead = end.is_route_dead();
    match end {
        SubscriptionEnd::Response(body) => Ok(WatchFrame::Response(body)),
        SubscriptionEnd::StreamEnd => Ok(WatchFrame::End),
        SubscriptionEnd::Error(body) | SubscriptionEnd::RouteDead(body) => Ok(WatchFrame::Error(
            classify_established_route_verdict(body, route_dead),
        )),
        SubscriptionEnd::RouteClosed { .. } => Err(CredentialResolverError::unclassified(
            "route_closed",
            "scoped watch route closed",
        )),
        SubscriptionEnd::Backpressure => Err(CredentialResolverError::transport(
            "scoped watch consumer lagged",
        )),
        _ => Err(CredentialResolverError::transport(
            "scoped watch connection lost",
        )),
    }
}

impl ConsumerConnection {
    async fn reserve(&self) -> Result<subc_client_rs::RequestReservation, CallError> {
        self.consumer
            .reserve(
                &self.handle,
                tokio::time::Instant::now() + CREDENTIAL_CALL_DEADLINE,
            )
            .await
    }

    async fn release_dead_route(&self, error: &CredentialResolverError) {
        if error.established_route_dead {
            // Dropping this connection wrapper alone leaves the dead handle cached in the SDK.
            let _ = self
                .consumer
                .close_handle(&self.handle, CloseRouteOptions::default())
                .await;
        }
    }
}

impl CredentialConsumerConnection for ConsumerConnection {
    /// The SDK keeps the answers of one route apart and holds a request back until the route
    /// has credit for it.
    fn share(&self) -> Option<Box<dyn CredentialConsumerConnection>> {
        Some(Box::new(Self {
            consumer: Arc::clone(&self.consumer),
            identity: self.identity.clone(),
            handle: self.handle,
            subscription: None,
        }))
    }

    fn sensitive_request(
        &mut self,
        request: Secret<Vec<u8>>,
    ) -> CredentialResolverFuture<'_, Result<Secret<Vec<u8>>, CredentialResolverError>> {
        Box::pin(transport::sensitive_request(self, request))
    }
    fn into_scoped_watch(
        self: Box<Self>,
        enrollment_token: Option<String>,
    ) -> CredentialResolverFuture<'static, Result<ScopedWatch, CredentialResolverError>> {
        Box::pin(watch::start_scoped_watch(*self, enrollment_token))
    }

    fn credential_request<'a>(
        &'a mut self,
        request: Value,
        operation: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(transport::credential_request(self, request, operation))
    }
}

impl CredentialTransport for ConsumerConnection {
    fn request(
        &mut self,
        body: Vec<u8>,
    ) -> CredentialResolverFuture<'_, Result<Vec<u8>, CredentialResolverError>> {
        Box::pin(async move {
            // request()/call() can replay route_busy refusals. Reserve/send keeps
            // every unary attempt single-shot, including non-idempotent seals.
            let body = subc_client_rs::RequestBody::new(body).map_err(decode_sdk_error)?;
            let reservation = match self.reserve().await {
                // A restart of the vault ends the route, and only the next reservation
                // reports it. That happens before anything is queued, so a second
                // reservation can't send a write or a seal twice.
                Err(CallError::StaleRouteHandle(_)) => {
                    self.handle = open_route(&self.consumer, &self.identity).await?;
                    self.reserve().await
                }
                reserved => reserved,
            }
            .map_err(decode_route_admission_error)?;
            let (_, reply) = reservation.send(body, options());
            match reply.await {
                Ok(body) => Ok(body),
                Err(error) => {
                    let error = decode_established_call_error(error);
                    self.release_dead_route(&error).await;
                    Err(error)
                }
            }
        })
    }

    fn subscribe(
        &mut self,
        body: Vec<u8>,
    ) -> CredentialResolverFuture<'_, Result<u64, CredentialResolverError>> {
        Box::pin(async move {
            self.subscription = Some(
                self.consumer
                    .subscribe_route(
                        &self.handle,
                        body,
                        SubscribeOptions {
                            consumer_identity: None,
                            event_buffer: 32,
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(decode_route_admission_error)?,
            );
            Ok(0)
        })
    }

    fn next_watch(
        &mut self,
        _corr: u64,
    ) -> CredentialResolverFuture<'_, Result<WatchFrame, CredentialResolverError>> {
        Box::pin(async move {
            let Some(subscription) = self.subscription.as_mut() else {
                return Err(CredentialResolverError::transport(
                    "scoped watch read before it was opened",
                ));
            };
            // The SDK closes the event channel after queuing all prior notices.
            // Drain it before observing the terminal result to preserve wire order.
            if let Some(body) = subscription.events().recv().await {
                return Ok(WatchFrame::Data(body));
            }
            let frame = match subscription.ended().await {
                // Only closed() retains the SDK's non-delivery verdict.
                SubscriptionEnd::Error(body)
                    if body.code == ROUTE_BUSY
                        && subscription
                            .closed()
                            .await
                            .is_err_and(|error| is_proven_route_busy(&error)) =>
                {
                    WatchFrame::Error(classify_route_credit_exhausted(ROUTE_BUSY, body.message))
                }
                end => decode_subscription_end(end)?,
            };
            if let WatchFrame::Error(error) = &frame {
                self.release_dead_route(error).await;
            }
            Ok(frame)
        })
    }

    fn cancel_watch(&mut self, _corr: u64) -> CredentialResolverFuture<'_, ()> {
        Box::pin(async move {
            if let Some(subscription) = self.subscription.take() {
                let _ = subscription.unsubscribe();
            }
        })
    }
}

#[cfg(test)]
mod tests;
