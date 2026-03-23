use crate::keyva_proto::{self, keyva_server::Keyva};
use keyva_client::KeyvaClient;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

/// Maps a `keyva_client::ClientError` to a `tonic::Status`.
fn client_err_to_status(e: keyva_client::ClientError) -> Status {
    match &e {
        keyva_client::ClientError::Connection(_) => {
            Status::unavailable(format!("upstream connection: {e}"))
        }
        keyva_client::ClientError::AuthRequired => {
            Status::unauthenticated("upstream requires authentication")
        }
        keyva_client::ClientError::Server(msg) => {
            // Parse Keyva error codes into gRPC status codes
            if msg.starts_with("NOTFOUND") {
                Status::not_found(msg.clone())
            } else if msg.starts_with("BADARG") || msg.starts_with("VALIDATION_ERROR") {
                Status::invalid_argument(msg.clone())
            } else if msg.starts_with("DENIED") {
                Status::permission_denied(msg.clone())
            } else if msg.starts_with("WRONGTYPE") {
                Status::failed_precondition(msg.clone())
            } else if msg.starts_with("STATE_ERROR") {
                Status::failed_precondition(msg.clone())
            } else if msg.starts_with("EXPIRED") {
                Status::failed_precondition(msg.clone())
            } else if msg.starts_with("REUSE_DETECTED") {
                Status::aborted(msg.clone())
            } else if msg.starts_with("CHAIN_LIMIT") {
                Status::resource_exhausted(msg.clone())
            } else if msg.starts_with("DISABLED") {
                Status::unavailable(msg.clone())
            } else if msg.starts_with("NOTREADY") {
                Status::unavailable(msg.clone())
            } else {
                Status::internal(msg.clone())
            }
        }
        keyva_client::ClientError::Protocol(_) => Status::internal(format!("protocol: {e}")),
    }
}

pub struct KeyvaGrpcService {
    upstream_uri: String,
}

impl KeyvaGrpcService {
    pub fn new(upstream_uri: String) -> Self {
        Self { upstream_uri }
    }

    async fn connect(&self) -> Result<KeyvaClient, Status> {
        KeyvaClient::from_uri(&self.upstream_uri)
            .await
            .map_err(|e| Status::unavailable(format!("upstream: {e}")))
    }
}

#[tonic::async_trait]
impl Keyva for KeyvaGrpcService {
    type SubscribeStream = ReceiverStream<Result<keyva_proto::LifecycleEvent, Status>>;

    async fn issue(
        &self,
        request: Request<keyva_proto::IssueRequest>,
    ) -> Result<Response<keyva_proto::IssueResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let mut builder = client.issue(&req.keyspace);

        if !req.claims_json.is_empty() {
            let claims: serde_json::Value = serde_json::from_str(&req.claims_json)
                .map_err(|e| Status::invalid_argument(format!("invalid claims_json: {e}")))?;
            builder = builder.claims(claims);
        }
        if !req.metadata_json.is_empty() {
            let meta: serde_json::Value = serde_json::from_str(&req.metadata_json)
                .map_err(|e| Status::invalid_argument(format!("invalid metadata_json: {e}")))?;
            builder = builder.metadata(meta);
        }
        if let Some(ttl) = req.ttl_secs {
            builder = builder.ttl(ttl);
        }
        if let Some(ref key) = req.idempotency_key {
            builder = builder.idempotency_key(key);
        }

        let result = builder.execute().await.map_err(client_err_to_status)?;

        Ok(Response::new(keyva_proto::IssueResponse {
            status: "OK".into(),
            api_key: result.api_key,
            token: result.token,
            credential_id: result.credential_id,
            family_id: result.family_id,
            signature: result.signature,
            kid: result.kid,
        }))
    }

    async fn verify(
        &self,
        request: Request<keyva_proto::VerifyRequest>,
    ) -> Result<Response<keyva_proto::VerifyResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        // Build the raw command to handle all options (payload, checkrev)
        let mut args = vec!["VERIFY".to_string(), req.keyspace, req.token];
        if let Some(ref payload) = req.payload {
            args.push("PAYLOAD".into());
            args.push(payload.clone());
        }
        if req.check_revoked {
            args.push("CHECKREV".into());
        }

        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let resp = client
            .raw_command(&arg_refs)
            .await
            .map_err(client_err_to_status)?;

        let result =
            keyva_client::VerifyResult::from_response(resp).map_err(client_err_to_status)?;

        Ok(Response::new(keyva_proto::VerifyResponse {
            status: "OK".into(),
            valid: result.is_ok(),
            credential_id: result.credential_id,
            claims_json: result.claims.map(|v| v.to_string()),
            metadata_json: result.metadata.map(|v| v.to_string()),
            cache_until: result.cache_until,
        }))
    }

    async fn revoke(
        &self,
        request: Request<keyva_proto::RevokeRequest>,
    ) -> Result<Response<keyva_proto::RevokeResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        match req.target {
            Some(keyva_proto::revoke_request::Target::CredentialId(id)) => {
                client
                    .revoke(&req.keyspace, &id)
                    .await
                    .map_err(client_err_to_status)?;
            }
            Some(keyva_proto::revoke_request::Target::FamilyId(fam)) => {
                client
                    .revoke_family(&req.keyspace, &fam)
                    .await
                    .map_err(client_err_to_status)?;
            }
            Some(keyva_proto::revoke_request::Target::Bulk(bulk)) => {
                let mut args = vec!["REVOKE".to_string(), req.keyspace.clone(), "BULK".into()];
                for id in &bulk.ids {
                    args.push(id.clone());
                }
                let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                let resp = client
                    .raw_command(&arg_refs)
                    .await
                    .map_err(client_err_to_status)?;
                if let keyva_client::Response::Error(e) = resp {
                    return Err(client_err_to_status(keyva_client::ClientError::Server(e)));
                }
            }
            None => {
                return Err(Status::invalid_argument(
                    "revoke target is required (credential_id, family_id, or bulk)",
                ));
            }
        }

        Ok(Response::new(keyva_proto::RevokeResponse {
            status: "OK".into(),
        }))
    }

    async fn refresh(
        &self,
        request: Request<keyva_proto::RefreshRequest>,
    ) -> Result<Response<keyva_proto::RefreshResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let result = client
            .refresh(&req.keyspace, &req.token)
            .await
            .map_err(client_err_to_status)?;

        Ok(Response::new(keyva_proto::RefreshResponse {
            status: "OK".into(),
            token: result.token.unwrap_or_default(),
            credential_id: result.credential_id.unwrap_or_default(),
            family_id: result.family_id.unwrap_or_default(),
        }))
    }

    async fn update(
        &self,
        request: Request<keyva_proto::UpdateRequest>,
    ) -> Result<Response<keyva_proto::UpdateResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let meta: serde_json::Value = serde_json::from_str(&req.metadata_json)
            .map_err(|e| Status::invalid_argument(format!("invalid metadata_json: {e}")))?;

        client
            .update(&req.keyspace, &req.credential_id, meta)
            .await
            .map_err(client_err_to_status)?;

        Ok(Response::new(keyva_proto::UpdateResponse {
            status: "OK".into(),
        }))
    }

    async fn inspect(
        &self,
        request: Request<keyva_proto::InspectRequest>,
    ) -> Result<Response<keyva_proto::InspectResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let result = client
            .inspect(&req.keyspace, &req.credential_id)
            .await
            .map_err(client_err_to_status)?;

        let data = serde_json::to_string(&result.fields)
            .map_err(|e| Status::internal(format!("json serialization: {e}")))?;

        Ok(Response::new(keyva_proto::InspectResponse {
            status: "OK".into(),
            data_json: data,
        }))
    }

    async fn rotate(
        &self,
        request: Request<keyva_proto::RotateRequest>,
    ) -> Result<Response<keyva_proto::RotateResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        // Build ROTATE command with flags
        let mut args = vec!["ROTATE".to_string(), req.keyspace];
        if req.force {
            args.push("FORCE".into());
        }
        if req.nowait {
            args.push("NOWAIT".into());
        }
        if req.dryrun {
            args.push("DRYRUN".into());
        }

        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let resp = client
            .raw_command(&arg_refs)
            .await
            .map_err(client_err_to_status)?;

        let result =
            keyva_client::OkResult::from_response(resp).map_err(client_err_to_status)?;

        let data = serde_json::to_string(&result.fields)
            .map_err(|e| Status::internal(format!("json serialization: {e}")))?;

        Ok(Response::new(keyva_proto::RotateResponse {
            status: "OK".into(),
            data_json: data,
        }))
    }

    async fn jwks(
        &self,
        request: Request<keyva_proto::JwksRequest>,
    ) -> Result<Response<keyva_proto::JwksResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let result = client.jwks(&req.keyspace).await.map_err(client_err_to_status)?;

        let jwks_json = result
            .fields
            .get("jwks")
            .and_then(|v| v.as_str())
            .unwrap_or("{}")
            .to_string();

        Ok(Response::new(keyva_proto::JwksResponse {
            status: "OK".into(),
            jwks_json,
        }))
    }

    async fn key_state(
        &self,
        request: Request<keyva_proto::KeyStateRequest>,
    ) -> Result<Response<keyva_proto::KeyStateResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let result = client
            .keystate(&req.keyspace)
            .await
            .map_err(client_err_to_status)?;

        let data = serde_json::to_string(&result.keys.iter().map(|k| {
            serde_json::json!({
                "key_id": k.key_id,
                "state": k.state,
                "algorithm": k.algorithm,
                "version": k.version,
            })
        }).collect::<Vec<_>>())
        .map_err(|e| Status::internal(format!("json serialization: {e}")))?;

        Ok(Response::new(keyva_proto::KeyStateResponse {
            status: "OK".into(),
            data_json: data,
        }))
    }

    async fn health(
        &self,
        request: Request<keyva_proto::HealthRequest>,
    ) -> Result<Response<keyva_proto::HealthResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        if let Some(ref keyspace) = req.keyspace {
            // Keyspace-specific health
            let _result = client
                .health_keyspace(keyspace)
                .await
                .map_err(client_err_to_status)?;

            Ok(Response::new(keyva_proto::HealthResponse {
                status: "OK".into(),
                state: "ready".into(),
            }))
        } else {
            // Server-level health
            let result = client.health().await.map_err(client_err_to_status)?;

            Ok(Response::new(keyva_proto::HealthResponse {
                status: "OK".into(),
                state: result.state,
            }))
        }
    }

    async fn schema(
        &self,
        request: Request<keyva_proto::SchemaRequest>,
    ) -> Result<Response<keyva_proto::SchemaResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        let result = client
            .schema(&req.keyspace)
            .await
            .map_err(client_err_to_status)?;

        let data = serde_json::to_string(&result.fields)
            .map_err(|e| Status::internal(format!("json serialization: {e}")))?;

        Ok(Response::new(keyva_proto::SchemaResponse {
            status: "OK".into(),
            data_json: data,
        }))
    }

    async fn keys(
        &self,
        request: Request<keyva_proto::KeysRequest>,
    ) -> Result<Response<keyva_proto::KeysResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        // Build KEYS command with optional filters
        let mut args = vec!["KEYS".to_string(), req.keyspace];
        if let Some(ref cursor) = req.cursor {
            args.push("CURSOR".into());
            args.push(cursor.clone());
        }
        if let Some(ref pattern) = req.pattern {
            args.push("MATCH".into());
            args.push(pattern.clone());
        }
        if let Some(ref state) = req.state {
            args.push("STATE".into());
            args.push(state.clone());
        }
        if let Some(count) = req.count {
            args.push("COUNT".into());
            args.push(count.to_string());
        }

        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let resp = client
            .raw_command(&arg_refs)
            .await
            .map_err(client_err_to_status)?;

        let result =
            keyva_client::OkResult::from_response(resp).map_err(client_err_to_status)?;

        let data = serde_json::to_string(&result.fields)
            .map_err(|e| Status::internal(format!("json serialization: {e}")))?;

        Ok(Response::new(keyva_proto::KeysResponse {
            status: "OK".into(),
            data_json: data,
        }))
    }

    async fn suspend(
        &self,
        request: Request<keyva_proto::SuspendRequest>,
    ) -> Result<Response<keyva_proto::SuspendResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        client
            .suspend(&req.keyspace, &req.credential_id)
            .await
            .map_err(client_err_to_status)?;

        Ok(Response::new(keyva_proto::SuspendResponse {
            status: "OK".into(),
        }))
    }

    async fn unsuspend(
        &self,
        request: Request<keyva_proto::UnsuspendRequest>,
    ) -> Result<Response<keyva_proto::UnsuspendResponse>, Status> {
        let req = request.into_inner();
        let mut client = self.connect().await?;

        client
            .unsuspend(&req.keyspace, &req.credential_id)
            .await
            .map_err(client_err_to_status)?;

        Ok(Response::new(keyva_proto::UnsuspendResponse {
            status: "OK".into(),
        }))
    }

    async fn subscribe(
        &self,
        request: Request<keyva_proto::SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let req = request.into_inner();
        let upstream_uri = self.upstream_uri.clone();

        let (tx, rx) = mpsc::channel(128);

        tokio::spawn(async move {
            let mut client = match KeyvaClient::from_uri(&upstream_uri).await {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx
                        .send(Err(Status::unavailable(format!("upstream: {e}"))))
                        .await;
                    return;
                }
            };

            // Send SUBSCRIBE command
            let resp = match client
                .raw_command(&["SUBSCRIBE", &req.channel])
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(Err(client_err_to_status(e))).await;
                    return;
                }
            };

            // Check initial subscription confirmation
            if let keyva_client::Response::Error(e) = resp {
                let _ = tx
                    .send(Err(client_err_to_status(
                        keyva_client::ClientError::Server(e),
                    )))
                    .await;
                return;
            }

            // Read push messages until the connection closes or the client disconnects
            loop {
                match client.raw_command(&[]).await {
                    Ok(keyva_client::Response::Array(items)) => {
                        let event_type = items
                            .first()
                            .and_then(|r| r.as_str())
                            .unwrap_or("")
                            .to_string();
                        let keyspace = items
                            .get(1)
                            .and_then(|r| r.as_str())
                            .unwrap_or("")
                            .to_string();
                        let detail = items
                            .get(2)
                            .and_then(|r| r.as_str())
                            .unwrap_or("")
                            .to_string();

                        let event = keyva_proto::LifecycleEvent {
                            event_type,
                            keyspace,
                            detail,
                            timestamp: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                        };

                        if tx.send(Ok(event)).await.is_err() {
                            break; // Client disconnected
                        }
                    }
                    Ok(_) => {
                        // Unexpected response format, skip
                        continue;
                    }
                    Err(_) => {
                        // Connection lost
                        break;
                    }
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
