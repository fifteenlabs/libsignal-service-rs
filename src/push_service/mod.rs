use base64::prelude::*;
use std::{sync::LazyLock, time::Duration};

use crate::{
    configuration::{Endpoint, ServiceCredentials, SignalServers},
    grpc::GrpcChannels,
    prelude::ServiceConfiguration,
    websocket::{SignalWebSocket, WebSocketType},
};

use libsignal_core::DeviceId;
use protobuf::{ProtobufRequestBuilderExt, ProtobufResponseExt};
use reqwest::{Method, RequestBuilder, StatusCode};
use reqwest_websocket::Upgrade;
use serde::{Deserialize, Serialize};
use tracing::{debug_span, Instrument};

/// See `WS_KEEP_ALIVE_INTERVAL` in libsignal-net
pub const KEEPALIVE_TIMEOUT_SECONDS: Duration = Duration::from_secs(30);
pub static DEFAULT_DEVICE_ID: LazyLock<libsignal_core::DeviceId> =
    LazyLock::new(|| libsignal_core::DeviceId::try_from(1).unwrap());

mod account;
mod cdn;
mod error;
pub mod linking;
mod messages;
pub(crate) mod response;

pub use account::*;
pub use cdn::*;
pub use error::*;
use response::error_mapper;
pub(crate) use response::SignalServiceResponse;

/// Map a rejected websocket-upgrade handshake to a typed `ServiceError`.
///
/// `into_websocket()` yields `Handshake(UnexpectedStatusCode(status))` on any
/// non-101 response, so we recover the HTTP status the same way
/// `service_error_for_status` does for plain requests. Non-handshake errors
/// (TLS failure, connection refused, …) stay `WsError`.
fn map_ws_handshake_error(e: reqwest_websocket::Error) -> ServiceError {
    use reqwest_websocket::{Error, HandshakeError};
    if let Error::Handshake(HandshakeError::UnexpectedStatusCode(status)) = &e {
        match status.as_u16() {
            401 | 403 => return ServiceError::Unauthorized,
            499 => return ServiceError::DeprecatedVersion,
            429 => {
                return ServiceError::RateLimitExceeded { retry_after: None }
            },
            _ => {},
        }
    }
    ServiceError::WsError(Box::new(e))
}

/// One answer from the group log endpoint; `range` is set when there can be more.
#[derive(Debug)]
pub(crate) struct GroupLogPage {
    pub changes: crate::proto::GroupChanges,
    pub range: Option<GroupLogRange>,
}

/// The versions a partial group log covers, from its `Content-Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GroupLogRange {
    /// The last version on this page.
    pub end: u32,
    /// The version the group is at.
    pub current: u32,
}

impl GroupLogRange {
    /// `versions 5-68/90`
    fn parse(header: &str) -> Option<Self> {
        let (versions, current) =
            header.trim().strip_prefix("versions")?.split_once('/')?;
        let (_start, end) = versions.split_once('-')?;
        Some(Self {
            end: end.trim().parse().ok()?,
            current: current.trim().parse().ok()?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProofRequired {
    pub token: String,
    pub options: Vec<String>,
}

#[derive(derive_more::Debug, Clone, Serialize, Deserialize)]
pub struct HttpAuth {
    pub username: String,
    #[debug(ignore)]
    pub password: String,
}

#[derive(Debug, Clone)]
pub enum HttpAuthOverride {
    NoOverride,
    Unidentified,
    Identified(HttpAuth),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AvatarWrite<C> {
    NewAvatar(C),
    RetainAvatar,
    NoAvatar,
}

#[derive(Debug)]
pub struct MismatchedDevices {
    pub missing_devices: Vec<DeviceId>,
    pub extra_devices: Vec<DeviceId>,
}

#[derive(Debug)]
pub struct StaleDevices {
    pub stale_devices: Vec<DeviceId>,
}

#[derive(Clone)]
pub struct PushService {
    pub(crate) servers: SignalServers,
    cfg: ServiceConfiguration,
    credentials: Option<HttpAuth>,
    client: reqwest::Client,
    user_agent: String,
}

impl PushService {
    pub fn new(
        env: SignalServers,
        credentials: Option<ServiceCredentials>,
        user_agent: impl AsRef<str>,
    ) -> Self {
        let cfg: ServiceConfiguration = env.into();

        // Use the ring provider except if the application already installed one.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }

        let client = reqwest::ClientBuilder::new()
            .tls_certs_only(cfg.certificate_authorities.iter().map(|ca| {
                reqwest::Certificate::from_pem(ca.as_bytes()).unwrap()
            }))
            .connect_timeout(Duration::from_secs(10))
            // Not a total timeout: attachments take as long as they take to transfer.
            .read_timeout(Duration::from_secs(65))
            .user_agent(user_agent.as_ref())
            .http1_only()
            .build()
            .unwrap();

        Self {
            servers: env,
            cfg,
            credentials: credentials.and_then(|c| c.authorization()),
            client,
            user_agent: user_agent.as_ref().to_owned(),
        }
    }

    #[tracing::instrument(skip(self), fields(endpoint = %endpoint))]
    pub fn request(
        &self,
        method: Method,
        endpoint: Endpoint,
        auth_override: HttpAuthOverride,
    ) -> Result<RequestBuilder, ServiceError> {
        let url = endpoint.into_url(&self.cfg)?;
        let mut builder = self.client.request(method, url);

        builder = match auth_override {
            HttpAuthOverride::NoOverride => {
                if let Some(HttpAuth { username, password }) =
                    self.credentials.as_ref()
                {
                    builder.basic_auth(username, Some(password))
                } else {
                    builder
                }
            },
            HttpAuthOverride::Identified(HttpAuth { username, password }) => {
                builder.basic_auth(username, Some(password))
            },
            HttpAuthOverride::Unidentified => builder,
        };

        Ok(builder)
    }

    pub async fn ws<C: WebSocketType>(
        &mut self,
        path: &str,
        keepalive_path: &str,
        additional_headers: &[(&'static str, &str)],
        credentials: Option<ServiceCredentials>,
    ) -> Result<SignalWebSocket<C>, ServiceError> {
        let span = debug_span!("websocket");

        let mut url = Endpoint::service(path).into_url(&self.cfg)?;
        url.set_scheme("wss").expect("valid https base url");

        let mut builder = self.client.get(url);
        for (key, value) in additional_headers {
            builder = builder.header(*key, *value);
        }

        if let Some(credentials) = &credentials {
            builder = builder
                .basic_auth(credentials.login(), credentials.password.clone());
        }

        let ws = match builder
            .upgrade()
            .send()
            .await?
            .into_websocket()
            .instrument(span.clone())
            .await
        {
            Ok(ws) => ws,
            // Classify a rejected handshake by status so callers can distinguish
            // an unlink (401/403) / expired build (499) / rate-limit (429) from a
            // generic transport failure — mirrors `service_error_for_status` on
            // the HTTP path, which the websocket-upgrade path otherwise bypasses.
            Err(e) => return Err(map_ws_handshake_error(e)),
        };

        let grpc = GrpcChannels::new(
            &self.cfg,
            credentials.and_then(|c| c.authorization()).as_ref(),
            &self.user_agent,
        )?;
        let unidentified_push_service = PushService {
            servers: self.servers,
            cfg: self.cfg.clone(),
            credentials: None,
            client: self.client.clone(),
            user_agent: self.user_agent.clone(),
        };
        let (ws, task) = SignalWebSocket::new(
            ws,
            grpc,
            keepalive_path.to_owned(),
            unidentified_push_service,
        );
        let task = task.instrument(span);
        tokio::task::spawn(task);
        Ok(ws)
    }

    pub(crate) async fn get_group(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::Group, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v1/groups/"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    /// One page of a group's change log, starting with the change to `from`.
    ///
    /// The first entry carries the group's state when `include_first_state` is set,
    /// and the last one always does. The server also adds the state to any change
    /// newer than `max_change_epoch`, which the caller couldn't apply. The server
    /// answers 403 when this account wasn't a member at `from`.
    pub(crate) async fn get_group_log(
        &mut self,
        credentials: HttpAuth,
        from: u32,
        include_first_state: bool,
        max_change_epoch: u32,
    ) -> Result<GroupLogPage, ServiceError> {
        let response = self
            .request(
                Method::GET,
                Endpoint::storage(format!(
                    "/v2/groups/logs/{from}?includeFirstState={include_first_state}&includeLastState=true&maxSupportedChangeEpoch={max_change_epoch}"
                )),
                HttpAuthOverride::Identified(credentials),
            )?
            // Required by the server; 0 means that we hold no endorsements.
            .header("Cached-Send-Endorsements", "0")
            .send()
            .await?;
        // The baseline mapping doesn't know 206, which marks a page with more to come.
        if response.status() != StatusCode::PARTIAL_CONTENT {
            return Ok(GroupLogPage {
                changes: response
                    .service_error_for_status()
                    .await?
                    .protobuf()
                    .await?,
                range: None,
            });
        }
        let range = SignalServiceResponse::header(&response, "content-range")
            .and_then(GroupLogRange::parse)
            .ok_or(ServiceError::InvalidFrame {
                reason: "partial group log without a readable range",
            })?;
        Ok(GroupLogPage {
            changes: response.protobuf().await?,
            range: Some(range),
        })
    }

    /// Create a group.
    ///
    /// The encrypted `Group` is the complete initial state; the server assigns nothing
    /// beyond validating the member presentations. The response carries the group exactly
    /// as the server stored it, so the caller has its canonical state without a second
    /// request. It is v2, as Signal-Desktop uses: under v1 the server answers with an
    /// empty body.
    pub(crate) async fn put_group(
        &mut self,
        credentials: HttpAuth,
        group: crate::proto::Group,
    ) -> Result<crate::proto::GroupResponse, ServiceError> {
        self.request(
            Method::PUT,
            Endpoint::storage("/v2/groups/"),
            HttpAuthOverride::Identified(credentials),
        )?
        .protobuf(group)
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group_join_info(
        &mut self,
        credentials: HttpAuth,
        invite_link_password: &[u8],
    ) -> Result<crate::proto::GroupJoinInfo, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage(format!(
                "/v1/groups/join/{}",
                BASE64_URL_SAFE_NO_PAD.encode(invite_link_password)
            )),
            HttpAuthOverride::Identified(credentials),
        )?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    /// Apply a change-set to a group.
    ///
    /// `actions.version` must be the group's current revision plus one; anything else
    /// is a [`ServiceError::GroupChangeConflict`]. Leave `source_user_id` and `group_id`
    /// unset — the server fills them in, and rejects a request that sets `group_id`.
    ///
    /// The response is the change as the server signed it, with those two fields
    /// populated so the signature binds to this group. Members receive those bytes
    /// inside a `GroupContextV2` and can apply the change without a fetch.
    ///
    /// `invite_link_password` is for a non-member joining, or asking to join,
    /// through the group's invite link; members pass `None`.
    pub(crate) async fn patch_group(
        &mut self,
        credentials: HttpAuth,
        actions: crate::proto::group_change::Actions,
        invite_link_password: Option<&[u8]>,
    ) -> Result<crate::proto::GroupChange, ServiceError> {
        let path = match invite_link_password {
            Some(password) => format!(
                "/v1/groups/?inviteLinkPassword={}",
                BASE64_URL_SAFE_NO_PAD.encode(password)
            ),
            None => "/v1/groups/".into(),
        };
        self.request(
            Method::PATCH,
            Endpoint::storage(path),
            HttpAuthOverride::Identified(credentials),
        )?
        .protobuf(actions)
        .send()
        .await?
        .service_error_for_status_with(patch_group_errors)
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group_avatar_upload_form(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::AvatarUploadAttributes, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v1/groups/avatar/form"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }
}

// Signal-Server: storage-service GroupsController
// (PATCH /v1/groups/)
error_mapper! {
    patch_group_errors:
        // 400: the change was understood and refused on its merits
        BAD_REQUEST => fn group_change_rejected,
        // 403: not permitted by the group's access rules, or not a member
        FORBIDDEN => GroupChangeForbidden,
        // 409: `version` is not the group's current revision plus one
        CONFLICT => GroupChangeConflict,
}

/// 400: carries the server's own wording when the body is the JSON it usually
/// is, and the raw body otherwise.
async fn group_change_rejected<R>(response: R) -> ServiceError
where
    R: SignalServiceResponse,
    ServiceError: From<<R as SignalServiceResponse>::Error>,
{
    #[derive(Deserialize)]
    struct GroupChangeRejection {
        message: String,
    }
    match response.text().await {
        Ok(body) => ServiceError::GroupChangeRejected {
            message: serde_json::from_str::<GroupChangeRejection>(&body)
                .map(|rejection| rejection.message)
                .unwrap_or(body),
        },
        Err(error) => error.into(),
    }
}

pub(crate) mod protobuf {
    use async_trait::async_trait;
    use prost::Message;
    use reqwest::{header, RequestBuilder, Response};

    use super::ServiceError;

    pub(crate) trait ProtobufRequestBuilderExt
    where
        Self: Sized,
    {
        /// Set the request payload encoded as protobuf.
        /// Sets the `Content-Type` header to `application/x-protobuf`
        fn protobuf<T: Message>(self, value: T) -> Self;
    }

    #[async_trait::async_trait]
    pub(crate) trait ProtobufResponseExt {
        /// Get the response body decoded from Protobuf
        async fn protobuf<T>(self) -> Result<T, ServiceError>
        where
            T: prost::Message + Default;
    }

    impl ProtobufRequestBuilderExt for RequestBuilder {
        fn protobuf<T: Message>(self, value: T) -> Self {
            self.header(header::CONTENT_TYPE, "application/x-protobuf")
                .body(value.encode_to_vec())
        }
    }

    #[async_trait]
    impl ProtobufResponseExt for Response {
        async fn protobuf<T>(self) -> Result<T, ServiceError>
        where
            T: Message + Default,
        {
            let body = self.bytes().await?;
            let decoded = T::decode(body)?;
            Ok(decoded)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::configuration::SignalServers;
    use bytes::{Buf, Bytes};

    #[test]
    fn create_clients() {
        let environments = &[SignalServers::Staging, SignalServers::Production];

        for env in environments {
            let _ =
                super::PushService::new(*env, None, "libsignal-service test");
        }
    }

    #[test]
    fn serde_json_from_empty_reader() {
        // This fails, so we have handle empty response body separately in HyperPushService::json()
        let bytes: Bytes = "".into();
        assert!(
            serde_json::from_reader::<bytes::buf::Reader<Bytes>, String>(
                bytes.reader()
            )
            .is_err()
        );
    }

    #[test]
    fn serde_json_form_empty_vec() {
        // If we're trying to send and empty payload, serde_json must be able to make a Vec out of it
        assert!(serde_json::to_vec(b"").is_ok());
    }
}

#[cfg(test)]
mod group_log_tests {
    use super::GroupLogRange;

    #[test]
    fn the_range_of_a_partial_group_log_is_read() {
        assert_eq!(
            GroupLogRange::parse("versions 5-68/90"),
            Some(GroupLogRange {
                end: 68,
                current: 90
            })
        );
        for header in ["", "bytes 5-68/90", "versions 5-68", "versions 5/90"] {
            assert_eq!(GroupLogRange::parse(header), None, "{header}");
        }
    }
}
