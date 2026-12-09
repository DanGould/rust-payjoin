//! An OHTTP gateway that forwards each request to one upstream HTTP server.
//!
//! It lets an operator put an existing HTTP API, such as a block explorer
//! or a silent payments index, behind OHTTP relays without changing the
//! API: clients send their requests through a relay, the relay learns who
//! is asking but not what, and the upstream learns what is asked but not by
//! whom. `ohttp-gateway/SPEC.md` in this crate states what the gateway
//! accepts, forwards and refuses, and what each party learns.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{HeaderName, CONTENT_TYPE};
use axum::http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use tokio_listener::{Listener, ListenerAddress, SystemOptions, UserOptions};
use tracing::{info, warn};

use super::{status_response, Padding};
use crate::directory::BoxError;
use crate::key_config::ServerKeyConfig;

/// The smallest encapsulated response, the size of every BIP77 mailbox
/// response, so that small answers are as large as mailbox traffic.
const MIN_ENCAPSULATED_RESPONSE_BYTES: usize = payjoin::directory::ENCAPSULATED_MESSAGE_BYTES;

/// Default largest encapsulated request body.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Default largest upstream response body.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default time allowed for the upstream to answer, body included.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default number of encapsulated requests handled at once.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 32;

/// Request headers that would identify the client, change how the request
/// is framed, or let some frameworks override the method or path the
/// allowlists checked. None of them may be allowlisted.
const UNFORWARDABLE_HEADERS: &[&str] = &[
    "authorization",
    "connection",
    "content-length",
    "cookie",
    "forwarded",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te", // codespell:ignore te
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-real-ip",
    "x-rewrite-url",
];

/// What the gateway forwards and where. Start from [`Config::new`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// The base URL every request is forwarded to. The inner request's path
    /// and query are appended to its path; its scheme and authority are
    /// ignored.
    pub upstream: Uri,
    /// The purpose the gateway declares in `allowed_purposes`. Only relays
    /// that accept this purpose forward to the gateway.
    pub purpose: String,
    /// Methods forwarded. Others are refused with `405`.
    pub allowed_methods: Vec<Method>,
    /// Path prefixes forwarded, matched on whole segments: `/api` allows
    /// `/api` and `/api/blocks` but not `/apiary`. Others are refused with
    /// `403`.
    pub allowed_path_prefixes: Vec<String>,
    /// Request headers copied to the upstream request. All others are
    /// dropped.
    pub allowed_headers: Vec<HeaderName>,
    /// Largest encapsulated request body accepted. Larger ones are refused
    /// with `413`.
    pub max_request_bytes: usize,
    /// Largest upstream response body returned. Larger ones are replaced by
    /// `502`.
    pub max_response_bytes: usize,
    /// Time allowed for the upstream to answer, body included, before the
    /// gateway answers `504`. Reading the client's request body has the
    /// same deadline, after which the gateway answers `408`.
    pub timeout: Duration,
    /// Encapsulated requests handled at once. Each can hold several copies
    /// of a response up to `max_response_bytes`, so this bounds the
    /// gateway's memory. Requests beyond it are refused with `503`.
    pub max_concurrent_requests: usize,
}

impl Config {
    /// Forward `GET` requests for any path, with only the `Accept` header,
    /// to `upstream`, declaring `purpose`.
    pub fn new(upstream: Uri, purpose: impl Into<String>) -> Self {
        Self {
            upstream,
            purpose: purpose.into(),
            allowed_methods: vec![Method::GET],
            allowed_path_prefixes: vec!["/".to_string()],
            allowed_headers: vec![axum::http::header::ACCEPT],
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            timeout: DEFAULT_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
        }
    }
}

/// A configuration the gateway refuses to run with.
#[derive(Debug)]
pub struct ConfigError(String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}

impl std::error::Error for ConfigError {}

type UpstreamClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// An OHTTP gateway forwarding to one upstream. Serve it with
/// [`Gateway::router`].
#[derive(Clone)]
pub struct Gateway(Arc<Inner>);

struct Inner {
    ohttp: ohttp::Server,
    permits: tokio::sync::Semaphore,
    purposes: Bytes,
    upstream_origin: Uri,
    upstream_base_path: String,
    config: Config,
    client: UpstreamClient,
}

impl Gateway {
    /// A gateway decapsulating with `keys`, after checking `config`.
    ///
    /// The keys are a [`ServerKeyConfig`] rather than any `ohttp::Server`
    /// because response padding counts on its AEAD's response overhead.
    pub fn new(config: Config, keys: ServerKeyConfig) -> Result<Self, ConfigError> {
        let purpose = config.purpose.as_bytes();
        if purpose == crate::ohttp_relay::MAGIC_BIP77_PURPOSE {
            return Err(ConfigError(
                "the purpose must not be BIP77's: this gateway is not a BIP77 directory".into(),
            ));
        }
        let purposes =
            super::encode_allowed_purpose(purpose).map_err(|e| ConfigError(e.to_string()))?;

        let upstream = &config.upstream;
        let scheme = match upstream.scheme_str() {
            Some("http" | "https") => upstream.scheme_str().unwrap_or_default(),
            _ => return Err(ConfigError("the upstream URL must be http or https".into())),
        };
        let Some(authority) = upstream.authority() else {
            return Err(ConfigError("the upstream URL must name a host".into()));
        };
        if authority.as_str().contains('@') {
            return Err(ConfigError("the upstream URL must not carry credentials".into()));
        }
        if upstream.query().is_some() {
            return Err(ConfigError("the upstream URL must not have a query".into()));
        }
        let upstream_origin = Uri::builder()
            .scheme(scheme)
            .authority(authority.as_str())
            .path_and_query("/")
            .build()
            .map_err(|e| ConfigError(format!("invalid upstream URL: {e}")))?;
        let upstream_base_path = upstream.path().trim_end_matches('/').to_string();

        if !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&config.max_concurrent_requests) {
            return Err(ConfigError(format!(
                "concurrent requests must be from 1 to {}",
                tokio::sync::Semaphore::MAX_PERMITS
            )));
        }
        if config.timeout.is_zero()
            || config.max_request_bytes == 0
            || config.max_response_bytes == 0
        {
            return Err(ConfigError("the timeout and size caps must not be zero".into()));
        }
        if config.allowed_methods.is_empty() {
            return Err(ConfigError("at least one method must be allowed".into()));
        }
        if config.allowed_path_prefixes.is_empty() {
            return Err(ConfigError("at least one path prefix must be allowed".into()));
        }
        for prefix in &config.allowed_path_prefixes {
            if !prefix.starts_with('/') || reject_path(prefix).is_some() {
                return Err(ConfigError(format!(
                    "path prefix {prefix:?} must start with '/', have no '.', '..' or empty \
                     segments, and use only unencoded path characters"
                )));
            }
        }
        for header in &config.allowed_headers {
            let name = header.as_str();
            if UNFORWARDABLE_HEADERS.contains(&name) || name.starts_with("x-forwarded-") {
                return Err(ConfigError(format!("header {name:?} must not be forwarded")));
            }
        }

        let tls = crate::webpki_client_config()
            .map_err(|e| ConfigError(format!("cannot build a TLS client: {e}")))?;
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(connector);

        Ok(Self(Arc::new(Inner {
            ohttp: keys.into(),
            permits: tokio::sync::Semaphore::new(config.max_concurrent_requests),
            purposes,
            upstream_origin,
            upstream_base_path,
            config,
            client,
        })))
    }

    /// The HTTP routes: the RFC 9540 well-known gateway path and nothing
    /// else.
    pub fn router(self) -> axum::Router {
        axum::Router::new().fallback(move |req: Request<Body>| {
            let gateway = self.clone();
            async move { gateway.serve_request(req).await }
        })
    }

    async fn serve_request(&self, req: Request<Body>) -> Response<Body> {
        if req.uri().path() != "/.well-known/ohttp-gateway" {
            return status_response(StatusCode::NOT_FOUND);
        }
        match *req.method() {
            Method::GET if req.uri().query() == Some("allowed_purposes") =>
                super::allowed_purposes_response(self.0.purposes.clone()),
            Method::GET => super::ohttp_keys_response(&self.0.ohttp).unwrap_or_else(|e| {
                warn!("Cannot encode the key configuration: {e}");
                status_response(StatusCode::INTERNAL_SERVER_ERROR)
            }),
            Method::POST => self.handle_encapsulated(req.into_body()).await,
            _ => status_response(StatusCode::METHOD_NOT_ALLOWED),
        }
    }

    async fn handle_encapsulated(&self, body: Body) -> Response<Body> {
        // Refusals before decapsulating are in the clear: there is no key
        // context to encapsulate them with yet.
        let Ok(_permit) = self.0.permits.try_acquire() else {
            warn!("Refused a request: {} already in flight", self.0.config.max_concurrent_requests);
            return status_response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let body = Limited::new(body, self.0.config.max_request_bytes).collect();
        let body = match tokio::time::timeout(self.0.config.timeout, body).await {
            Ok(Ok(collected)) => Full::new(collected.to_bytes()),
            Err(_) => {
                warn!("Refused a request: body not received within {:?}", self.0.config.timeout);
                return status_response(StatusCode::REQUEST_TIMEOUT);
            }
            Ok(Err(e)) => {
                let e: BoxError = e;
                return if e.is::<http_body_util::LengthLimitError>() {
                    status_response(StatusCode::PAYLOAD_TOO_LARGE)
                } else {
                    warn!("Bad request: {e}");
                    status_response(StatusCode::BAD_REQUEST)
                };
            }
        };
        let padding = Padding::PowerOfTwo { min: MIN_ENCAPSULATED_RESPONSE_BYTES };
        super::handle_encapsulated(&self.0.ohttp, padding, body, |req| self.forward(req)).await
    }

    /// Forward a decapsulated request to the upstream and return the
    /// upstream's status, content type and body, or the refusal.
    async fn forward(&self, req: Request<Body>) -> Response<Body> {
        let config = &self.0.config;
        if !config.allowed_methods.contains(req.method()) {
            warn!("Refused a {} request: method not allowed", req.method());
            return status_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        let path = req.uri().path();
        if let Some(reason) = reject_path(path) {
            warn!("Refused a request: path {reason}");
            return status_response(StatusCode::BAD_REQUEST);
        }
        if !config.allowed_path_prefixes.iter().any(|prefix| is_under(path, prefix)) {
            warn!("Refused a request: path not allowed");
            return status_response(StatusCode::FORBIDDEN);
        }

        let path_and_query = match req.uri().query() {
            Some(query) => format!("{}{path}?{query}", self.0.upstream_base_path),
            None => format!("{}{path}", self.0.upstream_base_path),
        };
        let mut uri = self.0.upstream_origin.clone().into_parts();
        uri.path_and_query = match path_and_query.parse() {
            Ok(path_and_query) => Some(path_and_query),
            Err(_) => return status_response(StatusCode::BAD_REQUEST),
        };
        let Ok(uri) = Uri::from_parts(uri) else {
            return status_response(StatusCode::BAD_REQUEST);
        };

        let (parts, body) = req.into_parts();
        let mut upstream_req = Request::builder().method(parts.method).uri(uri);
        for name in &config.allowed_headers {
            for value in parts.headers.get_all(name) {
                upstream_req = upstream_req.header(name, value);
            }
        }
        // The body was bounded with the encapsulated request, so this only
        // moves it.
        let body = match body.collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => return status_response(StatusCode::BAD_REQUEST),
        };
        let Ok(upstream_req) = upstream_req.body(Full::new(body)) else {
            return status_response(StatusCode::BAD_REQUEST);
        };

        match tokio::time::timeout(config.timeout, self.exchange(upstream_req)).await {
            Ok(Ok(response)) => response,
            Ok(Err(status)) => status_response(status),
            Err(_) => {
                warn!("Upstream did not answer within {:?}", config.timeout);
                status_response(StatusCode::GATEWAY_TIMEOUT)
            }
        }
    }

    async fn exchange(&self, req: Request<Full<Bytes>>) -> Result<Response<Body>, StatusCode> {
        let upstream_res = self.0.client.request(req).await.map_err(|e| {
            warn!("Upstream request failed: {e}");
            StatusCode::BAD_GATEWAY
        })?;
        let (parts, body) = upstream_res.into_parts();
        let body = Limited::new(body, self.0.config.max_response_bytes)
            .collect()
            .await
            .map_err(|e| {
                warn!("Upstream response refused: {e}");
                StatusCode::BAD_GATEWAY
            })?
            .to_bytes();
        let mut response = Response::new(Body::from(body));
        *response.status_mut() = parts.status;
        if let Some(content_type) = parts.headers.get(CONTENT_TYPE) {
            response.headers_mut().insert(CONTENT_TYPE, content_type.clone());
        }
        Ok(response)
    }
}

/// Serve `gateway` on `address` until SIGINT or SIGTERM.
pub async fn serve(gateway: Gateway, address: &ListenerAddress) -> anyhow::Result<()> {
    // Back off on EMFILE instead of treating it as fatal, which would leave
    // the accept loop hung.
    let mut system_options = SystemOptions::default();
    system_options.sleep_on_errors = true;
    let listener = Listener::bind(address, &system_options, &UserOptions::default()).await?;
    info!("OHTTP gateway listening on {:?}", listener.local_addr());
    tokio::select! {
        served = axum::serve(listener, gateway.router()) => served?,
        () = crate::shutdown_signal() => info!("Shutdown signal received"),
    }
    Ok(())
}

/// Why `path` could be read differently by the gateway and the upstream,
/// or `None` if it can't. A prefix allowlist only means something if both
/// agree on which path was asked for, so instead of normalizing, the
/// gateway accepts only paths that need no decoding or resolving: RFC 3986
/// path characters without percent-encoding, and no dot or empty segments.
/// Percent-encoding is refused outright because an upstream behind another
/// proxy may decode twice, and some decoders accept overlong UTF-8.
fn reject_path(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') {
        return Some("is not absolute");
    }
    let is_path_char = |c: char| c.is_ascii_alphanumeric() || "/-._~!$&'()*+,;=:@".contains(c);
    if !path.chars().all(is_path_char) {
        return Some("has a character that is encoded or not allowed in a path");
    }
    let segments: Vec<&str> = path[1..].split('/').collect();
    let last = segments.len() - 1;
    for (i, segment) in segments.iter().enumerate() {
        // Some servers drop `;` path parameters before resolving dot
        // segments, so `..;` can mean `..`.
        let name = segment.split(';').next().unwrap_or_default();
        if name == "." || name == ".." {
            return Some("has a dot segment");
        }
        // A trailing slash leaves one empty last segment, which is fine.
        if segment.is_empty() && i != last {
            return Some("has an empty segment");
        }
    }
    None
}

/// Whether `path` is `prefix` or lies under it, on whole segments.
fn is_under(path: &str, prefix: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_match_whole_segments() {
        assert!(is_under("/api", "/api"));
        assert!(is_under("/api/blocks", "/api"));
        assert!(is_under("/api/blocks", "/api/"));
        assert!(is_under("/anything", "/"));
        assert!(!is_under("/apiary", "/api"));
        assert!(!is_under("/ap", "/api"));
    }

    #[test]
    fn ambiguous_paths_are_rejected() {
        for path in [
            "/api/../admin",
            "/api/./x",
            "/api/..",
            "/api/..;/admin",
            "/api/.;x/y",
            "/api/%252e%252e/admin",
            "/api/%c0%ae%c0%ae/admin",
            "/api/x%20y",
            "/api/\u{ff0e}\u{ff0e}/admin",
            "//admin",
            "/api//x",
            "/api/%2e%2e/admin",
            "/api%2Fadmin",
            "/api/%5cadmin",
            "/api\\admin",
            "api",
        ] {
            assert!(reject_path(path).is_some(), "{path} must be rejected");
        }
        for path in ["/", "/api", "/api/", "/api/blocks/tip/height", "/a.b/c..d", "/api/x;v=1"] {
            assert_eq!(reject_path(path), None, "{path} must be accepted");
        }
    }
}
