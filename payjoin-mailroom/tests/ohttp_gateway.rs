//! Black-box tests of the upstream-forwarding OHTTP gateway, one per line
//! of `ohttp-gateway/SPEC.md` and named after it. Everything runs on
//! loopback: a client, the gateway, a stand-in upstream and, where the
//! spec line is about relays, a mailroom relay.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Path;
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, Method, StatusCode, Uri};
use axum::routing::get;
use payjoin_mailroom::gateway::upstream::{Config, Gateway};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PURPOSE: &str = "Example explorer v0 0a3c7f0e-8a43-4c5e-9d0b-2f8f7f9b1c11";
const OHTTP_REQ: &str = "message/ohttp-req";

static INIT: std::sync::Once = std::sync::Once::new();

fn init_crypto_provider() {
    INIT.call_once(|| {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .expect("install the default crypto provider");
    });
}

async fn spawn(router: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
}

/// A stand-in for an explorer API. Unknown paths echo the request line and
/// headers they received, one per line, so tests can see exactly what the
/// gateway forwarded.
async fn spawn_upstream() -> SocketAddr {
    async fn echo(method: Method, uri: Uri, headers: HeaderMap) -> String {
        let mut lines: Vec<String> =
            headers.iter().map(|(n, v)| format!("{n}: {}", v.to_str().unwrap_or("?"))).collect();
        lines.sort();
        format!("{method} {uri}\n{}", lines.join("\n"))
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let router = axum::Router::new()
        .route(
            "/api/blocks/tip/height",
            get(|| async { ([(CONTENT_TYPE, "text/plain")], "123456") }),
        )
        .route("/big/{n}", get(|Path(n): Path<usize>| async move { vec![b'x'; n] }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }),
        )
        .route(
            "/teapot",
            get(|| async {
                (
                    StatusCode::IM_A_TEAPOT,
                    [(CONTENT_TYPE, "application/json"), (SET_COOKIE, "session=1")],
                    [(HeaderName::from_static("x-upstream-secret"), "1")],
                    "{}",
                )
            }),
        )
        .route(
            "/moved",
            get(|| async { (StatusCode::FOUND, [(LOCATION, "/api/blocks/tip/height")], "moved") }),
        )
        .route(
            "/count",
            get(move || {
                let calls = calls.clone();
                async move { calls.fetch_add(1, Ordering::SeqCst).to_string() }
            }),
        )
        .fallback(echo);
    spawn(router).await
}

fn config(upstream: SocketAddr) -> Config {
    Config::new(format!("http://{upstream}").parse().unwrap(), PURPOSE)
}

async fn spawn_gateway(config: Config) -> SocketAddr {
    init_crypto_provider();
    let keys = payjoin_mailroom::key_config::gen_ohttp_server_config().expect("keys");
    let gateway = Gateway::new(config, keys).expect("valid config");
    spawn(gateway.router()).await
}

fn http() -> reqwest::Client {
    init_crypto_provider();
    reqwest::Client::builder().no_proxy().build().expect("client")
}

async fn key_config(gateway: SocketAddr) -> ohttp::KeyConfig {
    let res = http()
        .get(format!("http://{gateway}/.well-known/ohttp-gateway"))
        .send()
        .await
        .expect("fetch keys");
    assert_eq!(res.headers()[CONTENT_TYPE], "application/ohttp-keys");
    ohttp::KeyConfig::decode(&res.bytes().await.unwrap()).expect("decode key config")
}

/// The inner request a client encapsulates.
struct Inner<'a> {
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    headers: &'a [(&'a str, &'a str)],
}

impl<'a> Inner<'a> {
    fn get(path: &'a str) -> Self {
        Self { method: "GET", authority: "explorer.example", path, headers: &[] }
    }
}

/// What the client reads after decapsulating a gateway response.
#[derive(Debug)]
struct Answer {
    /// Size of the encapsulated response on the wire.
    wire_len: usize,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn text(&self) -> String { String::from_utf8_lossy(&self.body).into_owned() }
}

/// Encapsulate `inner` for `gateway`, POST it to `url` (the gateway itself
/// or a relay path to it), and decapsulate the answer. Panics if the answer
/// is not an encapsulated `200`.
async fn ask(gateway: SocketAddr, url: &str, inner: Inner<'_>) -> Answer {
    let mut message = bhttp::Message::request(
        inner.method.as_bytes().to_vec(),
        b"https".to_vec(),
        inner.authority.as_bytes().to_vec(),
        inner.path.as_bytes().to_vec(),
    );
    for (name, value) in inner.headers {
        message.put_header(*name, *value);
    }
    let mut bhttp_req = Vec::new();
    message.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp_req).unwrap();
    let keys = key_config(gateway).await;
    let (encapsulated, context) =
        ohttp::ClientRequest::from_config(&keys).unwrap().encapsulate(&bhttp_req).unwrap();

    let res = http()
        .post(url)
        .header(CONTENT_TYPE, OHTTP_REQ)
        .body(encapsulated)
        .send()
        .await
        .expect("send");
    assert_eq!(res.status(), StatusCode::OK, "the answer must be encapsulated");
    assert_eq!(res.headers()[CONTENT_TYPE], "message/ohttp-res");
    let encapsulated = res.bytes().await.unwrap();
    let bhttp_res = context.decapsulate(&encapsulated).expect("decapsulate");
    let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(bhttp_res)).unwrap();
    Answer {
        wire_len: encapsulated.len(),
        status: message.control().status().expect("status").code(),
        headers: message
            .header()
            .fields()
            .iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(f.name()).into_owned(),
                    String::from_utf8_lossy(f.value()).into_owned(),
                )
            })
            .collect(),
        body: message.content().to_vec(),
    }
}

/// Ask the gateway directly, without a relay.
async fn ask_directly(gateway: SocketAddr, inner: Inner<'_>) -> Answer {
    ask(gateway, &format!("http://{gateway}/.well-known/ohttp-gateway"), inner).await
}

// Accepts

#[tokio::test]
async fn a1_serves_its_key_configuration() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    // key_config asserts the media type and that the keys decode.
    key_config(gateway).await;
}

#[tokio::test]
async fn a2_declares_only_the_configured_purpose() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    let res = http()
        .get(format!("http://{gateway}/.well-known/ohttp-gateway?allowed_purposes"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()[CONTENT_TYPE], "application/x-ohttp-allowed-purposes");
    let mut expected = vec![0, 1, PURPOSE.len() as u8];
    expected.extend_from_slice(PURPOSE.as_bytes());
    assert_eq!(res.bytes().await.unwrap().as_ref(), expected.as_slice());
}

#[cfg(feature = "_manual-tls")]
mod relay {
    use super::*;

    /// A mailroom whose relay accepts `extra_allowed_purposes`, listening
    /// on loopback without TLS.
    async fn spawn_relay(extra_allowed_purposes: Vec<String>) -> (u16, tempfile::TempDir) {
        init_crypto_provider();
        let storage = tempfile::tempdir().unwrap();
        let mut config = payjoin_mailroom::config::Config::new(
            "127.0.0.1:0".parse().unwrap(),
            storage.path().to_path_buf(),
            Duration::from_secs(2),
            None,
        );
        config.ohttp_relay.extra_allowed_purposes = extra_allowed_purposes;
        let (port, _handle) =
            payjoin_mailroom::serve_manual_tls(config, None, rustls::RootCertStore::empty(), None)
                .await
                .expect("relay");
        (port, storage)
    }

    #[tokio::test]
    async fn a3_forwards_through_a_relay_that_accepts_the_purpose() {
        let gateway = spawn_gateway(config(spawn_upstream().await)).await;
        let (relay, _storage) = spawn_relay(vec![PURPOSE.to_string()]).await;

        let answer = ask(
            gateway,
            &format!("http://127.0.0.1:{relay}/http://{gateway}"),
            Inner::get("/api/blocks/tip/height"),
        )
        .await;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.header("content-type"), Some("text/plain"));
        assert_eq!(answer.text(), "123456");
    }

    #[tokio::test]
    async fn a3_relay_without_the_purpose_refuses_the_gateway() {
        let gateway = spawn_gateway(config(spawn_upstream().await)).await;
        let (relay, _storage) = spawn_relay(Vec::new()).await;

        let res = http()
            .post(format!("http://127.0.0.1:{relay}/http://{gateway}"))
            .header(CONTENT_TYPE, OHTTP_REQ)
            .body(vec![0u8; 100])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn a4_other_paths_are_not_found() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    for path in ["/", "/api/blocks/tip/height", "/ohttp-keys", "/.well-known/ohttp-gateway/x"] {
        let res = http().get(format!("http://{gateway}{path}")).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

// Forwards

#[tokio::test]
async fn f1_forwards_to_the_upstream_whatever_the_inner_authority() {
    let upstream = spawn_upstream().await;
    let mut config = config(upstream);
    config.upstream = format!("http://{upstream}/mempool/").parse().unwrap();
    let gateway = spawn_gateway(config).await;

    let inner = Inner { authority: "elsewhere.example:8080", ..Inner::get("/api/tx?verbose=1") };
    let answer = ask_directly(gateway, inner).await;
    assert_eq!(answer.status, 200);
    let echo = answer.text();
    assert!(echo.starts_with("GET /mempool/api/tx?verbose=1\n"), "{echo}");
    assert!(echo.contains(&format!("host: {upstream}")), "{echo}");
}

#[tokio::test]
async fn f2_forwards_only_allowlisted_headers() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    let headers = [
        ("accept", "application/json"),
        ("cookie", "session=1"),
        ("x-forwarded-for", "192.0.2.1"),
        ("user-agent", "wallet/1.0"),
        ("authorization", "Bearer x"),
    ];
    let answer = ask_directly(gateway, Inner { headers: &headers, ..Inner::get("/echo") }).await;
    let echo = answer.text();
    let forwarded: Vec<&str> = echo.lines().skip(1).map(|l| l.split(':').next().unwrap()).collect();
    assert_eq!(forwarded, ["accept", "host"], "{echo}");
    assert!(echo.contains("accept: application/json"), "{echo}");
}

#[tokio::test]
async fn f2_refuses_to_allowlist_identifying_headers() {
    init_crypto_provider();
    for name in [
        "cookie",
        "authorization",
        "host",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-real-ip",
        "via",
        "connection",
        "transfer-encoding",
        "content-length",
        "x-http-method-override",
        "x-original-url",
    ] {
        let mut config = config("127.0.0.1:1".parse().unwrap());
        config.allowed_headers.push(HeaderName::from_static(name));
        let keys = payjoin_mailroom::key_config::gen_ohttp_server_config().unwrap();
        assert!(Gateway::new(config, keys).is_err(), "{name} must be refused");
    }
}

#[tokio::test]
async fn f3_returns_only_the_upstream_status_body_and_content_type() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    let answer = ask_directly(gateway, Inner::get("/teapot")).await;
    assert_eq!(answer.status, 418);
    assert_eq!(answer.text(), "{}");
    assert_eq!(answer.headers, [("content-type".to_string(), "application/json".to_string())]);
}

#[tokio::test]
async fn f4_pads_responses_to_a_power_of_two_of_at_least_8_kib() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    for (n, expected) in [(0, 8192), (8000, 8192), (9000, 16384), (100_000, 131_072)] {
        let answer = ask_directly(gateway, Inner::get(&format!("/big/{n}"))).await;
        assert_eq!(answer.body.len(), n);
        assert_eq!(answer.wire_len, expected, "a {n} byte body");
    }
}

#[tokio::test]
async fn f5_returns_redirects_without_following_them() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    let answer = ask_directly(gateway, Inner::get("/moved")).await;
    assert_eq!(answer.status, 302);
    assert_eq!(answer.text(), "moved");
}

#[tokio::test]
async fn f6_caches_nothing() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    assert_eq!(ask_directly(gateway, Inner::get("/count")).await.text(), "0");
    assert_eq!(ask_directly(gateway, Inner::get("/count")).await.text(), "1");
}

// Refuses

#[tokio::test]
async fn r1_refuses_oversized_requests_unencapsulated() {
    let upstream = spawn_upstream().await;
    let mut config = config(upstream);
    config.max_request_bytes = 1000;
    let gateway = spawn_gateway(config).await;
    let res = http()
        .post(format!("http://{gateway}/.well-known/ohttp-gateway"))
        .header(CONTENT_TYPE, OHTTP_REQ)
        .body(vec![0u8; 1001])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn r2_refuses_undecryptable_requests_unencapsulated() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    let res = http()
        .post(format!("http://{gateway}/.well-known/ohttp-gateway"))
        .header(CONTENT_TYPE, OHTTP_REQ)
        .body(vec![0u8; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(res.headers()[CONTENT_TYPE], "application/problem+json");
}

#[tokio::test]
async fn r3_refuses_methods_not_allowed_and_allows_only_get_by_default() {
    let upstream = spawn_upstream().await;
    let gateway = spawn_gateway(config(upstream)).await;
    for method in ["POST", "PUT", "DELETE", "HEAD"] {
        let answer = ask_directly(gateway, Inner { method, ..Inner::get("/echo") }).await;
        assert_eq!(answer.status, 405, "{method}");
    }

    let mut config = config(upstream);
    config.allowed_methods.push(Method::POST);
    let gateway = spawn_gateway(config).await;
    let answer = ask_directly(gateway, Inner { method: "POST", ..Inner::get("/echo") }).await;
    assert!(answer.text().starts_with("POST /echo\n"), "{}", answer.text());
}

#[tokio::test]
async fn r4_refuses_paths_outside_the_allowlist() {
    let mut config = config(spawn_upstream().await);
    config.allowed_path_prefixes = vec!["/api".to_string()];
    let gateway = spawn_gateway(config).await;
    assert_eq!(ask_directly(gateway, Inner::get("/api/blocks/tip/height")).await.status, 200);
    for path in ["/apiary", "/admin", "/"] {
        assert_eq!(ask_directly(gateway, Inner::get(path)).await.status, 403, "{path}");
    }
}

#[tokio::test]
async fn r5_refuses_paths_the_upstream_could_read_differently() {
    let mut config = config(spawn_upstream().await);
    config.allowed_path_prefixes = vec!["/api".to_string()];
    let gateway = spawn_gateway(config).await;
    for path in [
        "/api/../admin",
        "/api/%2e%2e/admin",
        "/api%2fadmin",
        "/api//x",
        "/api/./x",
        "/api/..;/admin",
        "/api\\..\\admin",
        "/api/%5c../admin",
        "/api/%252e%252e/admin",
    ] {
        assert_eq!(ask_directly(gateway, Inner::get(path)).await.status, 400, "{path}");
    }
}

#[tokio::test]
async fn r6_refuses_oversized_upstream_responses() {
    let mut config = config(spawn_upstream().await);
    config.max_response_bytes = 1000;
    let gateway = spawn_gateway(config).await;
    assert_eq!(ask_directly(gateway, Inner::get("/big/1000")).await.status, 200);
    let answer = ask_directly(gateway, Inner::get("/big/1001")).await;
    assert_eq!(answer.status, 502);
    assert!(answer.body.is_empty());
}

#[tokio::test]
async fn r7_times_out_slow_upstreams() {
    let mut config = config(spawn_upstream().await);
    config.timeout = Duration::from_millis(200);
    let gateway = spawn_gateway(config).await;
    assert_eq!(ask_directly(gateway, Inner::get("/slow")).await.status, 504);
}

#[tokio::test]
async fn r8_reports_an_unreachable_upstream() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let gateway = spawn_gateway(config(closed)).await;
    assert_eq!(ask_directly(gateway, Inner::get("/api/blocks/tip/height")).await.status, 502);
}

#[tokio::test]
async fn r9_refuses_invalid_configuration() {
    init_crypto_provider();
    let upstream: SocketAddr = "127.0.0.1:1".parse().unwrap();
    type Change = Box<dyn Fn(&mut Config)>;
    let invalid: Vec<(&str, Change)> = vec![
        ("empty purpose", Box::new(|c: &mut Config| c.purpose = String::new())),
        ("long purpose", Box::new(|c: &mut Config| c.purpose = "a".repeat(256))),
        (
            "BIP77 purpose",
            Box::new(|c: &mut Config| {
                c.purpose = "BIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e".into()
            }),
        ),
        (
            "ftp upstream",
            Box::new(|c: &mut Config| c.upstream = "ftp://127.0.0.1/".parse().unwrap()),
        ),
        ("relative upstream", Box::new(|c: &mut Config| c.upstream = "/api".parse().unwrap())),
        (
            "upstream query",
            Box::new(|c: &mut Config| c.upstream = "http://127.0.0.1/?a=b".parse().unwrap()),
        ),
        (
            "upstream credentials",
            Box::new(|c: &mut Config| c.upstream = "http://user:pw@127.0.0.1/".parse().unwrap()),
        ),
        ("no methods", Box::new(|c: &mut Config| c.allowed_methods.clear())),
        ("no concurrency", Box::new(|c: &mut Config| c.max_concurrent_requests = 0)),
        (
            "unbounded concurrency",
            Box::new(|c: &mut Config| c.max_concurrent_requests = usize::MAX),
        ),
        ("zero timeout", Box::new(|c: &mut Config| c.timeout = Duration::ZERO)),
        ("zero request cap", Box::new(|c: &mut Config| c.max_request_bytes = 0)),
        ("zero response cap", Box::new(|c: &mut Config| c.max_response_bytes = 0)),
        ("no prefixes", Box::new(|c: &mut Config| c.allowed_path_prefixes.clear())),
        (
            "relative prefix",
            Box::new(|c: &mut Config| c.allowed_path_prefixes = vec!["api".into()]),
        ),
        ("dot prefix", Box::new(|c: &mut Config| c.allowed_path_prefixes = vec!["/api/..".into()])),
    ];
    for (what, change) in invalid {
        let mut config = config(upstream);
        change(&mut config);
        let keys = payjoin_mailroom::key_config::gen_ohttp_server_config().unwrap();
        assert!(Gateway::new(config, keys).is_err(), "{what} must be refused");
    }
}

#[tokio::test]
async fn r10_refuses_requests_beyond_the_concurrency_cap_unencapsulated() {
    let mut config = config(spawn_upstream().await);
    config.max_concurrent_requests = 1;
    config.timeout = Duration::from_secs(1);
    let gateway = spawn_gateway(config).await;

    let slow = tokio::spawn(async move { ask_directly(gateway, Inner::get("/slow")).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let res = http()
        .post(format!("http://{gateway}/.well-known/ohttp-gateway"))
        .header(CONTENT_TYPE, OHTTP_REQ)
        .body(vec![0u8; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    assert_eq!(slow.await.unwrap().status, 504);
    let answer = ask_directly(gateway, Inner::get("/api/blocks/tip/height")).await;
    assert_eq!(answer.status, 200, "the slot is free again");
}

#[tokio::test]
async fn r11_refuses_request_bodies_not_received_in_time_unencapsulated() {
    let mut config = config(spawn_upstream().await);
    config.timeout = Duration::from_millis(300);
    let gateway = spawn_gateway(config).await;

    // Promise 100 bytes, send 10, and wait.
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream
        .write_all(
            b"POST /.well-known/ohttp-gateway HTTP/1.1\r\nHost: gateway\r\n\
              Content-Type: message/ohttp-req\r\nContent-Length: 100\r\n\r\n0123456789",
        )
        .await
        .unwrap();
    let mut response = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut response))
        .await
        .expect("the gateway must answer before the client finishes")
        .unwrap();
    let status_line = String::from_utf8_lossy(&response[..n]);
    assert!(status_line.starts_with("HTTP/1.1 408"), "{status_line}");
}

#[tokio::test]
async fn r12_answers_500_to_an_inner_request_that_is_not_a_uri() {
    let gateway = spawn_gateway(config(spawn_upstream().await)).await;
    let inner = Inner { authority: "", ..Inner::get("/api/blocks/tip/height") };
    assert_eq!(ask_directly(gateway, inner).await.status, 500);
}
