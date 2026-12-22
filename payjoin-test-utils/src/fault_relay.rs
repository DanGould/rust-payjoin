//! An OHTTP relay that misbehaves on demand, for testing how an integration
//! picks and fails over between relays.
//!
//! A [`FaultRelay`] listens on 127.0.0.1 in front of a working relay (such as
//! one started by [`crate::TestServices`]). While its [`Fault`] is
//! [`Fault::None`] it passes each request through unchanged; otherwise it
//! answers the way a broken relay would. `CONNECT` requests, which key
//! bootstrapping sends, are tunnelled to the working relay as raw bytes.
//!
//! Every request the relay sees is logged as an [`Exchange`], so a test can
//! assert on what the integration did, for example that its requests moved
//! to another relay within some deadline after this one began to fail.
//!
//! The relay runs on the caller's tokio runtime and stops when the
//! [`FaultRelay`] is dropped.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::BoxSendSyncError;

/// Largest request head the relay reads before giving up on a connection.
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// How the relay answers the requests it receives from now on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// Pass every request through to the working relay.
    None,
    /// Answer with this HTTP status and an empty body, as an overloaded or
    /// misconfigured relay does.
    Status(u16),
    /// Close the connection without answering.
    Drop,
    /// Read the request and never answer, keeping the connection open.
    Stall,
    /// Pass the request through but hold the answer this long first, as a
    /// slow relay or a long directory poll does.
    Delay(Duration),
    /// Answer `200 OK` with a body of this many bytes, more than any OHTTP
    /// response a directory sends.
    Oversize(usize),
}

/// What happened to one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Passed through; the working relay answered with this status.
    Forwarded(u16),
    /// Answered with the fault in force when the request arrived. A stalled
    /// request is logged when it arrives.
    Injected(Fault),
    /// The client closed the connection before a delayed answer was written,
    /// after waiting this long.
    ClientHungUp(Duration),
    /// A `CONNECT` tunnel to the working relay.
    Tunnel,
    /// The working relay could not be reached.
    UpstreamError(String),
}

/// One request the relay received.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// When the request head had been read.
    pub at: Instant,
    pub method: String,
    pub outcome: Outcome,
}

#[derive(Debug)]
struct State {
    fault: Mutex<Fault>,
    log: Mutex<Vec<Exchange>>,
    arrivals: Mutex<Vec<Instant>>,
}

/// An OHTTP relay bound to 127.0.0.1 that injects a [`Fault`]. See the
/// module documentation.
#[derive(Debug)]
pub struct FaultRelay {
    addr: SocketAddr,
    state: Arc<State>,
    handle: JoinHandle<()>,
}

impl FaultRelay {
    /// Start a relay in front of the working relay at `upstream`, an
    /// `http://host:port` URL. It starts with [`Fault::None`].
    pub async fn start(upstream: &str) -> Result<Self, BoxSendSyncError> {
        let upstream_addr = upstream_socket_addr(upstream)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(State {
            fault: Mutex::new(Fault::None),
            log: Mutex::new(Vec::new()),
            arrivals: Mutex::new(Vec::new()),
        });
        let accept_state = state.clone();
        let handle = tokio::spawn(async move {
            // Owned by this task, so aborting it on drop also ends every
            // connection, stalled ones included.
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                connections.spawn(serve_connection(stream, upstream_addr, accept_state.clone()));
                while connections.try_join_next().is_some() {}
            }
        });
        Ok(Self { addr, state, handle })
    }

    /// The URL an integration should be given for this relay.
    pub fn url(&self) -> String { format!("http://127.0.0.1:{}", self.addr.port()) }

    /// Change how requests arriving from now on are answered. Requests
    /// already being answered keep the fault they arrived under.
    pub fn set_fault(&self, fault: Fault) {
        *self.state.fault.lock().expect("lock should not be poisoned") = fault;
    }

    /// Every request received so far, oldest first.
    pub fn exchanges(&self) -> Vec<Exchange> {
        self.state.log.lock().expect("lock should not be poisoned").clone()
    }

    /// Requests received at or after `since` that the working relay answered
    /// with a success status.
    pub fn forwarded_since(&self, since: Instant) -> usize {
        self.exchanges()
            .iter()
            .filter(|e| e.at >= since)
            .filter(|e| matches!(e.outcome, Outcome::Forwarded(s) if (200..300).contains(&s)))
            .count()
    }

    /// Requests received at or after `since`, whatever their outcome.
    /// `CONNECT` tunnels are not counted.
    pub fn requests_since(&self, since: Instant) -> usize {
        self.exchanges().iter().filter(|e| e.at >= since && e.outcome != Outcome::Tunnel).count()
    }

    /// Requests received at or after `since` that have no outcome yet, because
    /// their answer is being held.
    pub fn unanswered_since(&self, since: Instant) -> usize {
        // Read first, so that a request answered in between is not counted.
        let arrived = self
            .state
            .arrivals
            .lock()
            .expect("lock should not be poisoned")
            .iter()
            .filter(|at| **at >= since)
            .count();
        arrived.saturating_sub(self.requests_since(since))
    }

    /// When the first request answered with `fault` arrived, if one has.
    pub fn first_injected(&self, fault: &Fault) -> Option<Instant> {
        self.exchanges()
            .iter()
            .find(|e| matches!(&e.outcome, Outcome::Injected(f) if f == fault))
            .map(|e| e.at)
    }

    /// Wait until `done` holds for this relay, checking every 100 ms.
    /// Returns whether it held before `timeout` ran out.
    pub async fn wait_until(&self, timeout: Duration, done: impl Fn(&Self) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if done(self) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for FaultRelay {
    fn drop(&mut self) { self.handle.abort(); }
}

fn upstream_socket_addr(upstream: &str) -> Result<SocketAddr, BoxSendSyncError> {
    let authority = upstream
        .strip_prefix("http://")
        .ok_or("the working relay must be an http:// URL")?
        .trim_end_matches('/');
    let port: u16 =
        authority.rsplit_once(':').ok_or("the working relay URL needs a port")?.1.parse()?;
    // The relays TestServices starts listen on every interface.
    Ok(SocketAddr::from(([127, 0, 0, 1], port)))
}

struct RequestHead {
    raw: Vec<u8>,
    method: String,
    content_length: usize,
    chunked: bool,
}

async fn serve_connection(mut client: TcpStream, upstream: SocketAddr, state: Arc<State>) {
    let mut buffered = Vec::new();
    loop {
        let Some(head) = read_head(&mut client, &mut buffered).await else { return };
        let at = Instant::now();
        let log = |outcome: Outcome| {
            state.log.lock().expect("lock should not be poisoned").push(Exchange {
                at,
                method: head.method.clone(),
                outcome,
            })
        };

        if head.method == "CONNECT" {
            log(Outcome::Tunnel);
            tunnel(client, upstream, head.raw, buffered).await;
            return;
        }

        let fault = state.fault.lock().expect("lock should not be poisoned").clone();
        let Some(body) = read_body(&mut client, &mut buffered, &head).await else {
            return;
        };
        state.arrivals.lock().expect("lock should not be poisoned").push(at);
        let delay = match &fault {
            Fault::None => None,
            Fault::Delay(d) => Some(*d),
            Fault::Drop => {
                log(Outcome::Injected(fault));
                return;
            }
            Fault::Stall => {
                log(Outcome::Injected(fault));
                // Hold the connection until the client gives up.
                wait_for_hangup(&mut client, &mut buffered, None).await;
                return;
            }
            Fault::Status(status) => {
                let reply = http_response(*status, "text/plain", &[]);
                log(Outcome::Injected(fault));
                if client.write_all(&reply).await.is_err() {
                    return;
                }
                continue;
            }
            Fault::Oversize(len) => {
                let reply = http_response(200, "message/ohttp-res", &vec![0u8; *len]);
                log(Outcome::Injected(fault));
                if client.write_all(&reply).await.is_err() {
                    return;
                }
                continue;
            }
        };

        let started = Instant::now();
        let reply = match forward(upstream, &head.raw, &body).await {
            Ok((status, reply)) => (Outcome::Forwarded(status), reply),
            Err(e) =>
                (Outcome::UpstreamError(e.to_string()), http_response(502, "text/plain", &[])),
        };
        if let Some(delay) = delay {
            let remaining = delay.saturating_sub(started.elapsed());
            if wait_for_hangup(&mut client, &mut buffered, Some(remaining)).await.is_some() {
                log(Outcome::ClientHungUp(started.elapsed()));
                return;
            }
        }
        log(reply.0);
        if client.write_all(&reply.1).await.is_err() {
            return;
        }
    }
}

/// Wait for the client to close its side, for at most `limit` (forever if
/// `None`). Returns how long it waited if the client hung up. Bytes the
/// client sends meanwhile are kept in `buffered` for the next request.
async fn wait_for_hangup(
    client: &mut TcpStream,
    buffered: &mut Vec<u8>,
    limit: Option<Duration>,
) -> Option<Duration> {
    let started = Instant::now();
    let hangup = async {
        let mut chunk = [0u8; 4096];
        loop {
            match client.read(&mut chunk).await {
                Ok(0) | Err(_) => return started.elapsed(),
                Ok(n) => buffered.extend_from_slice(&chunk[..n]),
            }
        }
    };
    match limit {
        None => Some(hangup.await),
        Some(limit) => tokio::time::timeout(limit, hangup).await.ok(),
    }
}

async fn read_head(client: &mut TcpStream, buffered: &mut Vec<u8>) -> Option<RequestHead> {
    let end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffered.len() > MAX_HEAD_BYTES {
            return None;
        }
        let mut chunk = [0u8; 4096];
        let n = client.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buffered.extend_from_slice(&chunk[..n]);
    };
    let raw: Vec<u8> = buffered.drain(..end).collect();
    let text = String::from_utf8_lossy(&raw);
    let method = text.split_whitespace().next()?.to_string();
    let header = |wanted: &str| {
        text.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.trim().to_ascii_lowercase())
    };
    let chunked = header("transfer-encoding").is_some_and(|v| v.contains("chunked"));
    let content_length = header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    Some(RequestHead { raw, method, content_length, chunked })
}

async fn read_body(
    client: &mut TcpStream,
    buffered: &mut Vec<u8>,
    head: &RequestHead,
) -> Option<Vec<u8>> {
    loop {
        if head.chunked {
            if let Some((body, used)) = dechunk(buffered).ok()? {
                buffered.drain(..used);
                return Some(body);
            }
        } else if buffered.len() >= head.content_length {
            return Some(buffered.drain(..head.content_length).collect());
        }
        let mut chunk = [0u8; 4096];
        let n = client.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buffered.extend_from_slice(&chunk[..n]);
    }
}

/// Send one request to the working relay on a fresh connection and return
/// its status and the whole answer, ready to write back to the client.
async fn forward(
    upstream: SocketAddr,
    head: &[u8],
    body: &[u8],
) -> Result<(u16, Vec<u8>), BoxSendSyncError> {
    let mut conn = TcpStream::connect(upstream).await?;
    conn.write_all(&with_framing(head, body.len())).await?;
    conn.write_all(body).await?;
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await?;
    let status = String::from_utf8_lossy(&reply)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("the working relay sent no status line")?;
    Ok((status, with_content_length(reply)?))
}

/// Rewrite a request head for a body of `len` bytes sent whole, and with
/// `Connection: close` so the working relay ends its answer by closing.
fn with_framing(head: &[u8], len: usize) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::new();
    for line in text.split("\r\n").filter(|l| !l.is_empty()) {
        let lower = line.to_ascii_lowercase();
        if !(lower.starts_with("connection:")
            || lower.starts_with("content-length:")
            || lower.starts_with("transfer-encoding:"))
        {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("Content-Length: {len}\r\nConnection: close\r\n\r\n"));
    out.into_bytes()
}

/// Rewrite an answer read to the end of its connection into one the client
/// can read on a kept-alive connection: a plain body with `Content-Length`.
fn with_content_length(reply: Vec<u8>) -> Result<Vec<u8>, BoxSendSyncError> {
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("the working relay sent an incomplete answer")?
        + 4;
    let head = String::from_utf8_lossy(&reply[..end]).into_owned();
    let mut body = reply[end..].to_vec();
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        body = dechunk(&body)?.ok_or("the working relay sent an incomplete chunked body")?.0;
    }
    let mut out = String::new();
    for line in head.split("\r\n").filter(|l| !l.is_empty()) {
        let lower = line.to_ascii_lowercase();
        if !(lower.starts_with("content-length:")
            || lower.starts_with("transfer-encoding:")
            || lower.starts_with("connection:"))
        {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a chunked body (RFC 9112 section 7.1) at the start of `data`.
/// Returns the body and how many bytes of `data` it took, or `None` if
/// `data` ends before the last chunk. Trailer fields are not supported.
fn dechunk(data: &[u8]) -> Result<Option<(Vec<u8>, usize)>, BoxSendSyncError> {
    let mut body = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_len) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_text = String::from_utf8_lossy(&data[pos..pos + line_len]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)?;
        pos += line_len + 2;
        if data.len() < pos + size + 2 {
            return Ok(None);
        }
        if size == 0 {
            return Ok(Some((body, pos + 2)));
        }
        body.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

fn http_response(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Fault\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn tunnel(mut client: TcpStream, upstream: SocketAddr, head: Vec<u8>, buffered: Vec<u8>) {
    let Ok(mut conn) = TcpStream::connect(upstream).await else { return };
    if conn.write_all(&head).await.is_err() || conn.write_all(&buffered).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut conn).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for a working relay that answers every request with
    /// `body`, or with the request's own body if `body` is empty.
    async fn echo_upstream(body: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffered = Vec::new();
                    let Some(head) = read_head(&mut conn, &mut buffered).await else { return };
                    let Some(request) = read_body(&mut conn, &mut buffered, &head).await else {
                        return;
                    };
                    let answer = if body.is_empty() { &request[..] } else { body };
                    let _ = conn.write_all(&http_response(200, "message/ohttp-res", answer)).await;
                });
            }
        });
        format!("http://localhost:{port}")
    }

    fn client() -> reqwest::Client {
        // reqwest is built without a default TLS provider; these tests use
        // plain HTTP but the client still needs one installed.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        reqwest::Client::builder().no_proxy().build().expect("client")
    }

    #[tokio::test]
    async fn each_fault_answers_as_a_broken_relay_would() {
        let relay = FaultRelay::start(&echo_upstream(b"answer").await).await.expect("start");
        let http = client();
        let post = || http.post(relay.url() + "/gateway").body("request").send();

        let ok = post().await.expect("forwarded");
        assert_eq!(ok.status(), 200);
        assert_eq!(ok.bytes().await.expect("body").as_ref(), b"answer");

        relay.set_fault(Fault::Status(502));
        assert_eq!(post().await.expect("answered").status(), 502);

        relay.set_fault(Fault::Oversize(9000));
        assert_eq!(post().await.expect("answered").bytes().await.expect("body").len(), 9000);

        relay.set_fault(Fault::Drop);
        assert!(post().await.is_err(), "a dropped connection is a transport error");

        relay.set_fault(Fault::Stall);
        let stalled = tokio::time::timeout(Duration::from_millis(300), post()).await;
        assert!(stalled.is_err(), "a stalled relay never answers");

        let outcomes: Vec<_> = relay.exchanges().into_iter().map(|e| e.outcome).collect();
        assert_eq!(
            outcomes[..4],
            [
                Outcome::Forwarded(200),
                Outcome::Injected(Fault::Status(502)),
                Outcome::Injected(Fault::Oversize(9000)),
                Outcome::Injected(Fault::Drop),
            ]
        );
        assert_eq!(relay.exchanges()[4].outcome, Outcome::Injected(Fault::Stall));
    }

    #[tokio::test]
    async fn a_client_that_gives_up_during_a_delay_is_logged() {
        let relay = FaultRelay::start(&echo_upstream(b"answer").await).await.expect("start");
        relay.set_fault(Fault::Delay(Duration::from_secs(2)));
        let http = client();
        let started = Instant::now();
        let early = tokio::time::timeout(
            Duration::from_millis(500),
            http.post(relay.url() + "/gateway").body("request").send(),
        )
        .await;
        assert!(early.is_err());
        assert!(relay.wait_until(Duration::from_secs(3), |r| !r.exchanges().is_empty()).await);
        match relay.exchanges()[0].outcome {
            Outcome::ClientHungUp(waited) => assert!(waited < Duration::from_secs(2)),
            ref other => panic!("expected a hang-up, got {other:?}"),
        }

        let patient = http.post(relay.url() + "/gateway").body("request").send().await;
        assert_eq!(patient.expect("answered after the delay").status(), 200);
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(relay.requests_since(started), 2);
        assert_eq!(relay.forwarded_since(started), 1);
    }

    #[tokio::test]
    async fn a_chunked_request_is_forwarded_whole() {
        let relay = FaultRelay::start(&echo_upstream(b"").await).await.expect("start");
        let mut conn = TcpStream::connect(relay.addr).await.expect("connect");
        conn.write_all(
            b"POST /gateway HTTP/1.1\r\nHost: relay\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await
        .expect("write");
        let mut answer = Vec::new();
        while !answer.ends_with(b"hello world") {
            let mut chunk = [0u8; 1024];
            let n = conn.read(&mut chunk).await.expect("read");
            assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&answer));
            answer.extend_from_slice(&chunk[..n]);
        }
        assert!(String::from_utf8_lossy(&answer).contains("Content-Length: 11"));
        assert_eq!(relay.exchanges()[0].outcome, Outcome::Forwarded(200));
    }

    #[tokio::test]
    async fn dropping_the_relay_ends_a_stalled_connection() {
        let relay = FaultRelay::start(&echo_upstream(b"answer").await).await.expect("start");
        relay.set_fault(Fault::Stall);
        let mut conn = TcpStream::connect(relay.addr).await.expect("connect");
        conn.write_all(b"POST /gateway HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write");
        assert!(relay.wait_until(Duration::from_secs(2), |r| !r.exchanges().is_empty()).await);
        drop(relay);
        let mut scratch = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut scratch)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "connection still open: {closed:?}");
    }
}
