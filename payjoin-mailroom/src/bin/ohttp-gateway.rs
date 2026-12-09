//! An OHTTP gateway that forwards to one upstream HTTP server.
//!
//! See `ohttp-gateway/SPEC.md` for what it accepts, forwards and refuses,
//! and `ohttp-gateway/README.md` for running it behind nginx.

use std::path::PathBuf;
use std::time::Duration;

use axum::http::{HeaderName, Method, Uri};
use clap::Parser;
use payjoin_mailroom::gateway::upstream::{self, Config, Gateway};
use tokio_listener::ListenerAddress;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "An OHTTP gateway that forwards to one upstream HTTP server")]
struct Args {
    /// Base URL each request is forwarded to; the request's path is
    /// appended to it, e.g. http://127.0.0.1:8999 or http://127.0.0.1:8999/api
    #[arg(long, env = "OHTTP_GATEWAY_UPSTREAM")]
    upstream: Uri,

    /// The purpose declared in allowed_purposes. Relays forward here only if
    /// their operator accepts it
    #[arg(long, env = "OHTTP_GATEWAY_PURPOSE")]
    purpose: String,

    /// Directory holding the OHTTP key, generated on first start
    #[arg(long, env = "OHTTP_GATEWAY_KEYS_DIR")]
    keys_dir: PathBuf,

    /// Where to listen: host:port, a Unix socket path, or sd-listen for
    /// systemd socket activation
    #[arg(long, env = "OHTTP_GATEWAY_LISTEN", default_value = "127.0.0.1:8080")]
    listen: ListenerAddress,

    /// A method to forward; repeat for more [default: GET]
    #[arg(long = "allow-method", value_name = "METHOD", value_parser = parse_method)]
    allow_methods: Vec<Method>,

    /// A path prefix to forward, matched on whole segments; repeat for more
    /// [default: /]
    #[arg(long = "allow-path-prefix", value_name = "PREFIX")]
    allow_path_prefixes: Vec<String>,

    /// A request header to forward; repeat for more [default: accept]
    #[arg(long = "allow-header", value_name = "NAME")]
    allow_headers: Vec<HeaderName>,

    /// Largest encapsulated request body, in bytes
    #[arg(long, default_value_t = upstream::DEFAULT_MAX_REQUEST_BYTES)]
    max_request_bytes: usize,

    /// Largest upstream response body, in bytes
    #[arg(long, default_value_t = upstream::DEFAULT_MAX_RESPONSE_BYTES)]
    max_response_bytes: usize,

    /// Seconds the upstream has to send its whole answer, and the client
    /// its request body
    #[arg(long, default_value_t = upstream::DEFAULT_TIMEOUT.as_secs())]
    timeout_secs: u64,

    /// Encapsulated requests handled at once; more are refused with 503
    #[arg(long, default_value_t = upstream::DEFAULT_MAX_CONCURRENT_REQUESTS)]
    max_concurrent_requests: usize,
}

/// Methods are case-sensitive, so `get` would otherwise be an extension
/// method that never matches a client's `GET`.
fn parse_method(s: &str) -> Result<Method, axum::http::method::InvalidMethod> {
    Method::from_bytes(s.to_ascii_uppercase().as_bytes())
}

impl Args {
    fn into_config(self) -> Config {
        let mut config = Config::new(self.upstream, self.purpose);
        if !self.allow_methods.is_empty() {
            config.allowed_methods = self.allow_methods;
        }
        if !self.allow_path_prefixes.is_empty() {
            config.allowed_path_prefixes = self.allow_path_prefixes;
        }
        if !self.allow_headers.is_empty() {
            config.allowed_headers = self.allow_headers;
        }
        config.max_request_bytes = self.max_request_bytes;
        config.max_response_bytes = self.max_response_bytes;
        config.timeout = Duration::from_secs(self.timeout_secs);
        config.max_concurrent_requests = self.max_concurrent_requests;
        config
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder().with_default_directive(LevelFilter::INFO.into()).from_env_lossy(),
        )
        .init();

    let keys = payjoin_mailroom::key_config::read_or_create_server_config(&args.keys_dir)?;
    let listen = args.listen.clone();
    let gateway = Gateway::new(args.into_config(), keys)?;
    upstream::serve(gateway, &listen).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> Config {
        let mut argv = vec![
            "ohttp-gateway",
            "--upstream",
            "http://127.0.0.1:8999",
            "--purpose",
            "Example v0",
            "--keys-dir",
            "keys",
        ];
        argv.extend_from_slice(extra);
        Args::try_parse_from(argv).expect("valid arguments").into_config()
    }

    #[test]
    fn defaults_are_the_library_defaults() {
        let config = parse(&[]);
        let library = Config::new("http://127.0.0.1:8999".parse().unwrap(), "Example v0");
        assert_eq!(config.allowed_methods, library.allowed_methods);
        assert_eq!(config.allowed_path_prefixes, library.allowed_path_prefixes);
        assert_eq!(config.allowed_headers, library.allowed_headers);
        assert_eq!(config.max_request_bytes, library.max_request_bytes);
        assert_eq!(config.max_response_bytes, library.max_response_bytes);
        assert_eq!(config.timeout, library.timeout);
        assert_eq!(config.max_concurrent_requests, library.max_concurrent_requests);
    }

    #[test]
    fn repeated_flags_replace_the_defaults() {
        let config = parse(&[
            "--allow-method",
            "get",
            "--allow-method",
            "POST",
            "--allow-path-prefix",
            "/api",
            "--allow-header",
            "Accept-Language",
            "--timeout-secs",
            "3",
        ]);
        assert_eq!(config.allowed_methods, [Method::GET, Method::POST]);
        assert_eq!(config.allowed_path_prefixes, ["/api"]);
        assert_eq!(config.allowed_headers, [HeaderName::from_static("accept-language")]);
        assert_eq!(config.timeout, Duration::from_secs(3));
    }
}
