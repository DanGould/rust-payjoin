//! The OHTTP gateway layer (RFC 9458).
//!
//! A gateway decapsulates a request, decodes the binary HTTP (RFC 9292)
//! message inside, hands the inner request to a handler, then encodes and
//! encapsulates the handler's response. The handler never sees the
//! encapsulation, and the relay never sees the inner request or response.
//!
//! The mailbox directory is one such handler.

use std::future::Future;

use axum::body::{Body, Bytes};
use axum::http::header::{HeaderValue, CONTENT_TYPE};
use axum::http::{Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use tracing::{error, warn};

use crate::directory::BoxError;

pub mod upstream;

/// Bytes that encapsulating a response adds to the bhttp message: the
/// response nonce, max(Nn, Nk) = 32 for ChaCha20Poly1305, and the 16-byte
/// AEAD tag.
pub(crate) const RESPONSE_ENCAPSULATION_OVERHEAD: usize = 32 + 16;

/// How a gateway pads the bhttp response before encapsulating it, which
/// decides what a relay can learn from the size of the encapsulated
/// response.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Padding {
    /// Every bhttp response is exactly this many bytes. A larger response is
    /// an error, never a truncation: truncated bhttp decrypts fine but cannot
    /// be parsed by the client.
    Exactly(usize),
    /// The encapsulated response is the smallest power of two that holds it,
    /// and at least `min` bytes, so a relay learns only its size class.
    PowerOfTwo { min: usize },
}

impl Padding {
    /// The padded bhttp length for a response of `bhttp_len` bytes, or
    /// `None` if it does not fit.
    fn padded_len(self, bhttp_len: usize) -> Option<usize> {
        match self {
            Padding::Exactly(len) => (bhttp_len <= len).then_some(len),
            Padding::PowerOfTwo { min } => {
                let wire = bhttp_len.checked_add(RESPONSE_ENCAPSULATION_OVERHEAD)?.max(min);
                Some(wire.checked_next_power_of_two()? - RESPONSE_ENCAPSULATION_OVERHEAD)
            }
        }
    }
}

/// The status of the response the gateway encapsulated, kept as an
/// extension on the outer response. Extensions are never written to the
/// wire, so the relay does not learn it.
#[derive(Clone, Copy, Debug)]
struct InnerStatus(StatusCode);

/// Reads the status the OHTTP gateway encapsulated in a response.
pub(crate) trait GatewayResponseExt {
    /// The status inside the encapsulated response, or `None` if this is
    /// not an encapsulated gateway response.
    fn inner_status(&self) -> Option<StatusCode>;
}

impl<B> GatewayResponseExt for Response<B> {
    fn inner_status(&self) -> Option<StatusCode> {
        self.extensions().get::<InnerStatus>().map(|s| s.0)
    }
}

/// Handle an encapsulated OHTTP request and return an encapsulated response.
///
/// Errors before decapsulation are sent without protection, since there is
/// no key to encapsulate them with. Every response after it, errors
/// included, is sent encapsulated, as RFC 9458 section 5.2 requires, so the
/// client can tell it came from the gateway and not the relay.
pub(crate) async fn handle_encapsulated<B, F, Fut>(
    ohttp: &ohttp::Server,
    padding: Padding,
    body: B,
    handler: F,
) -> Response<Body>
where
    B: axum::body::HttpBody<Data = Bytes>,
    B::Error: Into<BoxError>,
    F: FnOnce(Request<Body>) -> Fut,
    Fut: Future<Output = Response<Body>>,
{
    let ohttp_body = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            warn!("Bad request: {}", e.into());
            return status_response(StatusCode::BAD_REQUEST);
        }
    };

    let (bhttp_req, res_ctx) = match ohttp.decapsulate(&ohttp_body) {
        Ok(decapsulated) => decapsulated,
        Err(e) => return key_rejection(e),
    };

    let response = match decode_bhttp_request(bhttp_req) {
        Ok(request) => handler(request).await,
        Err(response) => response,
    };

    // A response too large to encode is replaced by an encapsulated 500.
    let status = response.status();
    let (status, bhttp_bytes) = match encode_bhttp_response(response, padding).await {
        Ok(bytes) => (status, bytes),
        Err(e) => {
            error!("Internal server error: {e}");
            let response = status_response(StatusCode::INTERNAL_SERVER_ERROR);
            match encode_bhttp_response(response, padding).await {
                Ok(bytes) => (StatusCode::INTERNAL_SERVER_ERROR, bytes),
                Err(e) => {
                    error!("Internal server error: {e}");
                    return status_response(StatusCode::INTERNAL_SERVER_ERROR);
                }
            }
        }
    };
    let ohttp_res = match res_ctx.encapsulate(&bhttp_bytes) {
        Ok(encapsulated) => encapsulated,
        Err(e) => {
            error!("Internal server error: {e}");
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    assert!(
        ohttp_res.len() == bhttp_bytes.len() + RESPONSE_ENCAPSULATION_OVERHEAD,
        "Unexpected OHTTP response size"
    );
    let mut response = Response::new(Body::from(ohttp_res));
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("message/ohttp-res"));
    response.extensions_mut().insert(InnerStatus(status));
    response
}

/// Decode a decapsulated bhttp request into an HTTP request, or the error
/// response to encapsulate instead.
fn decode_bhttp_request(bhttp_req: Vec<u8>) -> Result<Request<Body>, Response<Body>> {
    let mut cursor = std::io::Cursor::new(bhttp_req);
    let req = bhttp::Message::read_bhttp(&mut cursor).map_err(|e| {
        warn!("Bad request: {e}");
        status_response(StatusCode::BAD_REQUEST)
    })?;
    let internal_error = |e: axum::http::Error| {
        error!("Internal server error: {e}");
        status_response(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let uri = Uri::builder()
        .scheme(req.control().scheme().unwrap_or_default())
        .authority(req.control().authority().unwrap_or_default())
        .path_and_query(req.control().path().unwrap_or_default())
        .build()
        .map_err(internal_error)?;
    let mut http_req =
        Request::builder().uri(uri).method(req.control().method().unwrap_or_default());
    for header in req.header().fields() {
        http_req = http_req.header(header.name(), header.value())
    }
    http_req.body(Body::from(req.content().to_vec())).map_err(internal_error)
}

/// Encode a handler's response as the bhttp message the gateway
/// encapsulates, padded as `padding` says.
pub(crate) async fn encode_bhttp_response(
    response: Response<Body>,
    padding: Padding,
) -> Result<Vec<u8>, anyhow::Error> {
    let (parts, body) = response.into_parts();
    let mut bhttp_res =
        bhttp::Message::response(bhttp::StatusCode::try_from(parts.status.as_u16())?);
    for (name, value) in parts.headers.iter() {
        bhttp_res.put_header(name.as_str(), value.to_str().unwrap_or_default());
    }
    let full_body = body.collect().await?.to_bytes();
    bhttp_res.write_content(&full_body);
    let mut bhttp_bytes = Vec::new();
    bhttp_res.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp_bytes)?;
    let padded_len = padding.padded_len(bhttp_bytes.len()).ok_or_else(|| {
        anyhow::anyhow!("bhttp response of {} bytes does not fit {padding:?}", bhttp_bytes.len())
    })?;
    bhttp_bytes.resize(padded_len, 0);
    Ok(bhttp_bytes)
}

/// The `application/ohttp-keys` response announcing the gateway's key
/// configuration.
pub(crate) fn ohttp_keys_response(ohttp: &ohttp::Server) -> Result<Response<Body>, ohttp::Error> {
    let mut res = Response::new(Body::from(ohttp.config().encode()?));
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/ohttp-keys"));
    Ok(res)
}

/// The response to `GET /.well-known/ohttp-gateway?allowed_purposes`.
///
/// A relay forwards to a gateway only if this lists a purpose the relay
/// accepts, so `body` decides which relays will carry the gateway's
/// traffic. Build it with [`encode_allowed_purpose`].
pub(crate) fn allowed_purposes_response(body: Bytes) -> Response<Body> {
    let mut res = Response::new(Body::from(body));
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/x-ohttp-allowed-purposes"));
    res
}

/// Encode a single purpose as an `allowed_purposes` body: a big-endian u16
/// count of entries, then each entry as a u8 length and its bytes.
pub(crate) fn encode_allowed_purpose(
    purpose: &[u8],
) -> Result<Bytes, crate::ohttp_relay::InvalidPurpose> {
    let len = u8::try_from(purpose.len())
        .ok()
        .filter(|len| *len > 0)
        .ok_or(crate::ohttp_relay::InvalidPurpose(purpose.len()))?;
    let mut body = 1u16.to_be_bytes().to_vec();
    body.push(len);
    body.extend_from_slice(purpose);
    Ok(body.into())
}

/// The response refusing a request whose key configuration the gateway
/// cannot decapsulate, as RFC 9458 section 5.3 describes.
fn key_rejection(e: ohttp::Error) -> Response<Body> {
    const OHTTP_KEY_REJECTION_RES_JSON: &str = r#"{"type":"https://iana.org/assignments/http-problem-types#ohttp-key", "title": "key identifier unknown"}"#;
    warn!("Bad request: Key configuration rejected: {}", e);
    let mut res = status_response(StatusCode::BAD_REQUEST);
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    *res.body_mut() = Body::from(OHTTP_KEY_REJECTION_RES_JSON);
    res
}

pub(crate) fn status_response(status: StatusCode) -> Response<Body> {
    let mut res = Response::new(Body::empty());
    *res.status_mut() = status;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::{BHTTP_REQ_BYTES, MAX_MAILBOX_PAYLOAD_BYTES};

    /// Pins `MAX_MAILBOX_PAYLOAD_BYTES` to the bhttp framing: the largest
    /// payload fits exactly, one byte more is an error, not a truncation.
    #[tokio::test]
    async fn oversized_bhttp_response_is_an_error() {
        let padding = Padding::Exactly(BHTTP_REQ_BYTES);
        let fits = Response::new(Body::from(vec![0u8; MAX_MAILBOX_PAYLOAD_BYTES]));
        let encoded = encode_bhttp_response(fits, padding).await.expect("largest payload fits");
        assert_eq!(encoded.len(), BHTTP_REQ_BYTES);

        let too_large = Response::new(Body::from(vec![0u8; MAX_MAILBOX_PAYLOAD_BYTES + 1]));
        assert!(encode_bhttp_response(too_large, padding).await.is_err());
    }

    #[test]
    fn power_of_two_padding_rounds_the_encapsulated_size_up() {
        let padding = Padding::PowerOfTwo { min: 8192 };
        let wire =
            |bhttp_len| padding.padded_len(bhttp_len).unwrap() + RESPONSE_ENCAPSULATION_OVERHEAD;
        assert_eq!(wire(0), 8192);
        assert_eq!(wire(8192 - RESPONSE_ENCAPSULATION_OVERHEAD), 8192);
        assert_eq!(wire(8192 - RESPONSE_ENCAPSULATION_OVERHEAD + 1), 16384);
        assert_eq!(wire(100_000), 131_072);
        assert_eq!(padding.padded_len(usize::MAX), None);
    }

    #[test]
    fn allowed_purpose_encoding_matches_the_bip77_answer() {
        assert_eq!(
            encode_allowed_purpose(crate::ohttp_relay::MAGIC_BIP77_PURPOSE).unwrap().as_ref(),
            b"\x00\x01\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e"
        );
        assert!(encode_allowed_purpose(b"").is_err());
        assert!(encode_allowed_purpose(&[b'a'; 256]).is_err());
        assert!(encode_allowed_purpose(&[b'a'; 255]).is_ok());
    }
}
