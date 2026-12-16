use std::str::FromStr;
use std::sync::Arc;

pub use error::{PjNotSupported, UriParseError, UrlParseError};
use payjoin::bitcoin::address::NetworkChecked;

use crate::error::FfiValidationError;
use crate::validation::validate_amount_sat;

pub mod error;
#[derive(Clone, uniffi::Object)]
pub struct Uri(payjoin::Uri<NetworkChecked>);
impl From<Uri> for payjoin::Uri<NetworkChecked> {
    fn from(value: Uri) -> Self { value.0 }
}

impl From<payjoin::Uri<NetworkChecked>> for Uri {
    fn from(value: payjoin::Uri<NetworkChecked>) -> Self { Uri(value) }
}

#[uniffi::export]
impl Uri {
    #[uniffi::constructor]
    pub fn parse(uri: String) -> Result<Self, UriParseError> {
        let uri = payjoin::Uri::from_str(uri.as_str())?;
        Ok(uri.assume_checked().into())
    }
    pub fn address(&self) -> String { self.0.address().to_string() }
    /// Gets the amount in satoshis.
    pub fn amount_sats(&self) -> Option<u64> { self.0.amount().map(|x| x.to_sat()) }
    pub fn label(&self) -> Option<String> { self.0.label() }
    pub fn message(&self) -> Option<String> { self.0.message() }

    /// The value of the first query parameter named `key`, percent-decoded.
    ///
    /// Keys match case-insensitively, and a `req-` prefix is ignored, so
    /// `param("pj")` also reads `req-pj`. Returns `None` if the parameter is
    /// absent, has no value, or does not decode to UTF-8. Use it to read
    /// parameters payjoin does not interpret, such as `lightning` or `sp`.
    pub fn param(&self, key: String) -> Option<String> { self.0.param(&key) }

    pub fn check_pj_supported(&self) -> Result<Arc<PjUri>, PjNotSupported> {
        self.0
            .clone()
            .check_pj_supported()
            .map(|uri| Arc::new(uri.into()))
            .map_err(PjNotSupported::from_display)
    }
    pub fn as_string(&self) -> String { self.0.clone().to_string() }
}

impl From<payjoin::PjUri> for PjUri {
    fn from(value: payjoin::PjUri) -> Self { Self(value) }
}

impl From<PjUri> for payjoin::PjUri {
    fn from(value: PjUri) -> Self { value.0 }
}

#[derive(Clone, uniffi::Object)]
pub struct PjUri(pub payjoin::PjUri);

#[uniffi::export]
impl PjUri {
    pub fn address(&self) -> String { self.0.address().to_string() }
    /// Number of sats requested as payment
    pub fn amount_sats(&self) -> Option<u64> { self.0.amount().map(|e| e.to_sat()) }

    /// Sets the amount in sats and returns a new PjUri
    ///
    /// The URI is rebuilt from its address, amount, label, message and payjoin
    /// parameters, so on a parsed URI any other parameter (`lightning`, `sp`,
    /// ...) is dropped.
    pub fn set_amount_sats(&self, amount_sats: u64) -> Result<Self, FfiValidationError> {
        let mut uri = self.0.clone();
        let amount = validate_amount_sat(amount_sats)?;
        uri.set_amount(amount);
        Ok(uri.into())
    }

    /// The label describing the URI, if present and valid UTF-8.
    pub fn label(&self) -> Option<String> { self.0.label() }

    /// The message describing the URI, if present and valid UTF-8.
    pub fn message(&self) -> Option<String> { self.0.message() }

    /// Sets the label, such as the receiver's name, and returns a new PjUri.
    ///
    /// Every other parameter is kept, including ones payjoin does not
    /// interpret, such as `lightning`.
    pub fn set_label(&self, label: String) -> Self {
        let mut uri = self.0.clone();
        uri.set_label(label);
        uri.into()
    }

    /// Sets the message describing the transaction to the sender, and returns
    /// a new PjUri.
    ///
    /// Every other parameter is kept, as with `set_label`.
    pub fn set_message(&self, message: String) -> Self {
        let mut uri = self.0.clone();
        uri.set_message(message);
        uri.into()
    }

    /// The value of the first query parameter named `key`, percent-decoded.
    ///
    /// Keys match case-insensitively, and a `req-` prefix is ignored. Returns
    /// `None` if the parameter is absent, has no value, or does not decode to
    /// UTF-8.
    pub fn param(&self, key: String) -> Option<String> { self.0.param(&key) }

    pub fn pj_endpoint(&self) -> String { self.0.extras().endpoint().to_string() }

    pub fn as_string(&self) -> String { self.0.clone().to_string() }
}

impl From<payjoin::Url> for Url {
    fn from(value: payjoin::Url) -> Self { Self(value) }
}

impl From<Url> for payjoin::Url {
    fn from(value: Url) -> Self { value.0 }
}

#[derive(Debug, uniffi::Object)]
pub struct Url(payjoin::Url);

#[uniffi::export]
impl Url {
    #[uniffi::constructor]
    pub fn parse(input: String) -> Result<Url, UrlParseError> {
        payjoin::Url::parse(input.as_str()).map_err(Into::into).map(Self)
    }
    pub fn query(&self) -> Option<String> { self.0.query().map(|x| x.to_string()) }
    pub fn as_string(&self) -> String { self.0.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URI: &str = "bitcoin:tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4?amount=0.01\
        &LIGHTNING=lnbc1x&other=a+b%20c&pj=https://example.com/pj";

    #[test]
    fn uri_reads_any_parameter() {
        let uri = Uri::parse(URI.to_string()).expect("valid uri");
        let pj_uri = uri.check_pj_supported().expect("payjoin uri");
        for (key, expected) in [
            ("lightning", Some("lnbc1x")),
            ("other", Some("a+b c")),
            ("pj", Some("https://example.com/pj")),
            ("absent", None),
        ] {
            assert_eq!(uri.param(key.to_string()).as_deref(), expected, "Uri.param({key})");
            assert_eq!(pj_uri.param(key.to_string()).as_deref(), expected, "PjUri.param({key})");
        }
    }

    #[test]
    fn pj_uri_sets_label_and_message() {
        let pj_uri = Uri::parse(URI.to_string())
            .expect("valid uri")
            .check_pj_supported()
            .expect("payjoin uri")
            .set_label("Coffee & cake".to_string())
            .set_message("table 4 + tip".to_string());
        assert_eq!(pj_uri.label().as_deref(), Some("Coffee & cake"));
        assert_eq!(pj_uri.message().as_deref(), Some("table 4 + tip"));

        let reparsed = Uri::parse(pj_uri.as_string()).expect("built uri parses");
        assert_eq!(reparsed.label().as_deref(), Some("Coffee & cake"));
        assert_eq!(reparsed.message().as_deref(), Some("table 4 + tip"));
        assert_eq!(reparsed.amount_sats(), Some(1_000_000));
    }
}
