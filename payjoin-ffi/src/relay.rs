//! Choosing OHTTP relays for a directory. See [`payjoin::relay`].

use crate::uri::UrlParseError;

/// Whether the OHTTP relay at `relay` and the directory at `directory` are
/// run by independent operators, so that the relay may carry requests to
/// the directory. An operator running both could link a client's IP address
/// to its mailbox.
///
/// Hosts sharing their last two labels, compared case-insensitively, count
/// as one operator. An IP address or `localhost` only matches the same host
/// and port. See [`payjoin::relay::is_independent`].
#[uniffi::export]
pub fn relay_is_independent(relay: String, directory: String) -> Result<bool, UrlParseError> {
    let relay = payjoin::Url::parse(&relay)?;
    let directory = payjoin::Url::parse(&directory)?;
    Ok(payjoin::relay::is_independent(&relay, &directory))
}

/// The last two labels of `url`'s host, lower-cased, standing in for the
/// operator that runs it, or `None` for an IP address or a single-label
/// host. See [`payjoin::relay::operator_domain`].
#[uniffi::export]
pub fn operator_domain(url: String) -> Result<Option<String>, UrlParseError> {
    Ok(payjoin::relay::operator_domain(&payjoin::Url::parse(&url)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_of_the_directory_operator_is_not_independent() {
        let independent = |relay: &str| {
            relay_is_independent(relay.to_string(), "https://PJ.ONE.EXAMPLE/".to_string())
                .expect("URLs should parse")
        };
        assert!(!independent("https://relay.one.example"));
        assert!(independent("https://relay.two.example"));
        assert!(relay_is_independent("not a url".to_string(), "https://one.example".to_string())
            .is_err());
        assert_eq!(
            operator_domain("https://pj.One.Example".to_string()).expect("URL should parse"),
            Some("one.example".to_string())
        );
        assert_eq!(operator_domain("http://127.0.0.1:8080".to_string()).unwrap(), None);
    }
}
