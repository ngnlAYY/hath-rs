//! Error types for e-hentai.org reachability and settings-page operations.

use std::error::Error;
use std::fmt;

use crate::fetch::FetchError;

#[derive(Debug)]
pub(crate) enum SiteError {
    Fetch(FetchError),
    Redirected,
    NoForm,
    NoPort,
    Unfamiliar(String),
    Locked,
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(error) => write!(f, "{error}"),
            Self::Redirected => f.write_str(
                "the site sent the request elsewhere instead of answering it, as it does when it does not accept the cookies",
            ),
            Self::NoForm => f.write_str("the page has no settings form for this client"),
            Self::NoPort => f.write_str("the port on the settings page cannot be read"),
            Self::Unfamiliar(what) => write!(
                f,
                "the settings form is not one this client knows how to send back: it has {what}"
            ),
            Self::Locked => f.write_str(
                "the port is locked on the settings page, as it is while the server has the client as running",
            ),
        }
    }
}

impl Error for SiteError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_error_display_covers_all_variants() {
        assert!(SiteError::Redirected.to_string().contains("cookies"));
        assert!(SiteError::NoForm.to_string().contains("no settings form"));
        assert!(SiteError::NoPort.to_string().contains("cannot be read"));
        assert!(SiteError::Unfamiliar("a <select>".into()).to_string().contains("a <select>"));
        assert!(SiteError::Locked.to_string().contains("locked"));
    }
}
