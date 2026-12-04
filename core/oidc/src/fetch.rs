//! Fetching an issuer's JWKS.

use std::future::Future;
use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use serde::Deserialize;

use crate::OidcError;

/// Largest discovery document or JWKS accepted, in bytes.
const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

/// Source of an issuer's signing keys. Implemented over HTTPS by [`HttpFetcher`];
/// tests use an in-memory implementation.
pub trait JwksFetcher: Send + Sync {
    fn fetch(&self, issuer_url: &str) -> impl Future<Output = Result<JwkSet, OidcError>> + Send;
}

/// Fetches keys through OIDC discovery over HTTPS.
pub struct HttpFetcher {
    client: reqwest::Client,
}

impl HttpFetcher {
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { client })
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T, String> {
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                return Err(format!(
                    "{url}: response larger than {MAX_DOCUMENT_BYTES} bytes"
                ));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
    }
}

impl JwksFetcher for HttpFetcher {
    async fn fetch(&self, issuer_url: &str) -> Result<JwkSet, OidcError> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        let err = |message: String| OidcError::Fetch {
            issuer: issuer_url.to_owned(),
            message,
        };
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer_url.trim_end_matches('/')
        );
        let discovery: Discovery = self.get_json(&discovery_url).await.map_err(err)?;
        if discovery.issuer != issuer_url {
            return Err(err(format!(
                "discovery document names issuer {:?}",
                discovery.issuer
            )));
        }
        if !discovery.jwks_uri.starts_with("https://") {
            return Err(err("jwks_uri is not https".into()));
        }
        self.get_json(&discovery.jwks_uri).await.map_err(err)
    }
}
