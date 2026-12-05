//! OIDC token authentication for deployer.
//!
//! [`TokenVerifier`] checks a JWT's signature against the issuer's published keys
//! (JWKS, discovered through `/.well-known/openid-configuration` and cached), plus
//! `iss`, `aud`, `exp`, `nbf` and the presence of `iat`. It returns the verified
//! [`Claims`]; deciding what the caller may do is left to `deployer-policy`.
//!
//! Only asymmetric algorithms are accepted, every key must carry a `kid`, and the
//! key cache is refreshed on an unknown `kid` (key rotation) at most once per
//! [`MIN_REFRESH_INTERVAL`] per issuer, so forged `kid`s cannot hammer the issuer.

mod fetch;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use deployer_config::Config;
use deployer_policy::{CLOCK_SKEW_SECS, Claims};
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use tokio::sync::Mutex;
use tokio::time::Instant;

pub use fetch::{HttpFetcher, JwksFetcher};

/// Minimum time between two JWKS fetches for the same issuer.
pub const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Cached keys older than this are refreshed before use.
pub const MAX_CACHE_AGE: Duration = Duration::from_secs(3600);
/// Tokens larger than this are rejected without parsing.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

const ALLOWED_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("malformed token: {0}")]
    Malformed(String),
    #[error("algorithm {0:?} is not allowed")]
    AlgorithmNotAllowed(Algorithm),
    #[error("token has no key id")]
    MissingKeyId,
    #[error("token issuer {0:?} is not trusted")]
    UntrustedIssuer(String),
    #[error("no key {kid:?} for issuer {issuer}")]
    UnknownKey { issuer: String, kid: String },
    #[error("key {0:?} cannot be used for this token")]
    UnusableKey(String),
    #[error("invalid token: {0}")]
    Invalid(#[from] jsonwebtoken::errors::Error),
    #[error("cannot fetch keys for {issuer}: {message}")]
    Fetch { issuer: String, message: String },
}

struct KeyCache {
    keys: HashMap<String, Jwk>,
    /// Last successful fetch.
    fetched_at: Option<Instant>,
    /// Last fetch attempt, successful or not; drives rate limiting.
    attempted_at: Option<Instant>,
}

struct TrustedIssuer {
    url: String,
    audiences: HashSet<String>,
    cache: Arc<Mutex<KeyCache>>,
}

/// Verifies tokens from the issuers trusted by a configuration.
pub struct TokenVerifier<F> {
    issuers: RwLock<Vec<Arc<TrustedIssuer>>>,
    fetcher: F,
}

fn build_issuers(config: &Config, existing: &[Arc<TrustedIssuer>]) -> Vec<Arc<TrustedIssuer>> {
    config
        .issuers
        .iter()
        .map(|(name, issuer)| {
            let audiences = config
                .projects
                .values()
                .flat_map(|p| p.environments.values())
                .flat_map(|e| e.allow.iter())
                .filter(|rule| rule.issuer == *name)
                .map(|rule| rule.audience.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let cache = existing
                .iter()
                .find(|old| old.url == issuer.url)
                .map(|old| Arc::clone(&old.cache))
                .unwrap_or_else(|| {
                    Arc::new(Mutex::new(KeyCache {
                        keys: HashMap::new(),
                        fetched_at: None,
                        attempted_at: None,
                    }))
                });
            Arc::new(TrustedIssuer {
                url: issuer.url.clone(),
                audiences,
                cache,
            })
        })
        .collect()
}

impl<F: JwksFetcher> TokenVerifier<F> {
    /// Trusts every issuer in `config`; each accepts only the audiences that some
    /// allow rule for it names.
    pub fn new(config: &Config, fetcher: F) -> Self {
        let issuers = build_issuers(config, &[]);
        Self {
            issuers: RwLock::new(issuers),
            fetcher,
        }
    }

    /// Atomically replaces the trusted issuers and allowed audiences from a
    /// reloaded configuration, preserving cached JWKS keys for unchanged URLs.
    pub fn reload(&self, config: &Config) {
        let mut guard = self.issuers.write().unwrap_or_else(|e| e.into_inner());
        let next = build_issuers(config, &guard);
        *guard = next;
    }

    /// Verifies `token` and returns its claims.
    pub async fn verify(&self, token: &str) -> Result<Claims, OidcError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(OidcError::Malformed("token too large".into()));
        }
        let header =
            jsonwebtoken::decode_header(token).map_err(|e| OidcError::Malformed(e.to_string()))?;
        if !ALLOWED_ALGORITHMS.contains(&header.alg) {
            return Err(OidcError::AlgorithmNotAllowed(header.alg));
        }
        let kid = header.kid.ok_or(OidcError::MissingKeyId)?;

        // The issuer is read before verification only to choose which keys to
        // verify with; `Validation` below checks it again on the verified token.
        #[derive(serde::Deserialize)]
        struct Unverified {
            iss: String,
        }
        let unverified: Unverified = jsonwebtoken::dangerous::insecure_decode_claims(token)
            .map_err(|e| OidcError::Malformed(e.to_string()))?;
        let issuer = {
            let guard = self.issuers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .find(|i| i.url == unverified.iss)
                .cloned()
                .ok_or_else(|| OidcError::UntrustedIssuer(unverified.iss.clone()))?
        };
        if issuer.audiences.is_empty() {
            // No rule names this issuer: nothing it signs could be authorized.
            return Err(OidcError::UntrustedIssuer(issuer.url.clone()));
        }

        let jwk = self.key(&issuer, &kid).await?;
        let key = decoding_key(&jwk, header.alg).ok_or(OidcError::UnusableKey(kid))?;

        let mut validation = Validation::new(header.alg);
        validation.leeway = CLOCK_SKEW_SECS;
        validation.validate_nbf = true;
        validation.set_issuer(&[&issuer.url]);
        validation.aud = Some(issuer.audiences.clone());
        validation.set_required_spec_claims(&["iss", "aud", "exp", "iat"]);

        Ok(jsonwebtoken::decode::<Claims>(token, &key, &validation)?.claims)
    }

    async fn key(&self, issuer: &TrustedIssuer, kid: &str) -> Result<Jwk, OidcError> {
        let mut cache = issuer.cache.lock().await;
        let stale = cache
            .fetched_at
            .is_none_or(|t| t.elapsed() >= MAX_CACHE_AGE);
        let may_refresh = cache
            .attempted_at
            .is_none_or(|t| t.elapsed() >= MIN_REFRESH_INTERVAL);

        if may_refresh && (stale || !cache.keys.contains_key(kid)) {
            cache.attempted_at = Some(Instant::now());
            match self.fetcher.fetch(&issuer.url).await {
                Ok(set) => {
                    cache.keys = index_keys(set);
                    cache.fetched_at = Some(Instant::now());
                }
                Err(e) => {
                    // Keep serving the previous keys if the issuer is briefly down.
                    tracing::warn!(issuer = %issuer.url, error = %e, "JWKS refresh failed");
                    if cache.fetched_at.is_none() {
                        return Err(e);
                    }
                }
            }
        }

        cache
            .keys
            .get(kid)
            .cloned()
            .ok_or_else(|| OidcError::UnknownKey {
                issuer: issuer.url.clone(),
                kid: kid.to_owned(),
            })
    }
}

/// Keeps only signing keys with a `kid`; symmetric keys are dropped.
fn index_keys(set: JwkSet) -> HashMap<String, Jwk> {
    set.keys
        .into_iter()
        .filter(|jwk| !matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)))
        .filter(|jwk| {
            !matches!(
                jwk.common.public_key_use,
                Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))
            )
        })
        .filter_map(|jwk| jwk.common.key_id.clone().map(|kid| (kid, jwk)))
        .collect()
}

/// Builds the verification key, refusing a key whose declared algorithm or
/// key type does not fit the token's algorithm.
fn decoding_key(jwk: &Jwk, alg: Algorithm) -> Option<DecodingKey> {
    if let Some(declared) = jwk.common.key_algorithm
        && key_algorithm(alg) != Some(declared)
    {
        return None;
    }
    let family_matches = matches!(
        (&jwk.algorithm, alg),
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
        ) | (
            AlgorithmParameters::EllipticCurve(_),
            Algorithm::ES256 | Algorithm::ES384
        ) | (AlgorithmParameters::OctetKeyPair(_), Algorithm::EdDSA)
    );
    if !family_matches {
        return None;
    }
    DecodingKey::from_jwk(jwk).ok()
}

fn key_algorithm(alg: Algorithm) -> Option<KeyAlgorithm> {
    Some(match alg {
        Algorithm::RS256 => KeyAlgorithm::RS256,
        Algorithm::RS384 => KeyAlgorithm::RS384,
        Algorithm::RS512 => KeyAlgorithm::RS512,
        Algorithm::PS256 => KeyAlgorithm::PS256,
        Algorithm::PS384 => KeyAlgorithm::PS384,
        Algorithm::PS512 => KeyAlgorithm::PS512,
        Algorithm::ES256 => KeyAlgorithm::ES256,
        Algorithm::ES384 => KeyAlgorithm::ES384,
        Algorithm::EdDSA => KeyAlgorithm::EdDSA,
        _ => return None,
    })
}
