//! JWKS endpoint - serves the public keys used to verify Attestation
//! Result JWTs.
//!
//! ```text
//! GET /.well-known/jwks.json
//! ```
//!
//! This endpoint is **public** (no authentication required) so that
//! Relying Parties can retrieve the verification keys without any
//! oCCAM credentials.
//!
//! **SECURITY:**
//! - Only **public** keys are served - never signing / private material.
//! - `Cache-Control: public, max-age=3600` allows RP-side caching while
//!   ensuring rotated keys propagate within one hour.
//! - The KMS is queried for the raw public key bytes and they are
//!   formatted into a JWK (JSON Web Key) structure.
//!
//! The other public thing a Relying Party needs -
//! `GET /.well-known/revocations/{jti}` - lives in `rest::revocations`, next
//! to the authenticated views of the same table, and not here. It was written
//! in this file when it was the only place with a `public_cors`; that helper
//! is now crate-visible and shared, so the endpoint sits with the data it
//! reads. Keeping it here also kept it outside `tools/check-status-drift.py`,
//! which only walks `rest/*.rs` - the route's success code was the one
//! success code in the API nothing compared against its handler.

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use occam_shared::crypto::base64url_encode;

use crate::AppState;

/// A single JSON Web Key.
///
/// `Deserialize` since 2026-09-24: in `tee` mode the keys of the other live
/// decision-plane guests are read back from `decision_plane_signers`, and
/// admitted only through `result_signer::admit_stored_jwk`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type - always "EC" for ES256.
    pub kty: String,
    /// Algorithm - always "ES256".
    pub alg: String,
    /// Permitted use - always "sig" (signature).
    #[serde(rename = "use")]
    pub use_: String,
    /// Key identifier - matches the JWT `kid` header.
    pub kid: String,
    /// Curve name - always "P-256".
    pub crv: String,
    /// X coordinate of the EC point (base64url).
    pub x: String,
    /// Y coordinate of the EC point (base64url).
    pub y: String,
}

/// JWKS (JSON Web Key Set) document.
#[derive(Debug, Serialize)]
pub struct JwksDocument {
    /// The set of keys.
    pub keys: Vec<Jwk>,
}

/// Register the JWKS route.
///
/// State is provided by the parent router via `.with_state()`.
pub fn routes() -> Router<AppState> {
    routes_under("")
}

/// The same routes, under a path prefix.
///
/// See `rest::well_known::routes_under`: the issuer carries `/api`, the
/// documents advertise `{issuer}/.well-known/jwks.json`, and nothing served
/// it until 2026-09-15.
pub fn routes_under(prefix: &str) -> Router<AppState> {
    Router::new().route(
        &format!("{prefix}/.well-known/jwks.json"),
        get(jwks_endpoint),
    )
}

/// `GET /.well-known/jwks.json` - serve the JWKS document.
///
/// The key that signs Attestation Results, and **only** that key: see
/// [`crate::result_signer`]. In `tee` mode the OKMS key
/// `REGION_<region>_JWT_SIGN` is deliberately absent. A Relying Party accepts any key this document
/// lists, so listing the OKMS key beside the TEE key would let whoever holds
/// the OKMS credentials sign results the Relying Party believes attested -
/// the TEE key would then prove nothing at all.
///
/// # Several guests (`tee` mode)
///
/// This guest's key first, then the key of every other decision-plane guest
/// seen in the last ten minutes (`decision_plane_signers`), so a result
/// signed by any guest behind the Service finds its key whichever guest
/// answers. **Listing is not endorsing**: a Relying Party verifies each key
/// against `/.well-known/signer-evidence?kid=<kid>` before accepting a
/// result under it. If the table cannot be read, this guest's own key is
/// still served, and the log says the others are missing.
///
/// Cached five minutes in `tee` mode rather than an hour: a guest that boots
/// has a key nobody has cached, and an hour-old JWKS would refuse its results
/// for that long.
async fn jwks_endpoint(State(state): State<AppState>) -> impl IntoResponse {
    let signer = &state.result_signer;

    match signer.public_key_sec1().await {
        Ok(pubkey_bytes) => {
            let own = pubkey_to_jwk(signer.kid(), &pubkey_bytes);
            let tee = signer.evidence().is_some();
            let keys = if tee {
                with_live_guests(&state.db, own).await
            } else {
                vec![own]
            };
            let doc = JwksDocument { keys };

            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (
                        header::CACHE_CONTROL,
                        if tee { "public, max-age=300" } else { "public, max-age=3600" },
                    ),
                    (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                ],
                Json(doc),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "JWKS: failed to retrieve public key from KMS");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                public_cors(),
                Json(serde_json::json!({
                    "error_code": "OCCAM_ERR_012",
                    "message": "Unable to retrieve signing keys"
                })),
            )
                .into_response()
        }
    }
}

/// `own`, then every other live guest's key, each once.
async fn with_live_guests(db: &sqlx::PgPool, own: Jwk) -> Vec<Jwk> {
    match crate::result_signer::live_jwks(db).await {
        Ok(others) => merge_keys(own, others),
        Err(e) => {
            tracing::warn!(error = %e, "JWKS: decision_plane_signers unreadable; serving this guest's key only");
            vec![own]
        }
    }
}

/// This guest's key first, then the others in order, dropping any `kid`
/// already listed - this guest's own row among them.
fn merge_keys(own: Jwk, others: Vec<Jwk>) -> Vec<Jwk> {
    let mut keys = vec![own];
    for k in others {
        if !keys.iter().any(|seen| seen.kid == k.kid) {
            keys.push(k);
        }
    }
    keys
}

/// Convert a raw ECDSA P-256 public key (uncompressed SEC1, 65 bytes)
/// into a [`Jwk`].
///
/// The first byte (`0x04`) is the uncompressed point marker; the
/// remaining 64 bytes are the X and Y coordinates (32 bytes each).
pub fn pubkey_to_jwk(kid: &str, pubkey: &[u8]) -> Jwk {
    // SEC1 uncompressed point: 0x04 || X (32 bytes) || Y (32 bytes)
    let (x_bytes, y_bytes) = if pubkey.len() == 65 && pubkey[0] == 0x04 {
        (&pubkey[1..33], &pubkey[33..65])
    } else {
        // Fallback: treat as raw 64 bytes (X || Y).
        let mid = pubkey.len() / 2;
        (&pubkey[..mid], &pubkey[mid..])
    };

    Jwk {
        kty: "EC".to_string(),
        alg: "ES256".to_string(),
        use_: "sig".to_string(),
        kid: kid.to_string(),
        crv: "P-256".to_string(),
        x: base64url_encode(x_bytes),
        y: base64url_encode(y_bytes),
    }
}

/// The CORS headers oCCAM's unauthenticated `GET`s need.
///
/// Not a general CORS layer, and deliberately not a dependency: these routes
/// carry no credentials and no cookies, so the correct answer is `*` and
/// there is nothing to negotiate. A web Relying Party could not fetch the
/// JWKS at all before this - the browser refused the response, and the
/// failure looked like a broken key rather than a missing header.
///
/// Crate-visible because `rest::revocations` serves the other half of what a
/// Relying Party needs and must send exactly the same pair. A browser that
/// can read the key set and not the revocation answer is a browser that
/// verifies signatures and skips revocation, which is the worse half of the
/// job done well.
pub const fn public_cors() -> [(header::HeaderName, &'static str); 2] {
    [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, OPTIONS"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(kid: &str) -> Jwk {
        pubkey_to_jwk(kid, &[0x04; 65])
    }

    /// Two guests behind one Service: whichever answers, both keys are
    /// listed, its own first, and a key is never listed twice - the answering
    /// guest's own row is in the table too.
    #[test]
    fn the_own_key_comes_first_and_no_kid_is_listed_twice() {
        let keys = merge_keys(key("a"), vec![key("b"), key("a"), key("c"), key("b")]);
        let kids: Vec<&str> = keys.iter().map(|k| k.kid.as_str()).collect();
        assert_eq!(kids, ["a", "b", "c"]);
    }

    #[test]
    fn with_no_other_guest_the_set_is_the_own_key() {
        let keys = merge_keys(key("a"), vec![]);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, "a");
    }
}
