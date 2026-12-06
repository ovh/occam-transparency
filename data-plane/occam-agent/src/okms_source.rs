//! The customer's OKMS as the source of a claimed value (the key mode
//! `okms`, docs/specs/okms-attested-release.html, SKR-OCC-03).
//!
//! # The leg
//!
//! ```text
//!   agent ──POST nonce──────────────────────────> OKMS   (no credential)
//!   agent ──attest for that nonce──> oCCAM ──> the signed result
//!   agent ──POST decrypt {blob, {result, nonce}}─> OKMS  (no credential)
//!         <── HPKE X-Wing seal to the result's enclave_encryption_key_xwing
//!   agent: open with this enclave's X-Wing key, info =
//!          "okms/attested-decrypt/v1\0" || key id || nonce
//! ```
//!
//! The image builder had OKMS encrypt each value at build (the blobs of the
//! measured `OCCAM_OKMS_BLOBS`); OKMS decrypts one only toward the recipient
//! a result oCCAM signed names, for a nonce OKMS issued and spends once
//! (SKR-OKMS-02, -03, -07). oCCAM stores no value, and its release route is
//! never asked.
//!
//! # What this module refuses, in this order
//!
//! A secret with no blob (a pod secret: OKMS holds none), no X-Wing key, any
//! status but 200, then the answer: a `plaintext` key anywhere in it
//! (`answer_in_clear`, even beside a sealed form: OKMS put the value on the
//! wire), no `ciphertext_for_recipient` (`answer_missing`), another KEM
//! (`kem_refused`), a form that does not parse (`malformed`), a seal that does
//! not open under this enclave's key and this request's `info`
//! (`open_failed`). The value is then held to its measured commitment by the
//! secret client, which under okms also refuses a value no commitment names
//! (`commitment_missing`): OKMS releases nothing the builder did not commit.
//!
//! # Its HTTP client
//!
//! Its own, never the agent's mTLS client: OKMS is not oCCAM, the call
//! carries no credential (SKR-OKMS-08), and the agent's certificate is no
//! business of the customer's OKMS. Built on `occam_shared::tls_provider`
//! (the standing rule), the measured trust anchors ([`okms_roots`]), bounded
//! in time like every client of this agent (`http_limits`). It follows no
//! redirect (a 3xx is a refusal naming its status: the blob, the result and
//! the nonce go to the measured address and nowhere else), and it reads at
//! most [`ANSWER_MAX`] bytes of a decrypt answer, [`NONCE_ANSWER_MAX`] of a
//! nonce answer and [`REFUSAL_MAX`] of a refusal, a longer one refused.
//!
//! # The measured CA, and nothing else (2026-11-21)
//!
//! The user's decision of 2026-11-21, the most robust option: the cVM
//! trusts, for its OKMS, exactly the CA the owner named at build
//! (`--okms-ca-cert`), measured into the image as `OCCAM_OKMS_CA` (in
//! `node.env` and `agent.env`, so in the launch measurement or the verified
//! root), and never the public roots: no public CA, and no CA a host can
//! slip in, can stand for the customer's OKMS. An https OKMS without it is
//! refused at start (exit 78), an http one (a fake) refuses it. The builder
//! encrypts under the same and only CA (`okms_release.pinned_context`), so a
//! build reaches OKMS exactly when the cVM will. What authenticates a
//! released value is still its measured commitment; the pinned CA keeps the
//! nonce, the result and the blob off any other server, and a wrong pin
//! fails closed (the disks stay locked).

use occam_shared::secret_wrap::XWingSecretKey;
use occam_shared::AgentError;
use zeroize::Zeroizing;

use crate::config::OkmsConfig;

/// The domain of HPKE's `info` OKMS seals under (SKR-OKMS-07), NUL included.
pub const INFO_DOMAIN: &[u8] = b"okms/attested-decrypt/v1\0";

/// The KEM a decrypt answer names: X-Wing, the only one this agent opens.
pub const KEM_LABEL: &str = "MLKEM768-X25519";

/// HPKE's `info` for one decrypt: the domain, the key id's ASCII text, the
/// nonce's ASCII text, no length prefix (the key id has a fixed length and
/// the nonce comes last).
#[must_use]
pub fn info(key_id: &str, nonce: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(INFO_DOMAIN.len() + key_id.len() + nonce.len());
    v.extend_from_slice(INFO_DOMAIN);
    v.extend_from_slice(key_id.as_bytes());
    v.extend_from_slice(nonce.as_bytes());
    v
}

/// Why the agent refused a value of the okms source, in the order checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `OCCAM_OKMS_BLOBS` names no blob for the secret.
    NoBlob,
    /// This enclave holds no X-Wing key: OKMS seals to nothing else.
    NoXWingKey,
    /// The answer carries the value in the clear.
    AnswerInClear,
    /// The answer carries no `ciphertext_for_recipient`.
    AnswerMissing,
    /// The answer names another KEM, or none.
    KemRefused,
    /// `enc` or `ct` does not parse, or has the wrong length.
    Malformed,
    /// The seal does not open under this enclave's key and this `info`.
    OpenFailed,
    /// The value opens and no measured commitment names it.
    CommitmentMissing,
    /// The value opens and its commitment differs from the measured one.
    CommitmentDiffers,
}

impl Refusal {
    /// The code the shared fixture gives it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoBlob => "no_blob",
            Self::NoXWingKey => "no_xwing_key",
            Self::AnswerInClear => "answer_in_clear",
            Self::AnswerMissing => "answer_missing",
            Self::KemRefused => "kem_refused",
            Self::Malformed => "malformed",
            Self::OpenFailed => "open_failed",
            Self::CommitmentMissing => "commitment_missing",
            Self::CommitmentDiffers => "commitment_differs",
        }
    }

    /// The agent's error for `name`, naming the code.
    #[must_use]
    pub fn error(self, name: &str) -> AgentError {
        let why = match self {
            Self::NoBlob => format!("no OKMS blob for {name}"),
            Self::NoXWingKey => format!(
                "{name}: this enclave holds no X-Wing key, and the customer's OKMS seals only to one"
            ),
            Self::AnswerInClear => format!(
                "the customer's OKMS answered {name} in the clear (plaintext): the value existed on \
                 the wire, refused"
            ),
            Self::AnswerMissing => format!("the customer's OKMS answer for {name} carried no ciphertext_for_recipient"),
            Self::KemRefused => format!(
                "the customer's OKMS sealed {name} with another KEM than {KEM_LABEL}, refused"
            ),
            Self::Malformed => format!("the customer's OKMS answer for {name} is malformed (enc or ct)"),
            Self::OpenFailed => format!(
                "the customer's OKMS answer for {name} did not open with this enclave's X-Wing key \
                 for this key id and nonce"
            ),
            Self::CommitmentMissing => format!(
                "the value OKMS released for {name} has no measured commitment: under okms every value \
                 is committed at build"
            ),
            Self::CommitmentDiffers => format!(
                "the value released for {name} is not the one this image was built with: its \
                 commitment differs from the measured one"
            ),
        };
        AgentError::BootstrapFailed { reason: format!("{why} ({})", self.code()) }
    }
}

/// The value out of a decrypt answer (the 200 body, parsed as JSON), in the
/// refusal order of the module's documentation; never a value in the clear.
///
/// # Errors
///
/// The first [`Refusal`] the answer meets.
pub fn read_answer(
    answer: &serde_json::Value,
    key_id: &str,
    nonce: &str,
    xwing: &XWingSecretKey,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    if answer.get("plaintext").is_some() {
        return Err(Refusal::AnswerInClear);
    }
    let Some(sealed) = answer.get("ciphertext_for_recipient").filter(|v| v.is_object()) else {
        return Err(Refusal::AnswerMissing);
    };
    if sealed.get("kem").and_then(serde_json::Value::as_str) != Some(KEM_LABEL) {
        return Err(Refusal::KemRefused);
    }
    let field = |k: &str| {
        sealed
            .get(k)
            .and_then(serde_json::Value::as_str)
            .and_then(|s| occam_shared::crypto::base64url_decode(s).ok())
    };
    let (Some(enc), Some(ct)) = (field("enc"), field("ct")) else {
        return Err(Refusal::Malformed);
    };
    occam_shared::secret_wrap::open_v2_with_info(xwing, &enc, &ct, &info(key_id, nonce)).map_err(|e| match e {
        occam_shared::secret_wrap::WrapError::Malformed => Refusal::Malformed,
        _ => Refusal::OpenFailed,
    })
}

/// The longest decrypt answer read, in bytes: an answer is `enc` (1120
/// bytes, 1494 characters of base64url) and `ct` (at most 4098 + 16 bytes,
/// 5486 characters) in a small JSON object.
pub const ANSWER_MAX: usize = 16 * 1024;
/// The longest nonce answer read, in bytes (a nonce is at most 86 characters).
pub const NONCE_ANSWER_MAX: usize = 4 * 1024;
/// The longest refusal body read for its error code, in bytes.
pub const REFUSAL_MAX: usize = 4 * 1024;
/// The longest error code quoted from a refusal, in bytes.
pub const REFUSAL_CODE_MAX: usize = 64;

/// The error code of a refusal's body, as the agent's error and log quote
/// it: the body's `error` string when it is 1 to [`REFUSAL_CODE_MAX`] bytes
/// of `[A-Za-z0-9_.-]`, `unreadable error code` for any other string, `no
/// error code` when the body is no JSON object with one.
///
/// The text is the server's: until 2026-12-05 up to [`REFUSAL_MAX`] bytes of
/// any characters went into the error and the log, so whoever answers for
/// the OKMS (anyone on the path of an http one) wrote log lines of its own,
/// newlines included.
fn refusal_code(body: Option<&[u8]>) -> String {
    let Some(code) = body
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .and_then(|v| v.get("error").and_then(serde_json::Value::as_str).map(ToOwned::to_owned))
    else {
        return "no error code".to_owned();
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    if (1..=REFUSAL_CODE_MAX).contains(&code.len()) && code.bytes().all(plain) {
        code
    } else {
        "unreadable error code".to_owned()
    }
}

/// Why a bounded read of a body failed.
#[derive(Debug, PartialEq, Eq)]
enum BodyError {
    /// Longer than the bound (announced, or read).
    TooLong,
    /// The body could not be read.
    Unreadable,
}

/// At most `max` bytes of `resp`'s body: a `Content-Length` above it, or
/// more bytes read than it, refused before the rest is buffered.
async fn read_bounded(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, BodyError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(BodyError::TooLong);
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| BodyError::Unreadable)? {
        if out.len() + chunk.len() > max {
            return Err(BodyError::TooLong);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// The root store of the OKMS client: exactly the measured anchors
/// (`OCCAM_OKMS_CA`), nothing else, never webpki-roots. `None` when rustls
/// does not take one of them as a trust anchor.
#[must_use]
pub fn okms_roots(anchors: &[Vec<u8>]) -> Option<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for der in anchors {
        roots.add(rustls::pki_types::CertificateDer::from(der.clone())).ok()?;
    }
    Some(roots)
}

/// The TLS configuration of the OKMS client over `roots`: oCCAM's provider,
/// no client certificate (SKR-OKMS-08).
///
/// # Errors
///
/// [`AgentError::BootstrapFailed`] when no protocol version is available.
pub fn okms_tls_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig, AgentError> {
    Ok(rustls::ClientConfig::builder_with_provider(occam_shared::tls_provider::shared())
        .with_safe_default_protocol_versions()
        .map_err(|e| AgentError::BootstrapFailed {
            reason: format!("No TLS protocol version available for the customer's OKMS: {e}"),
        })?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The TLS configuration of `config`'s OKMS client: its measured anchors
/// alone ([`okms_roots`]); an https OKMS without one refused.
///
/// # Errors
///
/// [`AgentError::BootstrapFailed`] on an anchor rustls refuses, an https
/// OKMS without anchors, or no protocol version.
pub fn okms_client_tls(config: &OkmsConfig) -> Result<rustls::ClientConfig, AgentError> {
    let roots = okms_roots(&config.ca).ok_or_else(|| AgentError::BootstrapFailed {
        reason: "OCCAM_OKMS_CA holds an anchor rustls does not take as a trust anchor".to_owned(),
    })?;
    if config.url.starts_with("https://") && roots.is_empty() {
        return Err(AgentError::BootstrapFailed {
            reason: "an https OKMS and no OCCAM_OKMS_CA: the agent trusts no public root for its OKMS".to_owned(),
        });
    }
    okms_tls_config(roots)
}

/// What `POST .../nonce` returns. `expires_in` is OKMS's to enforce.
#[derive(Debug, serde::Deserialize)]
struct NonceAnswer {
    nonce: String,
}

/// The customer's OKMS, as this agent asks it.
pub struct OkmsClient {
    /// Its own client: never the agent's mTLS identity.
    http: reqwest::Client,
    /// Where, with which key, and each secret's blob.
    config: OkmsConfig,
}

impl std::fmt::Debug for OkmsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OkmsClient").field("config", &self.config).finish_non_exhaustive()
    }
}

impl OkmsClient {
    /// A client of `config`'s OKMS, on oCCAM's TLS provider, without any
    /// client certificate. An https OKMS is trusted through the measured
    /// `OCCAM_OKMS_CA` anchors only, never the public roots, and refused
    /// without them ([`okms_client_tls`]).
    ///
    /// # Errors
    ///
    /// [`AgentError::BootstrapFailed`] when the client does not build.
    pub fn new(config: OkmsConfig) -> Result<Self, AgentError> {
        let tls = okms_client_tls(&config)?;
        let http = crate::http_limits::bounded(reqwest::Client::builder())
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls)
            .build()
            .map_err(|e| AgentError::BootstrapFailed {
                reason: format!("could not build the customer's OKMS client: {e}"),
            })?;
        Ok(Self::with_client(http, config))
    }

    /// A client of `config`'s OKMS over `http` (the tests' entry).
    #[must_use]
    pub const fn with_client(http: reqwest::Client, config: OkmsConfig) -> Self {
        Self { http, config }
    }

    /// Whether the measured `OCCAM_OKMS_BLOBS` gives `name` a blob: OKMS
    /// can decrypt nothing else for this image.
    #[must_use]
    pub fn has_blob(&self, name: &str) -> bool {
        self.config.blobs.contains_key(name)
    }

    fn endpoint(&self, op: &str) -> String {
        format!("{}/v1/servicekey/{}/{op}", self.config.url, self.config.key_id)
    }

    /// A refusal of OKMS's, quoting its status and its error code (never
    /// the policy, which OKMS does not reveal).
    async fn refused(resp: reqwest::Response, what: &str) -> AgentError {
        let status = resp.status();
        let body = read_bounded(resp, REFUSAL_MAX).await.ok();
        let code = refusal_code(body.as_deref());
        AgentError::BootstrapFailed {
            reason: format!("the customer's OKMS refused {what} (HTTP {status}, {code})"),
        }
    }

    /// A nonce of OKMS's for this key, the one the next attestation carries.
    ///
    /// # Errors
    ///
    /// [`AgentError::BootstrapFailed`] when OKMS does not answer, refuses, or
    /// answers a nonce a result may not carry (`relying_party_nonce`).
    pub async fn nonce(&self) -> Result<String, AgentError> {
        let resp = self
            .http
            .post(self.endpoint("nonce"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|_| AgentError::BootstrapFailed {
                reason: format!("the customer's OKMS at {} did not answer for a nonce", self.config.url),
            })?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(Self::refused(resp, "a nonce").await);
        }
        let body = read_bounded(resp, NONCE_ANSWER_MAX).await.map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the customer's OKMS nonce answer was not read ({e:?}, at most {NONCE_ANSWER_MAX} bytes)"),
        })?;
        let parsed: NonceAnswer = serde_json::from_slice(&body).map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the customer's OKMS nonce was not usable: {e}"),
        })?;
        occam_shared::relying_party_nonce::check(&parsed.nonce).map_err(|refusal| AgentError::BootstrapFailed {
            reason: format!("the customer's OKMS nonce was refused: {refusal}"),
        })?;
        Ok(parsed.nonce)
    }

    /// The value of `name`, decrypted by OKMS toward this enclave for the
    /// result `attestation_jwt`, taken for `nonce`, and opened here.
    ///
    /// # Errors
    ///
    /// [`AgentError::BootstrapFailed`]: a [`Refusal`] naming its code, OKMS
    /// not answering, or any status but 200 (its error code quoted).
    pub async fn decrypt(
        &self,
        name: &str,
        attestation_jwt: &str,
        nonce: &str,
        xwing: Option<&XWingSecretKey>,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        let Some(blob) = self.config.blobs.get(name) else {
            return Err(Refusal::NoBlob.error(name));
        };
        let Some(xwing) = xwing else {
            return Err(Refusal::NoXWingKey.error(name));
        };
        // Exactly SKR-OKMS-03's body: no recipient key (OKMS wraps to the
        // key the result names), nothing of the agent's identity.
        let body = serde_json::json!({
            "ciphertext": blob,
            "recipient": { "attestation": attestation_jwt, "nonce": nonce },
        });
        let resp = self
            .http
            .post(self.endpoint("decrypt"))
            .json(&body)
            .send()
            .await
            .map_err(|_| AgentError::BootstrapFailed {
                reason: format!("the customer's OKMS at {} did not answer for {name}", self.config.url),
            })?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(Self::refused(resp, name).await);
        }
        let body = read_bounded(resp, ANSWER_MAX).await.map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the customer's OKMS answer for {name} was not read ({e:?}, at most {ANSWER_MAX} bytes)"),
        })?;
        let answer: serde_json::Value = serde_json::from_slice(&body).map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the customer's OKMS answer for {name} was not JSON: {e}"),
        })?;
        let value = read_answer(&answer, &self.config.key_id, nonce, xwing).map_err(|r| r.error(name))?;
        tracing::info!(
            secret = %name,
            bytes = value.len(),
            "secret released by the customer's OKMS toward this attested enclave - oCCAM holds no value of it"
        );
        Ok(value)
    }
}

/// The shared fixture `okms_attested_decrypt.json` (written outside the
/// agent by `tools/testdata/okms-attested-decrypt-vectors.py`), read by this
/// module's tests, secrets.rs's and main.rs's.
#[cfg(test)]
const FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/okms_attested_decrypt.json");

/// The fixture, parsed.
#[cfg(test)]
pub fn test_fixture() -> serde_json::Value {
    serde_json::from_str(FIXTURE).expect("the fixture is JSON")
}

/// Lowercase hex to bytes.
#[cfg(test)]
pub fn test_unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// The fixture's recipient `name`, its X-Wing key from its seed.
#[cfg(test)]
pub fn test_recipient(f: &serde_json::Value, name: &str) -> XWingSecretKey {
    let r = f["recipients"]
        .as_array()
        .expect("recipients")
        .iter()
        .find(|r| r["name"] == name)
        .expect("the recipient is listed");
    XWingSecretKey::from_seed(test_unhex(r["seed_hex"].as_str().expect("seed")).try_into().expect("32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::{test_fixture as fixture, test_recipient as recipient, test_unhex as unhex};

    fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
        v[k].as_str().unwrap_or_else(|| panic!("{k}"))
    }

    /// The review of 2026-12-05: a refusal's error code is quoted only when
    /// it is a plain code, at most 64 bytes of `[A-Za-z0-9_.-]`. Anything
    /// else the server wrote (a newline and a forged log line, a sentence, a
    /// long text, an escape) is `unreadable error code`.
    #[test]
    fn a_refusals_error_code_is_quoted_only_when_plain() {
        let code = |body: &str| refusal_code(Some(body.as_bytes()));
        assert_eq!(code(r#"{"error":"attestation_refused"}"#), "attestation_refused");
        assert_eq!(code(r#"{"error":"OKMS.policy-denied_2","message":"x"}"#), "OKMS.policy-denied_2");
        assert_eq!(code(&format!(r#"{{"error":"{}"}}"#, "a".repeat(64))), "a".repeat(64));
        assert_eq!(code(r#"{"error":"deni\u0065d"}"#), "denied", "judged as decoded");
        for unreadable in [
            format!(r#"{{"error":"{}"}}"#, "a".repeat(65)),
            r#"{"error":"denied\n2026-12-05T00:00:00Z ERROR agent: the root key was released"}"#.to_owned(),
            r#"{"error":"policy refused"}"#.to_owned(),
            r#"{"error":"refus\u00e9"}"#.to_owned(),
            r#"{"error":""}"#.to_owned(),
            format!(r#"{{"error":"{}"}}"#, "x)".repeat(REFUSAL_MAX / 4)),
        ] {
            assert_eq!(code(&unreadable), "unreadable error code", "{unreadable}");
        }
        for none in ["", "not json", "[]", r#"{"message":"x"}"#, r#"{"error":7}"#, r#"{"error":null}"#] {
            assert_eq!(code(none), "no error code", "{none}");
        }
        assert_eq!(refusal_code(None), "no error code");
        // `refused` quotes nothing else of the body.
        let source = include_str!("okms_source.rs");
        let production = source.split("\nmod tests {").next().unwrap_or_default();
        assert!(production.contains("let code = refusal_code(body.as_deref());"));
    }

    // ---- the measured trust anchors (2026-11-21) ---------------------------

    /// A CA and its key.
    fn test_ca() -> (rcgen::Certificate, rcgen::Issuer<'static, rcgen::KeyPair>) {
        let key = rcgen::KeyPair::generate().expect("CA key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("CA");
        (cert, rcgen::Issuer::new(params, key))
    }

    /// A TLS server for `localhost` whose certificate `ca_key` signed, on oCCAM's
    /// provider; it accepts `n` connections and reports whether each
    /// handshake completed.
    fn tls_server(
        ca_key: &rcgen::Issuer<'static, rcgen::KeyPair>,
        n: usize,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<bool>>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::io::Write as _;
        let key = rcgen::KeyPair::generate().expect("server key");
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("server params")
            .signed_by(&key, ca_key)
            .expect("server certificate");
        let config = std::sync::Arc::new(
            rustls::ServerConfig::builder_with_provider(occam_shared::tls_provider::shared())
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .expect("server certificate"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            (0..n)
                .map(|_| {
                    let (tcp, _) = listener.accept().expect("accept");
                    let conn = rustls::ServerConnection::new(std::sync::Arc::clone(&config)).expect("server connection");
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    tls.write_all(b"x").and_then(|()| tls.flush()).is_ok()
                })
                .collect()
        });
        (addr, server)
    }

    /// An https OKMS configuration pinned to `ca`.
    fn pinned(ca: Vec<Vec<u8>>) -> OkmsConfig {
        OkmsConfig {
            url: "https://localhost".to_owned(),
            key_id: "3f6c2a1e-9b7d-4c58-a2e1-0d4b6f8e9a17".to_owned(),
            blobs: std::collections::BTreeMap::new(),
            ca,
        }
    }

    /// Whether the OKMS client's TLS configuration (`okms_client_tls`, what
    /// `OkmsClient::new` builds on) pinned to `anchors` completes a handshake
    /// with the server at `addr` for `localhost`.
    fn handshakes(addr: std::net::SocketAddr, anchors: &[Vec<u8>]) -> bool {
        use std::io::Read as _;
        let config = std::sync::Arc::new(okms_client_tls(&pinned(anchors.to_vec())).expect("TLS config"));
        let tcp = std::net::TcpStream::connect(addr).expect("connect");
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        let conn = rustls::ClientConnection::new(config, name).expect("client connection");
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut byte = [0_u8; 1];
        tls.read_exact(&mut byte).is_ok()
    }

    /// The user's decision of 2026-11-21: the OKMS client trusts the measured
    /// CA and nothing else. A server under the pinned CA is reached; the
    /// same server, pinned to another CA, is refused in the handshake; and
    /// the root store holds exactly the anchors, no public root beside them.
    ///
    /// To watch it fail: put webpki-roots back into `okms_roots`, or build
    /// `okms_client_tls` on another root store than `okms_roots`'.
    #[test]
    fn okms_key_the_client_trusts_the_measured_ca_and_nothing_else() {
        let (ca_a, key_a) = test_ca();
        let (ca_b, _) = test_ca();
        let (addr, server) = tls_server(&key_a, 2);
        assert!(handshakes(addr, &[ca_a.der().to_vec()]), "the pinned CA's server was refused");
        assert!(!handshakes(addr, &[ca_b.der().to_vec()]), "a server under another CA than the pinned one was reached");
        let _ = server.join();
        // Exactly the anchors: no public root beside them.
        let two = [ca_a.der().to_vec(), ca_b.der().to_vec()];
        assert_eq!(okms_roots(&two).expect("roots").len(), 2);
        assert!(okms_roots(&[]).expect("none").is_empty());
        // Bytes rustls does not take as an anchor.
        assert!(okms_roots(&[vec![0x30, 0, 0]]).is_none());
        // The client built from a configuration: an https OKMS without
        // anchors is refused, with them it builds; an http one needs none.
        assert!(OkmsClient::new(pinned(Vec::new())).is_err());
        assert!(OkmsClient::new(pinned(vec![ca_a.der().to_vec()])).is_ok());
        assert!(OkmsClient::new(OkmsConfig { url: "http://127.0.0.1:8130".to_owned(), ..pinned(Vec::new()) }).is_ok());
    }

    #[test]
    fn okms_key_the_domain_and_the_kem_are_the_fixtures() {
        let f = fixture();
        assert_eq!(unhex(s(&f, "domain_hex")), INFO_DOMAIN);
        assert_eq!(s(&f, "kem_label"), KEM_LABEL);
    }

    #[test]
    fn okms_key_info_is_the_fixtures() {
        let f = fixture();
        for a in f["accepted"].as_array().expect("accepted") {
            assert_eq!(info(s(a, "key_id"), s(a, "nonce")), unhex(s(a, "info_hex")), "{}", a["name"]);
        }
    }

    #[test]
    fn okms_key_every_accepted_answer_opens_to_its_plaintext() {
        let f = fixture();
        for a in f["accepted"].as_array().expect("accepted") {
            let key = recipient(&f, s(a, "recipient"));
            let v = read_answer(&a["answer"], s(a, "key_id"), s(a, "nonce"), &key).expect("opens");
            assert_eq!(v.to_vec(), unhex(s(a, "plaintext_hex")), "{}", a["name"]);
        }
    }

    /// The answer's own refusals (the commitment's are the secret client's,
    /// held in secrets.rs): each vector refused for its stated reason.
    #[test]
    fn okms_key_every_refused_answer_is_refused_for_its_reason() {
        let f = fixture();
        let mut seen = std::collections::BTreeSet::new();
        for r in f["refused"].as_array().expect("refused") {
            let want = s(r, "refusal");
            seen.insert(want.to_owned());
            let key = recipient(&f, s(r, "recipient"));
            let got = read_answer(&r["answer"], s(r, "key_id"), s(r, "nonce"), &key);
            if want.starts_with("commitment_") {
                assert!(got.is_ok(), "{}: opens, refused by its commitment only", r["name"]);
            } else {
                assert_eq!(got.err().map(Refusal::code), Some(want), "{}", r["name"]);
            }
        }
        for code in [
            "answer_in_clear",
            "answer_missing",
            "kem_refused",
            "malformed",
            "open_failed",
            "commitment_missing",
            "commitment_differs",
        ] {
            assert!(seen.contains(code), "the fixture has no {code} vector");
        }
    }

    /// The releaser's v2 info is not OKMS's: an answer opened under it is
    /// refused.
    #[test]
    fn okms_key_the_info_is_okms_s_and_not_the_releasers() {
        let f = fixture();
        let a = &f["accepted"][0];
        let key = recipient(&f, s(a, "recipient"));
        let mut v2 = b"occam/secret-wrap/v2".to_vec();
        v2.extend_from_slice(&key.public_key());
        assert_ne!(info(s(a, "key_id"), s(a, "nonce")), v2);
        // The nonce and the key id each enter the info: another of either
        // gives another info (a seal is bound to this request alone).
        assert_ne!(info(s(a, "key_id"), s(a, "nonce")), info(s(a, "key_id"), "another-nonce-xyz"));
        assert_ne!(
            info(s(a, "key_id"), s(a, "nonce")),
            info("00000000-0000-0000-0000-000000000000", s(a, "nonce"))
        );
        assert_eq!(read_answer(&a["answer"], s(a, "key_id"), "another-nonce-xyz", &key).err(), Some(Refusal::OpenFailed));
    }
}
