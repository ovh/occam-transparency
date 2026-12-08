//! HTTP client for the verifier-svc.
//!
//! Replaces `MockQuoteVerifier` with a real call to the verifier
//! microservice over HTTPS (in-cluster, self-signed).
//!
//! How a refusal of verifier-svc is read (ISS-3, GitHub issue #3,
//! 2026-10-15): by its HTTP status and the `error_code` of its body, here
//! and nowhere else ([`classify`]). Until then every non-2xx answer, and an
//! unreachable verifier-svc, became the same `SelfAttestationFailed`, which
//! the agent was answered as 400 `OCCAM_ERR_001` "Quote verification
//! failed": a platform whose TCB Intel calls `OutOfDate` and a transient
//! fault of the service read as a bad quote. The classification travels as
//! a fixed prefix of the reason, written by [`reason_of`] and read back by
//! [`response_code_of`], because `EnrollmentError` lives in occam-shared,
//! whose change would move the agent's measurement.

use async_trait::async_trait;
use occam_shared::errors::EnrollmentError;
use occam_shared::types::{OccamErrorCode, TeeType};
use occam_shared::Measurement;

use crate::enrollment::{QuoteVerifier, VerifiedQuote};

/// Production quote verifier that calls verifier-svc over HTTPS.
#[derive(Debug, Clone)]
pub struct VerifierClient {
    /// Base URL of the verifier-svc (e.g. `https://occam-verifier-svc.occam-system.svc:8444`).
    base_url: String,
    /// HTTP client configured for in-cluster self-signed TLS.
    client: reqwest::Client,
}

impl VerifierClient {
    /// Create a new verifier client.
    #[must_use]
    pub fn new(base_url: &str) -> Self {
        // SECURITY: TLS is validated against the system trust store by default.
        // Set `OCCAM_INSECURE_TLS=1` only for local development.
        let client = occam_shared::http::build_internal_http_client(30);
        Self {
            base_url: base_url.to_string(),
            client,
        }
    }
}

/// Request body matching verifier-svc `POST /verify`.
#[derive(Debug, serde::Serialize)]
struct VerifyRequest {
    quote: Vec<u8>,
    tee_type: TeeType,
    user_data: Vec<u8>,
}

/// Response body from verifier-svc.
#[derive(Debug, serde::Deserialize)]
struct VerifyResponse {
    success: bool,
    #[serde(default)]
    measurement_id: String,
    /// Added in f8b45c7 - default to empty string for rolling-deploy compatibility.
    #[serde(default)]
    signer_id: String,
}

#[async_trait]
impl QuoteVerifier for VerifierClient {
    async fn verify_quote(
        &self,
        quote: &[u8],
        tee_type: TeeType,
        user_data: &[u8],
    ) -> Result<VerifiedQuote, EnrollmentError> {
        let url = format!("{}/verify", self.base_url);

        // This was `Vec::new()`, which meant verifier-svc skipped its
        // `report_data` comparison - the check is guarded by
        // `if !user_data.is_empty()`. See the trait's SECURITY note.
        if user_data.is_empty() {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "refusing to verify a quote bound to nothing".to_owned(),
            });
        }

        let req_body = VerifyRequest {
            quote: quote.to_vec(),
            tee_type,
            user_data: user_data.to_vec(),
        };

        let response = self
            .client
            .post(&url)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Verifier-svc unreachable");
                EnrollmentError::SelfAttestationFailed {
                    reason: format!("{VERIFIER_UNAVAILABLE_REASON}verifier-svc unreachable: {e}"),
                }
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            let refusal = classify(status.as_u16(), &body);
            tracing::warn!(
                status = %status,
                error_code = ?error_code_of(&body),
                refusal = ?refusal,
                body = %body,
                "Verifier-svc rejected quote"
            );
            // A TCB refusal that says why is answered with its sentence
            // (2026-12-08); verifier-svc's raw body stays in the line above.
            // Its request id stays in the operator's log line, behind
            // [`VERIFIER_BODY_SEPARATOR`], and never reaches the agent.
            let raw = format!("verifier-svc returned {status}: {body}");
            let detail = match (refusal, tcb_refusal_of(&body)) {
                (Refusal::Tcb, Some(tcb)) => format!("{}{VERIFIER_BODY_SEPARATOR}{raw}", tcb.sentence()),
                _ => raw,
            };
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: reason_of(refusal, &detail),
            });
        }

        // A 2xx whose body could not be read is the connection's fault, not
        // the quote's: answered 503 like an unreachable verifier (ISS-3).
        let body_bytes =
            response
                .bytes()
                .await
                .map_err(|e| EnrollmentError::SelfAttestationFailed {
                    reason: format!(
                        "{VERIFIER_UNAVAILABLE_REASON}failed to read verifier response body: {e}"
                    ),
                })?;
        let body_str = String::from_utf8_lossy(&body_bytes);
        tracing::debug!(body = %body_str, "Verifier response body");
        let resp: VerifyResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            EnrollmentError::SelfAttestationFailed {
                reason: format!("failed to parse verifier response: {e} | body: {body_str}"),
            }
        })?;

        if !resp.success {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "quote verification returned success=false".to_string(),
            });
        }

        // measurement_id is base64url of the WHOLE digest: 48 bytes for
        // SEV-SNP and TDX, 32 for a SHA-256 value. Until 2026-09-28 this copied at most 32
        // bytes into a zeroed array, so a longer value was cut and a shorter
        // one padded without a word; any length but 32 or 48 is now refused.
        let mrenclave = decode_digest("measurement_id", &resp.measurement_id)?;

        // An empty signer_id is what a verifier-svc older than f8b45c7 sends;
        // every current verifier sends one for every TEE type. It stays the
        // documented all-zeros "unavailable" value, with a warning so an
        // operator can detect the stale verifier-svc. A non-empty value is
        // held to the same rule as the measurement.
        let mrsigner = if resp.signer_id.is_empty() {
            tracing::warn!(
                tee_type = %tee_type,
                "verifier-svc returned empty signer_id - mrsigner will be all-zeros. \
                 Upgrade verifier-svc if this TEE type should have a signer identity."
            );
            decode_digest("signer_id", &occam_shared::crypto::base64url_encode(&[0u8; 32]))?
        } else {
            decode_digest("signer_id", &resp.signer_id)?
        };

        Ok(VerifiedQuote {
            mrenclave,
            mrsigner,
            valid: true,
        })
    }
}

/// What a refusal of verifier-svc is, for the agent (ISS-3, 2026-10-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The quote itself: its chain, signature, binding or format. Answered
    /// 400 `OCCAM_ERR_001`, as every refusal was before ISS-3.
    Quote,
    /// The platform's TCB (`OCCAM_ERR_008`): a property of the caller's
    /// firmware, not of its quote. Answered 400 `OCCAM_ERR_008`.
    Tcb,
    /// verifier-svc could not decide: the service's fault, never the
    /// quote's. Answered 503 with this code (`KmsUnavailable` or
    /// `AuditUnavailable`), which the agent retries.
    Unavailable(OccamErrorCode),
}

/// The fields of verifier-svc's error body this client reads (`ErrorBody`
/// in verifier-svc's `main.rs`). A body that is not JSON, or whose code this
/// build does not know, has none.
#[derive(Debug, serde::Deserialize)]
struct VerifierErrorBody {
    #[serde(default)]
    error_code: Option<OccamErrorCode>,
    /// Why the platform's TCB was refused (2026-12-08), beside
    /// `OCCAM_ERR_008`; absent from a verifier-svc older than that day.
    #[serde(default)]
    tcb_refusal: Option<occam_shared::tcb_refusal::TcbRefusal>,
}

/// The TCB refusal of a verifier-svc error body, if it carries one this
/// build reads.
fn tcb_refusal_of(body: &str) -> Option<occam_shared::tcb_refusal::TcbRefusal> {
    serde_json::from_str::<VerifierErrorBody>(body)
        .ok()
        .and_then(|b| b.tcb_refusal)
}

/// The customer's sentence of a TCB refusal's reason (2026-12-08): what
/// follows [`TCB_REFUSED_REASON`] when it is
/// [`occam_shared::tcb_refusal::TcbRefusal::sentence`], `None` for a reason
/// that carries verifier-svc's raw body instead (an older verifier-svc),
/// whose answer stays the generic sentence. Read by `main`'s error answer.
#[must_use]
pub fn tcb_sentence_of(reason: &str) -> Option<&str> {
    let rest = reason.strip_prefix(TCB_REFUSED_REASON)?;
    let sentence = rest.split_once(VERIFIER_BODY_SEPARATOR).map_or(rest, |(s, _)| s);
    sentence
        .ends_with(occam_shared::tcb_refusal::NO_POLICY_ADMITS)
        .then_some(sentence)
}

/// What separates a TCB refusal's sentence from verifier-svc's raw answer in
/// the reason the operator's log carries (its request id among it).
const VERIFIER_BODY_SEPARATOR: &str = " | ";

/// The `error_code` of a verifier-svc error body, if it carries one this
/// build knows.
fn error_code_of(body: &str) -> Option<OccamErrorCode> {
    serde_json::from_str::<VerifierErrorBody>(body)
        .ok()
        .and_then(|b| b.error_code)
}

/// How a non-2xx answer of verifier-svc is read, by its status and code.
///
/// verifier-svc refuses a quote with 400 and nothing else (`answer_failed`):
/// 400 with `OCCAM_ERR_008` is the platform's TCB, 400 with `OCCAM_ERR_012`
/// is a fault it answers 400 today (a PCK cache, the KMS, an internal
/// error), and any other 400, with any other code or none (axum's plain-text
/// rejection of a body), is the quote. `OCCAM_ERR_016` under any status is
/// its audit entry not stored. Any status but 400 (a 5xx, NRAS's 503 among
/// them, a 401 of the internal token, a 404, 413, 415, 422 or 429) is a
/// fault between the services or of verifier-svc, never the caller's quote.
fn classify(status: u16, body: &str) -> Refusal {
    match (status, error_code_of(body)) {
        (_, Some(OccamErrorCode::AuditUnavailable)) => {
            Refusal::Unavailable(OccamErrorCode::AuditUnavailable)
        }
        (400, Some(OccamErrorCode::TcbNonCompliant)) => Refusal::Tcb,
        (400, Some(OccamErrorCode::KmsUnavailable)) => {
            Refusal::Unavailable(OccamErrorCode::KmsUnavailable)
        }
        (400, _) => Refusal::Quote,
        _ => Refusal::Unavailable(OccamErrorCode::KmsUnavailable),
    }
}

/// The prefix of a TCB refusal's reason (ISS-3): answered 400
/// `OCCAM_ERR_008`. The reason itself, verifier-svc's body included, stays
/// in the operator's log and never reaches the agent.
pub const TCB_REFUSED_REASON: &str = "verifier-svc refused the platform's TCB (OCCAM_ERR_008): ";

/// The prefix of a verifier-svc fault's reason (ISS-3): answered 503
/// `OCCAM_ERR_012`.
pub const VERIFIER_UNAVAILABLE_REASON: &str =
    "verifier-svc could not decide, the service's fault and not the quote's: ";

/// The prefix of a reason that verifier-svc could not store its audit
/// entry (ISS-3): answered 503 `OCCAM_ERR_016`.
pub const VERIFIER_AUDIT_UNAVAILABLE_REASON: &str = "verifier-svc could not store its audit entry: ";

/// The reason a refusal is carried with: `detail` behind the prefix of its
/// class, and alone for a quote refusal, whose text is what it was before.
fn reason_of(refusal: Refusal, detail: &str) -> String {
    match refusal {
        Refusal::Quote => detail.to_owned(),
        Refusal::Tcb => format!("{TCB_REFUSED_REASON}{detail}"),
        Refusal::Unavailable(OccamErrorCode::AuditUnavailable) => {
            format!("{VERIFIER_AUDIT_UNAVAILABLE_REASON}{detail}")
        }
        Refusal::Unavailable(_) => format!("{VERIFIER_UNAVAILABLE_REASON}{detail}"),
    }
}

/// The code a `SelfAttestationFailed` reason is answered with, when this
/// module wrote it with one of its prefixes; `None` for every other reason,
/// which keeps `OCCAM_ERR_001`. Read by `enrollment::response_code`.
#[must_use]
pub fn response_code_of(reason: &str) -> Option<OccamErrorCode> {
    if reason.starts_with(TCB_REFUSED_REASON) {
        Some(OccamErrorCode::TcbNonCompliant)
    } else if reason.starts_with(VERIFIER_UNAVAILABLE_REASON) {
        Some(OccamErrorCode::KmsUnavailable)
    } else if reason.starts_with(VERIFIER_AUDIT_UNAVAILABLE_REASON) {
        Some(OccamErrorCode::AuditUnavailable)
    } else {
        None
    }
}

/// One digest of the verifier's answer, base64url-decoded and held to the
/// contract of `docs/architecture/measurement-length.md`: 32 or 48 bytes,
/// taken whole. Anything else refuses the enrolment rather than being cut or
/// padded into a value no quote reported.
///
/// # Errors
///
/// [`EnrollmentError::SelfAttestationFailed`] for a value that is not
/// base64url, or that decodes to a length other than 32 or 48.
fn decode_digest(field: &str, encoded: &str) -> Result<Measurement, EnrollmentError> {
    let bytes = occam_shared::crypto::base64url_decode(encoded).map_err(|e| {
        EnrollmentError::SelfAttestationFailed {
            reason: format!("invalid {field}: {e}"),
        }
    })?;
    Measurement::from_bytes(&bytes).map_err(|e| EnrollmentError::SelfAttestationFailed {
        reason: format!("{field} is not a 32- or 48-byte digest: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        classify, decode_digest, response_code_of, tcb_sentence_of, Refusal, VerifierClient, TCB_REFUSED_REASON,
        VERIFIER_AUDIT_UNAVAILABLE_REASON, VERIFIER_UNAVAILABLE_REASON,
    };
    use crate::enrollment::QuoteVerifier as _;
    use crate::testutil::{stub_verifier, verifier_error_body as verifier_body};
    use occam_shared::errors::EnrollmentError;
    use occam_shared::types::{OccamErrorCode, TeeType};

    /// 2026-12-08: the sentence is read back from the reason whole, the
    /// verifier-svc answer behind it (its request id) left to the log; a
    /// reason carrying the raw answer alone, or another class, has none.
    #[test]
    fn the_tcb_sentence_is_read_back_without_the_verifiers_answer() {
        use occam_shared::tcb_refusal::{TcbRefusal, TcbRefusalCause};
        let sentence =
            TcbRefusal::new(occam_shared::TcbStatus::OutOfDate, TcbRefusalCause::IntelVerdict).sentence();
        let reason = format!(
            "{TCB_REFUSED_REASON}{sentence} | verifier-svc returned 400 Bad Request: {{\"request_id\":\"7b7d\"}}"
        );
        assert_eq!(tcb_sentence_of(&reason), Some(sentence.as_str()));
        assert_eq!(tcb_sentence_of(&format!("{TCB_REFUSED_REASON}{sentence}")), Some(sentence.as_str()));
        assert_eq!(
            tcb_sentence_of(&format!("{TCB_REFUSED_REASON}verifier-svc returned 400 Bad Request: {{}}")),
            None
        );
        assert_eq!(tcb_sentence_of(&sentence), None, "no prefix, not a TCB refusal");
    }

    /// ISS-3 (GitHub issue #3): verifier-svc's answer is read by its status
    /// and its code. A TCB refusal is not a bad quote, and a fault of the
    /// service is neither: until then every one of these was 400
    /// `OCCAM_ERR_001` "Quote verification failed" for the agent.
    #[test]
    fn verifier_answers_are_read_by_status_and_code() {
        let unavailable = Refusal::Unavailable(OccamErrorCode::KmsUnavailable);
        let audit = Refusal::Unavailable(OccamErrorCode::AuditUnavailable);
        let cases: [(u16, String, Refusal); 11] = [
            (400, verifier_body("Verification failed", "OCCAM_ERR_008"), Refusal::Tcb),
            (400, verifier_body("Verification failed", "OCCAM_ERR_001"), Refusal::Quote),
            (400, verifier_body("Verification failed", "OCCAM_ERR_009"), Refusal::Quote),
            (400, "not json".to_owned(), Refusal::Quote),
            (400, verifier_body("Verification failed", "OCCAM_ERR_012"), unavailable),
            (400, verifier_body("Verification failed", "OCCAM_ERR_016"), audit),
            (503, verifier_body("Audit unavailable", "OCCAM_ERR_016"), audit),
            (503, verifier_body("GPU verifier unavailable", "OCCAM_ERR_012"), unavailable),
            (500, String::new(), unavailable),
            (401, String::new(), unavailable),
            (422, "Failed to deserialize the JSON body".to_owned(), unavailable),
        ];
        for (status, body, want) in cases {
            assert_eq!(classify(status, &body), want, "{status} {body}");
        }
        // A code this build does not know reads as none: the quote's, at 400.
        assert_eq!(
            classify(400, &verifier_body("Verification failed", "OCCAM_ERR_999")),
            Refusal::Quote
        );
    }

    /// The three prefixes this module writes are read back as their codes,
    /// and no other reason of a `SelfAttestationFailed` is: each keeps
    /// `OCCAM_ERR_001`, with its own sentence where it has one.
    #[test]
    fn the_reasons_written_here_are_read_back_and_no_other() {
        let detail = "verifier-svc returned 400 Bad Request: {\"error_code\":\"OCCAM_ERR_008\"}";
        assert_eq!(
            response_code_of(&format!("{TCB_REFUSED_REASON}{detail}")),
            Some(OccamErrorCode::TcbNonCompliant)
        );
        assert_eq!(
            response_code_of(&format!("{VERIFIER_UNAVAILABLE_REASON}{detail}")),
            Some(OccamErrorCode::KmsUnavailable)
        );
        assert_eq!(
            response_code_of(&format!("{VERIFIER_AUDIT_UNAVAILABLE_REASON}{detail}")),
            Some(OccamErrorCode::AuditUnavailable)
        );
        let refused_type = occam_shared::tee_type_refusal::refusal(TeeType::AmdMi300x)
            .expect("AMD_MI300X is refused");
        let mut others = vec![
            // A quote refusal keeps the text it had, which names the code
            // verifier-svc answered: still no prefix of this module's.
            detail.to_owned(),
            crate::enrollment::EMPTY_ENCRYPTION_KEY_MESSAGE.to_owned(),
            refused_type,
            "empty quote".to_owned(),
            "quote verification returned invalid".to_owned(),
            "encryption_pubkey is not a valid P-256 point".to_owned(),
        ];
        others.extend(
            [
                crate::enrollment::BootstrapTokenError::Invalid,
                crate::enrollment::BootstrapTokenError::MissingExp,
                crate::enrollment::BootstrapTokenError::MissingJti,
                crate::enrollment::BootstrapTokenError::Expired,
            ]
            .map(|e| e.reason().to_owned()),
        );
        for reason in others {
            assert_eq!(response_code_of(&reason), None, "{reason}");
        }
    }

    /// The reason of a refused `verify_quote`.
    async fn refused_reason(base_url: &str) -> String {
        match VerifierClient::new(base_url)
            .verify_quote(&[1, 2, 3], TeeType::Tdx, &[7u8; 64])
            .await
        {
            Err(EnrollmentError::SelfAttestationFailed { reason }) => reason,
            other => panic!("expected a SelfAttestationFailed, got {other:?}"),
        }
    }

    /// The real client against a stub verifier-svc over HTTP: each answer
    /// leaves with the prefix of its class, the TCB refusal still naming
    /// `OCCAM_ERR_008` for the operator's log, a quote refusal with none,
    /// and a verifier nobody listens for as the service's fault.
    #[tokio::test]
    async fn verify_quote_reads_a_stub_verifier() {
        let tcb = refused_reason(
            &stub_verifier(400, verifier_body("Verification failed", "OCCAM_ERR_008")).await,
        )
        .await;
        assert!(tcb.starts_with(TCB_REFUSED_REASON), "{tcb}");
        assert!(tcb.contains("\"error_code\":\"OCCAM_ERR_008\""), "{tcb}");

        let audit = refused_reason(
            &stub_verifier(503, verifier_body("Audit unavailable", "OCCAM_ERR_016")).await,
        )
        .await;
        assert!(audit.starts_with(VERIFIER_AUDIT_UNAVAILABLE_REASON), "{audit}");

        let fault = refused_reason(&stub_verifier(500, String::new()).await).await;
        assert!(fault.starts_with(VERIFIER_UNAVAILABLE_REASON), "{fault}");

        let quote = refused_reason(
            &stub_verifier(400, verifier_body("Verification failed", "OCCAM_ERR_001")).await,
        )
        .await;
        assert!(quote.starts_with("verifier-svc returned 400"), "{quote}");
        assert_eq!(response_code_of(&quote), None, "{quote}");

        let unreachable = refused_reason(&crate::testutil::refused_base_url()).await;
        assert!(unreachable.starts_with(VERIFIER_UNAVAILABLE_REASON), "{unreachable}");

        // And a verified quote is still read as one.
        let measurement = occam_shared::crypto::base64url_encode(&[0x5Au8; 48]);
        let ok = stub_verifier(
            200,
            serde_json::json!({"success": true, "measurement_id": measurement, "signer_id": ""})
                .to_string(),
        )
        .await;
        let verified = VerifierClient::new(&ok)
            .verify_quote(&[1, 2, 3], TeeType::Tdx, &[7u8; 64])
            .await
            .expect("a verified quote");
        assert_eq!(verified.mrenclave.as_bytes(), &[0x5Au8; 48]);
    }

    fn encoded(len: usize) -> String {
        let bytes: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        occam_shared::crypto::base64url_encode(&bytes)
    }

    /// 32 and 48 bytes are taken whole; 31, 33 and 64 are refused, where the
    /// client used to pad or cut every one of them to 32 without a word.
    #[test]
    fn a_digest_of_any_other_length_is_refused_not_cut_or_padded() {
        for len in [32_usize, 48] {
            let m = decode_digest("measurement_id", &encoded(len)).expect("a whole digest");
            assert_eq!(m.len(), len, "{len} bytes must arrive as {len}");
            assert_eq!(
                occam_shared::crypto::base64url_encode(m.as_bytes()),
                encoded(len),
                "every byte, in order"
            );
        }
        for len in [31_usize, 33, 64, 0] {
            assert!(
                decode_digest("measurement_id", &encoded(len)).is_err(),
                "a {len}-byte measurement_id was accepted"
            );
        }
        assert!(decode_digest("signer_id", "not base64url!").is_err());
    }
}
