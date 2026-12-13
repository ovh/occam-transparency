//! Who signs an Attestation Result - an OKMS key, or a key only this TEE holds.
//!
//! ```text
//! OCCAM_RESULT_SIGNER=tee    (default) a P-256 key generated in this guest
//! OCCAM_RESULT_SIGNER=okms             REGION_<region>_JWT_SIGN, in OKMS
//! ```
//!
//! `tee` is the default since 2026-09-28 (the user's decision that day); it
//! was `okms` until then. `okms` is taken only when it is written. A process
//! that is not in an SEV-SNP guest therefore refuses to start unless it is
//! configured: the chart sets `OCCAM_RESULT_SIGNER=okms` on the api-gw pods
//! (`charts/occam/templates/control-plane/api-gw.yaml`), and the
//! decision-plane guests set `tee` in their measured environment. Nothing
//! falls back from one to the other - see "No fallback" below.
//!
//! # Why the second one exists
//!
//! With `okms`, whoever holds this gateway's OKMS credentials can sign a
//! result for evidence nobody verified, and that includes the operator. It is
//! the residual trust `trusting-the-verifier.md` names, and no amount of
//! correctness in `verifier-svc` touches it: the verifier does not sign.
//!
//! With `tee`, the key is generated at startup inside an SEV-SNP guest and
//! never leaves process memory - which is encrypted by the hardware, and that
//! is the whole point. The gateway asks the Secure Processor for a report
//! whose `REPORT_DATA` is [`occam_shared::result_signer_binding`] over the
//! public key, and publishes it at `/.well-known/signer-evidence`. A Relying
//! Party that checks that report against AMD's root, and its `MEASUREMENT`
//! against the published build, knows the key belongs to that code.
//!
//! # What `tee` mode does not prove by itself
//!
//! **That the verifier is in the same guest.** This gateway calls
//! `verifier-svc` and `policy-engine` over HTTP. If those URLs leave the
//! guest, the operator can answer them, and a TEE-held key would then sign
//! whatever the operator said. What rules that out is the measurement: the
//! decision-plane image runs all three services with loopback URLs baked into
//! what SEV-SNP measures. `tee` mode on a pod in Kubernetes is therefore a
//! key with a report and nothing more, and a Relying Party checking the
//! measurement is what tells the two apart. The mode switch is not a claim.
//!
//! **That the database told the truth.** The enclave's tenant, its policy and
//! the policy's content are read from PostgreSQL, which the operator can
//! write. See `attested-decision-plane.md`, which lists every such input and
//! which phase closes it.
//!
//! # One key per boot, one key per guest
//!
//! The key is generated at startup and dies with the process. A result issued
//! before a restart names a `kid` the JWKS no longer carries, and fails to
//! verify - closed, and bounded by the result's `exp`.
//!
//! Several guests may serve at once since 2026-09-24, each with its own key
//! born inside it. Nothing is handed from one guest to another: each records
//! its OWN evidence in `decision_plane_signers` at startup and every minute
//! ([`publish_evidence_forever`]), and any guest then answers
//! `GET /.well-known/signer-evidence?kid=<kid>` for any other seen in the
//! last ten minutes, and lists every such key in its JWKS. Until then two
//! guests behind one Service held two keys and each JWKS carried only its
//! own, so a Relying Party found the key on one request out of two.
//!
//! Serving another guest's evidence from a table the operator can write is
//! safe for one reason, and only that one: the evidence is **self-verifying**.
//! A Relying Party checks the report against AMD's root, its `MEASUREMENT`
//! against a build it trusts and its `REPORT_DATA` against the key. A row the
//! operator forged fails the first check, and a genuine row from a dead guest
//! names a key whose private half died with it. Listing a key in the JWKS is
//! therefore **not** an endorsement of it, and a Relying Party that accepts a
//! JWKS key without its evidence has no attestation at all - exactly as
//! before, when the JWKS came through the operator's ingress anyway.
//!
//! # No fallback
//!
//! `tee` mode that cannot obtain a report refuses to start. Falling back to
//! OKMS would serve a JWKS the Relying Party believes is attested and is not,
//! which is the one outcome worse than either mode.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde::Serialize;

use occam_shared::crypto::{base64url_encode, sha256};
use occam_shared::errors::KmsError;
use occam_shared::kms_client::KmsClient;
use occam_shared::result_signer_binding;
use occam_shared::tcb_baseline::TcbPosture;
use occam_shared::types::KeyRef;

use crate::jwks::{pubkey_to_jwk, Jwk};

/// The environment variable that chooses the signer.
pub const MODE_VAR: &str = "OCCAM_RESULT_SIGNER";

/// Which key signs Attestation Results.
pub enum ResultSigner {
    /// `REGION_<region>_JWT_SIGN` (`KeyRef::jwt_signing`) in OKMS. The only signer until 2026-09-23.
    Okms {
        /// The KMS that holds the key.
        kms: Arc<dyn KmsClient>,
        /// Its reference; also the JWT `kid`.
        key_ref: KeyRef,
    },
    /// A key generated in this SEV-SNP guest, with its evidence.
    ///
    /// Boxed because it carries the whole report and its collateral, and
    /// `clippy::large_enum_variant` refused an enum whose `Okms` arm would
    /// pay for that size too - found by the first clippy run on the server,
    /// 2026-09-23.
    Tee(Box<TeeSigner>),
}

/// Why no signer could be built.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// `OCCAM_RESULT_SIGNER` holds something that is neither mode.
    ///
    /// Refused rather than defaulted: `tee` misspelt as `TEE ` would otherwise
    /// start an OKMS signer while the operator believes the guest signs.
    #[error("{MODE_VAR}={0:?} is neither `okms` nor `tee`")]
    UnknownMode(String),
    /// The random source failed. Nothing to fall back to.
    #[error("no randomness for the result-signing key: {0}")]
    Random(String),
    /// The Secure Processor gave no report; the reason is configfs's own.
    #[error("no SEV-SNP report for the result-signing key: {0}")]
    Report(String),
}

/// The mode `OCCAM_RESULT_SIGNER` names, before any key exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The OKMS key. Only when written.
    Okms,
    /// A key born in this SEV-SNP guest. The default since 2026-09-28.
    Tee,
}

/// Read the mode from the variable's value, `None` when it is unset.
///
/// Unset is `tee` since 2026-09-28; it was `okms` until then. A signer that
/// defaults to the key the operator can use is a default that keeps the
/// operator able to sign, so the stronger mode is what silence means and the
/// weaker one has to be asked for. An empty or unknown value is refused, as
/// before: `tee` misspelt must not start some other signer.
///
/// # Errors
///
/// [`SignerError::UnknownMode`] for any value but `okms` and `tee`.
pub fn mode_of(value: Option<&str>) -> Result<Mode, SignerError> {
    match value {
        None | Some("tee") => Ok(Mode::Tee),
        Some("okms") => Ok(Mode::Okms),
        Some(other) => Err(SignerError::UnknownMode(other.to_owned())),
    }
}

impl ResultSigner {
    /// Build the signer `OCCAM_RESULT_SIGNER` asks for - `tee` when unset.
    ///
    /// # Errors
    ///
    /// [`SignerError`] if the variable names no mode, or if `tee` cannot get
    /// its key or its report - which is what an unconfigured process outside
    /// an SEV-SNP guest gets: it stops, naming the configfs step that failed.
    /// There is no fallback between the two.
    pub fn from_env(kms: Arc<dyn KmsClient>, region: &str) -> Result<Self, SignerError> {
        match mode_of(std::env::var(MODE_VAR).ok().as_deref())? {
            Mode::Okms => Ok(Self::Okms {
                kms,
                key_ref: KeyRef::jwt_signing(region),
            }),
            Mode::Tee => Ok(Self::Tee(Box::new(TeeSigner::generate()?))),
        }
    }

    /// The `kid` a result signed now carries.
    #[must_use]
    pub fn kid(&self) -> &str {
        match self {
            Self::Okms { key_ref, .. } => key_ref.as_str(),
            Self::Tee(t) => &t.kid,
        }
    }

    /// Sign a JWS signing input. Returns the signature in whatever encoding
    /// the signer produced; the JWT emitter normalises it to `r ‖ s`.
    ///
    /// # Errors
    ///
    /// [`KmsError`] from OKMS. The TEE signer cannot fail.
    pub async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, KmsError> {
        match self {
            Self::Okms { kms, key_ref } => kms.sign(key_ref, signing_input).await,
            Self::Tee(t) => Ok(t.sign(signing_input).to_vec()),
        }
    }

    /// The public key as an uncompressed SEC1 point.
    ///
    /// # Errors
    ///
    /// [`KmsError`] from OKMS. The TEE signer cannot fail.
    pub async fn public_key_sec1(&self) -> Result<Vec<u8>, KmsError> {
        match self {
            Self::Okms { kms, key_ref } => kms.get_public_key(key_ref).await,
            Self::Tee(t) => Ok(t.public_sec1()),
        }
    }

    /// The evidence for this key, if there is any.
    #[must_use]
    pub const fn evidence(&self) -> Option<&SignerEvidence> {
        match self {
            Self::Okms { .. } => None,
            Self::Tee(t) => Some(&t.evidence),
        }
    }

    /// This guest's own SEV-SNP measurement, lowercase hex, once
    /// `verifier-svc` has verified its report (the collateral fetched for the
    /// evidence); `None` in `okms` mode and before that first verification.
    ///
    /// Read by `rest::dp_bundle` (2026-10-30): the decision plane in service
    /// is, for a guest, the guest itself.
    #[must_use]
    pub fn own_measurement(&self) -> Option<String> {
        match self {
            Self::Okms { .. } => None,
            Self::Tee(t) => t
                .collateral
                .get()
                .and_then(|c| c.measurement.as_deref())
                .map(str::to_ascii_lowercase),
        }
    }

    /// Each live decision-plane guest's firmware posture (TCB-POSTURE P3b),
    /// for the discovery document; `None` in `okms` mode, where no guest
    /// signs. See [`TeeSigner::guest_postures`].
    pub async fn guest_postures(
        &self,
        db: &sqlx::PgPool,
        http: &reqwest::Client,
        verifier_svc_url: &str,
    ) -> Option<Vec<GuestPosture>> {
        match self {
            Self::Okms { .. } => None,
            Self::Tee(t) => Some(t.guest_postures(db, http, verifier_svc_url).await),
        }
    }

    /// `okms` or `tee`, for the discovery document.
    #[must_use]
    pub const fn mode(&self) -> &'static str {
        match self {
            Self::Okms { .. } => "okms",
            Self::Tee(_) => "tee",
        }
    }
}

/// A P-256 key that exists only in this process, and the report over it.
pub struct TeeSigner {
    /// `p256`'s signing key zeroizes on drop.
    key: SigningKey,
    /// RFC 7638 thumbprint of the public JWK.
    kid: String,
    /// What `/.well-known/signer-evidence` serves, less the collateral.
    evidence: SignerEvidence,
    /// The VCEK and ASK/ARK chain that verify `evidence.report`, obtained
    /// from `verifier-svc` on the first request and kept for the life of the
    /// key - they are the collateral of one report, which never changes.
    collateral: tokio::sync::OnceCell<Collateral>,
    /// Other guests' keys this guest has admitted on their evidence
    /// ([`TeeSigner::peer_key`]): `kid` → (SEC1 point, its report's
    /// posture, when). Positive verdicts only, each for [`PEER_VERDICT_SECS`].
    peers: std::sync::Mutex<std::collections::HashMap<String, PeerVerdict>>,
    /// Live guests [`TeeSigner::guest_postures`] could not admit: `kid` →
    /// when. Read by that function only, for [`REFUSED_PEER_SECS`]
    /// (S-LOW1212, F-4f14ed65a9 of the audit of 2026-12-12): a refusal was
    /// kept nowhere, so each anonymous discovery request asked
    /// `verifier-svc` again about every live guest it refuses. Never read by
    /// [`TeeSigner::peer_key`], whose verdicts are unchanged.
    refused: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

/// A peer admitted: its SEC1 point, its report's posture, when.
type PeerVerdict = (Vec<u8>, Option<TcbPosture>, std::time::Instant);

/// One decision-plane guest's firmware posture (TCB-POSTURE P3b): the
/// `tcb_posture` `verifier-svc` computed when it verified the guest's
/// SEV-SNP report to the AMD root (`POST /collateral/snp`), against the
/// bulletin baseline. Warn only, as a result's posture is; the floor is what
/// refuses. A Relying Party recomputes it from the guest's evidence and the
/// published baseline: this is the operator's reading, not a proof.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GuestPosture {
    /// The guest's key, the `kid` its results and evidence name.
    pub kid: String,
    /// Whether it is the guest that served the document.
    pub this_guest: bool,
    /// Its report's posture; `null` when `verifier-svc` gave none.
    pub tcb_posture: Option<TcbPosture>,
}

/// How long a peer key admitted on its evidence is used without asking
/// `verifier-svc` again. A guest's key lives as long as its process; the
/// re-check bounds how long a key AMD has since revoked could still be used.
pub const PEER_VERDICT_SECS: u64 = 600;

/// How long the discovery document leaves out a live guest it could not
/// admit before asking `verifier-svc` about its report again. Short, so a
/// guest refused while `verifier-svc` was unreachable is listed again soon
/// after; long enough that anonymous discovery requests cost one
/// verification per refused guest a minute, not one each.
pub const REFUSED_PEER_SECS: u64 = 60;

/// Whether another decision-plane guest's key may verify a result here.
///
/// The key is the stored row's JWK, already through [`admit_stored_jwk`];
/// `peer` is what `verifier-svc` answered for that row's report after
/// verifying it to the AMD root (`POST /collateral/snp`); `own_measurement`
/// what it answered for this guest's own report. Admitted only if the report
/// is this very image - every instance of the decision plane is one
/// measurement since 2026-10-03 - and commits to this very key.
///
/// Until 2026-10-03 a listed key was used on its row alone, and a row is
/// what anyone holding the application's database role can write: such a
/// writer could list a key of their own and have a forged result accepted
/// here (audit H1). The evidence is what makes the row safe, and it was not
/// checked.
///
/// # Errors
///
/// Why the key is not admitted, as text, for the log.
pub fn admit_peer(own_measurement: &str, sec1: &[u8], peer: &Collateral) -> Result<(), String> {
    let measurement = peer
        .measurement
        .as_deref()
        .ok_or("verifier-svc returned no measurement for the peer's report")?;
    if !measurement.eq_ignore_ascii_case(own_measurement) {
        return Err(format!(
            "its report is measurement {measurement}, not this guest's {own_measurement}: another image"
        ));
    }
    let report_data = peer
        .report_data
        .as_deref()
        .ok_or("verifier-svc returned no REPORT_DATA for the peer's report")?;
    let report_data = hex::decode(report_data).map_err(|e| format!("REPORT_DATA is not hex: {e}"))?;
    if !result_signer_binding::report_data_binds_key(&report_data, sec1) {
        return Err("its report does not commit to this key".to_string());
    }
    Ok(())
}

/// The AMD certificates a Relying Party verifies the report with.
///
/// Signed by AMD, so carrying them costs nothing: the operator cannot forge
/// one, and a Relying Party pins the ARK and verifies the rest. Carried at all
/// so that a Relying Party does not build a KDS request itself - the part of
/// SEV-SNP this repository has got wrong three times.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Collateral {
    /// The VCEK, DER, base64url.
    pub vcek: String,
    /// ASK then ARK, PEM.
    pub cert_chain: String,
    /// The report's `MEASUREMENT`, hex, **if `verifier-svc` says it**.
    ///
    /// Read by `verifier-svc`, which parsed and verified the report before it
    /// answered, and never here: an offset into AMD's format read a second
    /// time is a second chance to misread it (CLAUDE.md, "the corollary").
    /// `verifier-svc` returns it since 2026-09-24 (`POST /collateral/snp`);
    /// before that the column was NULL for every guest. `None` still means an
    /// older verifier, and the column then keeps what it had. It is
    /// for the operator's listing only and never enters the served document:
    /// a Relying Party reads the measurement from the signed report.
    #[serde(default, skip_serializing)]
    pub measurement: Option<String>,
    /// The report's `REPORT_DATA`, hex, as `verifier-svc` read it from the
    /// report it had just verified. Used only to admit another guest's key
    /// ([`admit_peer`]); never served, for the same reason as `measurement`.
    #[serde(default, skip_serializing)]
    pub report_data: Option<String>,
    /// The report's firmware posture as `verifier-svc` computed it when it
    /// verified the report (TCB-POSTURE P3b); `None` from an older verifier.
    /// Published in the discovery document ([`GuestPosture`]), never in the
    /// evidence document, which a Relying Party verifies itself.
    #[serde(default, skip_serializing)]
    pub tcb_posture: Option<TcbPosture>,
}

/// The document a Relying Party checks before trusting the key.
///
/// Deliberately **no parsed field of the report** - no `measurement`, no
/// `report_data`. Reading them would be this service's second reading of
/// AMD's format (`verifier-svc` has the first), and a Relying Party must read
/// them from the signed report anyway: a field beside the report is a field
/// the operator could have written.
#[derive(Debug, Clone, Serialize)]
pub struct SignerEvidence {
    /// The binding scheme: [`result_signer_binding::DOMAIN`], without its NUL.
    pub binding: &'static str,
    /// Which TEE produced `report`.
    pub tee_type: &'static str,
    /// Equal to `jwk.kid`, and to the `kid` of every result this key signs.
    pub kid: String,
    /// The public key the report commits to.
    pub jwk: Jwk,
    /// The raw SEV-SNP report, base64url, exactly as the Secure Processor
    /// returned it.
    pub report: String,
    /// When the key was generated. Informative; the report carries no time.
    pub generated_at: DateTime<Utc>,
}

impl TeeSigner {
    /// Generate the key and obtain the report over it.
    ///
    /// # Errors
    ///
    /// [`SignerError::Random`] or [`SignerError::Report`], each carrying the
    /// underlying reason in its text.
    pub fn generate() -> Result<Self, SignerError> {
        let key = random_signing_key()?;
        let sec1 = sec1_of(&key);
        let report_data = result_signer_binding::report_data_for_key(&sec1)
            .map_err(|e| SignerError::Report(e.to_string()))?;
        let report = occam_shared::tsm_report::snp_report(&report_data)
            .map_err(|e| SignerError::Report(e.to_string()))?;
        Ok(Self::assemble(key, &report, Utc::now()))
    }

    /// Put a key and a report together. Separate from [`Self::generate`] so a
    /// test can build a signer without a Secure Processor.
    pub(crate) fn assemble(key: SigningKey, report: &[u8], generated_at: DateTime<Utc>) -> Self {
        let sec1 = sec1_of(&key);
        let kid = jwk_thumbprint(&sec1);
        let jwk = pubkey_to_jwk(&kid, &sec1);
        let evidence = SignerEvidence {
            binding: domain_text(),
            tee_type: "SEV_SNP",
            kid: kid.clone(),
            jwk,
            report: base64url_encode(report),
            generated_at,
        };
        Self {
            key,
            kid,
            evidence,
            collateral: tokio::sync::OnceCell::new(),
            peers: std::sync::Mutex::new(std::collections::HashMap::new()),
            refused: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Another live guest's key, admitted on its evidence ([`admit_peer`]),
    /// or the reason it is not.
    ///
    /// # Errors
    ///
    /// The reason, as text: no live row for `kid`, a row whose JWK is not the
    /// key its `kid` names, a report `verifier-svc` refuses, another
    /// measurement, a report that does not commit to the key.
    pub async fn peer_key(
        &self,
        db: &sqlx::PgPool,
        http: &reqwest::Client,
        verifier_svc_url: &str,
        kid: &str,
    ) -> Result<Vec<u8>, String> {
        self.admitted_peer(db, http, verifier_svc_url, kid).await.map(|(sec1, _)| sec1)
    }

    /// [`Self::peer_key`], with the posture of the peer's report.
    async fn admitted_peer(
        &self,
        db: &sqlx::PgPool,
        http: &reqwest::Client,
        verifier_svc_url: &str,
        kid: &str,
    ) -> Result<(Vec<u8>, Option<TcbPosture>), String> {
        if let Some(admitted) = self.cached_peer(kid) {
            return Ok(admitted);
        }
        let own = self
            .collateral
            .get_or_try_init(|| fetch_collateral(http, verifier_svc_url, &self.evidence.report))
            .await?;
        let own_measurement = own
            .measurement
            .as_deref()
            .ok_or("verifier-svc returned no measurement for this guest's own report")?;
        let doc = live_evidence(db, kid)
            .await
            .map_err(|e| format!("decision_plane_signers: {e}"))?
            .ok_or("no live evidence for this kid")?;
        let jwk: Jwk = doc
            .get("jwk")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or("the evidence carries no readable jwk")?;
        let jwk = admit_stored_jwk(kid, jwk).ok_or("the stored JWK is not the key its kid names")?;
        let sec1 = sec1_of_listed(kid, std::slice::from_ref(&jwk)).ok_or("the stored JWK is not a P-256 point")?;
        let report = doc
            .get("report")
            .and_then(serde_json::Value::as_str)
            .ok_or("the evidence carries no report")?;
        let peer = fetch_collateral(http, verifier_svc_url, report).await?;
        admit_peer(own_measurement, &sec1, &peer)?;
        if let Ok(mut peers) = self.peers.lock() {
            peers.insert(kid.to_string(), (sec1.clone(), peer.tcb_posture.clone(), std::time::Instant::now()));
        }
        Ok((sec1, peer.tcb_posture))
    }

    fn cached_peer(&self, kid: &str) -> Option<(Vec<u8>, Option<TcbPosture>)> {
        // Copied out under the lock and the lock released at once
        // (clippy::significant_drop_tightening).
        let found = self.peers.lock().ok()?.get(kid).cloned();
        let (sec1, posture, at) = found?;
        (at.elapsed().as_secs() < PEER_VERDICT_SECS).then_some((sec1, posture))
    }

    /// This guest's posture first, then each other live guest's that this
    /// guest admits on its evidence ([`admit_peer`]: this very image, its
    /// report committing to its key), oldest first (TCB-POSTURE P3b).
    ///
    /// Never an error: a guest whose report cannot be verified now, or that
    /// is another image, is left out and logged, and this guest's own
    /// posture is `null` while its collateral cannot be fetched. Each
    /// verdict is the one [`Self::peer_key`] keeps, so a peer's report is
    /// asked of `verifier-svc` at most once per [`PEER_VERDICT_SECS`]; a
    /// peer this function could not admit is left out without asking again
    /// for [`REFUSED_PEER_SECS`] (S-LOW1212).
    pub async fn guest_postures(
        &self,
        db: &sqlx::PgPool,
        http: &reqwest::Client,
        verifier_svc_url: &str,
    ) -> Vec<GuestPosture> {
        let own = self
            .collateral
            .get_or_try_init(|| fetch_collateral(http, verifier_svc_url, &self.evidence.report))
            .await
            .ok()
            .and_then(|c| c.tcb_posture.clone());
        let mut out = vec![GuestPosture { kid: self.kid.clone(), this_guest: true, tcb_posture: own }];
        let live = match live_jwks(db).await {
            Ok(live) => live,
            Err(e) => {
                tracing::warn!(error = %e, "guest postures: decision_plane_signers unreadable; this guest's alone");
                return out;
            }
        };
        for jwk in live.iter().filter(|j| j.kid != self.kid) {
            if self.refused_lately(&jwk.kid, std::time::Instant::now()) {
                continue;
            }
            match self.admitted_peer(db, http, verifier_svc_url, &jwk.kid).await {
                Ok((_, tcb_posture)) => {
                    out.push(GuestPosture { kid: jwk.kid.clone(), this_guest: false, tcb_posture });
                }
                Err(reason) => {
                    self.note_refusal(&jwk.kid, std::time::Instant::now());
                    tracing::warn!(kid = %jwk.kid, %reason, "guest postures: a live guest not admitted; left out");
                }
            }
        }
        out
    }

    /// Whether [`Self::guest_postures`] refused `kid` less than
    /// [`REFUSED_PEER_SECS`] before `now`.
    fn refused_lately(&self, kid: &str, now: std::time::Instant) -> bool {
        let at = self.refused.lock().ok().and_then(|r| r.get(kid).copied());
        at.is_some_and(|at| now.saturating_duration_since(at).as_secs() < REFUSED_PEER_SECS)
    }

    /// Keep `kid`'s refusal, dropping those past [`REFUSED_PEER_SECS`] so
    /// the map holds no more than the live rows refused lately.
    fn note_refusal(&self, kid: &str, now: std::time::Instant) {
        if let Ok(mut refused) = self.refused.lock() {
            refused.retain(|_, at| now.saturating_duration_since(*at).as_secs() < REFUSED_PEER_SECS);
            refused.insert(kid.to_string(), now);
        }
    }

    /// The evidence document with its collateral, fetching the collateral
    /// from `verifier-svc` the first time.
    ///
    /// `verifier-svc` verifies the report before it answers, so a report the
    /// Secure Processor did not sign gets no collateral here, and the
    /// document is refused rather than served incomplete.
    ///
    /// # Errors
    ///
    /// The reason, as text, if `verifier-svc` is unreachable or refuses.
    pub async fn document(
        &self,
        http: &reqwest::Client,
        verifier_svc_url: &str,
    ) -> Result<serde_json::Value, String> {
        let collateral = self
            .collateral
            .get_or_try_init(|| fetch_collateral(http, verifier_svc_url, &self.evidence.report))
            .await?;
        let mut doc = serde_json::to_value(&self.evidence).map_err(|e| e.to_string())?;
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("vcek".into(), collateral.vcek.clone().into());
            obj.insert("cert_chain".into(), collateral.cert_chain.clone().into());
        }
        Ok(doc)
    }

    /// This key's `kid`, the RFC 7638 thumbprint of its JWK.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Record this guest's evidence, collateral included, in
    /// `decision_plane_signers`, so the other guests can serve it.
    ///
    /// The whole document, and only once it is whole: a row without its
    /// collateral would be served by another guest as evidence a Relying
    /// Party cannot check.
    ///
    /// # Errors
    ///
    /// The reason, as text: no collateral yet, or the database refused.
    pub async fn record(
        &self,
        db: &sqlx::PgPool,
        http: &reqwest::Client,
        verifier_svc_url: &str,
    ) -> Result<(), String> {
        let doc = self.document(http, verifier_svc_url).await?;
        let measurement = self.collateral.get().and_then(|c| c.measurement.clone());
        record_evidence(db, &self.kid, &doc, measurement.as_deref())
            .await
            .map_err(|e| format!("decision_plane_signers: {e}"))
    }

    /// ES256 over `signing_input`. `p256` hashes with SHA-256 itself, exactly
    /// as the OKMS ES256 operation does - see the double-hash note in `jwt`.
    fn sign(&self, signing_input: &[u8]) -> [u8; 64] {
        let signature: Signature = self.key.sign(signing_input);
        let mut out = [0u8; 64];
        out.copy_from_slice(&signature.to_bytes());
        out
    }

    fn public_sec1(&self) -> Vec<u8> {
        sec1_of(&self.key)
    }
}

/// Ask `verifier-svc` for the collateral that verifies `report_b64url`.
async fn fetch_collateral(
    http: &reqwest::Client,
    verifier_svc_url: &str,
    report_b64url: &str,
) -> Result<Collateral, String> {
    let report = occam_shared::crypto::base64url_decode(report_b64url)
        .map_err(|e| format!("the stored report is not base64url: {e}"))?;
    let url = format!("{}/collateral/snp", verifier_svc_url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .json(&serde_json::json!({ "report": report }))
        .send()
        .await
        .map_err(|e| format!("verifier-svc unreachable at {url}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("verifier-svc answered {status} for its own guest's report: {body}"));
    }
    resp.json::<Collateral>()
        .await
        .map_err(|e| format!("verifier-svc's collateral answer is unreadable: {e}"))
}

fn sec1_of(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec()
}

/// A scalar from the OS random source. A 32-byte string is a valid P-256
/// scalar unless it is zero or at least the group order, so the loop runs
/// once with overwhelming probability; it is bounded anyway.
fn random_signing_key() -> Result<SigningKey, SignerError> {
    for _ in 0..8 {
        let mut scalar = zeroize::Zeroizing::new([0u8; 32]);
        occam_shared::crypto::fill_random(scalar.as_mut())
            .map_err(|e| SignerError::Random(e.to_string()))?;
        if let Ok(key) = SigningKey::from_bytes(&(*scalar).into()) {
            return Ok(key);
        }
    }
    Err(SignerError::Random(
        "eight consecutive draws were not a valid P-256 scalar".to_owned(),
    ))
}

/// RFC 7638: SHA-256 over the JWK's required members, lexicographic, no
/// whitespace. A Relying Party can recompute it from the JWK alone, which is
/// what makes it a better `kid` than a name this service invents.
fn jwk_thumbprint(sec1: &[u8]) -> String {
    thumbprint_of_coordinates(&base64url_encode(&sec1[1..33]), &base64url_encode(&sec1[33..65]))
}

/// The same thumbprint, from the JWK's own `x` and `y`. One function for both
/// directions, so the `kid` a guest publishes and the check another guest
/// applies to a stored row cannot drift apart.
fn thumbprint_of_coordinates(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    base64url_encode(&sha256(canonical.as_bytes()))
}

// =============================================================================
// Several guests: decision_plane_signers
// =============================================================================

/// How long after its last record a guest's evidence is still served, and
/// its key still listed. Ten heartbeats: a guest that stopped is dropped
/// within ten minutes, and one slow minute drops nothing.
pub const SIGNER_LIVENESS_SECS: i64 = 600;

/// How often a `tee` gateway records its evidence once it has succeeded.
const RECORD_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// How often it retries before the first success. The guest's own
/// `verifier-svc` starts beside it and needs AMD KDS for the VCEK, so the
/// first attempts are expected to fail, and a minute of waiting each time
/// would keep a new guest out of every other guest's JWKS for no reason.
const RETRY_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether `kid` has the shape of an RFC 7638 SHA-256 thumbprint: 43
/// characters of unpadded base64url. Anything else is answered 404 without
/// reaching the database.
#[must_use]
pub fn is_kid(kid: &str) -> bool {
    kid.len() == 43
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A key read back from `decision_plane_signers`, admitted to the JWKS only
/// if it is the key its row says it is.
///
/// The row's `kid` must be the thumbprint of the JWK's own coordinates, and
/// the JWK must be ES256 on P-256. This does not make the key trustworthy -
/// only its evidence can - but it stops a row whose `kid` names one key and
/// whose JWK is another from being served as either.
#[must_use]
pub fn admit_stored_jwk(row_kid: &str, jwk: Jwk) -> Option<Jwk> {
    let shaped = jwk.kty == "EC" && jwk.crv == "P-256" && jwk.alg == "ES256" && jwk.use_ == "sig";
    (shaped && jwk.kid == row_kid && thumbprint_of_coordinates(&jwk.x, &jwk.y) == row_kid)
        .then_some(jwk)
}

/// The uncompressed SEC1 point of the listed key named `kid`, if one is.
///
/// For verifying a result another guest signed: each decision-plane guest has
/// its own key, and a result is presented to whichever guest the Service
/// picks. `listed` is [`live_jwks`], every entry of which already passed
/// [`admit_stored_jwk`] (its `kid` is its own thumbprint).
#[must_use]
pub fn sec1_of_listed(kid: &str, listed: &[Jwk]) -> Option<Vec<u8>> {
    let jwk = listed.iter().find(|j| j.kid == kid)?;
    let x = occam_shared::crypto::base64url_decode(&jwk.x).ok()?;
    let y = occam_shared::crypto::base64url_decode(&jwk.y).ok()?;
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Some(point)
}

/// Upsert one guest's evidence.
///
/// Bound as text and cast to JSONB in SQL: the workspace's sqlx has no `json`
/// feature, and adding one changes `Cargo.lock` for every crate.
async fn record_evidence(
    db: &sqlx::PgPool,
    kid: &str,
    doc: &serde_json::Value,
    measurement: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO decision_plane_signers (kid, evidence, measurement) \
         VALUES ($1, $2::text::jsonb, $3) \
         ON CONFLICT (kid) DO UPDATE \
            SET evidence     = EXCLUDED.evidence, \
                measurement  = COALESCE(EXCLUDED.measurement, decision_plane_signers.measurement), \
                last_seen_at = NOW()",
    )
    .bind(kid)
    .bind(doc.to_string())
    .bind(measurement)
    .execute(db)
    .await
    .map(|_| ())
}

/// The stored evidence of a guest seen in the last [`SIGNER_LIVENESS_SECS`].
///
/// # Errors
///
/// The database's.
pub async fn live_evidence(
    db: &sqlx::PgPool,
    kid: &str,
) -> Result<Option<serde_json::Value>, sqlx::Error> {
    let row: Option<String> = sqlx::query_scalar(
        "SELECT evidence::text FROM decision_plane_signers \
         WHERE kid = $1 AND last_seen_at > NOW() - ($2::text || ' seconds')::interval",
    )
    .bind(kid)
    .bind(SIGNER_LIVENESS_SECS.to_string())
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(|text| serde_json::from_str(&text).ok()))
}

/// The keys of every guest seen in the last [`SIGNER_LIVENESS_SECS`], oldest
/// first, each passed through [`admit_stored_jwk`].
///
/// # Errors
///
/// The database's.
pub async fn live_jwks(db: &sqlx::PgPool) -> Result<Vec<Jwk>, sqlx::Error> {
    // The JWK text is nullable: a row without one must drop that row, not
    // fail the query and with it every other guest's key.
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT kid, (evidence->'jwk')::text FROM decision_plane_signers \
         WHERE last_seen_at > NOW() - ($1::text || ' seconds')::interval \
         ORDER BY created_at",
    )
    .bind(SIGNER_LIVENESS_SECS.to_string())
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(kid, text)| {
            let jwk = serde_json::from_str::<Jwk>(text.as_deref()?).ok()?;
            let admitted = admit_stored_jwk(&kid, jwk);
            if admitted.is_none() {
                tracing::warn!(%kid, "decision_plane_signers: a row whose JWK is not the key its kid names; not listed");
            }
            admitted
        })
        .collect())
}

/// Record this guest's evidence now and every minute, for as long as the
/// process lives. Returns at once in `okms` mode, which has no evidence.
///
/// Spawned by `main`. Never fatal: a guest that cannot record still serves
/// its own evidence and signs; it is only missing from the other guests'
/// answers, and says so in its log every time.
pub async fn publish_evidence_forever(
    signer: Arc<ResultSigner>,
    db: sqlx::PgPool,
    http: reqwest::Client,
    verifier_svc_url: String,
) {
    let ResultSigner::Tee(tee) = signer.as_ref() else {
        return;
    };
    let mut recorded = false;
    loop {
        let wait = match tee.record(&db, &http, &verifier_svc_url).await {
            Ok(()) => {
                if !recorded {
                    tracing::info!(kid = %tee.kid, "signer evidence recorded; every live guest now serves it");
                    recorded = true;
                }
                RECORD_EVERY
            }
            Err(reason) => {
                tracing::warn!(kid = %tee.kid, %reason, "signer evidence not recorded; the other guests do not list this key");
                if recorded { RECORD_EVERY } else { RETRY_EVERY }
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// The domain tag as text, without the NUL that terminates it in the hash.
fn domain_text() -> &'static str {
    let d = result_signer_binding::DOMAIN;
    std::str::from_utf8(&d[..d.len() - 1]).unwrap_or("occam/result-signer/v1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier as _;

    fn fixed_key() -> SigningKey {
        let scalar = [0x2au8; 32];
        SigningKey::from_bytes(&scalar.into()).expect("a valid P-256 scalar")
    }

    fn a_signer() -> TeeSigner {
        TeeSigner::assemble(fixed_key(), &[0xABu8; 1184], Utc::now())
    }

    /// A result signed by another guest is verified under that guest's key,
    /// read from the listing, and under nothing else. Until 2026-09-24 the
    /// release handler used only its own key, so with two guests a result
    /// signed by one and presented to the other was refused 403 - measured
    /// on the reference host, the agent's secret claim failing one time in two.
    #[test]
    fn a_listed_key_is_the_point_it_publishes() {
        let s = a_signer();
        let listed = vec![s.evidence.jwk.clone()];
        assert_eq!(sec1_of_listed(&s.kid, &listed), Some(s.public_sec1()));
        assert_eq!(sec1_of_listed("not-a-listed-kid", &listed), None);
        let mut short = s.evidence.jwk.clone();
        short.x = base64url_encode(&[1u8; 31]);
        assert_eq!(sec1_of_listed(&s.kid, &[short]), None);
    }

    #[test]
    fn the_kid_is_the_rfc7638_thumbprint_of_the_published_jwk() {
        let s = a_signer();
        let jwk = &s.evidence.jwk;
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk.x, jwk.y
        );
        assert_eq!(s.kid, base64url_encode(&sha256(canonical.as_bytes())));
        assert_eq!(jwk.kid, s.kid);
        assert_eq!(s.evidence.kid, s.kid);
    }

    /// The `kid` and the binding for a fixed key, computed by the Python SDK
    /// (`occam.signer_evidence`) - an implementation that shares no code with
    /// this one. If these two constants and this crate disagree, a Relying
    /// Party using the SDK refuses every result this signer issues.
    #[test]
    fn the_kid_and_binding_agree_with_the_independent_python_implementation() {
        let s = a_signer();
        assert_eq!(s.kid, "zBC1q2ScNKSiFJvxAf7YnZhnPdunG3TN4K-053uRGlI");
        let binding = result_signer_binding::report_data_for_key(&s.public_sec1()).unwrap();
        let hex = binding.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        assert_eq!(
            hex,
            concat!(
                "8a5f84317b20c1a38efaceefc98d0ca49d6edb9ce40ad1916fcbd2c8ab67c14b",
                "cee34df46ed5c66d18579dc0b41c2655c14823a24fdb5d545059ac1b0d09e8b2",
            )
        );
    }

    /// DEMO-VER-01: the common fixture of the binding, written outside the
    /// three implementations by `tools/testdata/result-signer-binding-vectors.py`
    /// and read also by the SDK and the demo page's `node --test` suite: each
    /// accepted vector's binding and `kid`, and each refused JWK refused.
    #[test]
    fn the_binding_and_kid_hold_to_the_common_fixture() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../shared/tests/fixtures/result_signer_binding.json"
        );
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let fixture: serde_json::Value = serde_json::from_str(&text).expect("the fixture is JSON");
        let hex = |b: &[u8]| {
            b.iter().fold(String::new(), |mut s, x| {
                use std::fmt::Write as _;
                let _ = write!(s, "{x:02x}");
                s
            })
        };
        let accepted = fixture["accepted"].as_array().expect("accepted vectors");
        assert_eq!(accepted.len(), 3);
        for v in accepted {
            let x = occam_shared::crypto::base64url_decode(v["jwk"]["x"].as_str().unwrap()).unwrap();
            let y = occam_shared::crypto::base64url_decode(v["jwk"]["y"].as_str().unwrap()).unwrap();
            let rd = result_signer_binding::report_data_for_coordinates(&x, &y).expect("a 32-byte pair");
            assert_eq!(hex(&rd), v["report_data_hex"].as_str().unwrap(), "{}", v["name"]);
            assert_eq!(
                thumbprint_of_coordinates(v["jwk"]["x"].as_str().unwrap(), v["jwk"]["y"].as_str().unwrap()),
                v["kid"].as_str().unwrap(),
                "{}",
                v["name"]
            );
        }
        for v in fixture["refused"].as_array().expect("refused JWKs") {
            let jwk = &v["jwk"];
            let x = occam_shared::crypto::base64url_decode(jwk["x"].as_str().unwrap()).unwrap();
            let y = occam_shared::crypto::base64url_decode(jwk["y"].as_str().unwrap()).unwrap();
            let shaped = jwk["kty"] == "EC" && jwk["crv"] == "P-256";
            assert!(
                !shaped || result_signer_binding::report_data_for_coordinates(&x, &y).is_err(),
                "{} was bound",
                v["name"]
            );
        }
    }

    #[test]
    fn a_tee_signature_verifies_under_the_published_key() {
        let s = a_signer();
        let sig = s.sign(b"header.payload");
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&s.public_sec1()).unwrap();
        let sig = Signature::from_slice(&sig).unwrap();
        assert!(vk.verify(b"header.payload", &sig).is_ok());
        assert!(vk.verify(b"header.payloaD", &sig).is_err());
    }

    #[test]
    fn the_binding_name_is_the_domain_without_its_terminator() {
        assert_eq!(domain_text(), "occam/result-signer/v1");
    }

    /// The report goes out byte for byte. The Relying Party verifies AMD's
    /// signature over exactly these bytes, so any re-encoding breaks it.
    #[test]
    fn the_report_is_published_unaltered() {
        let report: Vec<u8> = (0..=255u8).cycle().take(1184).collect();
        let s = TeeSigner::assemble(fixed_key(), &report, Utc::now());
        assert_eq!(
            occam_shared::crypto::base64url_decode(&s.evidence.report).unwrap(),
            report
        );
    }

    /// Silence means `tee` since 2026-09-28; `okms` only when written; and
    /// anything else - empty, misspelt, another case - stops the process
    /// rather than choosing for it.
    #[test]
    fn an_unset_mode_is_tee_and_okms_must_be_written() {
        assert_eq!(mode_of(None).unwrap(), Mode::Tee);
        assert_eq!(mode_of(Some("tee")).unwrap(), Mode::Tee);
        assert_eq!(mode_of(Some("okms")).unwrap(), Mode::Okms);
        for bad in ["", "TEE", "tee ", "OKMS", "kms"] {
            assert!(
                matches!(mode_of(Some(bad)), Err(SignerError::UnknownMode(ref v)) if v == bad),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn an_okms_signer_has_no_evidence_and_says_so() {
        let signer = ResultSigner::Okms {
            kms: Arc::new(occam_shared::kms_client::MockKmsClient::new()),
            key_ref: KeyRef::jwt_signing("test"),
        };
        assert!(signer.evidence().is_none());
        assert_eq!(signer.mode(), "okms");
        assert_eq!(signer.kid(), KeyRef::jwt_signing("test").as_str());
    }

    #[test]
    fn a_kid_is_43_characters_of_base64url_and_nothing_else() {
        let s = a_signer();
        assert!(is_kid(&s.kid));
        assert!(!is_kid(""));
        assert!(!is_kid(&s.kid[..42]), "one character short");
        assert!(!is_kid(&format!("{}=", s.kid)), "padded");
        assert!(!is_kid(&format!("{}'", &s.kid[..42])), "quote");
        assert!(!is_kid(&"/".repeat(43)), "standard base64, not url-safe");
    }

    /// Another guest's row reaches the JWKS only if its `kid` is the
    /// thumbprint of its own JWK.
    #[test]
    fn a_stored_key_is_listed_only_under_its_own_thumbprint() {
        let s = a_signer();
        let jwk = s.evidence.jwk.clone();
        assert!(admit_stored_jwk(&s.kid, jwk.clone()).is_some());

        // The row claims a kid its JWK is not.
        let other = TeeSigner::assemble(random_signing_key().unwrap(), &[0u8; 1184], Utc::now());
        assert!(admit_stored_jwk(&other.kid, jwk.clone()).is_none());

        // The JWK says the right kid but carries other coordinates.
        let mut swapped = jwk.clone();
        swapped.x.clone_from(&other.evidence.jwk.x);
        assert!(admit_stored_jwk(&s.kid, swapped).is_none());

        // Not ES256 on P-256.
        let mut rsa = jwk;
        rsa.kty = "RSA".to_owned();
        assert!(admit_stored_jwk(&s.kid, rsa).is_none());
    }

    /// What another guest stores is what this one serves, so the JWK it
    /// carries must read back as the JWK it was.
    #[test]
    fn the_evidence_jwk_reads_back_as_itself() {
        let s = a_signer();
        let doc = serde_json::to_value(&s.evidence).unwrap();
        let back: Jwk = serde_json::from_value(doc["jwk"].clone()).unwrap();
        assert_eq!(admit_stored_jwk(&s.kid, back).map(|j| j.kid), Some(s.kid.clone()));
    }

    /// The measurement `verifier-svc` may return is kept for the table and
    /// never written into the served document.
    #[test]
    fn the_collateral_measurement_never_reaches_the_document() {
        let c: Collateral = serde_json::from_str(
            r#"{"vcek":"v","cert_chain":"c","measurement":"ab"}"#,
        )
        .unwrap();
        assert_eq!(c.measurement.as_deref(), Some("ab"));
        assert!(serde_json::to_value(&c).unwrap().get("measurement").is_none());
        let without: Collateral = serde_json::from_str(r#"{"vcek":"v","cert_chain":"c"}"#).unwrap();
        assert!(without.measurement.is_none());
    }

    #[test]
    fn random_keys_differ() {
        let a = sec1_of(&random_signing_key().unwrap());
        let b = sec1_of(&random_signing_key().unwrap());
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod refused_peer_tests {
    //! S-LOW1212 (F-4f14ed65a9 of the audit of 2026-12-12): a live guest the
    //! discovery document could not admit is not asked about again for
    //! [`REFUSED_PEER_SECS`].
    use super::*;
    use std::time::{Duration, Instant};

    fn a_signer() -> TeeSigner {
        let key = SigningKey::from_bytes(&[0x2au8; 32].into()).expect("a valid P-256 scalar");
        TeeSigner::assemble(key, &[0xABu8; 1184], Utc::now())
    }

    #[test]
    fn a_refused_guest_is_left_out_for_the_window_then_asked_again() {
        let s = a_signer();
        let t0 = Instant::now();
        assert!(!s.refused_lately("peer", t0), "nothing refused yet");
        s.note_refusal("peer", t0);
        assert!(s.refused_lately("peer", t0), "refused just now");
        assert!(s.refused_lately("peer", t0 + Duration::from_secs(REFUSED_PEER_SECS - 1)));
        assert!(!s.refused_lately("peer", t0 + Duration::from_secs(REFUSED_PEER_SECS)), "asked again after the window");
        assert!(!s.refused_lately("another", t0), "one guest's refusal is not another's");
    }

    #[test]
    fn an_expired_refusal_is_dropped_when_another_is_noted() {
        let s = a_signer();
        let t0 = Instant::now();
        s.note_refusal("old", t0);
        s.note_refusal("new", t0 + Duration::from_secs(REFUSED_PEER_SECS));
        let kept: Vec<String> = s.refused.lock().expect("lock").keys().cloned().collect();
        assert_eq!(kept, vec!["new".to_string()]);
    }

    /// `peer_key` (a result's signer at release) never reads the refusals:
    /// its verdicts are the ones it had before S-LOW1212.
    #[test]
    fn peer_key_does_not_read_the_refusals() {
        let src = include_str!("result_signer.rs");
        let start = src.find("    async fn admitted_peer(").expect("admitted_peer");
        let end = src[start..].find("    fn cached_peer(").expect("cached_peer") + start;
        assert!(!src[start..end].contains("refused_lately"), "admitted_peer must not read the refusals");
    }

    /// The discovery document's loop reads and keeps the refusals.
    #[test]
    fn guest_postures_reads_and_keeps_the_refusals() {
        let src = include_str!("result_signer.rs");
        let end = src.find("    fn refused_lately(").expect("refused_lately");
        let start = src[..end].rfind("    pub async fn guest_postures(").expect("guest_postures");
        let body = &src[start..end];
        assert!(body.contains("if self.refused_lately(&jwk.kid, std::time::Instant::now()) {"), "the loop skips a guest refused lately");
        assert!(body.contains("self.note_refusal(&jwk.kid, std::time::Instant::now());"), "the loop keeps a refusal");
    }
}

#[cfg(test)]
mod admit_peer_tests {
    //! Audit H1, 2026-10-03: a key listed in `decision_plane_signers` is
    //! admitted only on its evidence.
    use super::*;

    fn key_and_point() -> Vec<u8> {
        let key = random_signing_key().expect("a key");
        sec1_of(&key)
    }

    fn peer(measurement: &str, report_data: &[u8]) -> Collateral {
        Collateral {
            vcek: String::new(),
            cert_chain: String::new(),
            measurement: Some(measurement.to_string()),
            report_data: Some(hex::encode(report_data)),
            tcb_posture: None,
        }
    }

    const OWN: &str = "4c0c5069f106fc1353486b20abdae36a14c6e66b8b215aa450c451fa269b9d4e532c6af0494cb984d5fca7034aebcf7e";

    #[test]
    fn a_report_of_this_image_bound_to_the_key_is_admitted() {
        let sec1 = key_and_point();
        let rd = result_signer_binding::report_data_for_key(&sec1).expect("binding");
        assert_eq!(admit_peer(OWN, &sec1, &peer(&OWN.to_uppercase(), &rd)), Ok(()));
    }

    #[test]
    fn a_report_of_another_image_is_refused() {
        let sec1 = key_and_point();
        let rd = result_signer_binding::report_data_for_key(&sec1).expect("binding");
        let other = "00".repeat(48);
        let why = admit_peer(OWN, &sec1, &peer(&other, &rd)).expect_err("another measurement");
        assert!(why.contains("another image"), "{why}");
    }

    #[test]
    fn a_report_bound_to_another_key_is_refused() {
        let sec1 = key_and_point();
        let theirs = key_and_point();
        let rd = result_signer_binding::report_data_for_key(&theirs).expect("binding");
        let why = admit_peer(OWN, &sec1, &peer(OWN, &rd)).expect_err("another key");
        assert!(why.contains("does not commit"), "{why}");
    }

    #[test]
    fn an_answer_without_measurement_or_report_data_is_refused() {
        let sec1 = key_and_point();
        let mut p = peer(OWN, &[0u8; 64]);
        p.measurement = None;
        assert!(admit_peer(OWN, &sec1, &p).is_err());
        let mut p = peer(OWN, &[0u8; 64]);
        p.report_data = None;
        assert!(admit_peer(OWN, &sec1, &p).is_err());
    }
}
