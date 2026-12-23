//! `.well-known` discovery endpoints - **public, no auth required**.
//!
//! ```text
//! GET /.well-known/jwks.json              - JWKS (see jwks.rs for impl)
//! GET /.well-known/attestation-service    - service metadata document
//! GET /eat/profile/v2                      - the EAT profile the results name
//! GET /eat/profile/v3                      - the profile a composite result names (B300-09)
//! GET /eat/profile/v1                      - the superseded profile, and what changed
//! GET /.well-known/signer-evidence        - the SEV-SNP report over the result key
//! ```
//!
//! The discovery document also names `/.well-known/firmware`, the firmware
//! launch measurements are computed against (`rest::firmware`, 2026-10-05).
//!
//! These endpoints are served outside of the authenticated `/api/v1`
//! prefix so that Relying Parties can discover the attestation service
//! without prior credentials.

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;

/// Register well-known routes (no state required).
pub fn routes() -> Router<crate::AppState> {
    routes_under("")
}

/// The same routes, under a path prefix.
///
/// The discovery document and every token build their URLs from the issuer,
/// and the issuer carries a path: `https://<domain>/api`. These routes were
/// mounted at the root only, so `jwks_uri` and `eat_profile` named paths this
/// service did not serve - measured on 2026-09-15,
/// `GET /api/.well-known/jwks.json` answered 401 while
/// `GET /.well-known/jwks.json` answered the key set. A relying party
/// following the discovery document could not fetch the keys, so no token
/// this service issued was verifiable by anyone.
///
/// Serving both rather than moving one: the root paths are what RFC 8615
/// expects, and the issuer-prefixed ones are what the documents promise.
/// Changing the issuer instead would change the `iss` of every token, which
/// is a contract and not a routing detail.
pub fn routes_under(prefix: &str) -> Router<crate::AppState> {
    Router::new()
        .route(
            &format!("{prefix}/.well-known/attestation-service"),
            get(attestation_service_metadata),
        )
        .route(&format!("{prefix}{EAT_PROFILE_PATH}"), get(eat_profile))
        .route(&format!("{prefix}{EAT_PROFILE_V3_PATH}"), get(eat_profile_v3))
        .route(&format!("{prefix}{EAT_PROFILE_V1_PATH}"), get(eat_profile_v1))
        .route(
            &format!("{prefix}{SIGNER_EVIDENCE_PATH}"),
            get(signer_evidence),
        )
}

/// Where the evidence for the result-signing key is served.
pub const SIGNER_EVIDENCE_PATH: &str = "/.well-known/signer-evidence";

/// `GET /.well-known/signer-evidence[?kid=<kid>]` - the report that ties a
/// result key to a measured guest.
///
/// **200** in `tee` mode: the raw SEV-SNP report, base64url, and the JWK its
/// `REPORT_DATA` commits to. What a Relying Party does with it is in
/// `attested-decision-plane.md`: AMD's chain, then `MEASUREMENT` against the
/// published build, then the binding, then the result's `kid`.
///
/// Without `kid`, or with this guest's own, it is **this guest's** evidence.
/// With another `kid`, it is the evidence that guest recorded in
/// `decision_plane_signers`, if it did so in the last ten minutes, and
/// **404** otherwise. Several guests serve behind one Service, each with its
/// own key, and a Relying Party holding a result from one of them may be
/// answered by another. Serving a stored row is safe because the evidence is
/// self-verifying: see [`crate::result_signer`].
///
/// **404** in `okms` mode, with a body saying so. There is no evidence to
/// serve, and an empty 200 would read as evidence that failed to load.
async fn signer_evidence(
    State(state): State<crate::AppState>,
    Query(query): Query<EvidenceQuery>,
) -> axum::response::Response {
    let crate::result_signer::ResultSigner::Tee(tee) = state.result_signer.as_ref() else {
        return no_signer_evidence(&state);
    };
    match query.kid.as_deref() {
        Some(kid) if kid != tee.kid() => other_guest_evidence(&state, kid).await,
        _ => match tee.document(&state.http_client, &state.verifier_svc_url).await {
            Ok(doc) => evidence_response(&doc),
            Err(reason) => {
                // Not served incomplete: evidence without its collateral is a
                // report a Relying Party cannot check, and one it might be
                // tempted to accept on the binding alone. 503 and retry.
                tracing::error!(%reason, "signer evidence: no collateral for this guest's own report");
                unavailable("The AMD collateral for this key's report is not available yet. Retry.")
            }
        },
    }
}

/// The query of `GET /.well-known/signer-evidence`.
#[derive(Debug, serde::Deserialize)]
pub struct EvidenceQuery {
    /// The `kid` of the guest whose evidence is wanted. Absent: this guest.
    kid: Option<String>,
}

/// Another guest's stored evidence, or 404.
async fn other_guest_evidence(state: &crate::AppState, kid: &str) -> axum::response::Response {
    if !crate::result_signer::is_kid(kid) {
        return no_live_guest();
    }
    match crate::result_signer::live_evidence(&state.db, kid).await {
        Ok(Some(doc)) => evidence_response(&doc),
        Ok(None) => no_live_guest(),
        Err(e) => {
            tracing::error!(error = %e, "signer evidence: decision_plane_signers unreadable");
            unavailable("The evidence of the other decision-plane guests cannot be read now. Retry.")
        }
    }
}

/// 200 with an evidence document.
fn evidence_response(doc: &serde_json::Value) -> axum::response::Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            // Short, and not an hour like the okms JWKS: the key changes at
            // every boot of the guest, and a Relying Party that cached the
            // old evidence would refuse every result signed since.
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        serde_json::to_string_pretty(doc).unwrap_or_default(),
    )
        .into_response()
}

/// 503, and retry.
fn unavailable(message: &'static str) -> axum::response::Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        crate::jwks::public_cors(),
        axum::Json(serde_json::json!({
            "error_code": occam_shared::OccamErrorCode::KmsUnavailable,
            "message": message,
        })),
    )
        .into_response()
}

/// 404 for a `kid` no live guest has recorded.
fn no_live_guest() -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        crate::jwks::public_cors(),
        axum::Json(serde_json::json!({
            "error_code": occam_shared::OccamErrorCode::ResourceNotFound,
            "message": concat!(
                "No decision-plane guest with this kid has recorded its evidence in the last ",
                "ten minutes: it stopped, it cannot reach the database, or it never existed. ",
                "Without evidence the key is unattested."
            ),
        })),
    )
        .into_response()
}

/// The 404 of `okms` mode.
fn no_signer_evidence(state: &crate::AppState) -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        crate::jwks::public_cors(),
        axum::Json(serde_json::json!({
            "error_code": occam_shared::OccamErrorCode::ResourceNotFound,
            "message": concat!(
                "Attestation Results here are signed by an OKMS key, which has no TEE ",
                "evidence. Whoever holds this control plane's OKMS credentials can sign one."
            ),
            "result_signer": state.result_signer.mode(),
        })),
    )
        .into_response()
}

/// Where the EAT profile is served.
///
/// Taken from `jwt` rather than restated here: the results claim this path
/// under their own issuer, and a token naming a path this router does not
/// serve is exactly the unfetchable profile URI that was fixed on 2026-09-07.
/// Two equal string literals would let that drift back silently, so there is
/// only one.
use crate::jwt::{EAT_PROFILE_PATH, EAT_PROFILE_V1_PATH, EAT_PROFILE_V3_PATH};

/// `GET /.well-known/attestation-service` - attestation service metadata.
///
/// Two things here were wrong until 2026-09-07 and are worth naming, because
/// this endpoint is public and unauthenticated, so whatever it claims is what
/// the outside world believes.
///
/// **`jwks_uri` was relative.** A discovery document is fetched before any
/// other knowledge of the service; every consumer of one (OIDC, RFC 8414)
/// expects absolute URLs. It is now built from the issuer.
///
/// **`supported_tee_types` listed eleven types as if they were equivalent.**
/// Three of them are verified against pinned manufacturer roots. The GPU types
/// are not: `verify_spdm_transcript` checks structure, nonce freshness and the
/// RIM byte hash, and **does not verify the SPDM ECDSA P-384 signature** - and
/// an `AMD_MI300X` quote is verified as a SEV-SNP quote, so its GPU is not
/// attested at all. Advertising those under one word let a Relying Party
/// believe a GPU result meant what a CPU result means. The document now
/// separates them, and says so in a field a machine can read.
async fn attestation_service_metadata(State(state): State<crate::AppState>) -> impl IntoResponse {
    let base = state.issuer.trim_end_matches('/');
    // Each decision-plane guest's posture (TCB-POSTURE P3b): `None` in
    // `okms` mode, read nothing then.
    let guests = state
        .result_signer
        .guest_postures(&state.db, &state.http_client, &state.verifier_svc_url)
        .await;
    let body = serde_json::json!({
        "name": "oCCAM Attestation Service",
        "version": env!("CARGO_PKG_VERSION"),
        "issuer": base,
        "region": state.region,
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "revocation_uri": format!("{base}/.well-known/revocations/{{jti}}"),
        "eat_profile": format!("{base}{EAT_PROFILE_PATH}"),
        // The profile a composite result names (lot B300-09, D6: a key
        // added, `eat_profile` still v2, which every CPU result names).
        "eat_profile_gpu": format!("{base}{EAT_PROFILE_V3_PATH}"),
        "jwt_algorithm": "ES256",

        // Which key signs the results, and where its evidence is. `tee` is
        // this service's CLAIM, and a Relying Party must not stop at it: the
        // evidence is what proves it, and only once its measurement has been
        // compared with a build the Relying Party trusts.
        "result_signer": state.result_signer.mode(),
        "signer_evidence_uri": format!("{base}{SIGNER_EVIDENCE_PATH}"),
        // Several guests may sign at once, each with its own key: the evidence
        // of the one whose `kid` a result names. See `signer_evidence`.
        "signer_evidence_by_kid_uri": format!("{base}{SIGNER_EVIDENCE_PATH}?kid={{kid}}"),

        // The firmware launch measurements are computed against, served by
        // this control plane and addressed by SHA-256 (2026-10-05): until then
        // a customer obtained it from the operator, out of band. The decision
        // plane's own measurement starts with one of them.
        "firmware_uri": format!("{base}{}", crate::rest::firmware::FIRMWARE_PATH),

        // Where the launch bundle of the decision plane in service is
        // recorded (2026-10-30, lot TRANSPARENCY; keys added, none changed):
        // the bytes its measurement is the digest of, to recompute it with
        // `occam-dp-bundle`. And the public log of signed release statements,
        // `null` while none is configured (`OCCAM_RELEASE_LOG_URL`, measured
        // in the decision-plane guests).
        "decision_plane_bundle": format!("{base}{}", crate::rest::dp_bundle::BUNDLE_PATH),
        "release_log": crate::rest::dp_bundle::release_log_url(),

        // The `aud` a Relying Party must require.
        //
        // Checking `aud` is not optional - it is what stops a result issued
        // for one party being replayed at another - and until 2026-09-17 this
        // document did not say what to check it against. It publishes
        // `issuer`, and `aud` defaults to the issuer, so a Relying Party could
        // *infer* it and be right by luck: `OCCAM_ATTESTATION_AUDIENCE`
        // overrides it, and then the inference is silently wrong.
        //
        // Found by writing one. `tools/share-releaser.py` guessed the control
        // plane's URL and refused every token, correctly, because the issuer
        // here carries an `/api` suffix that the guess did not.
        "audience": state.attestation_audience,

        // Evidence verified against a pinned manufacturer root. SGX was
        // listed here until it was removed on 2026-10-02 (the user's
        // decision); its verifier was never run against an SGX quote. Read
        // from `occam_shared::types::TEE_TYPES_VERIFIED` since lot B300-09
        // (AI-VER-11), the same bytes as the literal it replaced; a test
        // holds every type to exactly one of the three lists.
        "tee_types_verified": occam_shared::types::TEE_TYPES_VERIFIED
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),

        // The types accepted whose GPU no evidence of this build verifies.
        // Anything listed here must not be read as an attested GPU. Empty
        // since B300-03b (2026-10-13, a contract change, the user's
        // decision of that day): AMD_MI300X and the two composites, listed
        // here until then, are refused and listed under `tee_types_refused`
        // alone. The key stays, so a reader of it finds an empty list.
        "tee_types_unverified_gpu": [],

        // The composite types, accepted since B300-13 (2026-10-14; a key
        // added, the user's decision of that day): a result of one means its
        // CPU quote verified and NVIDIA's NRAS verified every GPU's evidence
        // (one without GPU evidence is a CPU-only result since B300-10,
        // `caveats.gpu_verification.without_gpu_evidence`). Not yet
        // observed on hardware, as the key says: no composite result has
        // been produced by a GPU of this project. Read from
        // `occam_shared::gpu_evidence::COMPOSITES`.
        "tee_types_gpu_not_observed": occam_shared::gpu_evidence::COMPOSITES
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),

        // Every type this service refuses to enrol or attest, read from
        // `occam_shared::tee_type_refusal::REFUSED`, the list its refusals
        // are held to: the GPU-only types since audit H7 (2026-10-03), a
        // GPU report alone binding no nonce of this service (listed among
        // the unverified types until then, which said "accepted" of a path
        // that replayed for ever); AMD_MI300X since B300-03b (2026-10-13).
        // The two composites were listed here from B300-03b until B300-13
        // (2026-10-14), which admits them.
        "tee_types_refused": occam_shared::tee_type_refusal::REFUSED
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),

        // How long a result lives: the bounds and the default the issuance
        // applies (2026-10-06). Per result it is `exp - iat`.
        "result_lifetime": result_lifetime(),

        // S-NONCEROW (2026-12-13, the user's decision; a key added): what a
        // result's `eat_nonce_bound` means, and whether this deployment still
        // accepts a Relying Party nonce the quote does not commit to.
        "eat_nonce_binding": eat_nonce_binding(),

        // TCB-POSTURE (2026-11-30, P2; keys added, none changed): the
        // SEV-SNP floor this process reads (X, the one that refuses; null
        // when unset), and the bulletin baseline results are judged against
        // (Y, warn only), with its "right firmware" rows per generation.
        "snp_tcb_floor": snp_tcb_floor_of(std::env::var("OCCAM_SNP_MIN_TCB").ok().as_deref()),
        "tcb_baseline": tcb_baseline_document(),
        // The decision plane's own posture beside them (TCB-POSTURE P3b; a
        // key added): each live guest's SEV-SNP report judged against that
        // baseline, `null` in `okms` mode.
        "decision_plane_tcb_posture": decision_plane_posture_document(guests.as_deref()),

        // Named so a reader does not have to infer it from the split above.
        "caveats": caveats(state.result_signer.mode()),
        "documentation": "https://github.com/ovh/occam-sdk"
    });

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
}

/// The discovery document's `snp_tcb_floor` (TCB-POSTURE P2): the
/// `OCCAM_SNP_MIN_TCB` this process reads, as the verifier beside it reads
/// it (one parser, `occam_shared::tcb_baseline::parse_floor`). `null` when
/// unset or empty (no floor: nothing refused for its TCB beyond the report's
/// own consistency); else the text configured, its `components` when it is
/// one level for every generation, its `by_generation` when it is a level
/// per generation (`parse_snp_floor`), both `null` when the text
/// does not parse, which the verifier treats as a floor nothing meets. The
/// pods read the chart's `minSnpTcb`; a decision-plane guest the value
/// measured into its archive.
#[must_use]
pub fn snp_tcb_floor_of(raw: Option<&str>) -> serde_json::Value {
    use occam_shared::tcb_baseline::{parse_snp_floor, SnpFloor};
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return serde_json::Value::Null;
    };
    let (components, by_generation) = match parse_snp_floor(raw) {
        Some(SnpFloor::Every(level)) => (serde_json::json!(level), serde_json::Value::Null),
        Some(SnpFloor::ByGeneration(entries)) => {
            let mut by = serde_json::Map::new();
            for (name, level) in entries {
                by.insert(name.to_owned(), serde_json::json!(level));
            }
            (serde_json::Value::Null, serde_json::Value::Object(by))
        }
        None => (serde_json::Value::Null, serde_json::Value::Null),
    };
    serde_json::json!({
        "configured": raw,
        "components": components,
        "by_generation": by_generation,
        "held_to": ["committed", "launch", "signing"],
        "unusable_when_components_null": "a floor that parses neither as one level (components) nor as a level per generation (by_generation) refuses every SEV_SNP attestation",
        "generations_not_named": "with by_generation, a platform of a generation it does not name, or whose report names no generation, is refused (OCCAM_ERR_008, cause snp_generation_not_admitted); the generations are Milan, Genoa, Siena (CPUID family 19h models A0h-AFh, Bergamo's too) and Turin"
    })
}

/// The discovery document's `decision_plane_tcb_posture` (TCB-POSTURE
/// P3b): each live decision-plane guest's firmware posture, this guest
/// first, as `verifier-svc` computed it when it verified the guest's report
/// (`crate::result_signer::GuestPosture`); `null` in `okms` mode, where no
/// guest signs the results. Warn only: the floor (`snp_tcb_floor`) is what
/// refuses, a guest's report included, since a report below it gets no
/// collateral and so no evidence document.
#[must_use]
pub fn decision_plane_posture_document(guests: Option<&[crate::result_signer::GuestPosture]>) -> serde_json::Value {
    let Some(guests) = guests else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "guests": guests,
        "judged_against": "tcb_baseline",
        "floor": "snp_tcb_floor",
        "decides": "nothing: a warning; snp_tcb_floor refuses a guest's report as it refuses any SEV_SNP report",
        "note": "the operator's reading of each guest's report; a Relying Party recomputes it from the guest's signer evidence and the published baseline"
    })
}

/// The discovery document's `tcb_baseline` (TCB-POSTURE P2): the bulletin
/// baseline embedded in this build, the one `cpu_claims.tcb_posture` names
/// by revision and digest, with its entries and its "right firmware" row per
/// generation (section 10 of the specification). `null` if it did not load,
/// which a test refuses.
#[must_use]
pub fn tcb_baseline_document() -> serde_json::Value {
    let Some(b) = occam_shared::tcb_baseline::embedded() else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "schema": b.schema,
        "revision": b.revision,
        "issued": b.issued,
        "digest": b.digest,
        "amd": b.amd,
        "intel_advisories_of_interest": b.intel_advisories_of_interest,
        "tdx_platforms": b.tdx_platforms,
        "intel_tdx": b.intel_tdx,
        "right_firmware": b.right_firmware(),
        "right_tdx": b.right_tdx(),
        "decides": "nothing by itself: a result's tcb_posture is a warning unless the deciding policy requires it (tcb_posture_required current or advisories refuses it with fail_code tcb_posture_behind; report judges and records it, never refusing); snp_tcb_floor refuses a report below it",
        "note": "oCCAM's curated baseline, not AMD's or Intel's word: AMD publishes no TCB status, and Intel's tcbStatus in its standard TCB info lags the evaluation it publishes early (update=early), from which the Intel entries are read. A generation or FMSPC an entry gives no value for is judged unknown, never current; a generation an AMD entry lists in not_affected (the bulletin leaves it out, AMD believing it not affected) meets it"
    })
}

/// What a profile says of `cpu_claims.tcb_posture` (TCB-POSTURE, 2026-11-30),
/// in v2 and v3 alike.
pub fn tcb_posture_description() -> serde_json::Value {
    serde_json::json!({
        "claim": "cpu_claims.tcb_posture",
        "presence": "optional: absent (never null) from a result whose verifier computed none, every result issued before the field among them",
        "decides": "nothing by itself: a warning, unless the deciding policy requires it (tcb_posture_required current or advisories refuses with fail_code tcb_posture_behind; report judges it, records the outcome on the attestation record and never refuses); tcb_status keeps its meaning (NotPublished on SEV_SNP)",
        "baseline": "{revision, digest}: the bulletin baseline it was judged against, the SHA-256 of its bytes; the discovery document's tcb_baseline publishes the one in service; null when none loaded",
        "generation": "SEV_SNP only: Milan, Genoa or Turin, from the report's CPUID; absent when unknown",
        "platform": "optional: the processor platform the verifier read, absent when not known. SEV_SNP: the floor generation of the report's CPUID, Milan, Genoa, Siena (family 19h models A0h-AFh, Bergamo's too) or Turin, Siena where generation says Genoa (AMD KDS issues its VCEKs under Genoa); TDX: the Xeon family the PCK certificate's FMSPC names (Sapphire Rapids, Emerald Rapids, Granite Rapids, Granite Rapids-D, Sierra Forest, Clearwater Forest). A label, judged by nothing",
        "level": "lowest_of_committed_launch_signing (SEV_SNP: the component-wise minimum of snp_tcb.committed, launch and signing; lowest_of_committed_launch without signing) or pck_and_tee_tcb_svn (TDX: intel_tcb's PCK SGX components and PCESVN and the TD report's TEE_TCB_SVN); intel_tcb_level only in a TDX record of an earlier service (Intel's matched level and verdict)",
        "verdict": "current: every bulletin gives a value for this generation (TDX: this FMSPC) or lists it not_affected, and each is met; behind: at least one is not; unknown: no bulletin, one without a value, an unknown generation, an FMSPC the baseline does not cover or no baseline, never current for lack of data. TDX is judged against the baseline's Intel entries, not Intel's tcbStatus",
        "advisories": "one per bulletin of the baseline in its order, SEV_SNP the AMD entries and TDX the Intel ones, {id, status met|behind|no_value, missing: what is required and not met, with the value required}: SEV_SNP components fmc, bl, tee, snp, ucode; TDX parts sgx (16 SVNs), pcesvn, tdx (16 SVNs, bytes 0 and 1 judged by tdx_module when the module has a major version) and tdx_module ({TDX_<version>: svn}). TDX: an FMSPC the baseline covers and an advisory does not name is met (Intel lists it on no level of that FMSPC)",
        "meaning": "compliance with oCCAM's baseline, never AMD's or Intel's word on the platform"
    })
}

/// What a profile says of `cpu_claims.snp_platform` (S-PLATINFO), in v2 and
/// v3 alike.
pub fn snp_platform_description() -> serde_json::Value {
    serde_json::json!({
        "claim": "cpu_claims.snp_platform",
        "presence": "optional: SEV_SNP only, absent (never null) on TDX and from a result whose verifier did not read it",
        "decides": "nothing: a warning, a risk for the Relying Party to weigh; no result is refused for it",
        "ecc": "true: the host runs with ECC memory; false: it does not; null: the report does not say",
        "rapl_disabled": "true: the host's power counters (RAPL) are disabled; false: they are not; null: the report does not say",
        "warnings": "ecc_disabled: flipped memory bits (Rowhammer) are neither corrected nor seen; rapl_enabled: the host can measure the processor's power while the guest computes, a side channel on its secrets; [] when neither",
        "meaning": "the processor's own statement, in the report it signed"
    })
}

/// What the discovery document says this deployment does NOT guarantee.
///
/// Until 2026-09-24 these were literals: `verifier_in_tee: false` and
/// `tcb_status: "not evaluated against manufacturer collateral"`, served
/// unchanged by a decision-plane guest signing in `tee` mode, and both false
/// by then. Two things decide them, and both are known here:
///
/// - **the mode**, which is this process's own. `tee` means this gateway
///   holds a key born in an SEV-SNP guest, and the guest's image runs
///   `verifier-svc` and `policy-engine` on loopback. That is a claim;
///   `verifier_in_tee_proof` says what proves it, and a Relying Party that
///   has not checked the evidence has only the claim.
/// - **the TCB semantics**, which are `verifier-svc`'s and are named here by
///   the values `TcbStatus` serialises to, not restated: AMD publishes no TCB
///   status, so every SEV-SNP result carries `NotPublished`; `Unknown` is a
///   status that exists and was not obtained, and only `permissive` accepts
///   it.
pub fn caveats(result_signer: &str) -> serde_json::Value {
    let tee = result_signer == "tee";
    let name = |s: occam_shared::TcbStatus| serde_json::to_value(s).unwrap_or_default();
    let proof = if tee {
        concat!(
            "claimed, not proven by this document: check signer_evidence_uri (or ",
            "signer_evidence_by_kid_uri for the kid a result names) against AMD's root, and its ",
            "MEASUREMENT against a decision-plane build you trust"
        )
    } else {
        concat!(
            "none: results are signed by an OKMS key, which whoever holds this control ",
            "plane's OKMS credentials can use"
        )
    };
    serde_json::json!({
        "tcb_status": {
            "SEV_SNP": name(occam_shared::TcbStatus::NotPublished),
            "SEV_SNP_note": concat!(
                "AMD publishes no TCB status. What constrains the platform is reported <= current ",
                "in the report, and the operator floor OCCAM_SNP_MIN_TCB against the committed TCB, ",
                "which applies only where the operator set it. Policy `standard` accepts ",
                "NotPublished, `strict` refuses it."
            ),
            "TDX": "evaluated against Intel PCS TCB info for the FMSPC in the quote's PCK certificate",
            "fault": name(occam_shared::TcbStatus::Unknown),
            "fault_note": concat!(
                "a status that exists and was not obtained - a fault, not a platform state. ",
                "Every policy but `permissive` refuses it."
            )
        },
        "gpu_spdm_signature": "not verified",
        // TDX-POSTURE (2026-12-01): a key added; `tcb_status` stays frozen.
        "intel_tcb_feed": concat!(
            "TDX tcb_status is Intel's verdict from its standard TCB info; Intel publishes a newer ",
            "evaluation early (update=early) before that feed moves, so UpToDate there does not mean ",
            "current. cpu_claims.tcb_posture judges the TD's TCB against tcb_baseline, whose Intel ",
            "entries are read from the newer evaluation"
        ),
        // How a composite's GPUs are verified (lot B300-09, D6 and AI-EAT-03:
        // a key added beside `gpu_spdm_signature`, which stays).
        "gpu_verification": gpu_verification(),
        "verifier_in_tee": tee,
        "verifier_in_tee_proof": proof,
        "database_inputs": concat!(
            "the enclave's tenant, its policy and the policy's content are read from PostgreSQL, ",
            "which the operator can write; attested-decision-plane.md lists which a tenant signature covers"
        )
    })
}

/// The GPU route this api-gw publishes, set once at its start from
/// `OCCAM_GPU_ROUTE` (B300-22, `occam_shared::gpu_appraisal::route_from_env`,
/// the same reading verifier-svc makes): route A until it is set.
static GPU_ROUTE: std::sync::OnceLock<occam_shared::gpu_appraisal::GpuVerdictSource> = std::sync::OnceLock::new();

/// Set the GPU route [`gpu_verification`] publishes: called once, at the
/// start, before any document is served. A second call changes nothing.
pub fn set_gpu_route(route: occam_shared::gpu_appraisal::GpuVerdictSource) {
    let _ = GPU_ROUTE.set(route);
}

/// What this api-gw does with a Relying Party nonce the quote does not
/// commit to (binding v1), set once at its start from `OCCAM_UNBOUND_RP_NONCE`
/// (S-NONCEROW, `occam_shared::attest_binding::unbound_nonce_from_env`):
/// `accept` until it is set.
static UNBOUND_RP_NONCE: std::sync::OnceLock<occam_shared::attest_binding::UnboundNonce> =
    std::sync::OnceLock::new();

/// Set the switch [`unbound_rp_nonce`] answers: called once, at the start,
/// before any request is served. A second call changes nothing.
pub fn set_unbound_rp_nonce(setting: occam_shared::attest_binding::UnboundNonce) {
    let _ = UNBOUND_RP_NONCE.set(setting);
}

/// The switch `POST /v1/attest` judges a declared binding under, and the
/// discovery document publishes: `accept` until [`set_unbound_rp_nonce`].
pub fn unbound_rp_nonce() -> occam_shared::attest_binding::UnboundNonce {
    UNBOUND_RP_NONCE
        .get()
        .copied()
        .unwrap_or(occam_shared::attest_binding::UnboundNonce::Accept)
}

/// What a result's `eat_nonce_bound` means and what this deployment does
/// with a nonce the quote does not commit to (S-NONCEROW, 2026-12-13): the
/// discovery document's `eat_nonce_binding` and both EAT profiles'
/// `eat_nonce_bound` (keys added, none changed).
pub fn eat_nonce_binding() -> serde_json::Value {
    eat_nonce_binding_for(unbound_rp_nonce())
}

/// [`eat_nonce_binding`] under `setting`.
pub fn eat_nonce_binding_for(setting: occam_shared::attest_binding::UnboundNonce) -> serde_json::Value {
    serde_json::json!({
        "claim": "eat_nonce_bound",
        "presence": "true, and only then, when the quote the result was decided on committed to eat_nonce; absent otherwise, never false",
        "binding": concat!(
            "attestation binding v2: REPORT_DATA = SHA256(user_data) || 32 zero bytes, user_data's first 32 bytes ",
            "SHA256(\"occam/attest-binding/v2\\0\" || u32_be(len) || server_nonce || enclave_id (16 bytes) || ",
            "u32_be(len) || eat_nonce), checked before the result is signed"
        ),
        "meaning": concat!(
            "with eat_nonce_bound the result's freshness toward its Relying Party rests on the TEE's signature ",
            "over the Relying Party's nonce; without it, on the service's single-use nonce row, which the operator ",
            "can rewrite: an old genuine quote could then be submitted again under a new nonce"
        ),
        "unbound_nonce": setting.as_str(),
        "unbound_nonce_note": concat!(
            "accept: a quote that does not commit to its Relying Party nonce (an agent of before, binding v1) is ",
            "still verified, its result without eat_nonce_bound; refuse: such a request is refused (400). ",
            "OCCAM_UNBOUND_RP_NONCE, measured in the decision-plane guests"
        ),
        "relying_party": "require eat_nonce_bound true beside eat_nonce equal to the nonce you chose (occam-sdk: VerifyOptions(require_bound_nonce=True))"
    })
}

/// How the GPUs of a composite attestation are verified (lot B300-09,
/// AI-EAT-03, AI-SEC-05): `caveats.gpu_verification` in the discovery
/// document and `gpu_verification` in EAT profile v3, under the route this
/// api-gw was started with ([`set_gpu_route`]; [`gpu_verification_for`]).
///
/// A function of no argument because `caveats`, which calls it, is frozen
/// (B300-02): the route reaches it through [`set_gpu_route`].
pub fn gpu_verification() -> serde_json::Value {
    gpu_verification_for(GPU_ROUTE.get().copied().unwrap_or(occam_shared::gpu_appraisal::GpuVerdictSource::Nras))
}

/// [`gpu_verification`] under `route` (B300-22).
///
/// Route A (`nras`): verifier-svc sends the evidence to NVIDIA's NRAS and
/// verifies NRAS's signed answer before it reads a GPU fact
/// (`verifier-svc/src/nras.rs`). Route B (`local`): verifier-svc verifies
/// the evidence itself, NVIDIA's RIMs and OCSP answers fetched or read from
/// its cache (`verifier-svc/src/local_route.rs`). Then, either way,
/// `occam_shared::gpu_tcb` gives each GPU's verdict before any policy. The
/// keys are the same under both routes (B300-09's, and
/// `what_the_local_route_checks`, added by B300-22), so that a Relying Party
/// reads one shape. `without_gpu_evidence` (B300-10) says what a composite
/// attestation without GPU evidence gives: a CPU-only result.
/// `gpu_spdm_signature_note` says, beside the frozen
/// `gpu_spdm_signature: "not verified"` (the user's decision of 2026-10-14:
/// neither frozen surface changes), what that value means for a composite
/// result.
pub fn gpu_verification_for(route: occam_shared::gpu_appraisal::GpuVerdictSource) -> serde_json::Value {
    if route == occam_shared::gpu_appraisal::GpuVerdictSource::Local {
        return gpu_verification_local();
    }
    serde_json::json!({
        "applies_to": occam_shared::gpu_evidence::COMPOSITES
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "route": occam_shared::gpu_appraisal::GpuVerdictSource::Nras.as_str(),
        "verifier": occam_shared::gpu_appraisal::NRAS_ATTEST_URL,
        "what_this_service_checks": concat!(
            "NRAS's answer: its ES384 signatures under NRAS's published keys, its issuer, its validity ",
            "window and its eat_nonce (the GPU nonce of this attestation), one token per GPU sent; then each ",
            "GPU's TCB with occam_shared::gpu_tcb, before any policy: a GPU refused refuses the attestation, ",
            "and a result exists only when every GPU is accepted"
        ),
        "what_nras_checks": concat!(
            "per GPU: the attestation report's signature, its nonce and its FWID; the device certificate ",
            "chain to NVIDIA's root and its OCSP status; the driver and VBIOS RIMs (chain, OCSP, schema, ",
            "signature, version); the measurements against the RIMs' reference values"
        ),
        "dependency": concat!(
            "a composite attestation that carries GPU evidence needs NRAS: unreachable, or past this ",
            "service's bounds, it is answered 503 OCCAM_ERR_012 and nothing is recorded; no GPU verdict is cached"
        ),
        "air_gap": concat!(
            "in air-gap mode every composite attestation that carries GPU evidence is answered 503 under route ",
            "A; route B (OCCAM_GPU_ROUTE=local), this service's own verification, serves from its cache instead"
        ),
        // B300-22: a key added, the same under both routes.
        "what_the_local_route_checks": concat!(
            "not run: OCCAM_GPU_ROUTE=nras selects route A. Route B, when selected, verifies the evidence ",
            "itself (see its document under route local)"
        ),
        // B300-10 (the user's decision of 2026-10-14, AI-EVD-06): a key
        // added.
        "without_gpu_evidence": concat!(
            "a composite attestation that sends no GPU evidence is verified as its CPU half alone, NRAS not ",
            "asked: its result is a CPU-only one (the composite tee_type, cpu_claims.tee the CPU half, ",
            "gpu_claims null, eat_profile v2), which only a policy's gpu_required and a secret's ",
            "require_gpu_evidence refuse; require GPU claims (occam.require_gpu) before trusting a GPU"
        ),
        "sent_to_nvidia": concat!(
            "for each GPU, its attestation report and its certificate chain (the GPU's hardware identity and ",
            "firmware measurements), and the GPU nonce; never workload data. NVIDIA's terms say NRAS collects ",
            "the caller's IP address and the GPU's unique identity with its certificates"
        ),
        "gpu_spdm_signature_note": concat!(
            "gpu_spdm_signature is this service's own verification of a GPU's SPDM signature, which it does ",
            "not make; for a composite result NVIDIA's NRAS verified it, and this service verified NRAS's ",
            "signed answer (see eat_profile_gpu)"
        )
    })
}

/// [`gpu_verification_for`] under route B (B300-22).
fn gpu_verification_local() -> serde_json::Value {
    serde_json::json!({
        "applies_to": occam_shared::gpu_evidence::COMPOSITES
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "route": occam_shared::gpu_appraisal::GpuVerdictSource::Local.as_str(),
        "verifier": occam_shared::gpu_appraisal::NVIDIA_RIM_SERVICE_URL,
        "what_this_service_checks": concat!(
            "each GPU's evidence itself (route B, no NRAS): then each GPU's TCB with occam_shared::gpu_tcb, ",
            "before any policy: a GPU refused refuses the attestation, and a result exists only when every ",
            "GPU is accepted"
        ),
        "what_nras_checks": "not asked: OCCAM_GPU_ROUTE=local selects route B",
        "what_the_local_route_checks": concat!(
            "per GPU: the device certificate chain to NVIDIA's pinned root and the OCSP status of its ",
            "certificates; the attestation report's signature, its SPDM request and response, its nonce (this ",
            "attestation's GPU nonce) and its FWID; the driver and VBIOS RIMs from NVIDIA's RIM service (their ",
            "XML signature and chain to NVIDIA's pinned RIM root, the OCSP status of that chain, their version ",
            "against the report's); the measurements against the RIMs' reference values. A certificateHold ",
            "refuses on its own; an OCSP answer or a RIM not obtained refuses (gpu_tcb_unknown)"
        ),
        "dependency": concat!(
            "a composite attestation that carries GPU evidence needs NVIDIA's RIM service and OCSP responder, ",
            "or their answers in this service's cache: a RIM or an OCSP answer that cannot be had is a refusal ",
            "recorded under gpu_tcb_unknown, not a 503; RIMs are cached until their chain's earliest notAfter, ",
            "OCSP answers until their nextUpdate, each verified again on every read; no GPU verdict is cached"
        ),
        "air_gap": concat!(
            "in air-gap mode nothing is fetched from NVIDIA: the RIMs and OCSP answers already cached serve, ",
            "verified again; one not cached refuses the attestation (gpu_tcb_unknown)"
        ),
        "without_gpu_evidence": concat!(
            "a composite attestation that sends no GPU evidence is verified as its CPU half alone, no GPU ",
            "verifier asked: its result is a CPU-only one (the composite tee_type, cpu_claims.tee the CPU half, ",
            "gpu_claims null, eat_profile v2), which only a policy's gpu_required and a secret's ",
            "require_gpu_evidence refuse; require GPU claims (occam.require_gpu) before trusting a GPU"
        ),
        "sent_to_nvidia": concat!(
            "the identifiers of the RIMs asked for (the driver's and the VBIOS's versions) and OCSP requests ",
            "(an issuer's name and key hashes and a certificate's serial number, with a nonce); never a GPU's ",
            "evidence and never workload data. NVIDIA's services see the caller's IP address"
        ),
        "gpu_spdm_signature_note": concat!(
            "gpu_spdm_signature is this service's own verification of a GPU's SPDM signature; for a composite ",
            "result under route B this service verified it itself (the frozen key reads `not verified` since ",
            "the lot that froze it, B300-02)"
        )
    })
}

/// How long an Attestation Result lives, as the discovery document and the
/// EAT profile publish it (2026-10-06).
///
/// Read from `occam_shared::policy_rules`, the range a policy write is held to
/// and the default, which are what `rest::attest::result_ttl_secs` issues
/// with. Until 2026-10-06 the profile published `token_lifetime_secs: 3600`, a
/// literal here that read as every result's lifetime, while a result lived for
/// its deciding policy's `attestation_ttl_secs`, a minute to a day; the
/// discovery document said nothing. A bound, not a lifetime: a result's own is
/// `exp - iat`.
pub fn result_lifetime() -> serde_json::Value {
    let bounds = occam_shared::policy_rules::ATTESTATION_TTL_SECS;
    serde_json::json!({
        "min_secs": bounds.start(),
        "max_secs": bounds.end(),
        "default_secs": occam_shared::policy_rules::DEFAULT_ATTESTATION_TTL_SECS,
        "set_by": concat!(
            "attestation_ttl_secs of the policy that decided the result. A policy write outside ",
            "[min_secs, max_secs] is refused (400); a policy stored before 2026-09-28 with a ",
            "value outside it is clamped into it at issuance. default_secs is what a policy ",
            "written (POST or PUT) without attestation_ttl_secs is given, and what a result is ",
            "issued with when the deciding policy's value cannot be read"
        ),
        "per_result": concat!(
            "exp - iat of each token (ttl_secs in the agent's answer): read it there. It is also ",
            "the result's revocation window for a Relying Party that does not consult revocation_uri"
        )
    })
}

/// The EAT profile's `not_asserted`, true to the running mode.
pub fn not_asserted(result_signer: &str) -> Vec<&'static str> {
    let mut out = vec![
        "SEV_SNP platform TCB freshness (AMD publishes none: tcb_status is NotPublished)",
        "GPU firmware integrity (SPDM signature not verified)",
        "GPU reference values (measurements not compared to the RIM)",
        "AMD_MI300X GPU state (the type is refused: no verifier of its evidence)",
    ];
    if result_signer == "tee" {
        out.push("that the signing guest runs a build you trust (check its signer evidence)");
    } else {
        out.push("that the verifier itself runs in a TEE");
    }
    out
}

/// EAT profile v3's `not_asserted` (lot B300-09, AI-EAT-02), true to the
/// running mode: what a composite result does not establish. v2's list,
/// [`not_asserted`], is unchanged and names no GPU of a composite result.
pub fn not_asserted_v3(result_signer: &str) -> Vec<&'static str> {
    not_asserted_v3_for(
        result_signer,
        GPU_ROUTE.get().copied().unwrap_or(occam_shared::gpu_appraisal::GpuVerdictSource::Nras),
    )
}

/// [`not_asserted_v3`] under `route` (B300-22): what route A does not
/// assert (that this service verified the GPU evidence itself) is what
/// route B does, and the reverse.
pub fn not_asserted_v3_for(
    result_signer: &str,
    route: occam_shared::gpu_appraisal::GpuVerdictSource,
) -> Vec<&'static str> {
    let who = if route == occam_shared::gpu_appraisal::GpuVerdictSource::Local {
        "that NVIDIA's NRAS verified the GPU evidence: this service verified it itself (route B, OCCAM_GPU_ROUTE=local), with NVIDIA's RIMs and OCSP answers"
    } else {
        "that this service verified the GPU evidence itself: NVIDIA's NRAS verified it, and this service verified NRAS's signed answer"
    };
    let mut out = vec![
        "SEV_SNP platform TCB freshness (AMD publishes none: tcb_status is NotPublished)",
        "NVSwitch state: no NVSwitch evidence is read or required on Blackwell, each GPU is attested alone",
        "NVLink encryption: no NRAS claim states it",
        "HBM encryption: NVIDIA documents none for the B300",
        "the GPUs' CC mode and devtools mode: no NRAS claim is read for them",
        "the GPU product model: hwmodel names the chip, which several products share",
        who,
    ];
    if result_signer == "tee" {
        out.push("that the signing guest runs a build you trust (check its signer evidence)");
    } else {
        out.push("that the verifier itself runs in a TEE");
    }
    out
}

/// What a profile says of `cpu_claims.measurement`: v2's object, which v3
/// repeats (lot B300-09 moved it here from the v2 handler, the same JSON).
fn measurement_description() -> serde_json::Value {
    serde_json::json!({
        "claim": "cpu_claims.measurement",
        "encoding": "lowercase hex of the whole digest",
        "length": "96 hex characters (48 bytes, SHA-384) for SEV_SNP and TDX; \
                   64 (32 bytes, SHA-256) for a 32-byte value, today a GPU measurement",
        "comparison": "exact: equal only when the length and every byte are",
        "changes_from_v1": "under v1 this was the first 32 bytes (64 hex) of a \
                            48-byte SEV-SNP or TDX measurement"
    })
}

/// What one key of a GPU claim says, for EAT profile v3's
/// `gpu_claims.items`. A test holds the keys to the ones a `GpuClaims`
/// serialises.
fn gpu_claim_items() -> serde_json::Value {
    serde_json::json!({
        "index": "integer 0 to 255: the index the agent declared for the GPU (NVML's)",
        "gpu_id": "string, a version 8 UUID per enclave and index (occam/gpu-id/v1): opaque, never the GPU's hardware identity or serial number",
        "hwmodel": "string: the chip's name, NRAS's hwmodel verbatim under route A, the first word of the device chain's second common name under route B (GB100 in NVIDIA's published Blackwell vectors; a B300's not yet observed, Q-19), not the product",
        "driver_version": "string or null: the driver version, NRAS's x-nvidia-gpu-driver-version under route A, the report's DRIVER_VERSION under route B",
        "vbios_version": "string or null: the VBIOS version, NRAS's x-nvidia-gpu-vbios-version under route A, the report's VBIOS_VERSION under route B",
        "tcb_status": "UpToDate: the only status of an accepted GPU",
        "verdict_source": "nras (route A, NVIDIA's NRAS) or local (route B, this service's own verification): the route the deployment selects",
        "ocsp_status": "good: the device certificate's OCSP status, the only one accepted",
        "rim_driver_ok": "true: the driver RIM verified and the measurements equal its references",
        "rim_vbios_ok": "true: the VBIOS RIM verified and the measurements equal its references"
    })
}

/// EAT profile v3 (lot B300-09, AI-EAT-02), the document `/eat/profile/v3`
/// serves under `base`: v2's rules, which it extends, plus a composite
/// result's `tee_type`, `cpu_claims.tee` and `gpu_claims`, how its GPUs are
/// verified, and what it does not assert. Pure, so that a test reads it
/// without a router.
pub fn eat_profile_v3_document(base: &str, result_signer: &str) -> serde_json::Value {
    serde_json::json!({
        "profile": format!("{base}{EAT_PROFILE_V3_PATH}"),
        "extends": format!("{base}{EAT_PROFILE_PATH}"),
        "applies_to": occam_shared::gpu_evidence::COMPOSITES
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "specification": "RFC 9711",
        "serialization": "JWT",
        "signing_algorithm": "ES256",
        "signature_encoding": "raw r||s, 64 bytes, base64url (not DER)",
        "key_discovery": format!("{base}/.well-known/jwks.json"),
        "nesting": false,
        "encryption": false,
        "unrecognized_claims": "must be ignored",
        "claims_required": [
            "iss", "sub", "jti", "iat", "nbf", "exp", "aud", "ueid", "eat_profile", "tee_type", "cpu_claims",
            "gpu_claims"
        ],
        "claims_recommended": ["eat_nonce", "policy_result", "region", "tenant_id"],
        "ueid_type": "0x01 RAND, followed by the enclave UUID",
        "measurement": measurement_description(),
        "tee_type": "the composite type: SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU",
        "cpu_claims_tee": "the CPU type the quote was verified as: SEV_SNP for SEV_SNP_WITH_NVIDIA_GPU, TDX for TDX_WITH_NVIDIA_GPU",
        "gpu_claims": {
            "type": "array",
            "order": "the order the agent sent its evidence",
            "min_items": 1,
            "max_items": occam_shared::gpu_evidence::MAX_EVIDENCES,
            "all_or_nothing": "a result exists only when every GPU was accepted; a refusal issues no result",
            "items": gpu_claim_items()
        },
        "gpu_verification": gpu_verification(),
        "tcb_posture": tcb_posture_description(),
        "snp_platform": snp_platform_description(),
        "eat_nonce_bound": eat_nonce_binding(),
        "revocation": {
            "uri": format!("{base}/.well-known/revocations/{{jti}}"),
            "note": "the token lifetime is also the revocation window: a Relying Party that \
                     does not consult this list keeps accepting a revoked result until exp"
        },
        "result_lifetime": result_lifetime(),
        "not_asserted": not_asserted_v3(result_signer),
        "documentation": "https://github.com/ovh/occam-sdk"
    })
}

/// `GET /eat/profile/v3` - the profile a composite result names (lot
/// B300-09). Same headers as v2.
async fn eat_profile_v3(State(state): State<crate::AppState>) -> impl IntoResponse {
    let body = eat_profile_v3_document(state.issuer.trim_end_matches('/'), state.result_signer.mode());
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
}

/// `GET /eat/profile/v2` - the profile every Attestation Result names.
///
/// RFC 9711 section 7 requires the `eat_profile` URI to be dereferenceable.
/// Served here rather than on a marketing domain so that it resolves in every
/// deployment, including an air-gapped one, where fetching a URL on the public
/// internet is precisely what the operator has forbidden.
///
/// The normative text is
/// `product-documentation/attestation-service/reference/eat-profile.md`. This
/// is its machine-readable form: the same decisions, in the shape a Relying
/// Party can branch on.
async fn eat_profile(State(state): State<crate::AppState>) -> impl IntoResponse {
    let base = state.issuer.trim_end_matches('/');
    // What v2 changed, 2026-09-28. Stated in the document a Relying Party
    // fetches, not only in a changelog it may never read.
    let measurement = measurement_description();
    let body = serde_json::json!({
        "profile": format!("{base}{EAT_PROFILE_PATH}"),
        "specification": "RFC 9711",
        "serialization": "JWT",
        "signing_algorithm": "ES256",
        "signature_encoding": "raw r||s, 64 bytes, base64url (not DER)",
        "key_discovery": format!("{base}/.well-known/jwks.json"),
        "nesting": false,
        "encryption": false,
        "unrecognized_claims": "must be ignored",
        "claims_required": [
            "iss", "sub", "jti", "iat", "nbf", "exp", "aud", "ueid", "eat_profile"
        ],
        "claims_recommended": [
            "eat_nonce", "policy_result", "tee_type", "region", "tenant_id"
        ],
        "ueid_type": "0x01 RAND, followed by the enclave UUID",
        // What v2 changed, 2026-09-28, built above so this object stays small.
        "measurement": measurement,
        "supersedes": format!("{base}{EAT_PROFILE_V1_PATH}"),
        // TCB-POSTURE (2026-11-30): a key added to cpu_claims, described
        // here; no new profile version (the rule `signing` and `intel_tcb`
        // were added under).
        "tcb_posture": tcb_posture_description(),
        "snp_platform": snp_platform_description(),
        // S-NONCEROW (2026-12-13, the user's decision): a claim added beside
        // `eat_nonce`, described here; no new profile version.
        "eat_nonce_bound": eat_nonce_binding(),
        // The bounds and the default (2026-10-06), where `token_lifetime_secs:
        // 3600` stood: a literal that read as every result's lifetime.
        "result_lifetime": result_lifetime(),
        "revocation": {
            "uri": format!("{base}/.well-known/revocations/{{jti}}"),
            "note": "the token lifetime is also the revocation window: a Relying Party that \
                     does not consult this list keeps accepting a revoked result until exp"
        },
        // A profile that lists only its guarantees is half a profile.
        "not_asserted": not_asserted(state.result_signer.mode()),
        "documentation": "https://github.com/ovh/occam-sdk"
    });

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
}

/// `GET /eat/profile/v1` - the superseded profile.
///
/// No result issued since 2026-09-28 names it. It stays dereferenceable for
/// the results issued before (one token lifetime), and says what replaced it
/// rather than repeating a measurement rule no token follows any more.
async fn eat_profile_v1(State(state): State<crate::AppState>) -> impl IntoResponse {
    let base = state.issuer.trim_end_matches('/');
    let body = serde_json::json!({
        "profile": format!("{base}{EAT_PROFILE_V1_PATH}"),
        "status": "superseded by v2; no result is issued under it",
        "superseded_by": format!("{base}{EAT_PROFILE_PATH}"),
        "difference": "under v1, cpu_claims.measurement was the first 32 bytes \
                       (64 hex) of a 48-byte SEV-SNP or TDX measurement; under v2 \
                       it is the whole digest (96 hex). A 32-byte value is 64 hex under both",
        "specification": "RFC 9711",
        "documentation": "https://github.com/ovh/occam-sdk"
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        caveats, gpu_verification, gpu_verification_for, not_asserted, not_asserted_v3, not_asserted_v3_for,
        result_lifetime,
    };
    use occam_shared::policy_rules::{ATTESTATION_TTL_SECS, DEFAULT_ATTESTATION_TTL_SECS};

    /// api-gw publishes the route it was started with (B300-22): `main`
    /// reads `OCCAM_GPU_ROUTE` with verifier-svc's own function and hands the
    /// value to [`super::set_gpu_route`], once, before the listener starts.
    /// Without that call the discovery document and EAT profile v3 would say
    /// `nras` ("NVIDIA's NRAS verified it") under a deployment whose results
    /// carry `verdict_source` `local`. `main` cannot be run by a test (OKMS,
    /// PostgreSQL), so its source is read.
    #[test]
    fn main_publishes_the_route_it_reads_before_it_serves() {
        let main = include_str!("../main.rs");
        let read = "let gpu_route = occam_shared::gpu_appraisal::route_from_env()";
        let publish = "rest::well_known::set_gpu_route(gpu_route);";
        let serve = "occam_shared::tls::serve_tls(listen_addr, app).await?;";
        assert_eq!(main.matches(read).count(), 1, "main reads OCCAM_GPU_ROUTE once");
        assert_eq!(main.matches(publish).count(), 1, "main publishes the route it read, once");
        assert_eq!(main.matches("set_gpu_route(").count(), 1, "no other call sets the route");
        let (r, p, s) = (main.find(read), main.find(publish), main.find(serve));
        assert!(r < p && p < s && s.is_some(), "read, then published, then served: {r:?} {p:?} {s:?}");
        // No other source of api-gw sets it either.
        for (name, source) in [("rest/mod.rs", include_str!("mod.rs")), ("rest/attest.rs", include_str!("attest.rs"))] {
            assert!(!source.contains("set_gpu_route("), "{name} sets the route");
        }
    }

    /// api-gw judges a declared binding under the switch it was started with
    /// (S-NONCEROW): `main` reads `OCCAM_UNBOUND_RP_NONCE` with
    /// `occam_shared::attest_binding`'s one reader and hands the value to
    /// [`super::set_unbound_rp_nonce`], once, before the listener starts.
    /// Without that call the switch would stay `accept` whatever the
    /// deployment set. Read in `main`'s source, as the GPU route's test does.
    #[test]
    fn main_sets_the_unbound_nonce_switch_it_reads_before_it_serves() {
        let main = include_str!("../main.rs");
        let read = "occam_shared::attest_binding::unbound_nonce_from_env()";
        let set = "rest::well_known::set_unbound_rp_nonce(unbound_rp_nonce);";
        let serve = "occam_shared::tls::serve_tls(listen_addr, app).await?;";
        assert_eq!(main.matches(read).count(), 1, "main reads OCCAM_UNBOUND_RP_NONCE once");
        assert_eq!(main.matches(set).count(), 1, "main sets the switch it read, once");
        assert_eq!(main.matches("set_unbound_rp_nonce(").count(), 1, "no other call sets it");
        let (r, p, s) = (main.find(read), main.find(set), main.find(serve));
        assert!(r < p && p < s && s.is_some(), "read, then set, then served: {r:?} {p:?} {s:?}");
        for (name, source) in [("rest/mod.rs", include_str!("mod.rs")), ("rest/attest.rs", include_str!("attest.rs"))] {
            assert!(!source.contains("set_unbound_rp_nonce("), "{name} sets the switch");
        }
    }

    /// The lifetime both documents publish is the issuance's: the range a
    /// policy write is held to, which `result_ttl_secs` clamps a stored value
    /// into, and the default it issues with when no policy's value can be
    /// read (2026-10-06). Until then the EAT profile published a literal
    /// `token_lifetime_secs: 3600`.
    #[test]
    fn the_published_result_lifetime_is_the_issuances() {
        let published = result_lifetime();
        let secs = |key: &str| published[key].as_u64().and_then(|n| u32::try_from(n).ok());
        assert_eq!(secs("min_secs"), Some(*ATTESTATION_TTL_SECS.start()));
        assert_eq!(secs("max_secs"), Some(*ATTESTATION_TTL_SECS.end()));
        assert_eq!(secs("default_secs"), Some(DEFAULT_ATTESTATION_TTL_SECS));
        let issued = crate::rest::attest::result_ttl_secs;
        assert_eq!(issued(Some(0)), *ATTESTATION_TTL_SECS.start(), "a stored value below is raised");
        assert_eq!(issued(Some(i32::MAX)), *ATTESTATION_TTL_SECS.end(), "a stored value above is lowered");
        assert_eq!(issued(None), DEFAULT_ATTESTATION_TTL_SECS, "no policy's value: the default");
    }

    /// A policy created without `attestation_ttl_secs` gets the published
    /// default: from `POST /policies` (`default_attestation_ttl`) and from
    /// the column default of `policies` and `policy_templates`, two literals
    /// held here to `DEFAULT_ATTESTATION_TTL_SECS` (2026-10-06).
    #[test]
    fn every_default_lifetime_is_the_published_default() {
        let default = i64::from(DEFAULT_ATTESTATION_TTL_SECS);
        assert_eq!(i64::from(crate::rest::policies::default_attestation_ttl()), default);
        let schema = occam_shared::schema_fixture::SCHEMA;
        let column_defaults: Vec<i64> = schema
            .lines()
            .filter(|l| l.contains("attestation_ttl_secs") && l.contains("DEFAULT"))
            .map(|l| {
                let after = l.split("DEFAULT").nth(1).unwrap_or_default();
                let digits: String = after.trim_start().chars().take_while(char::is_ascii_digit).collect();
                digits.parse().unwrap_or(-1)
            })
            .collect();
        assert_eq!(column_defaults, [default, default], "policies, then policy_templates");
    }

    /// The caveats follow the mode. They were literals until 2026-09-24, and
    /// a decision-plane guest in `tee` mode published `verifier_in_tee:
    /// false` about itself.
    #[test]
    fn verifier_in_tee_is_the_running_mode() {
        assert_eq!(caveats("okms")["verifier_in_tee"], false);
        assert_eq!(caveats("tee")["verifier_in_tee"], true);
        let proof = caveats("tee")["verifier_in_tee_proof"].as_str().unwrap().to_owned();
        assert!(proof.starts_with("claimed"), "a claim must say it is one: {proof}");
        assert!(proof.contains("signer_evidence"), "and where the proof is: {proof}");
        assert!(caveats("okms")["verifier_in_tee_proof"]
            .as_str()
            .unwrap()
            .contains("OKMS"));
    }

    /// The TCB values are the ones `TcbStatus` serialises to - what a result's
    /// `tcb_status` claim carries - and not a sentence written beside them.
    #[test]
    fn the_tcb_caveat_names_the_values_results_carry() {
        let c = caveats("tee");
        assert_eq!(
            c["tcb_status"]["SEV_SNP"],
            serde_json::to_value(occam_shared::TcbStatus::NotPublished).unwrap()
        );
        assert_eq!(c["tcb_status"]["SEV_SNP"], "NotPublished");
        assert_eq!(c["tcb_status"]["fault"], "Unknown");
        assert!(c["tcb_status"]["SEV_SNP_note"]
            .as_str()
            .unwrap()
            .contains("OCCAM_SNP_MIN_TCB"));
        // The old sentence is gone: TDX is evaluated since 2026-09-23.
        assert!(!c.to_string().contains("not evaluated against manufacturer collateral"));
        // SGX was removed on 2026-10-02: no TCB note is left for it.
        assert!(c["tcb_status"].get("SGX").is_none());
        // The TCB semantics do not depend on who signs.
        assert_eq!(c["tcb_status"], caveats("okms")["tcb_status"]);
    }

    #[test]
    fn the_profile_does_not_deny_what_tee_mode_claims() {
        assert!(not_asserted("okms").contains(&"that the verifier itself runs in a TEE"));
        assert!(!not_asserted("tee").contains(&"that the verifier itself runs in a TEE"));
        assert!(not_asserted("tee").iter().any(|s| s.contains("signer evidence")));
    }

    /// The route a deployment selects is the one the document says (B300-22):
    /// route A's document is B300-09's but for the air-gap sentence (route B
    /// exists since) and one key added; route B's names the RIM service and
    /// what it checks; the keys are the same under both.
    #[test]
    fn gpu_verification_follows_the_route() {
        use occam_shared::gpu_appraisal::{GpuVerdictSource, NRAS_ATTEST_URL, NVIDIA_RIM_SERVICE_URL};
        let a = gpu_verification_for(GpuVerdictSource::Nras);
        let b = gpu_verification_for(GpuVerdictSource::Local);
        assert_eq!(a["route"], "nras");
        assert_eq!(a["verifier"], NRAS_ATTEST_URL);
        assert_eq!(b["route"], "local");
        assert_eq!(b["verifier"], NVIDIA_RIM_SERVICE_URL);
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().expect("an object").keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(keys(&a), keys(&b), "one shape under both routes");
        assert!(keys(&a).contains(&"what_the_local_route_checks".to_owned()));
        for needle in ["certificateHold", "gpu_tcb_unknown", "pinned RIM root", "nonce"] {
            assert!(b["what_the_local_route_checks"].as_str().is_some_and(|s| s.contains(needle)), "{needle}");
        }
        assert!(b["air_gap"].as_str().is_some_and(|s| s.contains("cached") && !s.contains("503")));
        assert!(b["dependency"].as_str().is_some_and(|s| s.contains("not a 503")));
        assert!(a["air_gap"].as_str().is_some_and(|s| s.contains("503") && !s.contains("not deployed")));
        assert_eq!(a["applies_to"], b["applies_to"]);
        // No route set: route A, as a start without OCCAM_GPU_ROUTE.
        assert_eq!(gpu_verification()["route"], "nras");
        let route_a = not_asserted_v3_for("okms", GpuVerdictSource::Nras);
        let route_b = not_asserted_v3_for("okms", GpuVerdictSource::Local);
        assert_eq!(not_asserted_v3("okms"), route_a);
        assert!(route_a.iter().any(|l| l.starts_with("that this service verified the GPU evidence itself")));
        assert!(route_b.iter().any(|l| l.starts_with("that NVIDIA's NRAS verified the GPU evidence")));
        assert!(!route_b.iter().any(|l| l.starts_with("that this service verified the GPU evidence itself")));
    }
}

/// The caveats, the profile's `not_asserted` and the published result
/// lifetime of 2026-10-12, frozen before the B300 work (B300-02), in both
/// signer modes. Each text is copied from the declaration above as it reads,
/// and seen green on 5913b93a; never edited.
///
/// `caveats` is held key by key on the keys it has today, each to exactly its
/// value: a key may be added beside them (decision D6 adds
/// `gpu_verification`), none removed or changed. `tcb_status`,
/// `not_asserted` and `result_lifetime` are held whole.
#[cfg(test)]
mod frozen_document_tests {
    use super::{caveats, not_asserted, result_lifetime};

    fn frozen_tcb_status() -> serde_json::Value {
        serde_json::json!({
            "SEV_SNP": "NotPublished",
            "SEV_SNP_note": concat!(
                "AMD publishes no TCB status. What constrains the platform is reported <= current ",
                "in the report, and the operator floor OCCAM_SNP_MIN_TCB against the committed TCB, ",
                "which applies only where the operator set it. Policy `standard` accepts ",
                "NotPublished, `strict` refuses it."
            ),
            "TDX": "evaluated against Intel PCS TCB info for the FMSPC in the quote's PCK certificate",
            "fault": "Unknown",
            "fault_note": concat!(
                "a status that exists and was not obtained - a fault, not a platform state. ",
                "Every policy but `permissive` refuses it."
            )
        })
    }

    const FROZEN_PROOF_TEE: &str = concat!(
        "claimed, not proven by this document: check signer_evidence_uri (or ",
        "signer_evidence_by_kid_uri for the kid a result names) against AMD's root, and its ",
        "MEASUREMENT against a decision-plane build you trust"
    );

    const FROZEN_PROOF_OKMS: &str = concat!(
        "none: results are signed by an OKMS key, which whoever holds this control ",
        "plane's OKMS credentials can use"
    );

    const FROZEN_DATABASE_INPUTS: &str = concat!(
        "the enclave's tenant, its policy and the policy's content are read from PostgreSQL, ",
        "which the operator can write; attested-decision-plane.md lists which a tenant signature covers"
    );

    #[test]
    fn the_caveats_are_frozen_key_by_key_in_both_modes() {
        for (mode, in_tee, proof) in [("okms", false, FROZEN_PROOF_OKMS), ("tee", true, FROZEN_PROOF_TEE)] {
            let c = caveats(mode);
            assert_eq!(c["tcb_status"], frozen_tcb_status(), "{mode}");
            assert_eq!(c["gpu_spdm_signature"], "not verified", "{mode}");
            assert_eq!(c["verifier_in_tee"], in_tee, "{mode}");
            assert_eq!(c["verifier_in_tee_proof"], proof, "{mode}");
            assert_eq!(c["database_inputs"], FROZEN_DATABASE_INPUTS, "{mode}");
        }
    }

    #[test]
    fn not_asserted_is_frozen_in_both_modes() {
        let common = [
            "SEV_SNP platform TCB freshness (AMD publishes none: tcb_status is NotPublished)",
            "GPU firmware integrity (SPDM signature not verified)",
            "GPU reference values (measurements not compared to the RIM)",
            "AMD_MI300X GPU state (the type is refused: no verifier of its evidence)",
        ];
        let mut okms = common.to_vec();
        okms.push("that the verifier itself runs in a TEE");
        let mut tee = common.to_vec();
        tee.push("that the signing guest runs a build you trust (check its signer evidence)");
        assert_eq!(not_asserted("okms"), okms);
        assert_eq!(not_asserted("tee"), tee);
    }

    #[test]
    fn the_result_lifetime_is_frozen() {
        assert_eq!(
            result_lifetime(),
            serde_json::json!({
                "min_secs": 60,
                "max_secs": 86400,
                "default_secs": 3600,
                "set_by": concat!(
                    "attestation_ttl_secs of the policy that decided the result. A policy write outside ",
                    "[min_secs, max_secs] is refused (400); a policy stored before 2026-09-28 with a ",
                    "value outside it is clamped into it at issuance. default_secs is what a policy ",
                    "written (POST or PUT) without attestation_ttl_secs is given, and what a result is ",
                    "issued with when the deciding policy's value cannot be read"
                ),
                "per_result": concat!(
                    "exp - iat of each token (ttl_secs in the agent's answer): read it there. It is also ",
                    "the result's revocation window for a Relying Party that does not consult revocation_uri"
                )
            })
        );
    }
}
