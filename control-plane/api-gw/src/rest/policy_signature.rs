//! Phase 3, piece A - the policy set the tenant signs.
//!
//! ```text
//! GET  /policies/signature   - the state, and whether it holds right now
//! POST /policies/signature   - submit a signed set
//! ```
//!
//! # What this answers
//!
//! A policy row and the binding `enclaves.policy_id` are written in
//! PostgreSQL, which the operator can write, and until this module a correct
//! decision plane applied whatever it found there - including nothing: an
//! enclave bound to no policy attested as `no-policy`, observed on 2026-09-23.
//!
//! The tenant now signs every policy it has, at one epoch, with the key gate 2
//! registers (`PUT /whitelist/key`), and from the moment a key is registered
//! `policy-engine` decides only by a policy of the signed set: the one whose
//! MRENCLAVE whitelist lists the measurement in the quote.
//!
//! # Built by the tenant, verified here
//!
//! This service never hands the tenant the bytes to sign. The tenant builds
//! them from its own definition, with `tools/sign-whitelist.py
//! sign-policies`, and this route verifies the signature over the rows it
//! holds - through `occam_shared::policy_set_store`, the one loader
//! `policy-engine` uses too. A signature the tenant produced over a policy the
//! operator has since changed does not verify, and is refused here before any
//! attestation meets it.
//!
//! # The recorded floor (2026-10-06, written, not built)
//!
//! A submission stores its signature, puts its epoch in force and records it
//! in `policy_set_epoch_floor` in one transaction,
//! `occam_shared::policy_set_store::put_in_force`, whose database test runs
//! those statements under the application role's grants; this module writes
//! nothing itself. An epoch not above both the epoch in force and that floor
//! is refused, naming the floor: below it the set would be in force and
//! refused at every load as a rollback. The transaction moves the epoch only
//! forward, so a slower submission that read the same epoch in force is
//! answered 409 rather than put in force below the floor - told it was
//! overtaken, whether it signed a lower epoch or the same one (whose row the
//! faster submission already holds). `GET` reads the
//! state through the loader's own
//! `occam_shared::policy_set_store::signature_state`, and
//! `signature_matches_current_set` is `false` while the epoch in force is
//! below the floor, as every attestation then is refused.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::policy_set::{policy_digest, verify_set, SignablePolicy};
use occam_shared::policy_set_store::{
    key_thumbprint, load_signable, put_in_force, signature_state, PutInForce, SignatureState,
};
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::error_response;
use crate::AppState;

/// Enough for a DER ECDSA P-256 signature, which is at most 72 bytes.
const MAX_SIG_LEN: usize = 80;

/// Register the routes.
pub fn routes() -> Router<AppState> {
    Router::new().route("/policies/signature", get(get_state).post(submit))
}

/// One policy of the set, as the result will name it.
#[derive(Debug, Serialize)]
pub struct SignedPolicyEntry {
    /// The policy's name, its identity in the signed document.
    pub name: String,
    /// SHA-256 of the policy as signed - what `policy.digest` will say.
    pub digest: String,
}

/// The state of signed policies for one tenant.
#[derive(Debug, Serialize)]
pub struct PolicySignatureState {
    /// The tenant.
    pub tenant_id: Uuid,
    /// RFC 7638 thumbprint of the tenant key, `null` until one is registered
    /// with `PUT /whitelist/key`. What a Relying Party pins.
    pub signer: Option<String>,
    /// The epoch of the set in force, 0 when none was ever signed.
    pub set_epoch: i64,
    /// **The field to read.** Whether the stored signature verifies over the
    /// policies as they are now, at an epoch not below the floor recorded for
    /// the tenant (2026-10-06): below it an older signed set was put back.
    /// Once a key is registered, `false` here means every attestation of
    /// this tenant is refused.
    pub signature_matches_current_set: bool,
    /// The policies as the service holds them, with the digest each would be
    /// signed under. Compare with what `sign-policies` printed.
    pub policies: Vec<SignedPolicyEntry>,
}

fn tenant_of(identity: Option<&AuthIdentity>, own: Uuid, requested: Option<Uuid>) -> Result<Uuid, String> {
    crate::rest::scope::creation_tenant(identity, own, requested).map_err(ToOwned::to_owned)
}

fn from_hex(input: &str) -> Result<Vec<u8>, String> {
    let s = input.trim();
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return Err("signature must be a non-empty even number of hex characters".to_owned());
    }
    if s.len() / 2 > MAX_SIG_LEN {
        return Err(format!("signature is at most {MAX_SIG_LEN} octets"));
    }
    // Before slicing: a multi-byte character panicked the handler.
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("signature is not hex".to_owned());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "signature is not hex".to_owned()))
        .collect()
}

/// The tenant's key, the epoch in force, the signature at that epoch and the
/// recorded floor: the loader's own read
/// (`occam_shared::policy_set_store::signature_state`, the key from its
/// signed chain - audit H2). This module held a copy of that `SELECT` until
/// 2026-10-06; a floor read on one side only would have let a submission put
/// in force an epoch every load then refused.
async fn stored(state: &AppState, tenant_id: Uuid) -> Result<SignatureState, String> {
    signature_state(&state.db, tenant_id).await.map_err(|e| e.to_string())
}

/// Whether the stored signature holds right now: it verifies over `set` at
/// the epoch in force, and that epoch is not below the recorded floor.
///
/// Below the floor every load refuses the set as a rollback (2026-10-06), so
/// a signature that verifies over rows put back with an older epoch does not
/// hold either: `signature_matches_current_set` is the field to read.
fn holds(state: &SignatureState, tenant_id: Uuid, set: &[SignablePolicy]) -> bool {
    if state.below_floor() {
        return false;
    }
    match (&state.public_key, &state.signature) {
        (Some(key), Some(signature)) => verify_set(key, tenant_id, state.epoch, set, signature).is_ok(),
        _ => false,
    }
}

/// Why a submitted epoch may not be put in force, or `None` when it may.
///
/// It must be above the epoch in force, so an older signed set cannot replay,
/// and above the floor recorded for the tenant (2026-10-06): an epoch in
/// force below the floor means an older signed set was put back, and a set
/// put in force at or below the floor would be refused at every load as a
/// rollback. The refusal names the floor, so the tenant signs above it.
fn epoch_refusal(submitted: i64, in_force: i64, floor: Option<i64>) -> Option<String> {
    let above = floor.map_or(in_force, |recorded| recorded.max(in_force));
    if submitted > above {
        return None;
    }
    if above > in_force {
        let next = above.saturating_add(1);
        return Some(format!(
            "epoch must be greater than {above}: the epoch in force, {in_force}, is below {above}, the highest epoch already put in force for this tenant, so an older signed set was put back. Check your policies against your own definition, then sign them at {next} or above."
        ));
    }
    Some(format!("epoch must be greater than {in_force}: an older signed set would otherwise replay"))
}

/// The 409 of a submission another one went ahead of.
///
/// When its transaction came to put the epoch in force, the epoch in force or
/// the recorded floor was no longer below it, and it stored nothing. One text
/// for the two ways that is met: `put_in_force` answering
/// [`PutInForce::Overtaken`], and the signature's INSERT meeting the row of a
/// submission at the same epoch that committed first ([`conflict`]).
fn overtaken(epoch: i64) -> String {
    format!(
        "Epoch {epoch} is no longer above the epoch in force and every epoch already put in force for this tenant: another submission went first, and this one stored nothing. Read GET /policies/signature: if signature_matches_current_set is true, the policies as they now stand are in force; otherwise sign them again above the epoch it reports."
    )
}

/// The 409 of a signature already stored at the submitted epoch, from the
/// state read once the INSERT met it (`None` when it could not be read).
///
/// Two submissions that read the same epoch in force and both sign the next
/// one - what every signing tool does - race to one row: the slower INSERT
/// waits for the faster transaction, and meets its row once it commits. That
/// submission was overtaken, and the state read afterwards says so: its epoch
/// is no longer above the epoch in force and the floor ([`epoch_refusal`], the
/// pre-check's own comparison). It was told the row "was never put in force"
/// until the review of 2026-10-06, which was false. A row at an epoch still
/// above both was never put in force - a build before 2026-09-27 could leave
/// one - and the tenant signs past it.
fn conflict(epoch: i64, after: Option<&SignatureState>) -> String {
    match after {
        Some(state) if epoch_refusal(epoch, state.epoch, state.floor).is_some() => overtaken(epoch),
        Some(_) => format!(
            "A signature at epoch {epoch} is already stored and was never put in force. Sign the set again at epoch {}.",
            epoch.saturating_add(1)
        ),
        None => format!(
            "A signature at epoch {epoch} is already stored, and this submission stored nothing. Read GET /policies/signature, then sign again above the epoch it reports."
        ),
    }
}

async fn policies(state: &AppState, tenant_id: Uuid) -> Result<Vec<SignablePolicy>, String> {
    let region = occam_shared::tenant_region::lookup(&state.db, tenant_id)
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    load_signable(&state.db, state.kms.as_ref(), tenant_id, &region)
        .await
        .map(|v| v.into_iter().map(|(_, p)| p).collect())
        .map_err(|e| e.to_string())
}

async fn get_state(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    query: axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let requested = query.get("tenant_id").and_then(|s| s.parse().ok());
    let tenant_id = match tenant_of(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, requested) {
        Ok(t) => t,
        Err(m) => return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &m),
    };
    let unavailable = |m: String| {
        tracing::error!(tenant_id = %tenant_id, error = %m, "policy signature state unavailable");
        error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not read the policy set")
    };
    let current = match stored(&state, tenant_id).await {
        Ok(s) => s,
        Err(m) => return unavailable(m),
    };
    let set = match policies(&state, tenant_id).await {
        Ok(s) => s,
        Err(m) => return unavailable(m),
    };
    let matches = holds(&current, tenant_id, &set);
    let entries = set
        .iter()
        .map(|p| SignedPolicyEntry {
            name: p.name.clone(),
            digest: policy_digest(p).map(|d| crate::rest::mrenclaves::to_hex(&d)).unwrap_or_default(),
        })
        .collect();
    (
        StatusCode::OK,
        Json(PolicySignatureState {
            tenant_id,
            signer: current.public_key.as_deref().and_then(key_thumbprint),
            set_epoch: current.epoch,
            signature_matches_current_set: matches,
            policies: entries,
        }),
    )
        .into_response()
}

/// Body of `POST /policies/signature`.
#[derive(Debug, Deserialize)]
pub struct SubmitPolicySignature {
    /// For an administrator acting on another tenant.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    /// Strictly greater than the epoch in force, and than the floor recorded
    /// for the tenant (2026-10-06).
    pub epoch: i64,
    /// ECDSA P-256 over the signed set, raw `r‖s` or DER, hex.
    pub signature: String,
}

// Over clippy's 100 lines since 2026-09-27: each guard added by the audit
// of that day is a refusal in sequence, and splitting them apart would
// hide the order they run in.
#[allow(clippy::too_many_lines)]
async fn submit(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Json(body): Json<SubmitPolicySignature>,
) -> impl IntoResponse {
    let bad = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    let tenant_id = match tenant_of(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, body.tenant_id) {
        Ok(t) => t,
        Err(m) => return bad(&m),
    };
    let unavailable = |m: String| {
        tracing::error!(tenant_id = %tenant_id, error = %m, "policy signature not stored");
        error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not store the policy signature")
    };

    let current = match stored(&state, tenant_id).await {
        Ok(s) => s,
        Err(m) => return unavailable(m),
    };
    let Some(key) = current.public_key else {
        return bad("This tenant has no signing key. Register one with PUT /whitelist/key first; the same key signs the whitelist and the policies.");
    };
    if let Some(refusal) = epoch_refusal(body.epoch, current.epoch, current.floor) {
        return bad(&refusal);
    }
    let sig = match from_hex(&body.signature) {
        Ok(s) => s,
        Err(m) => return bad(&m),
    };
    let set = match policies(&state, tenant_id).await {
        Ok(s) => s,
        Err(m) => return unavailable(m),
    };
    // Verified over the rows as they are, never over anything the caller sent.
    if let Err(e) = verify_set(&key, tenant_id, body.epoch, &set, &sig) {
        tracing::warn!(tenant_id = %tenant_id, error = %e, "policy set signature refused");
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::ValidationFailed,
            "The signature does not verify over the policies as they now stand. Compare the digests \
             GET /policies/signature lists with the ones sign-policies printed: a policy that differs \
             was changed here, or signed from a different definition.",
        );
    }

    let count = i32::try_from(set.len()).unwrap_or(i32::MAX);
    // The entry before the transaction, and no signature put in force
    // without it (2026-09-28: an audit entry is mandatory). Written first, it
    // describes the submission: one then refused 409 or 503 below leaves an
    // entry for a set that was not put in force.
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
            actor_id: crate::middleware::auth::audit_actor_id(
                identity.as_ref().map(|e| &e.0),
                tenant_ctx.tenant_id,
            ),
            action: AuditAction::PolicySetSigned,
            enclave_id: None,
            details_plaintext: format!("epoch:{} policies:{count}", body.epoch).into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    // One transaction: the row, the epoch and its floor together, or none
    // (`put_in_force`, which holds the statements since 2026-10-06).
    //
    // Until 2026-09-27 the two writes were separate and the INSERT did
    // nothing on conflict: a first submission whose epoch update failed left
    // a row, and a later, different signature at the same epoch was answered
    // 200 while the stored one - over the old set - stayed. Every attestation
    // of the tenant was then refused. In one transaction no such row is left;
    // one left by an older build is answered 409, never silently kept. The
    // floor (2026-10-06) is recorded with the epoch it records, so no epoch
    // is in force without it, and none is a floor without being in force;
    // and the epoch moves only forward, so a slower submission that read
    // the same epoch in force is overtaken, answered 409, and stores nothing:
    // at a lower epoch through the forward-only UPDATE, at the same epoch
    // through the signature's primary key, told so from the state read
    // afterwards (`conflict`, review of 2026-10-06).
    let stored = put_in_force(&state.db, tenant_id, body.epoch, &sig, count).await;
    let refused = match stored {
        Ok(PutInForce::InForce) => None,
        Ok(PutInForce::Overtaken) => Some(overtaken(body.epoch)),
        Err(e) if super::policies::is_unique_violation(&e) => {
            let after = signature_state(&state.db, tenant_id).await.ok();
            Some(conflict(body.epoch, after.as_ref()))
        }
        Err(e) => return unavailable(format!("the signature was not stored ({e}); submit it again")),
    };
    if let Some(message) = refused {
        return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, &message);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "set_epoch": body.epoch,
            "policy_count": count,
            "signer": key_thumbprint(&key),
        })),
    )
        .into_response()
}

#[cfg(test)]
mod signature_hex_tests {
    /// 64 bytes with a two-byte character at an odd offset: the length check
    /// passes, and slicing by byte index used to panic.
    #[test]
    fn a_multibyte_character_is_refused_not_panicked_on() {
        assert!(super::from_hex(&format!("a\u{e9}{}", "a".repeat(61))).is_err());
    }
}

/// The recorded floor at the two routes (2026-10-06): what `GET` says while
/// the epoch in force is below it, which epochs `POST` refuses, and that
/// `POST` writes only through the one transaction that records it. The
/// signature's INSERT and its test moved with that transaction to
/// `occam_shared::policy_set_store` (`a_signature_is_inserted_never_upserted_or_dropped`).
#[cfg(test)]
mod floor_tests {
    use super::{conflict, epoch_refusal, holds, overtaken};
    use occam_shared::policy_set::{set_signing_input, SignablePolicy};
    use occam_shared::policy_set_store::SignatureState;
    use occam_shared::Measurement;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use uuid::Uuid;

    fn prod() -> SignablePolicy {
        SignablePolicy {
            name: "prod".to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![Measurement::from([0x5a; 48])],
            mrsigner: vec![],
            min_isvsvn: 0,
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            require_measured_root: false,
            retired: false,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            gpu: None,
            k8s_allowlist: Vec::new(),
            tcb_posture: occam_shared::tcb_posture_requirement::TcbPostureRequirement::None,
        }
    }

    /// The state of a tenant whose signature at `epoch` is over `[prod]`.
    fn signed(tenant: Uuid, epoch: i64, floor: Option<i64>) -> SignatureState {
        let key = SigningKey::from_slice(&[0x42; 32]).expect("a scalar");
        let input = set_signing_input(tenant, epoch, &[prod()]).expect("the set encodes");
        let signature: Signature = key.sign(&input);
        SignatureState {
            public_key: Some(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
            epoch,
            signature: Some(signature.to_bytes().to_vec()),
            floor,
        }
    }

    /// `signature_matches_current_set` is `false` while the epoch in force is
    /// below the recorded floor, though the signature verifies: every
    /// attestation of the tenant is then refused as a rollback.
    ///
    /// To watch it fail: drop the floor test from `holds`.
    #[test]
    fn a_set_put_back_below_the_floor_does_not_hold() {
        let tenant = Uuid::new_v4();
        let set = [prod()];
        assert!(holds(&signed(tenant, 3, Some(3)), tenant, &set));
        assert!(holds(&signed(tenant, 3, None), tenant, &set));
        assert!(!holds(&signed(tenant, 3, Some(4)), tenant, &set), "a set put back below the floor holds");
        let mut unsigned = signed(tenant, 3, Some(3));
        unsigned.signature = None;
        assert!(!holds(&unsigned, tenant, &set));
        let mut changed = prod();
        changed.tcb_policy = "permissive".to_owned();
        assert!(!holds(&signed(tenant, 3, Some(3)), tenant, &[changed]));
    }

    /// An epoch is put in force only above the epoch in force and the
    /// recorded floor. Below the floor the refusal names it and the epoch to
    /// sign at; an epoch in force above its floor - put there by a build
    /// before the floor existed - is the bar as before.
    ///
    /// To watch it fail: compare with the epoch in force alone in
    /// `epoch_refusal`.
    #[test]
    fn an_epoch_not_above_the_floor_is_refused_naming_it() {
        assert_eq!(epoch_refusal(8, 7, Some(7)), None);
        assert_eq!(epoch_refusal(8, 7, None), None);
        assert_eq!(epoch_refusal(6, 5, Some(3)), None);
        let replay = epoch_refusal(7, 7, Some(7)).expect("the epoch in force again");
        assert!(
            replay.starts_with("epoch must be greater than 7: an older signed set would otherwise replay"),
            "{replay}"
        );
        let rolled = epoch_refusal(6, 5, Some(9)).expect("an epoch below the floor");
        assert!(rolled.starts_with("epoch must be greater than 9:"), "{rolled}");
        assert!(rolled.contains("the epoch in force, 5, is below 9"), "{rolled}");
        assert!(rolled.contains("sign them at 10 or above"), "{rolled}");
        assert!(epoch_refusal(9, 5, Some(9)).is_some(), "the floor itself is not above the floor");
        assert_eq!(epoch_refusal(10, 5, Some(9)), None);
    }

    /// The state of a tenant whose epoch in force is `epoch`, with `floor`.
    const fn in_force(epoch: i64, floor: Option<i64>) -> SignatureState {
        SignatureState { public_key: None, epoch, signature: None, floor }
    }

    /// A signature met at its own epoch was overtaken when that epoch, or a
    /// later one, is in force or recorded since: the same-epoch race, where
    /// the slower submission's INSERT meets the row of the one that committed
    /// first. It was told "never put in force" until the review of
    /// 2026-10-06, which was false. Only a row at an epoch still above both
    /// was never put in force; and a state that could not be read claims
    /// neither.
    ///
    /// To watch it fail: decide "overtaken" in `conflict` on an epoch in
    /// force above the submitted one alone.
    #[test]
    fn a_signature_met_at_its_own_epoch_is_told_it_was_overtaken() {
        assert_eq!(conflict(8, Some(&in_force(8, Some(8)))), overtaken(8), "the same-epoch race");
        assert_eq!(conflict(8, Some(&in_force(8, None))), overtaken(8), "the race, by a build with no floor");
        assert_eq!(conflict(8, Some(&in_force(9, Some(9)))), overtaken(8), "a later epoch went first");
        assert_eq!(conflict(8, Some(&in_force(7, Some(8)))), overtaken(8), "the floor went first");
        assert!(overtaken(8).starts_with("Epoch 8 is no longer above the epoch in force"), "{}", overtaken(8));

        let stray = conflict(8, Some(&in_force(7, Some(7))));
        assert!(stray.starts_with("A signature at epoch 8 is already stored and was never put in force."), "{stray}");
        assert!(stray.ends_with("Sign the set again at epoch 9."), "{stray}");
        let unread = conflict(8, None);
        assert!(unread.starts_with("A signature at epoch 8 is already stored, and this submission stored nothing."), "{unread}");
        assert!(!unread.contains("never put in force"), "{unread}");
    }

    /// The submission writes only through `put_in_force` - the signature,
    /// the epoch and its floor in one transaction - and only after its
    /// audit entry. A statement of the handler's own beside it would put an
    /// epoch in force without its floor, or move it back. A signature met at
    /// its epoch is answered from the state read afterwards (`conflict`). The
    /// handler meets no database in this crate's tests, so its text is held;
    /// the transaction itself runs under the grants in
    /// `occam_shared::policy_set_store`'s `pg_integration`.
    ///
    /// To watch it fail: write the epoch in force from `submit` itself, or
    /// answer a signature met at its epoch without the state read after it.
    #[test]
    fn the_submission_writes_only_through_put_in_force_after_its_audit_entry() {
        let source = include_str!("policy_signature.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn submit(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("submit is in the file");
        let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("submit has no {what}"));
        let audited = at(".require(AuditEntry {");
        let stored = at("put_in_force(&state.db, tenant_id, body.epoch, &sig, count)");
        assert!(audited < stored, "the epoch is put in force before the audit entry");
        assert!(!body.contains("sqlx::query"), "submit writes a statement of its own");
        assert!(!body.contains(".begin()"), "submit opens a transaction of its own");
        let met = at("Err(e) if super::policies::is_unique_violation(&e) => {");
        let told = at("Some(conflict(body.epoch, after.as_ref()))");
        assert!(stored < met && met < told, "a signature met at its epoch is not told from the state after it");
    }
}
