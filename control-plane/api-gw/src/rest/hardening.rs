//! Which anti-host properties are in force for a tenant, read in one place.
//!
//! ```text
//! GET /tenants/:id/hardening   - read-only; the tenant itself, or an admin for any
//! ```
//!
//! # Why this exists
//!
//! Every property that makes this service opposable to its own operator is
//! **opt-in**, and four of the five need something only the tenant holds:
//!
//! | property            | what the tenant must do                           |
//! |---------------------|---------------------------------------------------|
//! | `signed_whitelist`  | register a P-256 key, sign the set, demand it     |
//! | `signed_policy_set` | sign its policies with the same key               |
//! | `split_secrets`     | split on its own machine, store only a share      |
//! | `result_signer`     | nothing - the deployment runs api-gw in SEV-SNP   |
//! | `enrolment_credentials` | issue its nodes credentials, then require them (2026-10-05) |
//!
//! `enrolment_credentials` is `on` when an enrolment into the tenant needs the
//! tenant's credential (its setting, or the cutover of 2026-12-01) and no
//! certificate was issued without one in seven days, and no live credential
//! is signed under anything but the tenant's current key (after a rotation:
//! re-sign them, or their nodes stop at the next boot). It also counts the
//! credentials in use that expire within fourteen days: a node that reboots
//! after its credential expired does not enrol again.
//!
//! The one that needs no key - a policy refusing whole secrets - became the
//! default on 2026-09-24 (`policies::default_require_split_secret`). The rest
//! cannot be defaulted without the tenant, so this route makes them
//! **visible**: a tenant that believes it is protected against the host and
//! is not should be able to find out from one call, not from a reading of
//! four pages of documentation.
//!
//! # What `hardened` means, and what it does not
//!
//! `true` only when all five sections are `on`. It is this service's reading
//! of its own database, so it is **not evidence** to anyone who distrusts the
//! operator: an operator who can widen a whitelist can also answer `true`
//! here. What a Relying Party verifies is the signed whitelist with its own
//! key, the policy digest in the Attestation Result, and
//! `/.well-known/signer-evidence`. This route is for the tenant who has not
//! yet turned those on, which is the case it exists to catch.
//!
//! # One loader
//!
//! The signed policy set is read through
//! [`occam_shared::policy_set_store::load_verified`], the loader
//! `policy-engine` applies, so "verifies here" and "applies there" cannot
//! disagree. Gate 2 is read and verified through
//! [`occam_shared::whitelist_gate_two`], the reads enrolment's gate 2 makes
//! (since 2026-09-28; until then the three SQL reads were this module's own
//! copy, around the shared verification).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use uuid::Uuid;

use occam_shared::policy_set_store::{load_verified, LoadError, VerifiedSet};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::AuthIdentity;
use crate::rest::error_response;
use crate::AppState;

/// Register the route.
pub fn routes() -> Router<AppState> {
    Router::new().route("/tenants/{id}/hardening", get(get_hardening))
}

/// The signed policy set, as `policy-engine` would find it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySetState {
    /// The tenant's signature verifies over the policies as stored.
    Verified,
    /// No key registered: policies are applied as the operator stored them.
    NoKey,
    /// A key and no signature at the epoch in force: every attestation of
    /// this tenant is refused.
    NotSigned,
    /// A signature that does not verify over the rows, or an epoch in force
    /// below the floor recorded for the tenant - an older signed set put back
    /// (2026-10-06): refused likewise.
    Invalid,
    /// A row could not be read or decrypted.
    Unreadable,
}

impl PolicySetState {
    /// The state `load_verified` answered, and the epoch it names if any.
    #[must_use]
    pub const fn of(loaded: &Result<VerifiedSet, LoadError>) -> (Self, Option<i64>) {
        match loaded {
            Ok(set) => (Self::Verified, Some(set.epoch)),
            Err(LoadError::NoKey) => (Self::NoKey, None),
            Err(LoadError::NotSigned { epoch }) => (Self::NotSigned, Some(*epoch)),
            Err(LoadError::Invalid(_)) => (Self::Invalid, None),
            Err(LoadError::Storage(_)) => (Self::Unreadable, None),
        }
    }
}

/// Gate 2: the whitelist the tenant signs and oCCAM cannot widen.
///
/// `struct_excessive_bools` allowed for the reason `PolicyResponse` gives:
/// each is a separate, operator-facing fact, serialised by name.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedWhitelist {
    /// `PUT /whitelist/key` has been called.
    pub key_registered: bool,
    /// An enrolment must satisfy gate 2 (`tenants.require_signed_whitelist`).
    pub required: bool,
    /// The signature on record verifies over the whitelist as it is now,
    /// at an epoch not below the floor recorded for the tenant
    /// (2026-10-07): below it an older signed whitelist was put back.
    pub signature_matches_current_set: bool,
    /// All three.
    pub on: bool,
}

/// Phase 3, A: the policy set the tenant signs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedPolicySet {
    /// What `load_verified` answered.
    pub state: PolicySetState,
    /// The epoch in force, when there is one to name.
    pub epoch: Option<i64>,
    /// `state == verified`.
    pub on: bool,
}

/// Whole secrets against shares, and the policies that would admit a whole one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SplitSecrets {
    /// Secrets stored whole: this service alone can release them.
    pub whole: i64,
    /// Secrets stored as this service's share of a 2-of-2 split.
    pub shares: i64,
    /// Policies in force with `require_split_secret = false`, under which a
    /// whole secret could still be stored tomorrow. A retired policy is not
    /// counted: it stores and releases nothing (2026-10-10).
    pub policies_not_requiring_split: i64,
    /// No whole secret, and no policy that would accept one.
    pub on: bool,
}

/// Which key signs this deployment's Attestation Results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResultSignerState {
    /// `tee` or `okms`, as `/.well-known/attestation-service` says.
    pub mode: &'static str,
    /// `mode == tee`. A property of the deployment, not of the tenant.
    pub on: bool,
}

/// Who may enrol into the tenant (2026-10-05): a credential it issued, or a
/// header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnrolmentCredentials {
    /// An enrolment needs the tenant's credential now (its setting, or the
    /// cutover).
    pub required: bool,
    /// Certificates issued without a credential in the last seven days.
    pub legacy_certificates_7d: i64,
    /// Credentials unrevoked, used in the last seven days, that expire within
    /// fourteen: issue their successors before then.
    pub expiring_in_use: i64,
    /// Live credentials whose signature does not verify under the tenant's
    /// current key - after a key rotation, those still to re-sign
    /// (`PUT /enrolment-credentials/{id}/signature`). Each is refused at its
    /// node's next enrolment; 0 for a tenant that does not sign.
    pub not_signed_under_current_key: i64,
    /// `required`, no certificate issued without a credential in seven
    /// days, and no live credential waiting to be re-signed.
    pub on: bool,
}

/// The decision plane's launch bundle (2026-10-30, lot TRANSPARENCY).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionPlaneBundleCheck {
    /// The decision-plane measurements in service, as this process reads them
    /// (its own, and the live guests'): `rest::dp_bundle::InService::all`.
    pub measurements: Vec<String>,
    /// Every measurement in service has a bundle recorded, and there is one.
    pub recorded: bool,
    /// Where each recorded one is published, in the order of `measurements`.
    pub urls: Vec<String>,
}

/// What the tenant can verify without trusting the operator (2026-10-30, lot
/// TRANSPARENCY). Not counted in `hardened`: a default for the user to
/// confirm. A signed release statement for the measurement in service is NOT
/// checked: the service records no statement (the release log is a public
/// tree outside it), so it cannot know, and says so in `not_checked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Transparency {
    /// The tenant's secrets stored whole, which the operator can read (their
    /// OKMS key asks no attestation): `split_secrets.whole`, said as such.
    pub secrets_readable_by_operator: i64,
    /// The launch bundle of the decision plane in service.
    pub decision_plane_bundle: DecisionPlaneBundleCheck,
    /// What this section does not check, and why.
    pub not_checked: Vec<&'static str>,
    /// No secret readable by the operator, and the bundle recorded.
    pub on: bool,
    /// The names of the checks that are not on.
    pub missing: Vec<&'static str>,
}

/// Why the release statement is not checked here.
pub const RELEASE_STATEMENT_NOT_CHECKED: &str = concat!(
    "release_statement: the service records no signed release statement (the release ",
    "log is a public tree outside it), so it cannot ",
    "say whether one names the decision plane in service; occam.release_log does"
);

/// The response of `GET /tenants/{id}/hardening`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardeningReport {
    /// The tenant asked about.
    pub tenant_id: Uuid,
    /// `true` only when every section below is `on`.
    pub hardened: bool,
    /// The names of the sections that are not `on`, in the order below.
    pub missing: Vec<&'static str>,
    /// Gate 2.
    pub signed_whitelist: SignedWhitelist,
    /// Signed policies.
    pub signed_policy_set: SignedPolicySet,
    /// The 2-of-2 split.
    pub split_secrets: SplitSecrets,
    /// The result signer.
    pub result_signer: ResultSignerState,
    /// Enrolment credentials (2026-10-05).
    pub enrolment_credentials: EnrolmentCredentials,
    /// What can be verified without the operator (2026-10-30): not in
    /// `hardened` nor in `missing`, which keep their meaning.
    pub transparency: Transparency,
}

/// Everything the report is decided from, already read.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts read from the database, one per check of the report: not a state"
)]
pub struct Facts {
    /// `tenants.whitelist_pubkey IS NOT NULL`.
    pub whitelist_key: bool,
    /// `tenants.require_signed_whitelist`.
    pub whitelist_required: bool,
    /// The gate 2 signature verifies over the current whitelist.
    pub whitelist_holds: bool,
    /// What `load_verified` answered, and its epoch.
    pub policy_set: (PolicySetState, Option<i64>),
    /// `released_secrets` rows with `is_share = false`.
    pub whole_secrets: i64,
    /// `released_secrets` rows with `is_share = true`.
    pub share_secrets: i64,
    /// `policies` rows in force (`retired_at IS NULL`) with
    /// `require_split_secret = false`: `POLICIES_ACCEPTING_WHOLE_SQL`.
    pub policies_without_split: i64,
    /// `ResultSigner::mode()`.
    pub signer_mode: &'static str,
    /// `enrolment_credential::required` of the tenant's setting, now.
    pub credential_required: bool,
    /// `agent_certificates` rows with `issued_via = 'legacy'`, seven days.
    pub legacy_certificates_7d: i64,
    /// Credentials in use expiring within fourteen days.
    pub credentials_expiring_in_use: i64,
    /// Live credentials not signed under the tenant's current key.
    pub credentials_not_signed_under_current_key: i64,
    /// The decision-plane measurements in service (2026-10-30).
    pub dp_in_service: Vec<String>,
    /// For each of them, the URL of its recorded bundle, `None` when none.
    pub dp_bundle_urls: Vec<Option<String>>,
}

/// The report, from facts alone. The whole decision, and the part tested.
#[must_use]
pub fn assess(tenant_id: Uuid, f: &Facts) -> HardeningReport {
    let signed_whitelist = SignedWhitelist {
        key_registered: f.whitelist_key,
        required: f.whitelist_required,
        signature_matches_current_set: f.whitelist_holds,
        on: f.whitelist_key && f.whitelist_required && f.whitelist_holds,
    };
    let (state, epoch) = f.policy_set;
    let signed_policy_set = SignedPolicySet {
        state,
        epoch,
        on: state == PolicySetState::Verified,
    };
    let split_secrets = SplitSecrets {
        whole: f.whole_secrets,
        shares: f.share_secrets,
        policies_not_requiring_split: f.policies_without_split,
        on: f.whole_secrets == 0 && f.policies_without_split == 0,
    };
    let result_signer = ResultSignerState {
        mode: f.signer_mode,
        on: f.signer_mode == "tee",
    };
    let enrolment_credentials = EnrolmentCredentials {
        required: f.credential_required,
        legacy_certificates_7d: f.legacy_certificates_7d,
        expiring_in_use: f.credentials_expiring_in_use,
        not_signed_under_current_key: f.credentials_not_signed_under_current_key,
        on: f.credential_required
            && f.legacy_certificates_7d == 0
            && f.credentials_not_signed_under_current_key == 0,
    };

    let missing: Vec<&'static str> = [
        ("signed_whitelist", signed_whitelist.on),
        ("signed_policy_set", signed_policy_set.on),
        ("split_secrets", split_secrets.on),
        ("result_signer", result_signer.on),
        ("enrolment_credentials", enrolment_credentials.on),
    ]
    .into_iter()
    .filter(|(_, on)| !on)
    .map(|(name, _)| name)
    .collect();

    let recorded = !f.dp_in_service.is_empty() && f.dp_bundle_urls.iter().all(Option::is_some);
    let bundle = DecisionPlaneBundleCheck {
        measurements: f.dp_in_service.clone(),
        recorded,
        urls: f.dp_bundle_urls.iter().flatten().cloned().collect(),
    };
    let transparency_missing: Vec<&'static str> = [
        ("secrets_readable_by_operator", f.whole_secrets == 0),
        ("decision_plane_bundle", bundle.recorded),
    ]
    .into_iter()
    .filter(|(_, on)| !on)
    .map(|(name, _)| name)
    .collect();
    let transparency = Transparency {
        secrets_readable_by_operator: f.whole_secrets,
        decision_plane_bundle: bundle,
        not_checked: vec![RELEASE_STATEMENT_NOT_CHECKED],
        on: transparency_missing.is_empty(),
        missing: transparency_missing,
    };

    HardeningReport {
        tenant_id,
        hardened: missing.is_empty(),
        missing,
        signed_whitelist,
        signed_policy_set,
        split_secrets,
        result_signer,
        enrolment_credentials,
        transparency,
    }
}

/// The tenant's enrolment facts (2026-10-05): its setting, certificates
/// issued without a credential in seven days, credentials in use that expire
/// within fourteen.
async fn credential_facts(state: &AppState, tenant_id: Uuid) -> Result<(bool, i64, i64), ReadError> {
    let (setting, legacy, expiring): (bool, i64, i64) = sqlx::query_as(
        "SELECT t.enrolment_credential_required, \
                (SELECT count(*) FROM agent_certificates c WHERE c.tenant_id = t.id \
                    AND c.issued_via = 'legacy' AND c.issued_at > NOW() - INTERVAL '7 days'), \
                (SELECT count(*) FROM enrolment_credentials e WHERE e.tenant_id = t.id \
                    AND e.revoked_at IS NULL AND e.expires_at > NOW() \
                    AND e.expires_at < NOW() + INTERVAL '14 days' \
                    AND e.last_used_at > NOW() - INTERVAL '7 days') \
           FROM tenants t WHERE t.id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| format!("SELECT enrolment credentials: {e}"))?;
    let required = occam_shared::enrolment_credential::required(
        setting,
        chrono::Utc::now().timestamp(),
        occam_shared::enrolment_credential::cutover_unix(),
    );
    Ok((required, legacy, expiring))
}

/// A read that failed, with the reason for the log.
type ReadError = String;

/// Whether the gate 2 signature on record verifies over the whitelist now.
///
/// `false` for every way it can fail to - no key, no signature, a malformed
/// row, an epoch in force below the recorded floor (2026-10-07) - because
/// the question is whether the property holds, and each of
/// those is an answer to it. Only a failed read is an error, logged as
/// `SELECT <table>: <error>` as before the reads moved to
/// [`occam_shared::whitelist_gate_two`].
async fn gate_two_holds(
    state: &AppState,
    tenant_id: Uuid,
    pubkey: Option<&[u8]>,
    in_force: occam_shared::whitelist_gate_two::EpochInForce,
) -> Result<bool, ReadError> {
    let Some(pubkey) = pubkey else { return Ok(false) };
    occam_shared::whitelist_gate_two::verify_signed_set(&state.db, tenant_id, pubkey, in_force)
        .await
        .map(|verdict| verdict.holds())
        .map_err(|e| e.to_string())
}

/// The policies in force that would accept a whole secret. A retired policy
/// is not counted: it stores and releases nothing
/// (`occam_shared::policy_retirement`). Until 2026-10-10 it was, and the
/// whole-key image policies `OCCAM_CP` had retired kept its report at "4 of
/// 5 on" with no policy in force accepting a whole secret.
const POLICIES_ACCEPTING_WHOLE_SQL: &str = concat!(
    "SELECT COUNT(*) FROM policies ",
    "WHERE tenant_id = $1 AND NOT require_split_secret AND retired_at IS NULL"
);

/// Secrets whole, secrets shared, policies that would accept a whole one.
async fn split_counts(state: &AppState, tenant_id: Uuid) -> Result<(i64, i64, i64), ReadError> {
    let (whole, shares): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE NOT is_share), COUNT(*) FILTER (WHERE is_share) \
           FROM released_secrets WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| format!("SELECT released_secrets: {e}"))?;
    let (open,): (i64,) = sqlx::query_as(POLICIES_ACCEPTING_WHOLE_SQL)
    .bind(tenant_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| format!("SELECT policies: {e}"))?;
    Ok((whole, shares, open))
}

/// Read every fact, or say which read failed. `None` when no such tenant.
async fn facts(state: &AppState, tenant_id: Uuid) -> Result<Option<Facts>, ReadError> {
    let Some(gate_two) = occam_shared::whitelist_gate_two::read_tenant(&state.db, tenant_id)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let in_force = gate_two.in_force();
    let pubkey = gate_two.public_key;
    let required = gate_two.required;
    let holds = gate_two_holds(state, tenant_id, pubkey.as_deref(), in_force).await?;
    let region = occam_shared::tenant_region::lookup(&state.db, tenant_id)
        .await
        .map_err(|e| format!("SELECT tenants: {e}"))?
        .unwrap_or_default();
    let loaded = load_verified(&state.db, state.kms.as_ref(), tenant_id, &region).await;
    if let Err(LoadError::Storage(e)) = &loaded {
        // Reported as `unreadable`, not as a 503: policy-engine meets the
        // same failure and refuses, so it is the state, not an outage here.
        tracing::warn!(tenant_id = %tenant_id, error = %e, "hardening: policy set unreadable");
    }
    let (whole, shares, open) = split_counts(state, tenant_id).await?;
    let (credential_required, legacy, expiring) = credential_facts(state, tenant_id).await?;
    // After a rotation, the credentials still signed under the outgoing key
    // (review of 2026-10-05). A tenant that does not sign has none to count.
    let not_signed = match pubkey.as_deref() {
        Some(key) => super::enrolment_credentials::not_signed_under(state, tenant_id, key).await?,
        None => 0,
    };
    let (dp_in_service, dp_bundle_urls) = bundle_facts(state).await?;
    Ok(Some(Facts {
        whitelist_key: pubkey.is_some(),
        whitelist_required: required,
        whitelist_holds: holds,
        policy_set: PolicySetState::of(&loaded),
        whole_secrets: whole,
        share_secrets: shares,
        policies_without_split: open,
        signer_mode: state.result_signer.mode(),
        credential_required,
        legacy_certificates_7d: legacy,
        credentials_expiring_in_use: expiring,
        credentials_not_signed_under_current_key: not_signed,
        dp_in_service,
        dp_bundle_urls,
    }))
}

/// The decision-plane measurements in service and the URL of each one's
/// recorded bundle (2026-10-30), read through `rest::dp_bundle`.
async fn bundle_facts(state: &AppState) -> Result<(Vec<String>, Vec<Option<String>>), ReadError> {
    let in_service = super::dp_bundle::in_service(state)
        .await
        .map_err(|e| format!("SELECT decision_plane_signers: {e}"))?;
    let all = in_service.all();
    let mut urls = Vec::with_capacity(all.len());
    for m in &all {
        let rec = super::dp_bundle::recorded(state, m)
            .await
            .map_err(|e| format!("SELECT decision_plane_bundles: {e}"))?;
        urls.push(rec.map(|b| b.url));
    }
    Ok((all, urls))
}

/// `GET /tenants/:id/hardening`.
async fn get_hardening(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> impl IntoResponse {
    // The rule `GET /tenants/:id` applies: one's own tenant, or any as admin.
    if !identity.is_admin && identity.tenant_id != tenant_id {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, "Forbidden");
    }
    match facts(&state, tenant_id).await {
        Ok(Some(f)) => (StatusCode::OK, Json(assess(tenant_id, &f))).into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "Tenant not found",
        ),
        Err(e) => {
            tracing::error!(tenant_id = %tenant_id, error = %e, "hardening report unavailable");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Could not read the tenant's hardening state",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tenant with every property on.
    fn all_on() -> Facts {
        Facts {
            whitelist_key: true,
            whitelist_required: true,
            whitelist_holds: true,
            policy_set: (PolicySetState::Verified, Some(3)),
            whole_secrets: 0,
            share_secrets: 2,
            policies_without_split: 0,
            signer_mode: "tee",
            credential_required: true,
            legacy_certificates_7d: 0,
            credentials_expiring_in_use: 0,
            credentials_not_signed_under_current_key: 0,
            dp_in_service: vec!["ab".repeat(48)],
            dp_bundle_urls: vec![Some(format!("https://b/{}/", "ab".repeat(48)))],
        }
    }

    fn report(f: &Facts) -> HardeningReport {
        assess(Uuid::nil(), f)
    }

    #[test]
    fn every_property_on_is_hardened_and_nothing_is_missing() {
        let r = report(&all_on());
        assert!(r.hardened);
        { let left = &r.missing; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(r.signed_policy_set.epoch, Some(3));
        assert_eq!(r.result_signer.mode, "tee");
    }

    #[test]
    fn a_fresh_tenant_on_an_okms_deployment_is_missing_everything_but_the_split() {
        // What a tenant created today gets without doing anything: no key,
        // no signature, no secret yet and no policy - and a deployment
        // signing with OKMS.
        let f = Facts {
            whitelist_key: false,
            whitelist_required: false,
            whitelist_holds: false,
            policy_set: (PolicySetState::NoKey, None),
            whole_secrets: 0,
            share_secrets: 0,
            policies_without_split: 0,
            signer_mode: "okms",
            // A tenant created since 2026-10-05 requires a credential.
            credential_required: true,
            legacy_certificates_7d: 0,
            credentials_expiring_in_use: 0,
            credentials_not_signed_under_current_key: 0,
            dp_in_service: vec![],
            dp_bundle_urls: vec![],
        };
        let r = report(&f);
        assert!(!r.hardened);
        assert_eq!(r.missing, ["signed_whitelist", "signed_policy_set", "result_signer"]);
        assert!(r.split_secrets.on);
    }

    #[test]
    fn any_single_property_off_is_not_hardened_and_is_named() {
        type Break = fn(&mut Facts);
        let cases: [(&str, Break); 12] = [
            ("signed_whitelist", |f: &mut Facts| f.whitelist_key = false),
            ("signed_whitelist", |f: &mut Facts| f.whitelist_required = false),
            ("signed_whitelist", |f: &mut Facts| f.whitelist_holds = false),
            ("signed_policy_set", |f: &mut Facts| f.policy_set = (PolicySetState::NotSigned, Some(3))),
            ("signed_policy_set", |f: &mut Facts| f.policy_set = (PolicySetState::Invalid, None)),
            ("signed_policy_set", |f: &mut Facts| f.policy_set = (PolicySetState::Unreadable, None)),
            ("split_secrets", |f: &mut Facts| f.whole_secrets = 1),
            ("split_secrets", |f: &mut Facts| f.policies_without_split = 1),
            ("result_signer", |f: &mut Facts| f.signer_mode = "okms"),
            ("enrolment_credentials", |f: &mut Facts| f.credential_required = false),
            ("enrolment_credentials", |f: &mut Facts| f.legacy_certificates_7d = 1),
            ("enrolment_credentials", |f: &mut Facts| f.credentials_not_signed_under_current_key = 1),
        ];
        for (name, break_it) in cases {
            let mut f = all_on();
            break_it(&mut f);
            let r = report(&f);
            assert!(!r.hardened, "{name} off must not read as hardened");
            assert_eq!(r.missing, [name], "exactly {name} is missing");
        }
    }

    /// Credentials about to expire are reported and do not turn the section
    /// off: they are a date to act before, not a gap.
    #[test]
    fn expiring_credentials_are_counted_and_do_not_turn_the_section_off() {
        let mut f = all_on();
        f.credentials_expiring_in_use = 2;
        let r = report(&f);
        assert!(r.enrolment_credentials.on);
        assert_eq!(r.enrolment_credentials.expiring_in_use, 2);
    }

    /// TRANSPARENCY: the section's two checks, each named when off, and
    /// neither in `hardened` or `missing`, whose meaning is unchanged.
    #[test]
    fn the_transparency_checks_are_named_and_stay_out_of_hardened() {
        let r = report(&all_on());
        assert!(r.transparency.on && r.transparency.missing.is_empty());
        assert!(r.transparency.decision_plane_bundle.recorded);
        assert_eq!(r.transparency.not_checked, [RELEASE_STATEMENT_NOT_CHECKED]);
        let mut f = all_on();
        f.dp_bundle_urls = vec![None];
        let r = report(&f);
        assert_eq!(r.transparency.missing, ["decision_plane_bundle"]);
        assert!(r.hardened && r.missing.is_empty(), "not counted in hardened");
        let mut f = all_on();
        f.dp_in_service = vec![];
        f.dp_bundle_urls = vec![];
        assert_eq!(report(&f).transparency.missing, ["decision_plane_bundle"], "nothing in service is not recorded");
        let mut f = all_on();
        f.dp_in_service.push("cd".repeat(48));
        f.dp_bundle_urls.push(None);
        assert!(!report(&f).transparency.decision_plane_bundle.recorded, "every one in service");
        let mut f = all_on();
        f.whole_secrets = 2;
        let r = report(&f);
        assert_eq!(r.transparency.secrets_readable_by_operator, 2);
        assert_eq!(r.transparency.missing, ["secrets_readable_by_operator"]);
    }

    #[test]
    fn shares_alone_do_not_turn_the_split_off() {
        let mut f = all_on();
        f.share_secrets = 1_000;
        assert!(report(&f).split_secrets.on);
    }

    #[test]
    fn the_policy_set_state_is_what_the_one_loader_answered() {
        assert_eq!(PolicySetState::of(&Err(LoadError::NoKey)), (PolicySetState::NoKey, None));
        assert_eq!(
            PolicySetState::of(&Err(LoadError::NotSigned { epoch: 7 })),
            (PolicySetState::NotSigned, Some(7))
        );
        assert_eq!(
            PolicySetState::of(&Err(LoadError::Storage("x".to_owned()))),
            (PolicySetState::Unreadable, None)
        );
        let ok = Ok(VerifiedSet { policies: vec![], epoch: 4, public_key: vec![] });
        assert_eq!(PolicySetState::of(&ok), (PolicySetState::Verified, Some(4)));
    }

    /// A retired policy stores and releases nothing, so it accepts no whole
    /// secret: the count is of the policies in force (2026-10-10).
    #[test]
    fn a_retired_policy_is_not_counted_as_accepting_a_whole_secret() {
        assert!(POLICIES_ACCEPTING_WHOLE_SQL.contains("NOT require_split_secret"));
        assert!(POLICIES_ACCEPTING_WHOLE_SQL.contains("retired_at IS NULL"));
    }

    #[test]
    fn the_wire_spelling_is_snake_case() {
        let json = serde_json::to_value(report(&all_on())).expect("serialises");
        assert_eq!(json["signed_policy_set"]["state"], "verified");
        assert_eq!(json["hardened"], true);
        let json = serde_json::to_value(PolicySetState::NotSigned).expect("serialises");
        assert_eq!(json, "not_signed");
    }
}

/// The split-secret count on a real PostgreSQL, on a scratch table holding
/// the columns it reads (2026-10-10).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored hardening::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    /// One policy in force accepting a whole secret is counted; a retired
    /// one, one requiring a split, and another tenant's are not.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn only_a_policy_in_force_counts_as_accepting_a_whole_secret() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_hardening_it_{}", Uuid::new_v4().simple());
        for statement in [
            format!("CREATE SCHEMA {scratch}"),
            format!("SET search_path TO {scratch}"),
            "CREATE TABLE policies (tenant_id UUID NOT NULL, require_split_secret BOOLEAN NOT NULL, retired_at TIMESTAMPTZ)"
                .to_owned(),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .execute(&mut *conn)
                .await
                .unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        let tenant = Uuid::new_v4();
        let other = Uuid::new_v4();
        for (owner, split, retired) in [
            (tenant, false, false),
            (tenant, false, true),
            (tenant, true, false),
            (other, false, false),
        ] {
            sqlx::query(
                "INSERT INTO policies (tenant_id, require_split_secret, retired_at) \
                 VALUES ($1, $2, CASE WHEN $3 THEN NOW() END)",
            )
            .bind(owner)
            .bind(split)
            .bind(retired)
            .execute(&mut *conn)
            .await
            .expect("inserts");
        }
        let (counted,): (i64,) = sqlx::query_as(POLICIES_ACCEPTING_WHOLE_SQL)
            .bind(tenant)
            .fetch_one(&mut *conn)
            .await
            .expect("counts");
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {scratch} CASCADE")))
            .execute(&mut *conn)
            .await
            .expect("drops the scratch schema");
        assert_eq!(counted, 1, "the policy in force only: not the retired one, not the other tenant's");
    }
}
