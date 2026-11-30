//! What a tenant holds that nothing can use any more: the cleanup plan
//! (ADMIN-CLEAN, the user's decisions of 2026-10-23).
//!
//! ```text
//! GET /cleanup[?tenant_id=]  - per tenant: unused measurements, orphan
//!                              policies, orphan secrets (read only)
//! ```
//!
//! The user's words: "je dois avoir la capacité de cleaner ça depuis la UI
//! et le control plane ou un script sur le serveur de control plane", and
//! the same for the secrets attached to no enclave. Two clients act on it,
//! the dashboard and `tools/clean-unused.py`, and they must agree on what is
//! unused: so the rules are here, in one function ([`plan`]), and both read
//! this route. It changes nothing; every removal goes through the existing
//! audited routes (`DELETE /enclaves/mrenclaves/{hex}`, `POST
//! /policies/{id}/retire`, `DELETE /secrets/{name}`).
//!
//! # The rules
//!
//! A measurement is **unused** when the service counts no enclave, not
//! revoked, whose newest PASSING attestation named it (`enclaves_using` of
//! `GET /enclaves/mrenclaves`, stale enclaves counted: a node switched off
//! needs its measurement at its next boot). Its newest passing one, not its
//! last: until 2026-11-09 an enclave whose last attestation was refused
//! used nothing, and a cleanup run while the decision plane restarted
//! retired two policies in service (F-CLEANUP).
//!
//! While one enclave of the tenant, not revoked, has no passing result
//! naming a measurement (`unread_enclaves`), the plan proposes no unused
//! measurement, no orphan policy and no secret orphan for want of a
//! measurement: what that enclave runs is not known, so nothing can be
//! called unused. Only the secrets of a retired policy are listed then.
//!
//! A policy is **orphan** when it is not retired, its measurements could be
//! read and are not empty, none of them is used (as above), and no enclave,
//! not revoked, is attached to it (`enclaves.policy_id`). The secrets it
//! holds are named beside it: retiring it makes them unreleasable for good,
//! so a client retires such a policy only when the operator abandons them.
//!
//! A secret is **orphan** when its policy is retired (it can never be
//! released again: `policy_retirement`), or when none of its policy's
//! measurements is on the tenant's whitelist or used, and no enclave, not
//! revoked, is attached to its policy: no enclave holds it and none can
//! enrol to claim it. A secret whose policy's measurement is still
//! whitelisted is KEPT, whether or not an enclave runs now (a cVM switched
//! off boots again and claims its disk keys); so is a secret whose policy
//! could not be read or lists no measurement. Not used: when it was last
//! released (the service records a release in its audit trail, sealed, and
//! in `release_receipts`, which do not name the secret).
//!
//! A tenant marked deleted is listed with its status: a client acts on none
//! of its rows (its secrets are listed, never deleted implicitly).

use std::collections::{HashMap, HashSet};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

/// Register the cleanup route.
pub fn routes() -> Router<AppState> {
    Router::new().route("/cleanup", get(cleanup_plan))
}

/// One policy of a tenant, as [`plan`] reads it.
#[derive(Debug, Clone)]
pub struct PolicyFacts {
    /// The policy.
    pub id: Uuid,
    /// Its name.
    pub name: String,
    /// Retired (one-way): it decides and releases nothing.
    pub retired: bool,
    /// Its measurements, lowercase hex; `None` when they could not be read.
    pub mrenclaves: Option<Vec<String>>,
}

/// One stored secret, as [`plan`] reads it (never its value).
#[derive(Debug, Clone)]
pub struct SecretFacts {
    /// Its name.
    pub name: String,
    /// The policy that releases it.
    pub policy_id: Uuid,
    /// Whether this service holds one share of a split secret.
    pub is_share: bool,
}

/// What one tenant holds, as [`plan`] reads it.
#[derive(Debug, Clone, Default)]
pub struct TenantFacts {
    /// The whitelist rows: lowercase hex and when it was approved.
    pub whitelist: Vec<(String, DateTime<Utc>)>,
    /// Enclaves, not revoked, whose last passing attestation named each
    /// measurement (stale ones counted); absent means 0.
    pub usage: HashMap<String, i64>,
    /// Every policy of the tenant.
    pub policies: Vec<PolicyFacts>,
    /// The policies an enclave, not revoked, is attached to.
    pub attached: HashSet<Uuid>,
    /// Every stored secret of the tenant.
    pub secrets: Vec<SecretFacts>,
    /// Enclaves, not revoked, whose measurement no passing result names.
    pub unread_enclaves: i64,
}

/// A measurement no enclave uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnusedMeasurement {
    /// Lowercase hex.
    pub mrenclave: String,
    /// When it was approved.
    pub created_at: DateTime<Utc>,
    /// The policies in force that list it (their whitelists keep it).
    pub listed_by: Vec<String>,
}

/// A policy nothing uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanPolicy {
    /// The policy.
    pub id: Uuid,
    /// Its name.
    pub name: String,
    /// The secrets it holds: retiring it makes each unreleasable for good.
    pub secrets: Vec<String>,
}

/// Why a secret is orphan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanReason {
    /// Its policy is retired: it can never be released again.
    PolicyRetired,
    /// None of its policy's measurements is whitelisted or used, and no
    /// enclave is attached to its policy.
    NoAdmissibleMeasurement,
}

/// A secret nothing can claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanSecret {
    /// Its name.
    pub name: String,
    /// Its policy.
    pub policy_id: Uuid,
    /// Its policy's name.
    pub policy_name: String,
    /// The image it belongs to, when its name is `<12 hex image id>-...`
    /// (`occam-image register`'s naming).
    pub image_id: Option<String>,
    /// One share of a split secret: deleting it deletes this service's
    /// share only; the other is the customer's, nothing to do here.
    pub is_share: bool,
    /// Why.
    pub reason: OrphanReason,
}

/// One tenant's plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Plan {
    /// Measurements no enclave uses.
    pub unused_measurements: Vec<UnusedMeasurement>,
    /// Policies nothing uses.
    pub orphan_policies: Vec<OrphanPolicy>,
    /// Secrets nothing can claim.
    pub orphan_secrets: Vec<OrphanSecret>,
    /// Policies in force whose measurements could not be read or are empty:
    /// nothing is proposed about them, nor about their secrets.
    pub undecided_policies: Vec<String>,
    /// Enclaves, not revoked, whose measurement no passing result names:
    /// while above 0 nothing a measurement decides is proposed.
    pub unread_enclaves: i64,
}

/// The image id a secret's name carries: `<12 lowercase hex>-...`.
fn image_id_of(name: &str) -> Option<String> {
    let (id, rest) = name.split_once('-')?;
    (id.len() == 12 && !rest.is_empty() && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| id.to_owned())
}

/// The plan of one tenant: the module's rules, in one function.
#[must_use]
pub fn plan(facts: &TenantFacts) -> Plan {
    let used = |m: &str| facts.usage.get(m).copied().unwrap_or(0) > 0;
    let whitelisted: HashSet<&str> = facts.whitelist.iter().map(|(m, _)| m.as_str()).collect();
    let unknown = facts.unread_enclaves > 0;
    let mut out = Plan { unread_enclaves: facts.unread_enclaves, ..Plan::default() };

    for (m, created_at) in &facts.whitelist {
        if unknown || used(m) {
            continue;
        }
        let listed_by = facts
            .policies
            .iter()
            .filter(|p| !p.retired && p.mrenclaves.as_ref().is_some_and(|l| l.iter().any(|x| x == m)))
            .map(|p| p.name.clone())
            .collect();
        out.unused_measurements.push(UnusedMeasurement {
            mrenclave: m.clone(),
            created_at: *created_at,
            listed_by,
        });
    }

    for p in facts.policies.iter().filter(|p| !p.retired) {
        let Some(ms) = p.mrenclaves.as_ref().filter(|l| !l.is_empty()) else {
            out.undecided_policies.push(p.name.clone());
            continue;
        };
        if unknown || facts.attached.contains(&p.id) || ms.iter().any(|m| used(m)) {
            continue;
        }
        let secrets = facts
            .secrets
            .iter()
            .filter(|s| s.policy_id == p.id)
            .map(|s| s.name.clone())
            .collect();
        out.orphan_policies.push(OrphanPolicy { id: p.id, name: p.name.clone(), secrets });
    }

    for s in &facts.secrets {
        let Some(p) = facts.policies.iter().find(|p| p.id == s.policy_id) else {
            continue;
        };
        let reason = if p.retired {
            OrphanReason::PolicyRetired
        } else {
            let Some(ms) = p.mrenclaves.as_ref().filter(|l| !l.is_empty()) else {
                continue;
            };
            let admissible = unknown
                || facts.attached.contains(&p.id)
                || ms.iter().any(|m| whitelisted.contains(m.as_str()) || used(m));
            if admissible {
                continue;
            }
            OrphanReason::NoAdmissibleMeasurement
        };
        out.orphan_secrets.push(OrphanSecret {
            name: s.name.clone(),
            policy_id: p.id,
            policy_name: p.name.clone(),
            image_id: image_id_of(&s.name),
            is_share: s.is_share,
            reason,
        });
    }
    out
}

/// One tenant in the answer.
#[derive(Debug, Serialize)]
struct TenantPlan {
    tenant_id: Uuid,
    tenant_name: String,
    tenant_status: String,
    /// Gate 2 required: removing a measurement refuses the tenant's
    /// enrolments until it signs its whitelist again.
    signs_whitelist: bool,
    /// The tenant signs its policies: retiring one refuses every
    /// attestation of the tenant until it signs its set again.
    signs_policies: bool,
    #[serde(flatten)]
    plan: Plan,
}

/// `GET /cleanup` - the plan, per tenant (an administrator's whole fleet,
/// or the tenant named; a tenant's own caller, its own). Read only.
async fn cleanup_plan(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<AuthIdentity>,
    Query(params): Query<crate::rest::scope::TenantFilter>,
) -> impl IntoResponse {
    let scope =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id);
    match read_plans(&state, scope).await {
        Ok(data) => (StatusCode::OK, Json(serde_json::json!({ "data": data }))).into_response(),
        Err(e) => crate::rest::read_unavailable("cleanup plan", &e),
    }
}

/// Every read the plan needs, then [`plan`] per tenant. Any failed read
/// fails the whole answer: a plan built on a missing read would call
/// something unused that is not.
async fn read_plans(state: &AppState, scope: Option<Uuid>) -> Result<Vec<TenantPlan>, String> {
    let tenants: Vec<(Uuid, String, String, bool, bool)> = sqlx::query_as(
        "SELECT t.id, t.name, t.status, t.require_signed_whitelist, \
           (t.whitelist_pubkey IS NOT NULL \
            OR EXISTS (SELECT 1 FROM policy_set_signatures s \
                        WHERE s.tenant_id = t.id AND s.epoch = t.policy_set_epoch)) \
         FROM tenants t WHERE t.name != '__system__' AND ($1::uuid IS NULL OR t.id = $1) \
         ORDER BY t.name",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    let whitelist: Vec<(Uuid, Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT tenant_id, mrenclave, created_at FROM mrenclave_whitelist \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) ORDER BY created_at DESC",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    let usage = crate::rest::mrenclaves::enclave_usage(state, scope)
        .await
        .ok_or_else(|| "enclave usage could not be read".to_owned())?;
    let unread = crate::rest::mrenclaves::unread_enclaves(state, scope)
        .await
        .ok_or_else(|| "the enclaves without a readable measurement could not be read".to_owned())?;
    let attached: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT tenant_id, policy_id FROM enclaves \
         WHERE status <> 'revoked' AND policy_id IS NOT NULL \
           AND ($1::uuid IS NULL OR tenant_id = $1)",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    let secrets: Vec<(Uuid, String, Uuid, bool)> = sqlx::query_as(
        "SELECT tenant_id, name, policy_id, is_share FROM released_secrets \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) ORDER BY tenant_id, name",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    // The policies of the tenants still active only, one read each: a deleted
    // tenant's whitelists are sealed under keys a purge destroyed, so reading
    // the whole fleet's at once answered 503 for every caller (observed on
    // the reference host on 2026-11-08, "the whitelist could not be decrypted").
    // Nothing of a tenant not active is cleaned (clean-unused.py refuses it).
    let mut policies = Vec::new();
    for (id, _, status, _, _) in &tenants {
        if status == "active" {
            policies.extend(crate::rest::policies::policy_measurements(state, Some(*id)).await?);
        }
    }

    let mut facts: HashMap<Uuid, TenantFacts> = HashMap::new();
    for (tenant, bytes, created_at) in whitelist {
        facts
            .entry(tenant)
            .or_default()
            .whitelist
            .push((crate::rest::mrenclaves::to_hex(&bytes), created_at));
    }
    for ((tenant, m), u) in usage {
        facts.entry(tenant).or_default().usage.insert(m, u.count);
    }
    for (tenant, policy) in attached {
        facts.entry(tenant).or_default().attached.insert(policy);
    }
    for (tenant, n) in unread {
        facts.entry(tenant).or_default().unread_enclaves = n;
    }
    for (tenant, name, policy_id, is_share) in secrets {
        facts.entry(tenant).or_default().secrets.push(SecretFacts { name, policy_id, is_share });
    }
    for p in policies {
        facts.entry(p.tenant_id).or_default().policies.push(PolicyFacts {
            id: p.id,
            name: p.name,
            retired: p.retired,
            mrenclaves: p.mrenclaves.map(|l| l.into_iter().map(|m| m.to_ascii_lowercase()).collect()),
        });
    }
    Ok(tenants
        .into_iter()
        .map(|(id, name, status, signs_whitelist, signs_policies)| TenantPlan {
            plan: facts.get(&id).map(plan).unwrap_or_default(),
            tenant_id: id,
            tenant_name: name,
            tenant_status: status,
            signs_whitelist,
            signs_policies,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const M1: &str = "aa";
    const M2: &str = "bb";
    const M3: &str = "cc";

    fn at() -> DateTime<Utc> {
        DateTime::UNIX_EPOCH
    }

    fn policy(n: u128, name: &str, retired: bool, ms: Option<&[&str]>) -> PolicyFacts {
        PolicyFacts {
            id: Uuid::from_u128(n),
            name: name.to_owned(),
            retired,
            mrenclaves: ms.map(|l| l.iter().map(|m| (*m).to_owned()).collect()),
        }
    }

    fn secret(name: &str, policy: u128) -> SecretFacts {
        SecretFacts { name: name.to_owned(), policy_id: Uuid::from_u128(policy), is_share: false }
    }

    #[test]
    fn a_measurement_an_enclave_uses_is_never_unused() {
        let facts = TenantFacts {
            whitelist: vec![(M1.to_owned(), at()), (M2.to_owned(), at())],
            usage: HashMap::from([(M1.to_owned(), 1), (M2.to_owned(), 0)]),
            policies: vec![policy(1, "p", false, Some(&[M2])), policy(2, "old", true, Some(&[M2]))],
            ..TenantFacts::default()
        };
        let p = plan(&facts);
        assert_eq!(p.unused_measurements.len(), 1);
        assert_eq!(p.unused_measurements[0].mrenclave, M2);
        // A retired policy keeps nothing: only those in force are named.
        assert_eq!(p.unused_measurements[0].listed_by, vec!["p".to_owned()]);
    }

    #[test]
    fn a_policy_is_orphan_only_when_nothing_uses_it() {
        let facts = TenantFacts {
            whitelist: vec![(M1.to_owned(), at())],
            usage: HashMap::from([(M1.to_owned(), 2)]),
            policies: vec![
                policy(1, "used", false, Some(&[M1, M2])),
                policy(2, "attached", false, Some(&[M3])),
                policy(3, "orphan", false, Some(&[M2])),
                policy(4, "retired", true, Some(&[M2])),
                policy(5, "unread", false, None),
                policy(6, "empty", false, Some(&[])),
            ],
            attached: HashSet::from([Uuid::from_u128(2)]),
            secrets: vec![secret("db", 3)],
            unread_enclaves: 0,
        };
        let p = plan(&facts);
        assert_eq!(
            p.orphan_policies,
            vec![OrphanPolicy { id: Uuid::from_u128(3), name: "orphan".to_owned(), secrets: vec!["db".to_owned()] }]
        );
        assert_eq!(p.undecided_policies, vec!["unread".to_owned(), "empty".to_owned()]);
    }

    #[test]
    fn a_secret_of_a_retired_policy_is_orphan() {
        let facts = TenantFacts {
            whitelist: vec![(M1.to_owned(), at())],
            usage: HashMap::from([(M1.to_owned(), 1)]),
            policies: vec![policy(1, "gone", true, Some(&[M1]))],
            secrets: vec![SecretFacts { name: "0123456789ab-root".to_owned(), policy_id: Uuid::from_u128(1), is_share: true }],
            ..TenantFacts::default()
        };
        let p = plan(&facts);
        assert_eq!(
            p.orphan_secrets,
            vec![OrphanSecret {
                name: "0123456789ab-root".to_owned(),
                policy_id: Uuid::from_u128(1),
                policy_name: "gone".to_owned(),
                image_id: Some("0123456789ab".to_owned()),
                is_share: true,
                reason: OrphanReason::PolicyRetired,
            }]
        );
    }

    /// The cases the user named (2026-10-23): a stopped cVM's disk key, its
    /// measurement still whitelisted, and a running GPU cVM's weights key,
    /// are kept.
    #[test]
    fn a_secret_an_enclave_can_still_claim_is_kept() {
        let facts = TenantFacts {
            // M1: a cVM switched off, its enclave deleted, its measurement
            // still whitelisted. M2: a running GPU cVM.
            whitelist: vec![(M1.to_owned(), at())],
            usage: HashMap::from([(M2.to_owned(), 1)]),
            policies: vec![
                policy(1, "image-stopped", false, Some(&[M1])),
                policy(2, "image-gpu", false, Some(&[M2])),
                policy(3, "attached", false, Some(&[M3])),
                policy(4, "unread", false, None),
                policy(5, "dead", false, Some(&[M3])),
            ],
            attached: HashSet::from([Uuid::from_u128(3)]),
            secrets: vec![
                secret("aaaaaaaaaaaa-root", 1),
                secret("bbbbbbbbbbbb-weights", 2),
                secret("k", 3),
                secret("u", 4),
                secret("d", 5),
            ],
            unread_enclaves: 0,
        };
        let p = plan(&facts);
        let names: Vec<&str> = p.orphan_secrets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["d"]);
        assert_eq!(p.orphan_secrets[0].reason, OrphanReason::NoAdmissibleMeasurement);
        assert_eq!(p.orphan_secrets[0].image_id, None);
    }

    /// F-CLEANUP (2026-11-09): one enclave, not revoked, whose measurement no
    /// passing result names (refused since it enrolled, or the decision plane
    /// restarting) and the plan calls nothing unused that a measurement
    /// decides; a retired policy's secret is still listed.
    #[test]
    fn an_enclave_of_unknown_measurement_holds_the_whole_plan() {
        let facts = TenantFacts {
            whitelist: vec![(M1.to_owned(), at())],
            policies: vec![policy(1, "in-service", false, Some(&[M1])), policy(2, "gone", true, Some(&[M2]))],
            secrets: vec![secret("kept", 1), secret("dead", 2)],
            unread_enclaves: 1,
            ..TenantFacts::default()
        };
        let p = plan(&facts);
        { let left = &p.unused_measurements; assert!(left.is_empty(), "not empty: {left:?}"); }
        { let left = &p.orphan_policies; assert!(left.is_empty(), "not empty: {left:?}"); }
        let names: Vec<&str> = p.orphan_secrets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["dead"]);
        assert_eq!(p.unread_enclaves, 1);
        // The same tenant with every enclave read: the plan proposes again.
        let read = plan(&TenantFacts { unread_enclaves: 0, ..facts });
        assert_eq!(read.unused_measurements.len(), 1);
        assert_eq!(read.orphan_policies.len(), 1);
        assert_eq!(read.unread_enclaves, 0);
    }

    #[test]
    fn an_image_id_is_twelve_lowercase_hex_then_a_name() {
        assert_eq!(image_id_of("0123456789ab-root"), Some("0123456789ab".to_owned()));
        for name in ["0123456789AB-root", "0123456789a-root", "0123456789abc-root", "0123456789ab-", "db-password", "0123456789ag-x"] {
            assert_eq!(image_id_of(name), None, "{name}");
        }
    }

    #[test]
    fn the_reasons_are_written_in_snake_case() {
        assert_eq!(serde_json::to_value(OrphanReason::PolicyRetired).expect("json"), "policy_retired");
        assert_eq!(
            serde_json::to_value(OrphanReason::NoAdmissibleMeasurement).expect("json"),
            "no_admissible_measurement"
        );
    }
}
