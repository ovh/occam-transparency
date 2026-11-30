//! Revocation of a renewed agent's previous certificate, once the agent has
//! presented the new one (2026-10-05).
//!
//! # Why not at renewal
//!
//! From 2026-09-24 to 2026-10-05 the renewal branch of `enroll` revoked the
//! certificates a re-issue superseded as soon as the replacement was
//! recorded, before the response reached the agent. A response lost on the
//! way - an ingress restart, a timeout, a pod killed mid-write - then left
//! the agent holding only a certificate revoked `superseded`: three 401s,
//! the agent clears its identity and exits, and on a disk-bound node PID 1
//! powers the machine off until an operator comes (audit of 2026-10-03,
//! the 401 chain). Nothing about the revocation needed to be that early.
//!
//! # The rule
//!
//! A certificate is revoked `superseded` once a **newer certificate of the
//! same enclave has been presented** - api-gw writes
//! `agent_certificates.first_presented_at` the first time its mTLS serial
//! check admits a serial - and no earlier. Until then the previous
//! certificate stays valid, never beyond its own `notAfter`: past it, nginx
//! refuses it as expired whatever its row says, so "valid until the
//! replacement is seen" can never outlive the certificate. If the agent never
//! comes back with the new one, nothing is lost: it renews again on the
//! certificate it holds, and the one it never received is superseded in turn
//! when the next is presented ("issued no later than", the same predicate the
//! renewal used).
//!
//! The exposure this accepts is bounded by the agent's heartbeat: a renewed
//! agent presents its new certificate on its next request (≤ 60 s), and the
//! sweep below runs every [`SWEEP_INTERVAL`]. A certificate superseded by a
//! replacement that is never presented lives out its TTL - four hours at
//! most, the state of every renewal before 2026-09-24, for that one case.
//!
//! # A writer this crate does not own
//!
//! The column is written by api-gw, in the pods and in every decision-plane
//! guest (whose image carries its own api-gw). If that write is missing -
//! a guest not rebuilt, an api-gw without it, an UPDATE that times out -
//! nothing is ever listed, and every renewal silently goes back to the state
//! before 2026-09-24. A consumer that never receives anything looks exactly
//! like one with nothing to receive, so each sweep also counts the enclaves
//! whose **newest** certificate has never been presented although the
//! enclave has attested more than [`UNPRESENTED_GRACE_SECS`] after it was
//! issued - an attestation reaches api-gw over mTLS, through the serial check
//! that writes the column - and logs a warning while that count is not zero.
//! The same count is the signature of a regression of the TLS-resumption fix
//! below. A renewal whose response was lost is counted too until the agent
//! renews again; the warning says so.
//!
//! # TLS session resumption
//!
//! Resumption carries the client certificate of the handshake that opened the
//! session; until 2026-10-01 (`24df51f`) the agent resumed, nginx kept
//! reporting the old certificate, and the early revocation turned every
//! renewal into 401s. That fix (`Resumption::disabled()` in the agent) is not
//! touched here. What changes is how a regression of it would look: the old
//! certificate would no longer 401 - it stays valid until its expiry, then
//! the agent's connections fail at the TLS layer - and the new certificate's
//! row keeps `first_presented_at` NULL, which the warning above reports.
//!
//! # One replica at a time
//!
//! Every enrollment-svc replica runs the sweep; one holds it at a time, by a
//! transaction-scoped advisory lock ([`EnclaveStore::supersession_lease`]).
//! Without it two replicas crossing on one enclave each stored a `cert.revoked`
//! entry and the second UPDATE revoked nothing, an entry describing a
//! revocation that did not happen. A replica that finds the lock taken skips
//! that tick.
//!
//! # Audit
//!
//! One `cert.revoked` entry per enclave whose superseded certificates are
//! revoked, stored **before** the revocation (mandatory since 2026-09-28) and
//! worded as the request, since the count is known only afterwards; an
//! enclave whose entry is refused keeps its certificates until a later
//! sweep. An entry can still precede an UPDATE that revokes nothing - an
//! administrator revoking the certificate in between, or the UPDATE failing
//! after the entry - and its details say "requested" for that reason.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::types::{ActorType, AuditAction};
use uuid::Uuid;

use crate::enrollment::EnclaveStore;

/// How often a replica looks for presented replacements.
pub const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Enclaves handled per sweep, at most; a backlog drains over several.
pub const BATCH: i64 = 500;

/// The `actor_id` of the audit entry a sweep writes.
pub const SWEEP_ACTOR: &str = "enrollment-svc:supersession";

/// How long after a certificate's issue an attestation of its enclave, the
/// certificate still unpresented, counts as "never presented": five agent
/// heartbeats (60 s each).
pub const UNPRESENTED_GRACE_SECS: i64 = 300;

/// The newest presented certificate of an enclave that still has unrevoked,
/// unexpired certificates issued no later than it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedSuccessor {
    /// The tenant the enclave belongs to.
    pub tenant_id: Uuid,
    /// The enclave.
    pub enclave_id: Uuid,
    /// The serial of the presented certificate, as `agent_certificates`
    /// stores it.
    pub serial: Vec<u8>,
}

/// The right to run one sweep, held until dropped. What it holds is the
/// store's business (the PostgreSQL store: the transaction that took the
/// advisory lock, rolled back - and the lock released - on drop).
pub struct SweepLease {
    _held: Box<dyn std::any::Any + Send>,
}

impl SweepLease {
    /// A lease that keeps `held` alive until it is dropped.
    #[must_use]
    pub fn holding<T: Send + 'static>(held: T) -> Self {
        Self {
            _held: Box::new(held),
        }
    }
}

/// What one sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepOutcome {
    /// Another replica held the lease: nothing was read or revoked.
    pub skipped: bool,
    /// Certificates revoked `superseded`.
    pub revoked: u64,
    /// Enclaves whose newest certificate was never presented although the
    /// enclave attested since (see the module documentation).
    pub unpresented: u64,
}

/// The details of the entry written before an enclave's superseded
/// certificates are revoked: the request, since the count is known only after.
#[must_use]
pub fn revocation_details(serial: &[u8]) -> String {
    let hex = hex::encode(serial);
    format!(
        "requested: revoke as superseded the certificates of this enclave issued no later \
         than serial {hex}, which the agent has presented"
    )
}

/// One sweep, under the lease: the count of never-presented renewals, then,
/// for each enclave with a presented replacement, the entry and the
/// revocation through `EnclaveStore::revoke_superseded_certificates`.
///
/// # Errors
///
/// The lease's and the listing's. A revocation that fails is logged and the
/// sweep goes on: the next one finds the same enclave again.
pub async fn sweep_once<S: EnclaveStore + ?Sized>(
    store: &S,
    audit: &AuditClient,
    now: DateTime<Utc>,
) -> Result<SweepOutcome, occam_shared::errors::EnrollmentError> {
    let Some(_lease) = store.supersession_lease().await? else {
        tracing::debug!("another replica holds the supersession sweep; this tick is skipped");
        return Ok(SweepOutcome {
            skipped: true,
            ..SweepOutcome::default()
        });
    };
    let unpresented = count_unpresented(store, now).await;
    let due = store.presented_successors(now, BATCH).await?;
    let mut revoked = 0_u64;
    for successor in due {
        revoked += revoke_superseded(store, audit, &successor).await;
    }
    Ok(SweepOutcome {
        skipped: false,
        revoked,
        unpresented,
    })
}

/// The warning of "A writer this crate does not own". Never fails the sweep.
async fn count_unpresented<S: EnclaveStore + ?Sized>(store: &S, now: DateTime<Utc>) -> u64 {
    match store.unpresented_renewals(now, UNPRESENTED_GRACE_SECS).await {
        Ok(0) => 0,
        Ok(count) => {
            tracing::warn!(
                count,
                grace_secs = UNPRESENTED_GRACE_SECS,
                "enclaves attest while their newest certificate has never been presented: \
                 api-gw does not write agent_certificates.first_presented_at (a decision-plane \
                 guest not rebuilt, an older api-gw) or the agent resumes TLS sessions again; \
                 their superseded certificates stay valid until notAfter. A renewal whose \
                 response was lost is counted too, until the agent renews again"
            );
            count
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not count the never-presented certificates");
            0
        }
    }
}

/// The entry, then the revocation, for one enclave. Returns how many
/// certificates were revoked; 0 when the entry was refused.
async fn revoke_superseded<S: EnclaveStore + ?Sized>(
    store: &S,
    audit: &AuditClient,
    successor: &PresentedSuccessor,
) -> u64 {
    let entry = AuditEntry {
        tenant_id: successor.tenant_id,
        actor: ActorType::System,
        actor_id: SWEEP_ACTOR.to_owned(),
        action: AuditAction::CertRevoked,
        enclave_id: Some(successor.enclave_id),
        details_plaintext: revocation_details(&successor.serial).into_bytes(),
    };
    if audit.require(entry).await.is_err() {
        tracing::error!(
            enclave_id = %successor.enclave_id,
            "superseded certificates: the entry was not stored; they stay valid until a later sweep"
        );
        return 0;
    }
    match store
        .revoke_superseded_certificates(successor.enclave_id, &successor.serial)
        .await
    {
        Ok(n) => {
            tracing::info!(
                enclave_id = %successor.enclave_id,
                revoked = n,
                "superseded agent certificates revoked: the replacement has been presented"
            );
            n
        }
        Err(e) => {
            tracing::error!(
                enclave_id = %successor.enclave_id,
                error = %e,
                "could not revoke the superseded agent certificates; the next sweep retries"
            );
            0
        }
    }
}

/// Sweep every [`SWEEP_INTERVAL`], forever, from one interval after start.
/// One replica per tick, by the lease; the others skip it.
pub async fn sweep_forever<S: EnclaveStore + ?Sized>(store: Arc<S>, audit: AuditClient) {
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + SWEEP_INTERVAL,
        SWEEP_INTERVAL,
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(e) = sweep_once(&*store, &audit, Utc::now()).await {
            tracing::error!(error = %e, "superseded certificate sweep failed; the next one resumes");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_names_the_presented_serial() {
        let d = revocation_details(&[0x0a, 0xff]);
        assert!(d.starts_with("requested: revoke as superseded"), "{d}");
        assert!(d.contains("serial 0aff"), "{d}");
    }
}
