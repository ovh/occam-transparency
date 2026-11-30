//! MRENCLAVE whitelist management per tenant.
//!
//! Each tenant maintains a whitelist of approved measurements, each at its
//! full length: 48 bytes for a SEV-SNP `MEASUREMENT` or a TDX `MRTD`, 32 for
//! a SHA-256 value. Two measurements match only when their lengths and every
//! byte do (`docs/architecture/measurement-length.md`).
//! During enrollment, the agent's quote is verified and its measurement must
//! appear in the tenant's whitelist before a certificate can be issued.
//!
//! SECURITY: Raw `MRENCLAVE` values are never logged. Only opaque identifiers
//! (tenant UUID, entry count) appear in traces.

use async_trait::async_trait;
use occam_shared::Measurement;
use uuid::Uuid;

// Only `InMemoryMrenclaveRegistry` needs these, and it is #[cfg(test)]. Left
// ungated they are an unused-import warning in every non-test build; deleted
// outright - which is what happened on 2026-09-13 - the test build stops
// compiling. The import carries the same cfg as the code that uses it.
#[cfg(test)]
use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use tokio::sync::RwLock;

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Registry that stores per-tenant MRENCLAVE whitelists.
///
/// Implementations may back this with PostgreSQL, an in-memory map, or an
/// external policy store. The enrollment flow calls [`MrenclaveRegistry::is_whitelisted`]
/// to gate certificate issuance.
#[async_trait]
pub trait MrenclaveRegistry: Send + Sync {
    /// Returns `true` if `mrenclave` is whitelisted for the given tenant.
    async fn is_whitelisted(&self, tenant_id: Uuid, mrenclave: &Measurement) -> bool;

    /// Adds an MRENCLAVE hash to the tenant's whitelist.
    ///
    /// # Errors
    ///
    /// Returns an error if the backing store is unavailable.
    async fn add(
        &self,
        tenant_id: Uuid,
        mrenclave: Measurement,
    ) -> Result<(), MrenclaveRegistryError>;

    /// Removes an MRENCLAVE hash from the tenant's whitelist.
    ///
    /// # Errors
    ///
    /// Returns an error if the backing store is unavailable.
    async fn remove(
        &self,
        tenant_id: Uuid,
        mrenclave: &Measurement,
    ) -> Result<(), MrenclaveRegistryError>;

    /// Lists all MRENCLAVE hashes for a tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if the backing store is unavailable.
    async fn list(&self, tenant_id: Uuid) -> Result<Vec<Measurement>, MrenclaveRegistryError>;

    /// Why `mrenclave` may not be enrolled or renewed because of a retired
    /// policy, or `None` (2026-10-05).
    ///
    /// Two readings, the two ways a policy governs an enclave: the policy
    /// `enclave_id` is bound to (`enclaves.policy_id`, the unsigned rule),
    /// through `occam_shared::policy_retirement::refusal`; and the policies
    /// that list the measurement, through `occam_shared::policy_set::select`,
    /// which refuses when only retired ones do. A measurement no policy lists
    /// is not refused here: enrolment has never required a policy, and the
    /// attestation that follows does.
    ///
    /// # Errors
    ///
    /// The policies could not be read or opened. The caller refuses.
    async fn retired_policy_refusal(
        &self,
        tenant_id: Uuid,
        enclave_id: Option<Uuid>,
        mrenclave: &Measurement,
    ) -> Result<Option<String>, MrenclaveRegistryError>;
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

/// Errors arising from MRENCLAVE registry operations.
#[derive(Debug, thiserror::Error)]
pub enum MrenclaveRegistryError {
    /// Backing store (database, cache) is unavailable.
    #[error("MRENCLAVE registry backing store unavailable")]
    StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

// ---------------------------------------------------------------------------
// In-memory implementation (tests & dev)
// ---------------------------------------------------------------------------

/// In-memory MRENCLAVE registry backed by a `HashMap<Uuid, HashSet<Measurement>>`.
///
/// Suitable for unit tests and local development. Not durable across restarts.
#[derive(Debug, Clone)]
#[cfg(test)]
pub struct InMemoryMrenclaveRegistry {
    /// Per-tenant whitelist.
    store: Arc<RwLock<HashMap<Uuid, HashSet<Measurement>>>>,
    /// What `retired_policy_refusal` answers for every measurement: `None`
    /// (no retired policy) unless a test sets one.
    retired: Arc<RwLock<Option<String>>>,
}

#[cfg(test)]
impl InMemoryMrenclaveRegistry {
    /// Make `retired_policy_refusal` answer `reason` from now on.
    pub async fn set_retired_policy_refusal(&self, reason: Option<String>) {
        *self.retired.write().await = reason;
    }
}

#[cfg(test)]
impl InMemoryMrenclaveRegistry {
    /// Creates a new empty in-memory registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: Arc::new(RwLock::new(HashMap::new())),
            retired: Arc::new(RwLock::new(None)),
        }
    }
}

#[cfg(test)]
impl Default for InMemoryMrenclaveRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[async_trait]
impl MrenclaveRegistry for InMemoryMrenclaveRegistry {
    async fn is_whitelisted(&self, tenant_id: Uuid, mrenclave: &Measurement) -> bool {
        let guard = self.store.read().await;
        guard
            .get(&tenant_id)
            .is_some_and(|set| set.contains(mrenclave))
    }

    async fn add(
        &self,
        tenant_id: Uuid,
        mrenclave: Measurement,
    ) -> Result<(), MrenclaveRegistryError> {
        self.store
            .write()
            .await
            .entry(tenant_id)
            .or_default()
            .insert(mrenclave);
        tracing::info!(
            tenant_id = %tenant_id,
            "MRENCLAVE entry added to whitelist"
        );
        Ok(())
    }

    async fn remove(
        &self,
        tenant_id: Uuid,
        mrenclave: &Measurement,
    ) -> Result<(), MrenclaveRegistryError> {
        let mut guard = self.store.write().await;
        if let Some(set) = guard.get_mut(&tenant_id) {
            set.remove(mrenclave);
            tracing::info!(
                tenant_id = %tenant_id,
                "MRENCLAVE entry removed from whitelist"
            );
        }
        drop(guard);
        Ok(())
    }

    async fn list(&self, tenant_id: Uuid) -> Result<Vec<Measurement>, MrenclaveRegistryError> {
        let guard = self.store.read().await;
        Ok(guard
            .get(&tenant_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn retired_policy_refusal(
        &self,
        _tenant_id: Uuid,
        _enclave_id: Option<Uuid>,
        _mrenclave: &Measurement,
    ) -> Result<Option<String>, MrenclaveRegistryError> {
        Ok(self.retired.read().await.clone())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mrenclave() -> Measurement {
        let mut m = [0u8; 32];
        m[0] = 0xAB;
        m[31] = 0xCD;
        Measurement::from_bytes(&m).unwrap()
    }

    #[tokio::test]
    async fn test_empty_registry_returns_false() {
        let reg = InMemoryMrenclaveRegistry::new();
        let tenant = Uuid::new_v4();
        assert!(!reg.is_whitelisted(tenant, &sample_mrenclave()).await);
    }

    #[tokio::test]
    async fn test_add_and_lookup() {
        let reg = InMemoryMrenclaveRegistry::new();
        let tenant = Uuid::new_v4();
        let mr = sample_mrenclave();

        reg.add(tenant, mr.clone()).await.unwrap();
        assert!(reg.is_whitelisted(tenant, &mr).await);
    }

    #[tokio::test]
    async fn test_different_tenants_are_isolated() {
        let reg = InMemoryMrenclaveRegistry::new();
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();
        let mr = sample_mrenclave();

        reg.add(t1, mr.clone()).await.unwrap();
        assert!(reg.is_whitelisted(t1, &mr).await);
        assert!(!reg.is_whitelisted(t2, &mr).await);
    }

    #[tokio::test]
    async fn test_remove() {
        let reg = InMemoryMrenclaveRegistry::new();
        let tenant = Uuid::new_v4();
        let mr = sample_mrenclave();

        reg.add(tenant, mr.clone()).await.unwrap();
        assert!(reg.is_whitelisted(tenant, &mr).await);

        reg.remove(tenant, &mr).await.unwrap();
        assert!(!reg.is_whitelisted(tenant, &mr).await);
    }

    #[tokio::test]
    async fn test_list() {
        let reg = InMemoryMrenclaveRegistry::new();
        let tenant = Uuid::new_v4();
        let mr1 = sample_mrenclave();
        let mut mr2 = [0u8; 48];
        mr2[0] = 0xFF;
        let mr2 = Measurement::from_bytes(&mr2).unwrap();

        reg.add(tenant, mr1.clone()).await.unwrap();
        reg.add(tenant, mr2.clone()).await.unwrap();

        let listed = reg.list(tenant).await.unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&mr1));
        assert!(listed.contains(&mr2));
    }

    #[tokio::test]
    async fn test_remove_from_nonexistent_tenant_is_noop() {
        let reg = InMemoryMrenclaveRegistry::new();
        let tenant = Uuid::new_v4();
        // Should not panic or error.
        reg.remove(tenant, &sample_mrenclave()).await.unwrap();
    }
}
