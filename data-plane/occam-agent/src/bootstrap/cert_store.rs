//! In-memory certificate storage with `ZeroizeOnDrop`.
//!
//! SECURITY: Certificates and private keys are NEVER written to disk.
//! Private keys are NEVER logged. The `MtlsIdentity` struct implements
//! `ZeroizeOnDrop` to wipe memory when the identity is replaced or dropped.

use occam_shared::MtlsIdentity;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use uuid::Uuid;

// The renewal threshold is no longer declared here.
//
// It was `const CERT_RENEWAL_THRESHOLD_SECS: i64 = 2 * 3600`, while
// `enrollment-svc` declared `CERT_RENEWAL_WINDOW_SECS = 2 * 3600` - two
// crates apart, with nothing holding them equal but the fact that nobody had
// changed either. Renewal only works while they are.
//
// Had this one been the larger, the agent would have asked early, the service
// would have treated every attempt as a duplicate enrolment and answered 409,
// and both sides would have logged themselves behaving exactly as written.
// `occam_shared::cert_lifetime::RENEWAL_WINDOW_SECS` is now the only copy.

/// In-memory certificate store for the agent's mTLS identity.
///
/// SECURITY: All fields are behind a `RwLock` so the identity can be
/// atomically swapped during re-enrollment without a window where
/// no valid cert is available.
#[derive(Debug)]
pub struct CertStore {
    /// Current mTLS identity (cert + private key).
    identity: Arc<RwLock<Option<StoredIdentity>>>,
    /// The same identity as rustls presents it - leaf, then the CA chain, and
    /// a signing key - read by [`IdentityResolver`] at every TLS handshake.
    ///
    /// A `std` lock, not tokio's: rustls asks for the certificate from a
    /// synchronous callback. [`Self::store`] and [`Self::clear`] are the only
    /// writers, so it never disagrees with `identity` for longer than one
    /// call.
    ///
    /// Why it exists: the agent's HTTP clients are built once, and reqwest
    /// freezes an `Identity` it is given. A renewed certificate therefore
    /// never reached the wire, so the heartbeat loop restarted the process
    /// after every renewal - and the restarted process, whose identity lives
    /// only in memory, enrolled again 5 s later. Two certificates per renewal,
    /// the first revoked as superseded by the second, measured on the reference host
    /// on 2026-09-25. With the clients asking this slot, a renewal is a swap.
    tls: Arc<std::sync::RwLock<Option<Arc<CertifiedKey>>>>,
}

/// What the agent's mTLS clients ask for the certificate to present, at every
/// handshake: whatever [`CertStore`] holds at that moment.
#[derive(Debug)]
pub struct IdentityResolver {
    tls: Arc<std::sync::RwLock<Option<Arc<CertifiedKey>>>>,
}

impl ResolvesClientCert for IdentityResolver {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        // A poisoned lock presents no certificate: the handshake then fails
        // closed at the proxy, which is the right outcome for a broken store.
        self.tls.read().ok().and_then(|g| g.as_ref().map(Arc::clone))
    }

    fn has_certs(&self) -> bool {
        self.tls.read().is_ok_and(|g| g.is_some())
    }
}

/// The identity as rustls presents it: the leaf, then every certificate of the
/// CA chain - a proxy configured with the regional root alone must be able to
/// build the path through the tenant CA - and the PKCS#8 key.
///
/// # Errors
/// A message naming what did not parse.
fn certified_key(stored: &StoredIdentity) -> Result<CertifiedKey, String> {
    let mut chain = vec![CertificateDer::from(stored.identity.cert_der.clone())];
    for der in CertificateDer::pem_slice_iter(&stored.ca_chain_pem) {
        chain.push(der.map_err(|e| format!("the CA chain is not a PEM bundle: {e}"))?);
    }
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(stored.identity.private_key.clone()));
    // aws-lc-rs's signing key, through oCCAM's one provider (PQ-3,
    // 2026-10-24; ring's until then). The signature stays ECDSA P-256.
    let signer = occam_shared::tls_provider::signing_key(key)
        .map_err(|e| format!("the private key is not usable for TLS: {e}"))?;
    Ok(CertifiedKey::new(chain, signer))
}

/// A stored identity with metadata.
#[derive(Debug)]
pub struct StoredIdentity {
    /// The mTLS identity (ZeroizeOnDrop).
    pub identity: MtlsIdentity,
    /// Enclave ID assigned by the Control Plane.
    pub enclave_id: Uuid,
    /// CA chain (PEM bundle: tenant CA, then root) for verifying the CP.
    pub ca_chain_pem: Vec<u8>,
    /// When the enrolment request that obtained the certificate was sent,
    /// on the monotonic clock: the certificate's validity starts no earlier.
    pub issued_at: Instant,
    /// How long the certificate is valid: its `notAfter − notBefore`.
    ///
    /// With `issued_at`, the certificate's lifetime as this machine can
    /// measure it without trusting its wall clock. It was `expires_at:
    /// Utc::now() + cert_ttl` until 2026-10-05, which an NTP step after
    /// enrolment moved by the size of the step (audit of 2026-10-03).
    pub validity: Duration,
}

impl StoredIdentity {
    /// Whether the certificate is still within its validity.
    fn is_current(&self) -> bool {
        self.is_current_after(self.issued_at.elapsed())
    }

    /// Whether the certificate has entered its renewal window.
    fn is_due_for_renewal(&self) -> bool {
        self.is_due_after(self.issued_at.elapsed())
    }

    /// [`Self::is_current`], `elapsed` after enrolment.
    fn is_current_after(&self, elapsed: Duration) -> bool {
        elapsed < self.validity
    }

    /// [`Self::is_due_for_renewal`], `elapsed` after enrolment
    /// (`occam_shared::cert_lifetime::renewal_due`).
    fn is_due_after(&self, elapsed: Duration) -> bool {
        occam_shared::cert_lifetime::renewal_due(self.validity.as_secs(), elapsed.as_secs())
    }
}

impl CertStore {
    /// Create a new empty certificate store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            identity: Arc::new(RwLock::new(None)),
            tls: Arc::new(std::sync::RwLock::new(None)),
        }
    }

    /// The resolver the mTLS clients are built with. Built once; it follows
    /// every later [`Self::store`] and [`Self::clear`].
    #[must_use]
    pub fn resolver(&self) -> Arc<IdentityResolver> {
        Arc::new(IdentityResolver { tls: Arc::clone(&self.tls) })
    }

    fn set_tls(&self, value: Option<Arc<CertifiedKey>>) {
        match self.tls.write() {
            Ok(mut guard) => *guard = value,
            // Only a panic while holding the lock poisons it, and the write
            // above cannot panic; recover the guard rather than keep a stale
            // certificate.
            Err(poisoned) => *poisoned.into_inner() = value,
        }
    }

    /// Store a new identity, replacing any existing one.
    ///
    /// The old identity (if any) will be zeroed via `ZeroizeOnDrop`.
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the identity lock is held across set_tls on purpose: it serialises store and clear, so two concurrent calls cannot leave identity from one and the TLS key from the other"
    )]
    pub async fn store(&self, stored: StoredIdentity) {
        let tls = match certified_key(&stored) {
            Ok(key) => Some(Arc::new(key)),
            Err(reason) => {
                // The identity is kept for everything else it serves (the
                // enclave id, the encryption key); the mTLS clients present
                // nothing and their calls fail, which the heartbeat reports.
                tracing::error!(reason = %reason, "the new identity cannot be presented over TLS");
                None
            }
        };
        let mut guard = self.identity.write().await;
        // Old identity is dropped here -> ZeroizeOnDrop wipes memory.
        *guard = Some(stored);
        self.set_tls(tls);
        tracing::info!("mTLS identity stored in memory (cert never touches disk)");
    }

    /// Check whether we currently have a valid identity.
    pub async fn has_valid_identity(&self) -> bool {
        let guard = self.identity.read().await;
        guard.as_ref().is_some_and(StoredIdentity::is_current)
    }

    /// Whether the store holds an identity whose certificate is past its
    /// validity (2026-12-21): what sends the heartbeat loop to the recovery
    /// by attestation, since neither the ingress nor the renewal over mTLS
    /// takes that certificate any more. `false` with no identity at all.
    pub async fn holds_expired_identity(&self) -> bool {
        let guard = self.identity.read().await;
        guard.as_ref().is_some_and(|s| !s.is_current())
    }

    /// Check whether the certificate needs renewal.
    ///
    /// The threshold is `occam_shared::cert_lifetime::RENEWAL_WINDOW_SECS`,
    /// the same value `enrollment-svc` uses to decide whether an incoming
    /// re-enrolment is a renewal or a duplicate. Naming it here in prose
    /// ("less than 2h remaining") is how the two copies drifted the first
    /// time, so the number is not repeated.
    ///
    /// Measured on the monotonic clock since enrolment, against the
    /// certificate's own validity - not the wall clock (2026-10-05).
    pub async fn needs_renewal(&self) -> bool {
        let guard = self.identity.read().await;
        guard.as_ref().is_none_or(StoredIdentity::is_due_for_renewal)
    }

    /// Get the current enclave ID, if enrolled.
    pub async fn enclave_id(&self) -> Option<Uuid> {
        let guard = self.identity.read().await;
        guard.as_ref().map(|s| s.enclave_id)
    }

    /// Get a clone of the certificate DER bytes for building TLS configs.
    ///
    /// SECURITY: We clone only the cert (public), never expose the private key
    /// outside this module.
    pub async fn cert_der(&self) -> Option<Vec<u8>> {
        let guard = self.identity.read().await;
        guard.as_ref().map(|s| s.identity.cert_der.clone())
    }

    /// Get a clone of the private key DER bytes for building TLS configs.
    ///
    /// SECURITY: The caller MUST NOT log or persist these bytes.
    /// This is the only path to extract the private key, and it should
    /// only be used to construct in-memory TLS configurations.
    pub async fn private_key_der(&self) -> Option<Vec<u8>> {
        let guard = self.identity.read().await;
        guard.as_ref().map(|s| s.identity.private_key.clone())
    }

    /// Get a clone of the encryption private key, PKCS#8 DER.
    ///
    /// This is the half of the pair the **enrolment quote committed to**:
    /// `enrolment_binding` is `SHA256(csr ‖ encryption_pubkey)`, so a key
    /// substituted between this agent and the control plane makes the quote
    /// stop matching. That is what makes a secret wrapped to the public half
    /// readable only here.
    ///
    /// SECURITY: the caller MUST NOT log or persist these bytes. The only
    /// legitimate use is `occam_shared::secret_wrap::unwrap`, in memory, on a
    /// secret this enclave has just been released.
    ///
    /// `None` when the agent enrolled without registering a key - every agent
    /// enrolled before 2026-09-08 did, and for those a release comes back in
    /// the clear, which `secrets::claim` refuses.
    pub async fn encryption_private_key(&self) -> Option<Vec<u8>> {
        let guard = self.identity.read().await;
        guard
            .as_ref()
            .and_then(|s| s.identity.encryption_private_key.clone())
    }

    /// The X-Wing key registered beside the P-256 one (2026-10-24, lot PQ-2):
    /// what a v2 wrap opens with. `None` for an identity stored without one.
    /// The same rules as [`Self::encryption_private_key`]: never logged,
    /// never persisted.
    pub async fn encryption_xwing_key(&self) -> Option<occam_shared::secret_wrap::XWingSecretKey> {
        let guard = self.identity.read().await;
        guard
            .as_ref()
            .and_then(|s| s.identity.encryption_xwing_seed)
            .map(occam_shared::secret_wrap::XWingSecretKey::from_seed)
    }

    /// The MLKEM1024-P384 key registered beside the others (2026-12-02, lot
    /// PQ-4-KEM): what a v3 wrap opens with. `None` for an identity stored
    /// without one. The same rules: never logged, never persisted.
    pub async fn encryption_mlkem1024p384_key(
        &self,
    ) -> Option<occam_shared::secret_wrap::MlKem1024P384SecretKey> {
        let guard = self.identity.read().await;
        guard
            .as_ref()
            .and_then(|s| s.identity.encryption_mlkem1024p384_seed)
            .map(occam_shared::secret_wrap::MlKem1024P384SecretKey::from_seed)
    }

    /// Get a clone of the CA chain, as the PEM bundle the CP sent.
    ///
    /// Named `ca_cert_der` until 2026-09-15, which is what sent the caller to
    /// `Certificate::from_der`.
    pub async fn ca_chain_pem(&self) -> Option<Vec<u8>> {
        let guard = self.identity.read().await;
        guard.as_ref().map(|s| s.ca_chain_pem.clone())
    }

    /// Clear the stored identity (e.g. on revocation).
    ///
    /// The identity is zeroed via `ZeroizeOnDrop`.
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the identity lock is held across set_tls on purpose: it serialises store and clear, so identity and TLS key are always cleared or stored together"
    )]
    pub async fn clear(&self) {
        let mut guard = self.identity.write().await;
        *guard = None;
        self.set_tls(None);
        tracing::warn!("mTLS identity cleared from memory");
    }
}

impl Default for CertStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_identity(ttl_secs: u64) -> StoredIdentity {
        StoredIdentity {
            identity: MtlsIdentity {
                cert_der: vec![0xDE, 0xAD],
                private_key: vec![0xBE, 0xEF],
                encryption_private_key: None,
                encryption_xwing_seed: None,
                encryption_mlkem1024p384_seed: None,
            },
            enclave_id: Uuid::new_v4(),
            ca_chain_pem: b"-----BEGIN CERTIFICATE-----".to_vec(),
            issued_at: Instant::now(),
            validity: Duration::from_secs(ttl_secs),
        }
    }

    #[tokio::test]
    async fn test_empty_store_has_no_identity() {
        let store = CertStore::new();
        assert!(!store.has_valid_identity().await);
        assert!(store.needs_renewal().await);
        assert!(store.enclave_id().await.is_none());
    }

    #[tokio::test]
    async fn test_store_and_retrieve() {
        let store = CertStore::new();
        let id = make_test_identity(3600 * 24);
        let enclave_id = id.enclave_id;
        store.store(id).await;

        assert!(store.has_valid_identity().await);
        assert!(!store.needs_renewal().await);
        assert_eq!(store.enclave_id().await, Some(enclave_id));
        assert!(store.cert_der().await.is_some());
    }

    /// Both sides of the threshold, derived from the threshold.
    ///
    /// This read `make_test_identity(3600)` with the comment "1 hour
    /// remaining -> below 2h threshold", and it would have gone red the moment
    /// the window moved to 30 minutes - the number was correct only for the
    /// value it was written against, and said so in prose rather than in code.
    ///
    /// Pinning both directions matters more than the boundary itself: an
    /// implementation that renewed unconditionally would satisfy the first
    /// assertion alone, and that is the failure that costs an agent a restart
    /// on every heartbeat.
    #[tokio::test]
    async fn test_needs_renewal_on_the_near_side_of_the_window_only() {
        let window = u64::from(occam_shared::cert_lifetime::RENEWAL_WINDOW_SECS);

        let store = CertStore::new();
        store.store(make_test_identity(window / 2)).await;
        assert!(
            store.needs_renewal().await,
            "half a window of validity left and no renewal triggered"
        );

        let store = CertStore::new();
        store.store(make_test_identity(window * 2)).await;
        assert!(
            !store.needs_renewal().await,
            "two windows of validity left and renewal triggered anyway"
        );
    }

    /// A real certificate and PKCS#8 key, as enrolment stores them.
    fn real_identity(name: &str) -> StoredIdentity {
        let leaf = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("leaf");
        let ca = rcgen::generate_simple_self_signed(vec![format!("{name}-ca")]).expect("ca");
        StoredIdentity {
            identity: MtlsIdentity {
                cert_der: leaf.cert.der().to_vec(),
                private_key: leaf.signing_key.serialize_der(),
                encryption_private_key: None,
                encryption_xwing_seed: None,
                encryption_mlkem1024p384_seed: None,
            },
            enclave_id: Uuid::new_v4(),
            ca_chain_pem: ca.cert.pem().into_bytes(),
            issued_at: Instant::now(),
            validity: Duration::from_secs(3600 * 4),
        }
    }

    fn presented_leaf(resolver: &IdentityResolver) -> Option<Vec<u8>> {
        resolver.resolve(&[], &[]).map(|k| k.cert[0].as_ref().to_vec())
    }

    /// The renewal the heartbeat loop performs: a resolver taken before it
    /// presents the NEW certificate after it, with no client rebuilt - and
    /// nothing at all once the identity is cleared on revocation.
    #[tokio::test]
    async fn a_resolver_follows_every_store_and_clear() {
        let store = CertStore::new();
        let resolver = store.resolver();
        assert!(!resolver.has_certs(), "an empty store presents a certificate");

        let first = real_identity("first");
        let first_leaf = first.identity.cert_der.clone();
        store.store(first).await;
        assert_eq!(presented_leaf(&resolver), Some(first_leaf.clone()));
        let chain_len = resolver.resolve(&[], &[]).map(|k| k.cert.len());
        assert_eq!(chain_len, Some(2), "the leaf is presented without its CA chain");

        let second = real_identity("second");
        let second_leaf = second.identity.cert_der.clone();
        store.store(second).await;
        assert_eq!(
            presented_leaf(&resolver),
            Some(second_leaf),
            "the resolver still presents the certificate the renewal replaced"
        );
        assert_ne!(presented_leaf(&resolver), Some(first_leaf));

        store.clear().await;
        assert!(presented_leaf(&resolver).is_none(), "a cleared identity is still presented");
    }

    /// Material that cannot be presented is not presented: the old
    /// certificate must not linger in the resolver once a new one is stored.
    #[tokio::test]
    async fn an_unusable_identity_replaces_the_old_one_with_nothing() {
        let store = CertStore::new();
        let resolver = store.resolver();
        store.store(real_identity("good")).await;
        assert!(resolver.has_certs());
        store.store(make_test_identity(3600)).await;
        assert!(!resolver.has_certs(), "the previous certificate is still presented");
    }

    /// The renewal is scheduled on the time elapsed since enrolment against
    /// the certificate's validity, not on a wall-clock expiry (2026-10-05):
    /// nothing here reads the wall clock, so a clock stepped after enrolment
    /// moves nothing.
    #[test]
    fn renewal_follows_the_time_elapsed_since_enrolment() {
        let window = Duration::from_secs(u64::from(occam_shared::cert_lifetime::RENEWAL_WINDOW_SECS));
        let id = make_test_identity(window.as_secs() * 4);
        let validity = id.validity;

        assert!(!id.is_due_after(Duration::ZERO), "renewed the moment it was issued");
        let just_before_window = validity.saturating_sub(window).saturating_sub(Duration::from_secs(1));
        assert!(!id.is_due_after(just_before_window));
        assert!(id.is_due_after(validity.saturating_sub(window / 2)), "inside its last window and not renewed");
        assert!(id.is_current_after(validity.saturating_sub(Duration::from_secs(1))));
        assert!(!id.is_current_after(validity), "past its validity and still called valid");
        assert!(id.is_due_after(validity * 2), "an expired certificate is due");
    }

    #[tokio::test]
    async fn test_clear_wipes_identity() {
        let store = CertStore::new();
        store.store(make_test_identity(3600 * 24)).await;
        assert!(store.has_valid_identity().await);

        store.clear().await;
        assert!(!store.has_valid_identity().await);
    }
}
