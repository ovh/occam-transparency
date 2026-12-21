//! PKI operations via KMS.
//!
//! The Control Plane **never** holds a private key: every signature is
//! delegated to OKMS through a [`KeyRef`]. What changed on 2026-09-06 is that
//! this module now produces certificates, where before it produced a raw
//! ECDSA signature over `SHA256(csr_der)` and called it one.
//!
//! ## The hierarchy
//!
//! ```text
//! REGION_<region>_ROOT_PKI         self-signed, one per region
//!   └── T_<region>_<tid8>_PKI       pathLen:0, the tenant CA (epoch 1;
//!       T_<region>_<tid8>_E<n>_PKI  epoch n after n-1 rotations)
//!         └── agent leaf            from the agent's PKCS#10, notAfter =
//!                                   issue + the TTL the caller passes: the
//!                                   policy's cert_ttl_secs, or CERT_TTL_SECS
//! ```
//!
//! A Relying Party pins the regional root. Tenant CAs are ordinary
//! intermediates, so adding a tenant does not add an anchor to pin.
//!
//! ## Where the certificates live
//!
//! CA certificates are persisted in `pki_certificates`. They must survive a
//! restart: re-deriving a root would silently orphan every agent certificate
//! already issued under the previous one.
//!
//! A tenant CA, and the root its chain ends with, are **read from the store
//! at every issuance** since 2026-10-06, and no longer cached: a rotation
//! made by one replica must be the CA every replica issues under from the
//! moment it commits, and a cache would have had another replica go on
//! signing with the CA just retired. The reads are two indexed rows per
//! enrolment or renewal. [`PkiManager::root_ca`] still remembers the root for
//! its own callers (the start-up check).
//!
//! ## Rotating a tenant CA (2026-10-06)
//!
//! [`PkiManager::plan_rotation`] then [`PkiManager::rotate`], called by the
//! internal route `occam_shared::ca_rotation::ROTATE_PATH` once the
//! `pki.rotation` entry is stored. A rotation never gives a key new material
//! (audit H6): it creates the next epoch's key (`KeyRef::pki_ca_at`) and a
//! new CA certificate signed by the regional root, and [`CaStore::rotate`]
//! retires the previous CA and installs the new one in one transaction. The
//! previous CA stays trusted until the last certificate it issued expires
//! (`trusted_until`) - it is signed by the root the ingress trusts, so no
//! agent's mTLS breaks - and every certificate issued afterwards, renewals
//! included, is the new CA's, with the new chain in the answer. A compromise
//! also revokes every certificate of the tenant in the region not yet
//! revoked, expired ones included (`ROTATION_REVOKE_ALL` says why).
//!
//! What keeps "afterwards" true across replicas is the recording, not this
//! module: `agent_certificates.issuer_ca_id` names the CA row that signed,
//! and enrollment-svc records a certificate only while that row is live
//! (`pg_stores`, `FOR SHARE` in the INSERT). A certificate signed by a CA
//! retired in between is not recorded, so api-gw admits it nowhere.
//!
//! Leaf certificates are not stored here either - the agent holds the copy
//! that matters - but their **identity** is. [`IssuedCertificate`] carries the
//! serial out of [`PkiManager::issue_agent_cert`] so the caller can record it
//! in `agent_certificates`. Until 2026-09-19 it did not: `build_and_sign`
//! minted twenty random bytes, used them and dropped them, and the product
//! therefore could not revoke a certificate - only an enclave, which a
//! superseded certificate and its replacement both name.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use tokio::sync::RwLock;
use uuid::Uuid;

use occam_shared::ca_rotation::{self, CaEpoch, RotateResponse, RotationMode};
use occam_shared::root_rotation::{self, RootEpoch, RootRotationMode};
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{KeyRef, KeyType};
use occam_shared::x509::{self, CertParams, Profile};
use x509_cert::der::Decode as _;

/// How long a regional root is valid. It is the anchor a Relying Party pins,
/// so rotating it is an operational event, not a routine one.
const ROOT_VALIDITY_DAYS: i64 = 3650;

/// How long a tenant CA is valid. Shorter than the root so a tenant CA can be
/// re-issued without touching what anybody pinned.
const TENANT_CA_VALIDITY_DAYS: i64 = 1825;

// ---------------------------------------------------------------------------
// CA records and their store
// ---------------------------------------------------------------------------

/// A leaf certificate, with the identity it was issued under.
///
/// The serial is returned rather than recomputed because there is exactly one
/// place a serial is minted - `build_and_sign` - and exactly one place it is
/// canonicalised: `occam_shared::x509::build_tbs` clears the top bit and DER
/// then drops leading zero octets. Those two live in different crates, and a
/// caller that re-derived "the serial" from the random draw would disagree
/// with the certificate for one draw in every 128 - the ones whose first byte
/// masks to zero. So this field is read back out of the finished certificate:
/// whatever a decoder sees is what is recorded, by construction.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    /// The DER certificate, as the agent receives it.
    pub der: Vec<u8>,
    /// The serial exactly as DER carries it: big-endian, positive, leading
    /// zero octets stripped. This is also what nginx prints as
    /// `$ssl_client_serial` and what api-gw reads off the passed certificate,
    /// so the three spellings are one.
    pub serial: Vec<u8>,
    /// `notBefore`, read back out of the finished certificate.
    pub not_before: DateTime<Utc>,
    /// `notAfter`, read back out of the finished certificate - what the
    /// caller records in `agent_certificates.not_after`, so the row describes
    /// the certificate and not a second computation of it.
    pub not_after: DateTime<Utc>,
    /// The `pki_certificates` row of the CA that signed it (2026-10-06): what
    /// the caller records as `agent_certificates.issuer_ca_id`, and the row
    /// that recording requires to be still live.
    pub issuer_ca_id: Uuid,
    /// The chain the agent presents with it, PEM: the CA that signed **this**
    /// certificate, then the root.
    ///
    /// Taken with the signature rather than asked for afterwards: a rotation
    /// committing between the two would have handed the agent a leaf of one
    /// CA beside the chain of the next, which the ingress cannot build a path
    /// through.
    pub ca_chain_pem: Vec<u8>,
}

/// A certificate as `build_and_sign` returns it, before it is an agent's.
#[derive(Debug, Clone)]
struct SignedCertificate {
    der: Vec<u8>,
    serial: Vec<u8>,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

impl IssuedCertificate {
    /// `notAfter − notBefore`, in seconds: the lifetime the certificate
    /// declares, which is what the enrolment response's `cert_ttl` reports.
    #[must_use]
    pub fn ttl_secs(&self) -> u32 {
        u32::try_from((self.not_after - self.not_before).num_seconds()).unwrap_or(0)
    }
}

/// A CA certificate this deployment issued, as stored.
#[derive(Debug, Clone)]
pub struct CaRecord {
    /// `pki_certificates.id`, minted with the certificate (2026-10-06): what
    /// `agent_certificates.issuer_ca_id` names.
    pub id: Uuid,
    /// `"root"` or `"tenant_ca"`.
    pub kind: String,
    /// Deployment region.
    pub region: String,
    /// `None` for the regional root.
    pub tenant_id: Option<Uuid>,
    /// OKMS key reference. The private key never leaves the KMS.
    pub key_ref: String,
    /// RFC 4514 subject DN, reused verbatim as the issuer DN of its children.
    pub subject_dn: String,
    /// SubjectKeyIdentifier, so a child's AKI needs no re-parsing.
    pub key_id: Vec<u8>,
    /// DER of the certificate.
    pub cert_der: Vec<u8>,
    /// Start of validity.
    pub not_before: DateTime<Utc>,
    /// End of validity.
    pub not_after: DateTime<Utc>,
    /// The key's generation (2026-10-06): 1 for a root and for a tenant's
    /// first CA, one more at each rotation of the tenant's CA. A root
    /// rotation re-creates a tenant CA at the epoch it had.
    pub epoch: u32,
    /// The root row that signed this tenant CA (S-ROOTROT, 2026-11-12);
    /// `None` for a root, and for a tenant CA recorded before the column,
    /// which the root live in its region when it was created signed.
    pub issuer_id: Option<Uuid>,
}

/// What [`CaStore::rotate`] wrote, beside the two CA rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationWritten {
    /// Until when the retired CA's certificates may still be presented.
    pub trusted_until: DateTime<Utc>,
    /// How many certificates of the tenant were revoked: none for a planned
    /// rotation.
    pub certificates_revoked: u64,
}

/// Persistence for CA certificates.
///
/// A trait rather than a `PgPool` field so the enrollment tests can run the
/// real issuance path against an in-memory store, exactly as they already do
/// for enclaves and tenants.
#[async_trait]
pub trait CaStore: Send + Sync + std::fmt::Debug {
    /// Fetch the root (`tenant_id` `None`) or a tenant CA.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn get(
        &self,
        region: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<CaRecord>, PkiError>;

    /// Persist a CA certificate.
    ///
    /// Must be idempotent under the unique indexes: two services starting at
    /// once must not produce two roots.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the write fails.
    async fn put(&self, record: &CaRecord) -> Result<(), PkiError>;

    /// Retire every live CA of a region, returning how many were retired.
    ///
    /// The rows stay. A superseded root is the only remaining answer to "was
    /// this old leaf ever legitimate", and deleting it to make room for the new
    /// one would destroy the evidence rather than move it. The partial unique
    /// indexes carry `superseded_at IS NULL` for exactly this, so "one live
    /// root per region" stays true beside any number of retired ones.
    ///
    /// Both kinds go together on purpose: a tenant CA signed by a root that is
    /// no longer the anchor is not a CA any relying party will accept, so
    /// retiring the root without its intermediates would leave certificates
    /// chaining to nothing.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the write fails.
    async fn supersede_region(&self, region: &str) -> Result<u64, PkiError>;

    /// The highest epoch any CA of this tenant has had, retired ones
    /// included; `None` when it never had one.
    ///
    /// What a root rotation re-creates a tenant CA at, and what the next
    /// tenant CA rotation counts from: an epoch, and so a key name, is never
    /// used twice.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn latest_epoch(&self, region: &str, tenant_id: Uuid) -> Result<Option<u32>, PkiError>;

    /// The keys of this tenant's CAs that a tenant CA rotation retired and
    /// that the key inventory (`kms_keys`) still lists - still in OKMS,
    /// since `DELETE /api/v1/kms/keys/{name}` removes the row with the key
    /// (2026-10-07). Each once, ordered by name.
    ///
    /// What bounds a tenant's own rotations
    /// (`occam_shared::ca_rotation::may_rotate`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn retired_keys_in_okms(
        &self,
        region: &str,
        tenant_id: Uuid,
    ) -> Result<Vec<String>, PkiError>;

    /// Retire `previous` and make `next` the tenant's live CA, at once.
    ///
    /// One transaction: the live row is locked, its epoch must be
    /// `from_epoch` - the one the request names (2026-10-07) - and it must
    /// still be `previous`; then it is retired with `mode`'s reason and its
    /// trust horizon, `next`
    /// is inserted, the tenant's `pki_ca_key_ref` and the key inventory name
    /// the new key, and - for a compromise - every certificate of the tenant
    /// in the region not yet revoked, expired ones included, is revoked,
    /// `revoked_by` naming the rotation.
    ///
    /// # Errors
    ///
    /// [`PkiError::EpochMismatch`] when the live CA is not at `from_epoch`
    /// (a rotation from it committed already; nothing is written),
    /// [`PkiError::RotatedConcurrently`] when it is but `previous` is no
    /// longer the live row (a root rotation re-created it; nothing is
    /// written), and [`PkiError::Store`] if a statement fails (nothing is
    /// written either).
    async fn rotate(
        &self,
        previous: &CaRecord,
        next: &CaRecord,
        mode: RotationMode,
        from_epoch: u32,
        revoked_by: &str,
    ) -> Result<RotationWritten, PkiError>;

    /// The CA row `id`, live or retired (S-ROOTROT): the root a tenant CA
    /// names as its issuer, which ends the chain issued with its leaves.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn by_id(&self, id: Uuid) -> Result<Option<CaRecord>, PkiError>;

    /// Every live tenant CA of the region, ordered by id: what a root
    /// rotation re-issues (S-ROOTROT).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn live_tenant_cas(&self, region: &str) -> Result<Vec<CaRecord>, PkiError>;

    /// The highest epoch any root of the region has had, retired ones
    /// included; `None` when it never had one. What the next root rotation
    /// counts from: an epoch, and so a key name, is never used twice.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn latest_root_epoch(&self, region: &str) -> Result<Option<u32>, PkiError>;

    /// Every root of the region, live and retired, newest first, each with
    /// why it was retired and until when it is trusted (S-ROOTROT): what
    /// `GET /api/v1/pki/root` and the ingress's trusted roots read.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if the lookup fails.
    async fn roots(&self, region: &str) -> Result<Vec<RootRow>, PkiError>;

    /// Retire the region's live root and every live tenant CA, install
    /// `next_root` and `reissued` - each tenant CA again, signed by it - at
    /// once (S-ROOTROT).
    ///
    /// One transaction: the live root row is locked `FOR UPDATE` and must be
    /// at `from_epoch` and be `previous`; the live tenant CAs are locked and
    /// must be exactly the ones `reissued` re-issues (a CA created or
    /// rotated since the plan was read refuses it); every live CA is retired
    /// with `mode`'s reason and its trust horizon, the new root and the
    /// re-issued CAs are inserted, the new key listed in the key inventory,
    /// and - for a compromise - every certificate of the region not yet
    /// revoked is revoked and every CA the old root signed stops being
    /// trusted.
    ///
    /// # Errors
    ///
    /// [`PkiError::RootEpochMismatch`] when the live root is not at
    /// `from_epoch`, [`PkiError::RotatedConcurrently`] when it is but the
    /// rows are not the plan's, [`PkiError::Store`] if a statement fails.
    /// Nothing is written by any of them.
    async fn rotate_root(
        &self,
        previous: &CaRecord,
        next_root: &CaRecord,
        reissued: &[Reissue],
        mode: RootRotationMode,
        from_epoch: u32,
        revoked_by: &str,
    ) -> Result<RootRotationWritten, PkiError>;

    /// End the trust of the retired root at `epoch` and of every tenant CA
    /// it signed (S-ROOTROT): one transaction, the root rows locked, refused
    /// while it is the live root, while nothing at that epoch is trusted any
    /// more, and while an unrevoked, unexpired agent certificate still
    /// chains to it.
    ///
    /// # Errors
    ///
    /// [`PkiError::RootNotRetirable`], [`PkiError::RootStillInUse`] (nothing
    /// is written by either), [`PkiError::Store`].
    async fn retire_root(&self, region: &str, epoch: u32) -> Result<RootRetired, PkiError>;
}

/// A tenant CA a root rotation re-issues: the live row it replaces, and the
/// same CA - its tenant, epoch, key and subject - signed by the new root.
#[derive(Debug, Clone)]
pub struct Reissue {
    /// `pki_certificates.id` of the live tenant CA retired.
    pub replaces: Uuid,
    /// The CA installed in its place.
    pub record: CaRecord,
}

/// One root as [`CaStore::roots`] reads it.
#[derive(Debug, Clone)]
pub struct RootRow {
    /// The root.
    pub record: CaRecord,
    /// `superseded_reason`, `None` while live (and on a root a rotation
    /// retired before the column existed: `superseded` says so).
    pub superseded_reason: Option<String>,
    /// Whether it is retired.
    pub superseded: bool,
    /// `trusted_until`.
    pub trusted_until: Option<DateTime<Utc>>,
}

impl RootRow {
    /// Whether certificates chaining to it may be presented at `now`: the
    /// live root, or a retired one whose horizon is later.
    #[must_use]
    pub fn trusted_at(&self, now: DateTime<Utc>) -> bool {
        !self.superseded || self.trusted_until.is_some_and(|u| u > now)
    }
}

/// What [`CaStore::rotate_root`] wrote, beside the rows it inserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootRotationWritten {
    /// Until when certificates chaining to the retired root may still be
    /// presented, at the latest: its tenant CAs' horizons.
    pub trusted_until: DateTime<Utc>,
    /// How many agent certificates of the region were revoked: none for a
    /// planned rotation.
    pub certificates_revoked: u64,
}

/// What [`CaStore::retire_root`] did.
#[derive(Debug, Clone)]
pub struct RootRetired {
    /// The root whose trust ended.
    pub root: CaRecord,
    /// Its new `trusted_until`, the retirement's instant.
    pub trusted_until: DateTime<Utc>,
    /// How many tenant CAs it signed stopped being trusted with it.
    pub tenant_cas_untrusted: u64,
}

/// PostgreSQL-backed [`CaStore`].
#[derive(Debug)]
pub struct PgCaStore {
    pool: PgPool,
}

impl PgCaStore {
    /// Create a store over an existing pool.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// One `pki_certificates` row as [`CA_SELECT`] reads it.
type CaRow = (
    Uuid,
    String,
    String,
    Option<Uuid>,
    String,
    String,
    Vec<u8>,
    Vec<u8>,
    DateTime<Utc>,
    DateTime<Utc>,
    i32,
    Option<Uuid>,
);

/// The columns of a [`CaRow`], in its order.
const CA_COLUMNS: &str = "id, kind, region, tenant_id, key_ref, subject_dn, key_id, \
     cert_der, not_before, not_after, epoch, issuer_id";

/// The live CA of a region (`$2` NULL) or of a tenant, as [`CaRow`].
const CA_SELECT: &str = "SELECT id, kind, region, tenant_id, key_ref, subject_dn, key_id, \
     cert_der, not_before, not_after, epoch, issuer_id \
     FROM pki_certificates \
     WHERE region = $1 AND tenant_id IS NOT DISTINCT FROM $2 AND superseded_at IS NULL";

/// Twelve columns, twelve binds, `$1..$12` in the order they are written.
const CA_INSERT: &str = "INSERT INTO pki_certificates \
     (id, kind, region, tenant_id, key_ref, subject_dn, key_id, cert_der, \
      not_before, not_after, epoch, issuer_id) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)";

/// A root rotation retires every live CA of the region, with its reason.
const ROOT_ROTATION_SUPERSEDE: &str = "UPDATE pki_certificates \
     SET superseded_at = NOW(), superseded_reason = 'root_rotation' \
     WHERE region = $1 AND superseded_at IS NULL";

/// And ends the trust of the CAs a planned tenant CA rotation retired
/// earlier (2026-10-06): they are signed by the root just retired, which the
/// ingress stops trusting, so `GET /pki/ca` must stop publishing them too.
const ROOT_ROTATION_END_TRUST: &str = "UPDATE pki_certificates \
     SET trusted_until = NOW() \
     WHERE region = $1 AND trusted_until > NOW()";

/// The highest epoch of a tenant's CAs, retired ones included.
const LATEST_TENANT_EPOCH: &str = "SELECT max(epoch) FROM pki_certificates \
     WHERE region = $1 AND tenant_id = $2 AND kind = 'tenant_ca'";

/// The keys of a tenant's CAs that a tenant CA rotation retired (`$3`,
/// `$4`: the two `RotationMode::superseded_reason` spellings) and that the
/// key inventory still lists, each once, sorted (2026-10-07). A CA a root
/// rotation retired is not counted: its key signs again under the root
/// that replaced it. `occam` holds SELECT on both tables.
const RETIRED_KEYS_IN_OKMS: &str = "SELECT DISTINCT p.key_ref FROM pki_certificates p \
     WHERE p.region = $1 AND p.tenant_id = $2 AND p.kind = 'tenant_ca' \
       AND p.superseded_reason IN ($3, $4) \
       AND EXISTS (SELECT 1 FROM kms_keys k WHERE k.name = p.key_ref) \
     ORDER BY p.key_ref";

/// The tenant's live CA row and its epoch, locked for the rotation's
/// transaction.
///
/// `FOR UPDATE` waits for every recording holding the row `FOR SHARE`
/// (`pg_stores`, the agent certificate INSERT), so the certificates that CA
/// recorded are all visible to the statements after this one. The epoch is
/// what the request's `from_epoch` is held to (2026-10-07): under this lock
/// no other rotation can move it until this transaction ends.
const ROTATION_LOCK_LIVE: &str = "SELECT id, epoch FROM pki_certificates \
     WHERE region = $1 AND tenant_id = $2 AND kind = 'tenant_ca' \
     AND superseded_at IS NULL FOR UPDATE";

/// Retire the previous CA (`$1`) with `$2`, its reason, and its horizon.
///
/// `$3` is true for a compromise, whose certificates are revoked in the same
/// transaction: trusted until now. A planned rotation keeps the CA trusted
/// until the latest `notAfter` among the unrevoked certificates it issued -
/// the rows naming it, and for epoch 1 the rows of its region recorded
/// before `issuer_ca_id` existed, which only epoch 1 can have issued - and
/// at least until now. `GREATEST` ignores the NULL of a CA that issued
/// nothing.
const ROTATION_RETIRE: &str = "UPDATE pki_certificates p \
     SET superseded_at = NOW(), superseded_reason = $2, \
         trusted_until = CASE WHEN $3 THEN NOW() ELSE GREATEST(NOW(), \
             (SELECT max(c.not_after) FROM agent_certificates c \
               WHERE c.tenant_id = p.tenant_id AND c.region = p.region AND c.revoked_at IS NULL \
                 AND (c.issuer_ca_id = p.id OR (p.epoch = 1 AND c.issuer_ca_id IS NULL)))) END \
     WHERE p.id = $1 \
     RETURNING p.trusted_until";

/// The tenant row names the key that signs now (`$1`).
///
/// `tenants.pki_ca_key_ref` is what the KMS deletion guard reads, so the
/// retired key becomes deletable and the live one stays protected.
const ROTATION_TENANT_KEY: &str = "UPDATE tenants SET pki_ca_key_ref = $1 WHERE id = $2";

/// The key inventory lists the new key. `DO NOTHING`, which needs INSERT
/// only: `occam` holds SELECT, INSERT, UPDATE and DELETE on `kms_keys`.
const ROTATION_KEY_INVENTORY: &str = "INSERT INTO kms_keys \
     (name, okms_type, scope, tenant_id, region, status) \
     VALUES ($1, 'EC', 'tenant', $2, $3, 'active') \
     ON CONFLICT (name) DO NOTHING";

/// A compromise revokes every certificate of the tenant in the region not
/// yet revoked, whichever CA issued it - and **expired ones too**. api-gw
/// leaves expiry to the ingress, which reads it off the certificate
/// presented: a key no longer trusted could sign a copy of an expired
/// certificate, same serial and subject, with a later `notAfter`, and only
/// the revocation of the row refuses it. `$2` is the reason (`admin_revoked`,
/// the Display form the CHECK admits), `$3` the rotation and its caller
/// (`ca_rotation::revoked_by`), `$4` the region.
const ROTATION_REVOKE_ALL: &str = "UPDATE agent_certificates \
     SET revoked_at = NOW(), revoke_reason = $2, revoked_by = $3 \
     WHERE tenant_id = $1 AND region = $4 AND revoked_at IS NULL";

/// A tenant CA is inserted only while the root it names (`$12`) is the
/// region's live one (S-ROOTROT, 2026-11-12): the CTE takes that root row
/// `FOR SHARE`, and a root rotation locks it `FOR UPDATE` before retiring
/// it. So a tenant CA one replica builds while another rotates the root
/// either commits first - and the rotation, finding a live CA its plan did
/// not re-issue, refuses - or waits, finds the root retired and inserts
/// nothing. No tenant CA becomes live under a retired root.
const TENANT_CA_INSERT: &str = "WITH issuer AS ( \
         SELECT id FROM pki_certificates WHERE id = $12 AND kind = 'root' AND superseded_at IS NULL FOR SHARE) \
     INSERT INTO pki_certificates \
     (id, kind, region, tenant_id, key_ref, subject_dn, key_id, cert_der, \
      not_before, not_after, epoch, issuer_id) \
     SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, issuer.id FROM issuer \
     ON CONFLICT DO NOTHING";

/// One CA row by id, as [`CaRow`].
fn ca_by_id_sql() -> String {
    format!("SELECT {CA_COLUMNS} FROM pki_certificates WHERE id = $1")
}

/// The live tenant CAs of a region, as [`CaRow`], by id.
fn live_tenant_cas_sql() -> String {
    format!(
        "SELECT {CA_COLUMNS} FROM pki_certificates \
         WHERE region = $1 AND kind = 'tenant_ca' AND superseded_at IS NULL ORDER BY id"
    )
}

/// Every root of a region, newest first: [`CaRow`]'s columns, then why and
/// whether it was retired, and its horizon.
fn roots_sql() -> String {
    format!(
        "SELECT {CA_COLUMNS}, superseded_reason, superseded_at IS NOT NULL, trusted_until \
         FROM pki_certificates WHERE region = $1 AND kind = 'root' ORDER BY created_at DESC, epoch DESC"
    )
}

/// The highest epoch of a region's roots, retired ones included.
const LATEST_ROOT_EPOCH: &str = "SELECT max(epoch) FROM pki_certificates WHERE region = $1 AND kind = 'root'";

/// The region's live root and its epoch, locked for a root rotation.
///
/// `FOR UPDATE` waits for every tenant CA insertion holding the row `FOR
/// SHARE` ([`TENANT_CA_INSERT`]), so the tenant CAs it commits are visible
/// to [`ROOT_ROTATION_LOCK_CAS`]. The epoch is what the request's
/// `from_epoch` is held to.
const ROOT_ROTATION_LOCK_ROOT: &str = "SELECT id, epoch FROM pki_certificates \
     WHERE region = $1 AND kind = 'root' AND superseded_at IS NULL FOR UPDATE";

/// The region's live tenant CAs, locked: every recording holding one `FOR
/// SHARE` (`pg_stores`, the agent certificate INSERT) commits first and is
/// counted in its CA's horizon, and none records under it afterwards.
const ROOT_ROTATION_LOCK_CAS: &str = "SELECT id FROM pki_certificates \
     WHERE region = $1 AND kind = 'tenant_ca' AND superseded_at IS NULL ORDER BY id FOR UPDATE";

/// The tenant CAs recorded before `issuer_id` existed that are still live or
/// still trusted name the root being retired (`$2`): one root at a time is
/// live, every CA is created under the live one, and the only root retired
/// before S-ROOTROT (`rotate_root_to_canonical`) ended the trust of every CA
/// it had signed (`ROOT_ROTATION_END_TRUST`). Named now, so the horizon and
/// the retirement count them under it.
const ROOT_ROTATION_NAME_ISSUER: &str = "UPDATE pki_certificates SET issuer_id = $2 \
     WHERE region = $1 AND kind = 'tenant_ca' AND issuer_id IS NULL \
       AND (superseded_at IS NULL OR trusted_until > NOW())";

/// Retire every live tenant CA of the region with `$2`, the root rotation's
/// reason, and its horizon: `$3` true for a compromise - trusted until now -
/// otherwise the latest `notAfter` among the unrevoked certificates it
/// issued (and for epoch 1, those recorded before `issuer_ca_id`), at least
/// now. The same horizon as a planned tenant CA rotation's
/// ([`ROTATION_RETIRE`]).
const ROOT_ROTATION_RETIRE_CAS: &str = "UPDATE pki_certificates p \
     SET superseded_at = NOW(), superseded_reason = $2, \
         trusted_until = CASE WHEN $3 THEN NOW() ELSE GREATEST(NOW(), \
             (SELECT max(c.not_after) FROM agent_certificates c \
               WHERE c.tenant_id = p.tenant_id AND c.region = p.region AND c.revoked_at IS NULL \
                 AND (c.issuer_ca_id = p.id OR (p.epoch = 1 AND c.issuer_ca_id IS NULL)))) END \
     WHERE p.region = $1 AND p.kind = 'tenant_ca' AND p.superseded_at IS NULL";

/// For a compromise, the tenant CAs an earlier tenant CA rotation retired
/// under the root being retired (`$1`) stop being trusted too.
const ROOT_ROTATION_END_SIGNED_TRUST: &str = "UPDATE pki_certificates \
     SET trusted_until = NOW() WHERE issuer_id = $1 AND trusted_until > NOW()";

/// Retire the root (`$1`) with `$2`, trusted - `$3` false - as long as the
/// latest horizon of the tenant CAs it signed, at least now; until now for a
/// compromise. Run after [`ROOT_ROTATION_RETIRE_CAS`], whose horizons it
/// reads.
const ROOT_ROTATION_RETIRE_ROOT: &str = "UPDATE pki_certificates r \
     SET superseded_at = NOW(), superseded_reason = $2, \
         trusted_until = CASE WHEN $3 THEN NOW() ELSE GREATEST(NOW(), \
             (SELECT max(t.trusted_until) FROM pki_certificates t WHERE t.issuer_id = r.id)) END \
     WHERE r.id = $1 \
     RETURNING r.trusted_until";

/// The key inventory lists the new root key, as api-gw's bootstrap lists the
/// first: `scope` region, no tenant.
const ROOT_ROTATION_KEY_INVENTORY: &str = "INSERT INTO kms_keys \
     (name, okms_type, scope, tenant_id, region, status) \
     VALUES ($1, 'EC', 'region', NULL, $2, 'active') \
     ON CONFLICT (name) DO NOTHING";

/// A root compromise revokes every certificate of the region not yet
/// revoked, expired ones included, for the reason [`ROTATION_REVOKE_ALL`]
/// gives. `$1` the region, `$2` the reason, `$3` the rotation and its caller.
const ROOT_ROTATION_REVOKE_ALL: &str = "UPDATE agent_certificates \
     SET revoked_at = NOW(), revoke_reason = $2, revoked_by = $3 \
     WHERE region = $1 AND revoked_at IS NULL";

/// The root rows at an epoch, locked for a retirement, newest first: whether
/// each is live, and its trust horizon.
fn retire_lock_sql() -> String {
    format!(
        "SELECT {CA_COLUMNS}, superseded_at IS NULL, trusted_until FROM pki_certificates \
         WHERE region = $1 AND kind = 'root' AND epoch = $2 ORDER BY created_at DESC FOR UPDATE"
    )
}

/// The unrevoked, unexpired agent certificates chaining to the root `$1`:
/// issued by a tenant CA it signed, or - recorded before `issuer_ca_id`
/// existed - by the epoch-1 CA of a tenant it signed one for.
const ROOT_CERTIFICATES_IN_USE: &str = "SELECT count(*) FROM agent_certificates c \
     WHERE c.revoked_at IS NULL AND c.not_after > NOW() AND ( \
       EXISTS (SELECT 1 FROM pki_certificates t WHERE t.id = c.issuer_ca_id AND t.issuer_id = $1) \
       OR (c.issuer_ca_id IS NULL AND EXISTS (SELECT 1 FROM pki_certificates t \
             WHERE t.issuer_id = $1 AND t.tenant_id = c.tenant_id AND t.epoch = 1)))";

/// End the root's trust (`$1`) and that of every tenant CA it signed.
const ROOT_RETIRE_ROOT: &str = "UPDATE pki_certificates SET trusted_until = NOW() WHERE id = $1 RETURNING trusted_until";

/// The tenant CAs the retired root (`$1`) signed stop being trusted.
const ROOT_RETIRE_CAS: &str = "UPDATE pki_certificates SET trusted_until = NOW() \
     WHERE issuer_id = $1 AND superseded_at IS NOT NULL AND (trusted_until IS NULL OR trusted_until > NOW())";

/// What a store failure is, for every statement here.
fn store_error(e: sqlx::Error) -> PkiError {
    PkiError::Store(Box::new(e))
}

/// A [`CaRow`] as a [`CaRecord`]. The epoch's CHECK keeps it at least 1.
fn ca_from_row(r: CaRow) -> Result<CaRecord, PkiError> {
    let epoch = u32::try_from(r.10).map_err(|_| {
        PkiError::Store(Box::new(std::io::Error::other(
            "pki_certificates.epoch is negative, which its CHECK refuses",
        )))
    })?;
    Ok(CaRecord {
        id: r.0,
        kind: r.1,
        region: r.2,
        tenant_id: r.3,
        key_ref: r.4,
        subject_dn: r.5,
        key_id: r.6,
        cert_der: r.7,
        not_before: r.8,
        not_after: r.9,
        epoch,
        issuer_id: r.11,
    })
}

/// An epoch as the INTEGER column holds it.
fn epoch_column(epoch: u32) -> Result<i32, PkiError> {
    i32::try_from(epoch).map_err(|_| {
        PkiError::Store(Box::new(std::io::Error::other(
            "an epoch beyond the INTEGER column's range",
        )))
    })
}

#[async_trait]
impl CaStore for PgCaStore {
    async fn get(
        &self,
        region: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<CaRecord>, PkiError> {
        let row: Option<CaRow> = sqlx::query_as(CA_SELECT)
            .bind(region)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        row.map(ca_from_row).transpose()
    }

    async fn put(&self, record: &CaRecord) -> Result<(), PkiError> {
        // ON CONFLICT DO NOTHING against the partial unique indexes: if two
        // replicas start together, the loser keeps the winner's certificate
        // rather than overwriting it. The caller re-reads afterwards. A
        // tenant CA naming its root goes in only while that root is live
        // (`TENANT_CA_INSERT`, S-ROOTROT).
        let insert = if record.issuer_id.is_some() {
            TENANT_CA_INSERT.to_owned()
        } else {
            format!("{CA_INSERT} ON CONFLICT DO NOTHING")
        };
        sqlx::query(sqlx::AssertSqlSafe(&*insert))
            .bind(record.id)
            .bind(&record.kind)
            .bind(&record.region)
            .bind(record.tenant_id)
            .bind(&record.key_ref)
            .bind(&record.subject_dn)
            .bind(&record.key_id)
            .bind(&record.cert_der)
            .bind(record.not_before)
            .bind(record.not_after)
            .bind(epoch_column(record.epoch)?)
            .bind(record.issuer_id)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn supersede_region(&self, region: &str) -> Result<u64, PkiError> {
        // One transaction: a root rotation that retired the live CAs and
        // failed to end the trust of the earlier ones would report a failure
        // after having retired the region's anchor.
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        let done = sqlx::query(ROOT_ROTATION_SUPERSEDE)
            .bind(region)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        sqlx::query(ROOT_ROTATION_END_TRUST)
            .bind(region)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(done.rows_affected())
    }

    async fn latest_epoch(&self, region: &str, tenant_id: Uuid) -> Result<Option<u32>, PkiError> {
        let latest: Option<i32> = sqlx::query_scalar(LATEST_TENANT_EPOCH)
            .bind(region)
            .bind(tenant_id)
            .fetch_one(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(latest.and_then(|e| u32::try_from(e).ok()))
    }

    async fn retired_keys_in_okms(
        &self,
        region: &str,
        tenant_id: Uuid,
    ) -> Result<Vec<String>, PkiError> {
        sqlx::query_scalar::<_, String>(RETIRED_KEYS_IN_OKMS)
            .bind(region)
            .bind(tenant_id)
            .bind(RotationMode::Planned.superseded_reason())
            .bind(RotationMode::Compromise.superseded_reason())
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)
    }

    async fn rotate(
        &self,
        previous: &CaRecord,
        next: &CaRecord,
        mode: RotationMode,
        from_epoch: u32,
        revoked_by: &str,
    ) -> Result<RotationWritten, PkiError> {
        let Some(tenant_id) = previous.tenant_id else {
            return Err(PkiError::NoTenantCa);
        };
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        let live: Option<(Uuid, i32)> = sqlx::query_as(ROTATION_LOCK_LIVE)
            .bind(&previous.region)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
        // Dropping `tx` rolls back: nothing is written by any refusal here.
        let Some((live_id, live_epoch)) = live else {
            return Err(PkiError::RotatedConcurrently);
        };
        let current = u32::try_from(live_epoch).map_err(|_| {
            PkiError::Store(Box::new(std::io::Error::other(
                "pki_certificates.epoch is negative, which its CHECK refuses",
            )))
        })?;
        live_matches(current, live_id, from_epoch, previous.id)?;
        let compromise = mode == RotationMode::Compromise;
        let trusted_until: DateTime<Utc> = sqlx::query_scalar(ROTATION_RETIRE)
            .bind(previous.id)
            .bind(mode.superseded_reason())
            .bind(compromise)
            .fetch_one(&mut *tx)
            .await
            .map_err(store_error)?;
        sqlx::query(CA_INSERT)
            .bind(next.id)
            .bind(&next.kind)
            .bind(&next.region)
            .bind(next.tenant_id)
            .bind(&next.key_ref)
            .bind(&next.subject_dn)
            .bind(&next.key_id)
            .bind(&next.cert_der)
            .bind(next.not_before)
            .bind(next.not_after)
            .bind(epoch_column(next.epoch)?)
            .bind(next.issuer_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        sqlx::query(ROTATION_TENANT_KEY)
            .bind(&next.key_ref)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        sqlx::query(ROTATION_KEY_INVENTORY)
            .bind(&next.key_ref)
            .bind(tenant_id)
            .bind(&next.region)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        let certificates_revoked = if compromise {
            sqlx::query(ROTATION_REVOKE_ALL)
                .bind(tenant_id)
                .bind(occam_shared::RevocationReason::AdminRevoked.to_string())
                .bind(revoked_by)
                .bind(&previous.region)
                .execute(&mut *tx)
                .await
                .map_err(store_error)?
                .rows_affected()
        } else {
            0
        };
        tx.commit().await.map_err(store_error)?;
        Ok(RotationWritten {
            trusted_until,
            certificates_revoked,
        })
    }

    async fn by_id(&self, id: Uuid) -> Result<Option<CaRecord>, PkiError> {
        let row: Option<CaRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*ca_by_id_sql()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        row.map(ca_from_row).transpose()
    }

    async fn live_tenant_cas(&self, region: &str) -> Result<Vec<CaRecord>, PkiError> {
        let rows: Vec<CaRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*live_tenant_cas_sql()))
            .bind(region)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        rows.into_iter().map(ca_from_row).collect()
    }

    async fn roots(&self, region: &str) -> Result<Vec<RootRow>, PkiError> {
        type Row = (
            Uuid,
            String,
            String,
            Option<Uuid>,
            String,
            String,
            Vec<u8>,
            Vec<u8>,
            DateTime<Utc>,
            DateTime<Utc>,
            i32,
            Option<Uuid>,
            Option<String>,
            bool,
            Option<DateTime<Utc>>,
        );
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(&*roots_sql()))
            .bind(region)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(RootRow {
                    record: ca_from_row((r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8, r.9, r.10, r.11))?,
                    superseded_reason: r.12,
                    superseded: r.13,
                    trusted_until: r.14,
                })
            })
            .collect()
    }

    async fn latest_root_epoch(&self, region: &str) -> Result<Option<u32>, PkiError> {
        let latest: Option<i32> = sqlx::query_scalar(LATEST_ROOT_EPOCH)
            .bind(region)
            .fetch_one(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(latest.and_then(|e| u32::try_from(e).ok()))
    }

    async fn rotate_root(
        &self,
        previous: &CaRecord,
        next_root: &CaRecord,
        reissued: &[Reissue],
        mode: RootRotationMode,
        from_epoch: u32,
        revoked_by: &str,
    ) -> Result<RootRotationWritten, PkiError> {
        let region = &previous.region;
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        // Dropping `tx` rolls back: nothing is written by any refusal here.
        let live: Option<(Uuid, i32)> = sqlx::query_as(ROOT_ROTATION_LOCK_ROOT)
            .bind(region)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
        let Some((live_id, live_epoch)) = live else {
            return Err(PkiError::RotatedConcurrently);
        };
        let current = u32::try_from(live_epoch).map_err(|_| {
            PkiError::Store(Box::new(std::io::Error::other(
                "pki_certificates.epoch is negative, which its CHECK refuses",
            )))
        })?;
        root_matches(current, live_id, from_epoch, previous.id)?;
        let locked: Vec<Uuid> = sqlx::query_scalar(ROOT_ROTATION_LOCK_CAS)
            .bind(region)
            .fetch_all(&mut *tx)
            .await
            .map_err(store_error)?;
        reissue_matches(&locked, reissued)?;
        sqlx::query(ROOT_ROTATION_NAME_ISSUER)
            .bind(region)
            .bind(previous.id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        let compromise = mode == RootRotationMode::Compromise;
        sqlx::query(ROOT_ROTATION_RETIRE_CAS)
            .bind(region)
            .bind(mode.superseded_reason())
            .bind(compromise)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        if compromise {
            sqlx::query(ROOT_ROTATION_END_SIGNED_TRUST)
                .bind(previous.id)
                .execute(&mut *tx)
                .await
                .map_err(store_error)?;
        }
        let trusted_until: DateTime<Utc> = sqlx::query_scalar(ROOT_ROTATION_RETIRE_ROOT)
            .bind(previous.id)
            .bind(mode.superseded_reason())
            .bind(compromise)
            .fetch_one(&mut *tx)
            .await
            .map_err(store_error)?;
        for record in std::iter::once(next_root).chain(reissued.iter().map(|r| &r.record)) {
            sqlx::query(CA_INSERT)
                .bind(record.id)
                .bind(&record.kind)
                .bind(&record.region)
                .bind(record.tenant_id)
                .bind(&record.key_ref)
                .bind(&record.subject_dn)
                .bind(&record.key_id)
                .bind(&record.cert_der)
                .bind(record.not_before)
                .bind(record.not_after)
                .bind(epoch_column(record.epoch)?)
                .bind(record.issuer_id)
                .execute(&mut *tx)
                .await
                .map_err(store_error)?;
        }
        sqlx::query(ROOT_ROTATION_KEY_INVENTORY)
            .bind(&next_root.key_ref)
            .bind(region)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        let certificates_revoked = if compromise {
            sqlx::query(ROOT_ROTATION_REVOKE_ALL)
                .bind(region)
                .bind(occam_shared::RevocationReason::AdminRevoked.to_string())
                .bind(revoked_by)
                .execute(&mut *tx)
                .await
                .map_err(store_error)?
                .rows_affected()
        } else {
            0
        };
        tx.commit().await.map_err(store_error)?;
        Ok(RootRotationWritten {
            trusted_until,
            certificates_revoked,
        })
    }

    async fn retire_root(&self, region: &str, epoch: u32) -> Result<RootRetired, PkiError> {
        type Locked = (
            Uuid,
            String,
            String,
            Option<Uuid>,
            String,
            String,
            Vec<u8>,
            Vec<u8>,
            DateTime<Utc>,
            DateTime<Utc>,
            i32,
            Option<Uuid>,
            bool,
            Option<DateTime<Utc>>,
        );
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        let rows: Vec<Locked> = sqlx::query_as(sqlx::AssertSqlSafe(&*retire_lock_sql()))
            .bind(region)
            .bind(epoch_column(epoch)?)
            .fetch_all(&mut *tx)
            .await
            .map_err(store_error)?;
        let now = Utc::now();
        let mut live = false;
        let mut target = None;
        for r in rows {
            let (is_live, until) = (r.12, r.13);
            live |= is_live;
            if !is_live && until.is_some_and(|u| u > now) && target.is_none() {
                target = Some(ca_from_row((r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8, r.9, r.10, r.11))?);
            }
        }
        let Some(root) = target.filter(|_| !live) else {
            return Err(PkiError::RootNotRetirable { epoch, live });
        };
        let in_use: i64 = sqlx::query_scalar(ROOT_CERTIFICATES_IN_USE)
            .bind(root.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(store_error)?;
        if in_use > 0 {
            return Err(PkiError::RootStillInUse {
                epoch,
                certificates: u64::try_from(in_use).unwrap_or(u64::MAX),
            });
        }
        let trusted_until: DateTime<Utc> = sqlx::query_scalar(ROOT_RETIRE_ROOT)
            .bind(root.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(store_error)?;
        let tenant_cas_untrusted = sqlx::query(ROOT_RETIRE_CAS)
            .bind(root.id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?
            .rows_affected();
        tx.commit().await.map_err(store_error)?;
        Ok(RootRetired {
            root,
            trusted_until,
            tenant_cas_untrusted,
        })
    }
}

/// Whether the live root a root rotation found under its lock is the one it
/// was asked to rotate from: at the request's `from_epoch`, then the row its
/// plan read - the `epoch_refusal` sibling of [`live_matches`].
///
/// # Errors
///
/// [`PkiError::RootEpochMismatch`], then [`PkiError::RotatedConcurrently`].
fn root_matches(live_epoch: u32, live_id: Uuid, from_epoch: u32, planned_id: Uuid) -> Result<(), PkiError> {
    if from_epoch != live_epoch {
        return Err(PkiError::RootEpochMismatch {
            asked: from_epoch,
            current: live_epoch,
        });
    }
    if planned_id != live_id {
        return Err(PkiError::RotatedConcurrently);
    }
    Ok(())
}

/// Whether the live tenant CAs a root rotation locked are exactly the ones
/// its plan re-issues: a tenant CA created, or rotated, since the plan was
/// read would otherwise stay live under the retired root, or be retired
/// without a successor.
///
/// # Errors
///
/// [`PkiError::RotatedConcurrently`].
fn reissue_matches(locked: &[Uuid], reissued: &[Reissue]) -> Result<(), PkiError> {
    let mut planned: Vec<Uuid> = reissued.iter().map(|r| r.replaces).collect();
    planned.sort();
    let mut locked = locked.to_vec();
    locked.sort();
    if locked == planned {
        Ok(())
    } else {
        Err(PkiError::RotatedConcurrently)
    }
}

/// In-memory [`CaStore`] for tests.
///
/// Gated on `cfg(test)` alone, not on a `test-mocks` feature the way
/// `occam-shared` gates `MockKmsClient`. That feature exists there because
/// other crates consume the double from their `[dev-dependencies]`; this one
/// is used only by this crate's own tests, and declaring a feature nobody
/// enables would be configuration that means nothing.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct InMemoryCaStore {
    records: RwLock<Vec<StoredCa>>,
    /// Keys deleted from OKMS and from the inventory, as
    /// `DELETE /api/v1/kms/keys/{name}` deletes them: every other key of a
    /// row is still listed.
    deleted_keys: RwLock<Vec<String>>,
}

/// One row of [`InMemoryCaStore`]: the record, and why it is retired.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct StoredCa {
    /// The CA.
    pub record: CaRecord,
    /// `superseded_reason`, `None` while the CA is live.
    pub superseded_reason: Option<&'static str>,
    /// `trusted_until`, set by a tenant CA rotation.
    pub trusted_until: Option<DateTime<Utc>>,
}

#[cfg(test)]
impl InMemoryCaStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every row, retired ones included, in insertion order.
    pub async fn rows(&self) -> Vec<StoredCa> {
        self.records.read().await.clone()
    }

    /// Delete `key_ref` from OKMS and from the inventory, as an
    /// administrator's `DELETE /api/v1/kms/keys/{name}` does.
    pub async fn delete_key(&self, key_ref: &str) {
        self.deleted_keys.write().await.push(key_ref.to_owned());
    }
}

#[cfg(test)]
#[async_trait]
impl CaStore for InMemoryCaStore {
    async fn get(
        &self,
        region: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<CaRecord>, PkiError> {
        let guard = self.records.read().await;
        Ok(guard
            .iter()
            .find(|r| {
                r.superseded_reason.is_none()
                    && r.record.region == region
                    && r.record.tenant_id == tenant_id
            })
            .map(|r| r.record.clone()))
    }

    async fn put(&self, record: &CaRecord) -> Result<(), PkiError> {
        let mut guard = self.records.write().await;
        if !guard.iter().any(|r| {
            r.superseded_reason.is_none()
                && r.record.region == record.region
                && r.record.tenant_id == record.tenant_id
        }) {
            guard.push(StoredCa {
                record: record.clone(),
                superseded_reason: None,
                trusted_until: None,
            });
        }
        drop(guard);
        Ok(())
    }

    async fn supersede_region(&self, region: &str) -> Result<u64, PkiError> {
        // Marks the rows, as PostgreSQL does: `get` no longer hands them
        // back, and `latest_epoch` still counts them. The CAs a tenant CA
        // rotation retired earlier stop being trusted, as
        // `ROOT_ROTATION_END_TRUST` has it.
        let now = Utc::now();
        let mut guard = self.records.write().await;
        let mut retired = 0;
        for row in guard.iter_mut().filter(|r| r.record.region == region) {
            if row.superseded_reason.is_none() {
                row.superseded_reason = Some("root_rotation");
                retired += 1;
            } else if row.trusted_until.is_some_and(|t| t > now) {
                row.trusted_until = Some(now);
            }
        }
        drop(guard);
        Ok(retired)
    }

    async fn latest_epoch(&self, region: &str, tenant_id: Uuid) -> Result<Option<u32>, PkiError> {
        let guard = self.records.read().await;
        Ok(guard
            .iter()
            .filter(|r| r.record.region == region && r.record.tenant_id == Some(tenant_id))
            .map(|r| r.record.epoch)
            .max())
    }

    async fn retired_keys_in_okms(
        &self,
        region: &str,
        tenant_id: Uuid,
    ) -> Result<Vec<String>, PkiError> {
        let deleted = self.deleted_keys.read().await.clone();
        let rotated = [
            RotationMode::Planned.superseded_reason(),
            RotationMode::Compromise.superseded_reason(),
        ];
        let guard = self.records.read().await;
        let mut keys: Vec<String> = guard
            .iter()
            .filter(|r| {
                r.record.region == region
                    && r.record.tenant_id == Some(tenant_id)
                    && r.superseded_reason.is_some_and(|reason| rotated.contains(&reason))
                    && !deleted.contains(&r.record.key_ref)
            })
            .map(|r| r.record.key_ref.clone())
            .collect();
        drop(guard);
        keys.sort();
        keys.dedup();
        Ok(keys)
    }

    async fn rotate(
        &self,
        previous: &CaRecord,
        next: &CaRecord,
        mode: RotationMode,
        from_epoch: u32,
        _revoked_by: &str,
    ) -> Result<RotationWritten, PkiError> {
        // This double holds no agent certificate: the horizon is now and
        // nothing is revoked. `pg_stores`' integration tests hold the SQL.
        let now = Utc::now();
        let mut guard = self.records.write().await;
        let Some(live) = guard.iter_mut().find(|r| {
            r.superseded_reason.is_none()
                && r.record.region == previous.region
                && r.record.tenant_id == previous.tenant_id
        }) else {
            return Err(PkiError::RotatedConcurrently);
        };
        live_matches(live.record.epoch, live.record.id, from_epoch, previous.id)?;
        live.superseded_reason = Some(mode.superseded_reason());
        live.trusted_until = Some(now);
        guard.push(StoredCa {
            record: next.clone(),
            superseded_reason: None,
            trusted_until: None,
        });
        drop(guard);
        Ok(RotationWritten {
            trusted_until: now,
            certificates_revoked: 0,
        })
    }

    async fn by_id(&self, id: Uuid) -> Result<Option<CaRecord>, PkiError> {
        let guard = self.records.read().await;
        Ok(guard.iter().find(|r| r.record.id == id).map(|r| r.record.clone()))
    }

    async fn live_tenant_cas(&self, region: &str) -> Result<Vec<CaRecord>, PkiError> {
        let guard = self.records.read().await;
        let mut out: Vec<CaRecord> = guard
            .iter()
            .filter(|r| r.superseded_reason.is_none() && r.record.region == region && r.record.tenant_id.is_some())
            .map(|r| r.record.clone())
            .collect();
        drop(guard);
        out.sort_by_key(|r| r.id);
        Ok(out)
    }

    async fn roots(&self, region: &str) -> Result<Vec<RootRow>, PkiError> {
        let guard = self.records.read().await;
        Ok(guard
            .iter()
            .rev()
            .filter(|r| r.record.region == region && r.record.tenant_id.is_none())
            .map(|r| RootRow {
                record: r.record.clone(),
                superseded_reason: r.superseded_reason.map(str::to_owned),
                superseded: r.superseded_reason.is_some(),
                trusted_until: r.trusted_until,
            })
            .collect())
    }

    async fn latest_root_epoch(&self, region: &str) -> Result<Option<u32>, PkiError> {
        let guard = self.records.read().await;
        Ok(guard
            .iter()
            .filter(|r| r.record.region == region && r.record.tenant_id.is_none())
            .map(|r| r.record.epoch)
            .max())
    }

    async fn rotate_root(
        &self,
        previous: &CaRecord,
        next_root: &CaRecord,
        reissued: &[Reissue],
        mode: RootRotationMode,
        from_epoch: u32,
        _revoked_by: &str,
    ) -> Result<RootRotationWritten, PkiError> {
        // This double holds no agent certificate. A planned rotation keeps
        // what it retires trusted for an hour, as a fleet's live
        // certificates would; a compromise, until now. Nothing is revoked.
        // `pg_stores`' integration tests hold the SQL.
        let now = Utc::now();
        let horizon = if mode == RootRotationMode::Compromise { now } else { now + Duration::hours(1) };
        let mut guard = self.records.write().await;
        let Some(live) = guard
            .iter()
            .find(|r| r.superseded_reason.is_none() && r.record.region == previous.region && r.record.tenant_id.is_none())
        else {
            return Err(PkiError::RotatedConcurrently);
        };
        root_matches(live.record.epoch, live.record.id, from_epoch, previous.id)?;
        let locked: Vec<Uuid> = guard
            .iter()
            .filter(|r| r.superseded_reason.is_none() && r.record.region == previous.region && r.record.tenant_id.is_some())
            .map(|r| r.record.id)
            .collect();
        reissue_matches(&locked, reissued)?;
        for row in guard.iter_mut().filter(|r| r.record.region == previous.region) {
            if row.superseded_reason.is_none() {
                if row.record.tenant_id.is_some() && row.record.issuer_id.is_none() {
                    row.record.issuer_id = Some(previous.id);
                }
                row.superseded_reason = Some(mode.superseded_reason());
                row.trusted_until = Some(horizon);
            }
        }
        guard.push(StoredCa {
            record: next_root.clone(),
            superseded_reason: None,
            trusted_until: None,
        });
        for r in reissued {
            guard.push(StoredCa {
                record: r.record.clone(),
                superseded_reason: None,
                trusted_until: None,
            });
        }
        drop(guard);
        Ok(RootRotationWritten {
            trusted_until: horizon,
            certificates_revoked: 0,
        })
    }

    async fn retire_root(&self, region: &str, epoch: u32) -> Result<RootRetired, PkiError> {
        // No agent certificate here either: nothing is ever still in use.
        let now = Utc::now();
        let mut guard = self.records.write().await;
        let roots: Vec<usize> = guard
            .iter()
            .enumerate()
            .filter(|(_, r)| r.record.region == region && r.record.tenant_id.is_none() && r.record.epoch == epoch)
            .map(|(i, _)| i)
            .collect();
        let live = roots.iter().any(|&i| guard[i].superseded_reason.is_none());
        let target = roots
            .iter()
            .rev()
            .copied()
            .find(|&i| guard[i].superseded_reason.is_some() && guard[i].trusted_until.is_some_and(|u| u > now));
        let Some(index) = target.filter(|_| !live) else {
            return Err(PkiError::RootNotRetirable { epoch, live });
        };
        guard[index].trusted_until = Some(now);
        let root = guard[index].record.clone();
        let mut tenant_cas_untrusted = 0;
        for row in guard.iter_mut() {
            if row.record.issuer_id == Some(root.id)
                && row.superseded_reason.is_some()
                && row.trusted_until.is_none_or(|u| u > now)
            {
                row.trusted_until = Some(now);
                tenant_cas_untrusted += 1;
            }
        }
        drop(guard);
        Ok(RootRetired {
            root,
            trusted_until: now,
            tenant_cas_untrusted,
        })
    }
}

/// Whether the live CA a rotation found under its lock is the one it was
/// asked to rotate from (2026-10-07): at the request's `from_epoch`, and the
/// row its plan read. The epoch first, so a request that repeats one that
/// committed - or that another rotation overtook - is told the epoch in
/// force; the row second, for a root rotation that re-created the CA at the
/// same epoch since the plan was read. The one test both stores make.
///
/// # Errors
///
/// [`PkiError::EpochMismatch`], then [`PkiError::RotatedConcurrently`].
fn live_matches(live_epoch: u32, live_id: Uuid, from_epoch: u32, planned_id: Uuid) -> Result<(), PkiError> {
    if live_epoch != from_epoch {
        return Err(PkiError::EpochMismatch {
            asked: from_epoch,
            current: live_epoch,
        });
    }
    if live_id != planned_id {
        return Err(PkiError::RotatedConcurrently);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PKI Manager
// ---------------------------------------------------------------------------

/// Ce qu'une rotation de racine a fait, pour le journal de l'operateur.
///
/// Les deux noms y sont parce qu'une rotation qui n'imprime que le nouveau ne
/// permet pas de reconnaitre l'ancienne cle dans OKMS, et c'est elle qu'il
/// faudra supprimer a la main un jour.
#[derive(Debug, Clone)]
pub struct RootRotation {
    /// Le nom OKMS de la racine qui vient d'etre retiree.
    pub from: String,
    /// Le nom OKMS de la racine desormais vivante.
    pub to: String,
    /// Combien de lignes de `pki_certificates` ont ete marquees retirees -
    /// la racine, plus une par AC de tenant de la region.
    pub superseded: u64,
}

/// What a tenant CA rotation is about to do, read before its audit entry.
///
/// [`PkiManager::plan_rotation`] reads it, the caller stores the
/// `pki.rotation` entry from [`Self::audit_details`], and
/// [`PkiManager::rotate`] then acts on it and on nothing read afresh: the
/// entry names the keys the rotation uses, or the rotation does not happen
/// ([`PkiError::RotatedConcurrently`] when another one committed between).
#[derive(Debug, Clone)]
pub struct RotationPlan {
    /// The tenant whose CA rotates.
    pub tenant_id: Uuid,
    /// Its live CA, which the rotation retires.
    pub previous: CaRecord,
    /// The epoch of the CA the rotation creates.
    pub next_epoch: u32,
    /// The OKMS key the rotation creates for it: a name no CA had before.
    pub next_key: KeyRef,
    /// The keys of the tenant's CAs earlier rotations retired that are still
    /// in OKMS (2026-10-07): what `ca_rotation::may_rotate` bounds a tenant's
    /// own caller by, and what an administrator deletes to lift the bound.
    pub retired_keys_in_okms: Vec<String>,
}

impl RotationPlan {
    /// The details of the `pki.rotation` entry stored before the rotation.
    #[must_use]
    pub fn audit_details(&self, mode: RotationMode) -> String {
        ca_rotation::audit_details(
            mode,
            &self.previous.key_ref,
            self.previous.epoch,
            self.next_key.as_str(),
            self.next_epoch,
        )
    }
}

/// What a root rotation is about to do, read before its audit entry
/// (S-ROOTROT): the live root, and the epoch and key of the next.
#[derive(Debug, Clone)]
pub struct RootRotationPlan {
    /// The live root, which the rotation retires.
    pub previous: CaRecord,
    /// The epoch of the root the rotation creates.
    pub next_epoch: u32,
    /// The OKMS key the rotation creates for it: a name no root had before.
    pub next_key: KeyRef,
}

impl RootRotationPlan {
    /// The details of the `pki.root_rotation` entry stored before the rotation.
    #[must_use]
    pub fn audit_details(&self, mode: RootRotationMode) -> String {
        let (from, to) = (&self.previous, &self.next_key);
        root_rotation::audit_details(mode, &from.key_ref, from.epoch, to.as_str(), self.next_epoch)
    }
}

/// Issues certificates for the enrollment service.
///
/// SECURITY: no private key material ever enters this struct.
#[derive(Debug)]
pub struct PkiManager<K: KmsClient> {
    kms: Arc<K>,
    ca_store: Arc<dyn CaStore>,
    region: String,
    default_cert_ttl: u32,
    /// The regional root, once loaded. Tenant CAs are not kept: see the
    /// module documentation.
    root: RwLock<Option<CaRecord>>,
}

/// What a CA is built as: everything [`PkiManager::build_ca`] does not
/// derive from the key.
struct CaSpec {
    kind: &'static str,
    tenant_id: Option<Uuid>,
    key_ref: KeyRef,
    subject_dn: String,
    epoch: u32,
    profile: Profile,
    validity_days: i64,
}

impl<K: KmsClient> PkiManager<K> {
    /// Create a PKI manager.
    #[must_use]
    pub fn new(
        kms: Arc<K>,
        ca_store: Arc<dyn CaStore>,
        region: String,
        default_cert_ttl: u32,
    ) -> Self {
        Self {
            kms,
            ca_store,
            region,
            default_cert_ttl,
            root: RwLock::new(None),
        }
    }

    /// Default certificate TTL in seconds.
    #[must_use]
    pub const fn default_cert_ttl(&self) -> u32 {
        self.default_cert_ttl
    }

    /// The regional root, creating and persisting it on first use.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if the KMS or the store is unavailable, or if the
    /// certificate cannot be built.
    pub async fn root_ca(&self) -> Result<CaRecord, PkiError> {
        let cached = self.root.read().await.clone();
        if let Some(hit) = cached {
            return Ok(hit);
        }
        if let Some(found) = self.ca_store.get(&self.region, None).await? {
            *self.root.write().await = Some(found.clone());
            return Ok(found);
        }
        let created = self.build_root().await?;
        let root = self.settle(created).await?;
        *self.root.write().await = Some(root.clone());
        Ok(root)
    }

    /// The CA row `id`, live or retired (R-AGENTRECOVER, 2026-12-21): what a
    /// recovery verifies the presented certificate against, the row it was
    /// recorded under (`agent_certificates.issuer_ca_id`). A retired CA still
    /// answers: a certificate it signed before a planned rotation is still
    /// its own; a compromise rotation revokes those certificates, and a
    /// revoked certificate recovers nothing.
    ///
    /// # Errors
    ///
    /// [`PkiError::Store`] if the lookup fails.
    pub async fn ca_by_id(&self, id: Uuid) -> Result<Option<CaRecord>, PkiError> {
        self.ca_store.by_id(id).await
    }

    /// A tenant's live issuing CA, creating and persisting it on first use.
    ///
    /// Read from the store at every call since 2026-10-06, never from
    /// memory, so a rotation committed by any replica is what this answers
    /// from the next call on. Created at the tenant's latest epoch when none
    /// is live: epoch 1 the first time, the epoch it had after a root
    /// rotation retired it.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if the KMS or the store is unavailable, or if the
    /// certificate cannot be built.
    pub async fn tenant_ca(&self, tenant_id: Uuid) -> Result<CaRecord, PkiError> {
        if let Some(found) = self.ca_store.get(&self.region, Some(tenant_id)).await? {
            return Ok(found);
        }
        let epoch = self
            .ca_store
            .latest_epoch(&self.region, tenant_id)
            .await?
            .unwrap_or(1);
        let root = self.live_root().await?;
        let created = self.build_tenant_ca(tenant_id, epoch, &root).await?;
        self.settle(created).await
    }

    /// Issue an agent certificate from a PKCS#10 request, valid `ttl_secs`.
    ///
    /// `ttl_secs` is raised to `cert_lifetime::minimum_ttl_secs()` by
    /// [`occam_shared::cert_lifetime::effective_ttl_secs`] before it is signed,
    /// whatever the caller passed. Until 2026-09-24 this took no TTL and always
    /// signed `default_cert_ttl`, so a policy's `cert_ttl_secs` reached
    /// `cert_expires_at` and the agent's renewal schedule but not the
    /// certificate's `notAfter`.
    ///
    /// SECURITY: the request's proof of possession is verified before anything
    /// is signed. Without it, an enrolled agent could obtain a certificate over
    /// a public key belonging to somebody else.
    ///
    /// The SAN is `<enclave_id>.<tenant_id>`, which is what an mTLS peer is
    /// matched against. Signed by the tenant's live CA, read when this is
    /// called; the answer names that CA's row and carries its chain.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Csr`] if the request is malformed or its signature
    /// does not verify, and [`PkiError`] variants for KMS or store failures.
    pub async fn issue_agent_cert(
        &self,
        tenant_id: Uuid,
        enclave_id: Uuid,
        csr_der: &[u8],
        ttl_secs: u32,
    ) -> Result<IssuedCertificate, PkiError> {
        let subject_key = x509::parse_csr(csr_der).map_err(PkiError::Csr)?;
        let ca = self.tenant_ca(tenant_id).await?;
        let root = self.root_of(&ca).await?;

        let (not_before, not_after) = leaf_validity(Utc::now(), ttl_secs);
        // The one place an agent leaf's subject is spelled. The caller that
        // records the certificate calls `agent_subject_dn` too, so the stored
        // `subject_dn` is the string that was signed and not a second
        // rendering of it.
        let subject_dn = agent_subject_dn(tenant_id, enclave_id);
        let params = CertParams {
            issuer: parse_dn(&ca.subject_dn)?,
            subject: parse_dn(&subject_dn)?,
            subject_public_key: subject_key,
            not_before,
            not_after,
            profile: Profile::AgentLeaf {
                san_dns: format!("{enclave_id}.{tenant_id}"),
            },
            issuer_key_id: Some(ca.key_id.clone()),
        };

        // The key of the CA's epoch, derived as the CA was built rather than
        // parsed back out of the stored reference.
        let key_ref = KeyRef::pki_ca_at(tenant_id, &self.region, ca.epoch);
        let signed = self.build_and_sign(&params, &key_ref).await?;

        tracing::info!(
            tenant_id = %tenant_id,
            enclave_id = %enclave_id,
            ca_epoch = ca.epoch,
            bytes = signed.der.len(),
            serial = %hex::encode_upper(&signed.serial),
            not_after = %signed.not_after,
            "Agent certificate issued"
        );
        Ok(IssuedCertificate {
            der: signed.der,
            serial: signed.serial,
            not_before: signed.not_before,
            not_after: signed.not_after,
            issuer_ca_id: ca.id,
            ca_chain_pem: chain_pem(&ca, &root),
        })
    }

    /// What rotating `tenant_id`'s CA would do: its live CA and the next
    /// epoch, read and nothing written - not even the key.
    ///
    /// The caller stores the `pki.rotation` entry from it
    /// ([`RotationPlan::audit_details`]) before [`Self::rotate`] acts. The
    /// next epoch counts the tenant's retired CAs too, so a key name is
    /// never given to a second CA. The plan also lists the retired keys still
    /// in OKMS, which bound a tenant's own rotations (2026-10-07).
    ///
    /// # Errors
    ///
    /// [`PkiError::NoTenantCa`] when the tenant has no live CA - no agent of
    /// it ever enrolled, so there is nothing to rotate - and
    /// [`PkiError::Store`] when the store cannot be read.
    pub async fn plan_rotation(&self, tenant_id: Uuid) -> Result<RotationPlan, PkiError> {
        let previous = self
            .ca_store
            .get(&self.region, Some(tenant_id))
            .await?
            .ok_or(PkiError::NoTenantCa)?;
        let latest = self
            .ca_store
            .latest_epoch(&self.region, tenant_id)
            .await?
            .map_or(previous.epoch, |e| e.max(previous.epoch));
        let next_epoch = latest
            .checked_add(1)
            .ok_or(PkiError::Build(x509::X509Error::FieldOutOfRange))?;
        // The live CA's key is never among them by construction - a tenant
        // rotation moves to an epoch no CA had - and is left out regardless.
        let mut retired_keys_in_okms = self
            .ca_store
            .retired_keys_in_okms(&self.region, tenant_id)
            .await?;
        retired_keys_in_okms.retain(|key| *key != previous.key_ref);
        Ok(RotationPlan {
            tenant_id,
            next_key: KeyRef::pki_ca_at(tenant_id, &self.region, next_epoch),
            next_epoch,
            previous,
            retired_keys_in_okms,
        })
    }

    /// Rotate the tenant's CA as `plan` says, once its audit entry is stored.
    ///
    /// Creates the next epoch's key in OKMS (idempotent: a key an attempt
    /// that failed afterwards created is reused, and no other could carry
    /// that name), builds the new CA certificate signed by the regional root,
    /// and has [`CaStore::rotate`] retire the previous CA and install the new
    /// one in one transaction - revoking, for a compromise, every certificate
    /// of the tenant in the region not yet revoked, `revoked_by` naming the
    /// caller.
    ///
    /// # Errors
    ///
    /// [`PkiError::Kms`] when OKMS cannot create the key or sign, before
    /// anything is stored; [`PkiError::EpochMismatch`] when the live CA is
    /// no longer at `from_epoch` - another rotation committed since `plan`
    /// was read, or this very request's first attempt did (2026-10-07);
    /// [`PkiError::RotatedConcurrently`] when the live CA is at that epoch
    /// but is not the plan's row; [`PkiError::Store`] otherwise. A failure
    /// stores nothing: a key it created stays in OKMS, unused, for the next
    /// attempt.
    pub async fn rotate(
        &self,
        plan: &RotationPlan,
        mode: RotationMode,
        from_epoch: u32,
        revoked_by: &str,
    ) -> Result<RotateResponse, PkiError> {
        let root = self.live_root().await?;
        let next = self
            .build_tenant_ca(plan.tenant_id, plan.next_epoch, &root)
            .await?;
        let written = self
            .ca_store
            .rotate(&plan.previous, &next, mode, from_epoch, revoked_by)
            .await?;
        tracing::warn!(
            tenant_id = %plan.tenant_id,
            mode = mode.as_str(),
            from = %plan.previous.key_ref,
            to = %next.key_ref,
            trusted_until = %written.trusted_until,
            certificates_revoked = written.certificates_revoked,
            "TENANT CA ROTATED. Every certificate is issued under the new CA from now on; the previous key stays in OKMS under the name above, delete it deliberately."
        );
        Ok(RotateResponse {
            tenant_id: plan.tenant_id,
            mode,
            previous: ca_epoch(&plan.previous, Some(written.trusted_until)),
            current: ca_epoch(&next, None),
            certificates_revoked: written.certificates_revoked,
            audited: true,
        })
    }

    /// What rotating the regional root would do (S-ROOTROT): the live root
    /// and the next epoch, read and nothing written - not even the key.
    ///
    /// The caller stores the `pki.root_rotation` entry from it
    /// ([`RootRotationPlan::audit_details`]) before [`Self::rotate_root`]
    /// acts. The next epoch counts the region's retired roots too.
    ///
    /// # Errors
    ///
    /// [`PkiError::NoRoot`] when the region never had a root - nothing has
    /// enrolled - and [`PkiError::Store`] when the store cannot be read.
    pub async fn plan_root_rotation(&self) -> Result<RootRotationPlan, PkiError> {
        let previous = self.ca_store.get(&self.region, None).await?.ok_or(PkiError::NoRoot)?;
        let latest = self
            .ca_store
            .latest_root_epoch(&self.region)
            .await?
            .map_or(previous.epoch, |e| e.max(previous.epoch));
        let next_epoch = latest.checked_add(1).ok_or(PkiError::Build(x509::X509Error::FieldOutOfRange))?;
        Ok(RootRotationPlan {
            next_key: KeyRef::pki_root_at(&self.region, next_epoch),
            next_epoch,
            previous,
        })
    }

    /// Rotate the regional root as `plan` says, once its audit entry is
    /// stored (S-ROOTROT).
    ///
    /// Creates the next epoch's root key in OKMS (idempotent: a key an
    /// attempt that failed afterwards created is reused), builds the new
    /// self-signed root, re-signs every live tenant CA of the region under it
    /// at its epoch with its key and subject, and has
    /// [`CaStore::rotate_root`] retire the old ones and install the new ones
    /// in one transaction - revoking, for a compromise, every certificate of
    /// the region not yet revoked, `revoked_by` naming the caller.
    ///
    /// # Errors
    ///
    /// [`PkiError::Kms`] when OKMS cannot create the key or sign, before
    /// anything is stored; [`PkiError::RootEpochMismatch`] when the live root
    /// is no longer at `from_epoch`; [`PkiError::RotatedConcurrently`] when
    /// the live root or the live tenant CAs are no longer the ones read here;
    /// [`PkiError::Store`] otherwise. A failure stores nothing: a key it
    /// created stays in OKMS, unused, for the next attempt.
    pub async fn rotate_root(
        &self,
        plan: &RootRotationPlan,
        mode: RootRotationMode,
        from_epoch: u32,
        revoked_by: &str,
    ) -> Result<root_rotation::RotateResponse, PkiError> {
        let next_root = self.build_root_at(plan.next_key.clone(), plan.next_epoch).await?;
        let live = self.ca_store.live_tenant_cas(&self.region).await?;
        let mut reissued = Vec::with_capacity(live.len());
        for ca in &live {
            let tenant_id = ca.tenant_id.ok_or(PkiError::NoTenantCa)?;
            let spec = CaSpec {
                kind: "tenant_ca",
                tenant_id: Some(tenant_id),
                key_ref: KeyRef::from_name(ca.key_ref.clone()),
                subject_dn: ca.subject_dn.clone(),
                epoch: ca.epoch,
                profile: Profile::TenantCa,
                validity_days: TENANT_CA_VALIDITY_DAYS,
            };
            reissued.push(Reissue {
                replaces: ca.id,
                record: self.build_ca(spec, Some(&next_root)).await?,
            });
        }
        let written = self
            .ca_store
            .rotate_root(&plan.previous, &next_root, &reissued, mode, from_epoch, revoked_by)
            .await?;
        *self.root.write().await = Some(next_root.clone());
        tracing::warn!(
            region = %self.region,
            mode = mode.as_str(),
            from = %plan.previous.key_ref,
            to = %next_root.key_ref,
            tenant_cas_reissued = reissued.len(),
            trusted_until = %written.trusted_until,
            certificates_revoked = written.certificates_revoked,
            "REGIONAL ROOT ROTATED. Rewrite the ingress's trusted roots (deployment/control-plane/06-deploy.sh --agent-ca); the previous root stays trusted until it is retired (POST /api/v1/pki/root/retire)."
        );
        Ok(root_rotation::RotateResponse {
            region: self.region.clone(),
            mode,
            previous: root_epoch(&plan.previous, Some(written.trusted_until)),
            current: root_epoch(&next_root, None),
            tenant_cas_reissued: u64::try_from(reissued.len()).unwrap_or(u64::MAX),
            certificates_revoked: written.certificates_revoked,
            next_step: root_rotation::INGRESS_STEP.to_owned(),
            audited: true,
        })
    }

    /// The key of the region's newest root at `epoch`, read before a
    /// retirement's audit entry, which names it (S-ROOTROT). Whether that
    /// root may be retired is decided by [`Self::retire_root`] under its lock.
    ///
    /// # Errors
    ///
    /// [`PkiError::RootNotRetirable`] when the region never had a root at
    /// that epoch, or it is the live one; [`PkiError::Store`].
    pub async fn root_key_at(&self, epoch: u32) -> Result<String, PkiError> {
        let roots = self.ca_store.roots(&self.region).await?;
        let Some(found) = roots.iter().find(|r| r.record.epoch == epoch) else {
            return Err(PkiError::RootNotRetirable { epoch, live: false });
        };
        if found.superseded_reason.is_none() {
            return Err(PkiError::RootNotRetirable { epoch, live: true });
        }
        Ok(found.record.key_ref.clone())
    }

    /// End the trust of the retired root at `epoch` (S-ROOTROT), once the
    /// `pki.root_retired` entry is stored. See [`CaStore::retire_root`].
    ///
    /// # Errors
    ///
    /// [`PkiError::RootNotRetirable`], [`PkiError::RootStillInUse`],
    /// [`PkiError::Store`]; nothing is written by any of them.
    pub async fn retire_root(&self, epoch: u32) -> Result<root_rotation::RetireResponse, PkiError> {
        let done = self.ca_store.retire_root(&self.region, epoch).await?;
        tracing::warn!(
            region = %self.region,
            key = %done.root.key_ref,
            epoch,
            tenant_cas_untrusted = done.tenant_cas_untrusted,
            "REGIONAL ROOT RETIRED. Rewrite the ingress's trusted roots (deployment/control-plane/06-deploy.sh --agent-ca); its key stays in OKMS until deleted deliberately."
        );
        Ok(root_rotation::RetireResponse {
            region: self.region.clone(),
            retired: root_epoch(&done.root, Some(done.trusted_until)),
            tenant_cas_untrusted: done.tenant_cas_untrusted,
            next_step: root_rotation::INGRESS_STEP.to_owned(),
            audited: true,
        })
    }

    // -- internals ----------------------------------------------------------

    /// The root that signed `ca`, which ends the chain issued with its
    /// leaves (S-ROOTROT): a CA read just before a root rotation committed
    /// is the old root's, and its chain must end there for the ingress to
    /// build the path. A CA recorded before `issuer_id`, or naming a row
    /// that cannot be found, is the live root's.
    async fn root_of(&self, ca: &CaRecord) -> Result<CaRecord, PkiError> {
        let root = match ca.issuer_id {
            Some(id) => match self.ca_store.by_id(id).await? {
                Some(root) => root,
                None => self.live_root().await?,
            },
            None => self.live_root().await?,
        };
        Ok(root)
    }

    /// The regional root the store holds now, read afresh (2026-10-06).
    ///
    /// What a new tenant CA is signed by and what an issued chain ends with:
    /// a root rotation committed by another replica must not leave this one
    /// signing a tenant CA with the root it retired. [`Self::root_ca`] keeps
    /// its memory for its own callers; this refreshes it.
    async fn live_root(&self) -> Result<CaRecord, PkiError> {
        if let Some(found) = self.ca_store.get(&self.region, None).await? {
            *self.root.write().await = Some(found.clone());
            return Ok(found);
        }
        // None live: never made, or retired by a rotation. The memory is
        // dropped so `root_ca` builds the root rather than answer the old one.
        *self.root.write().await = None;
        self.root_ca().await
    }

    /// Persist a CA built here and return the one the store holds afterwards.
    ///
    /// Re-read: another replica may have created the same CA first, and its
    /// certificate is the one already handed out.
    async fn settle(&self, created: CaRecord) -> Result<CaRecord, PkiError> {
        self.ca_store.put(&created).await?;
        let stored = self
            .ca_store
            .get(&created.region, created.tenant_id)
            .await?;
        Ok(stored.unwrap_or(created))
    }

    /// Le nom OKMS de la racine regionale.
    ///
    /// Delegue a [`occam_shared::kms_client::resolve_pki_root`], qui est le
    /// seul endroit ou le choix entre le nom canonique et l'ancien est fait -
    /// et il faut qu'il soit seul, parce que le signataire et l'inventaire
    /// doivent designer la meme cle.
    ///
    /// **Non memorise**, et la premiere version l'etait a tort. Le commentaire
    /// qui justifiait la cellule disait « deux appels OKMS par signature
    /// d'AC » ; c'est faux, ce nom n'est lu que depuis `build_ca`, qui ne
    /// tourne qu'a la CREATION d'une AC et non a chaque feuille emise. Le cache
    /// n'economisait rien et rendait une rotation invisible au processus qui
    /// venait de la faire.
    async fn root_key_ref(&self) -> KeyRef {
        occam_shared::kms_client::resolve_pki_root(self.kms.as_ref(), &self.region).await
    }

    /// Fait passer la racine regionale au nom canonique, une fois.
    ///
    /// # Ce que c'est
    ///
    /// Une vraie rotation de racine : creation de la cle canonique dans OKMS,
    /// retrait de la racine vivante et de toutes les AC de tenant de la region,
    /// et reconstruction paresseuse au prochain usage. Ce n'est pas un
    /// renommage - une cle OKMS n'est pas extractible, donc l'ancienne ne peut
    /// pas etre recopiee sous le nouveau nom, et la seule facon d'avoir le bon
    /// nom est d'avoir une nouvelle racine.
    ///
    /// # Ce que ca casse, et pourquoi c'est quand meme la bonne operation
    ///
    /// Tout certificat d'agent vivant remonte a l'ancienne racine. Apres cet
    /// appel il ne se verifie plus contre la nouvelle ancre, donc **le mTLS de
    /// chaque agent est refuse jusqu'a son re-enrolement**. C'est inherent : une
    /// racine qui tourne est une ancre qui change, et un produit qui ne sait pas
    /// le faire ne sait pas repondre a une racine compromise ni a ses dix ans
    /// qui expirent. L'operation existe pour que ce jour-la ne soit pas le
    /// premier essai.
    ///
    /// # Idempotence, et pourquoi elle se desarme seule
    ///
    /// Rend `Ok(None)` si le nom resolu est deja le canonique. Comme le premier
    /// acte est de creer la cle canonique, le deuxieme appel resout dessus et
    /// ne fait rien : le declencheur peut rester arme sans faire tourner la
    /// racine a chaque demarrage. C'est deliberé - un declencheur qu'il faut
    /// penser a retirer est un declencheur qu'on oublie arme.
    ///
    /// # Errors
    ///
    /// [`PkiError::Kms`] si la creation echoue, ou si apres creation le
    /// resolveur ne designe pas la cle canonique - auquel cas rien n'est retire.
    /// Refuser a mi-chemin est le seul comportement acceptable ici : avoir
    /// retire la racine sans pouvoir en installer une autre laisserait la region
    /// sans ancre.
    pub async fn rotate_root_to_canonical(&self) -> Result<Option<RootRotation>, PkiError> {
        let canonical = KeyRef::pki_root(&self.region);
        let current = self.root_key_ref().await;
        if current == canonical {
            return Ok(None);
        }

        self.kms
            .create_key(&canonical, KeyType::EcP256)
            .await
            .map_err(|e| PkiError::Kms(Box::new(e)))?;

        // Relire plutot que supposer. `create_key` est idempotent et rend
        // `Ok(false)` si la cle existait, donc son succes ne prouve pas que le
        // resolveur la voit - une panne OKMS entre les deux lui ferait rendre le
        // nom canonique par defaut et masquerait le probleme.
        if self.root_key_ref().await != canonical {
            return Err(PkiError::Kms(Box::new(std::io::Error::other(
                "the canonical PKI root key was created but does not resolve; nothing was retired",
            ))));
        }

        let superseded = self.ca_store.supersede_region(&self.region).await?;
        // The root in memory goes; tenant CAs were never kept. Each one is
        // re-created at its next issuance, at the epoch it had.
        *self.root.write().await = None;

        Ok(Some(RootRotation {
            from: current.as_str().to_string(),
            to: canonical.as_str().to_string(),
            superseded,
        }))
    }

    /// The regional root of a region that has none, built and signed by its
    /// own key: epoch 1, under the name `resolve_pki_root` finds.
    async fn build_root(&self) -> Result<CaRecord, PkiError> {
        let key_ref = self.root_key_ref().await;
        self.build_root_at(key_ref, 1).await
    }

    /// A regional root at `epoch` under `key_ref`, self-signed, its subject
    /// `root_rotation::root_subject_dn` (epoch 1's is the subject every root
    /// had before S-ROOTROT).
    async fn build_root_at(&self, key_ref: KeyRef, epoch: u32) -> Result<CaRecord, PkiError> {
        let spec = CaSpec {
            kind: "root",
            tenant_id: None,
            key_ref,
            subject_dn: root_rotation::root_subject_dn(&self.region, epoch),
            epoch,
            profile: Profile::Root,
            validity_days: ROOT_VALIDITY_DAYS,
        };
        self.build_ca(spec, None).await
    }

    /// A tenant's CA at `epoch`, under the epoch's key and name, signed by
    /// `root`.
    async fn build_tenant_ca(
        &self,
        tenant_id: Uuid,
        epoch: u32,
        root: &CaRecord,
    ) -> Result<CaRecord, PkiError> {
        let spec = CaSpec {
            kind: "tenant_ca",
            tenant_id: Some(tenant_id),
            key_ref: KeyRef::pki_ca_at(tenant_id, &self.region, epoch),
            subject_dn: ca_rotation::tenant_ca_subject_dn(tenant_id, epoch),
            epoch,
            profile: Profile::TenantCa,
            validity_days: TENANT_CA_VALIDITY_DAYS,
        };
        self.build_ca(spec, Some(root)).await
    }

    /// Build and sign a CA certificate that does not exist yet: `issuer`
    /// signs it, or its own key for a root.
    async fn build_ca(&self, spec: CaSpec, issuer: Option<&CaRecord>) -> Result<CaRecord, PkiError> {
        // Idempotent: returns Ok(false) when the key is already there.
        self.kms
            .create_key(&spec.key_ref, KeyType::EcP256)
            .await
            .map_err(|e| PkiError::Kms(Box::new(e)))?;

        let public_key = self
            .kms
            .get_public_key(&spec.key_ref)
            .await
            .map_err(|e| PkiError::Kms(Box::new(e)))?;
        let spki = x509::spki_from_sec1(&public_key).map_err(PkiError::Build)?;
        let key_id = x509::key_identifier(&spki);

        // Whole seconds, as the certificate encodes them, so the row says
        // what the certificate says.
        let now = Utc::now();
        let now = DateTime::from_timestamp(now.timestamp(), 0).unwrap_or(now);
        let not_after = Duration::try_days(spec.validity_days)
            .and_then(|validity| now.checked_add_signed(validity))
            .ok_or(PkiError::Build(x509::X509Error::FieldOutOfRange))?;
        let params = CertParams {
            issuer: parse_dn(issuer.map_or(&spec.subject_dn, |r| &r.subject_dn))?,
            subject: parse_dn(&spec.subject_dn)?,
            subject_public_key: spki,
            not_before: now,
            not_after,
            profile: spec.profile,
            issuer_key_id: issuer.map(|r| r.key_id.clone()),
        };

        // A root signs itself; a tenant CA is signed by the root row it is
        // built under, with the key that row names (S-ROOTROT, 2026-11-12).
        // Until then the key was recomputed by `resolve_pki_root`, which
        // knows epoch 1's names only: after a root rotation it would have
        // signed with the retired root's key under the new root's name. The
        // row's key is held to the key id its certificate carries first, so
        // a row naming another key than the one it was signed with signs
        // nothing.
        let signing_key = match issuer {
            Some(root) => {
                let key = KeyRef::from_name(root.key_ref.clone());
                let point = self
                    .kms
                    .get_public_key(&key)
                    .await
                    .map_err(|e| PkiError::Kms(Box::new(e)))?;
                let spki = x509::spki_from_sec1(&point).map_err(PkiError::Build)?;
                if x509::key_identifier(&spki) != root.key_id {
                    return Err(PkiError::Kms(Box::new(std::io::Error::other(
                        "the root's OKMS key is not the key its certificate names; nothing was signed",
                    ))));
                }
                key
            }
            None => spec.key_ref.clone(),
        };
        let cert_der = self.build_and_sign(&params, &signing_key).await?.der;

        tracing::info!(
            region = %self.region,
            tenant_id = ?spec.tenant_id,
            key_ref = %spec.key_ref,
            epoch = spec.epoch,
            "CA certificate created"
        );

        Ok(CaRecord {
            id: Uuid::new_v4(),
            kind: spec.kind.to_owned(),
            region: self.region.clone(),
            tenant_id: spec.tenant_id,
            key_ref: spec.key_ref.to_string(),
            subject_dn: spec.subject_dn,
            key_id,
            cert_der,
            not_before: now,
            not_after,
            epoch: spec.epoch,
            issuer_id: issuer.map(|root| root.id),
        })
    }

    /// Build the TBS, have the KMS sign it, and put the certificate together.
    ///
    /// The **one** place in this service that mints a serial. It returns the
    /// serial the certificate actually carries - see [`IssuedCertificate`] for
    /// why that is not the same bytes as the draw below.
    async fn build_and_sign(
        &self,
        params: &CertParams,
        key_ref: &KeyRef,
    ) -> Result<SignedCertificate, PkiError> {
        let mut serial = [0u8; 20];
        occam_shared::crypto::fill_random(&mut serial).map_err(|e| PkiError::Kms(Box::new(e)))?;

        let tbs = x509::build_tbs(params, &serial).map_err(PkiError::Build)?;
        // OKMS hashes the message itself - so `tbs` is handed over whole,
        // not pre-digested - and answers with the raw `r‖s` pair, 64 bytes
        // for P-256.
        //
        // This comment used to claim OKMS returned DER "which is exactly what
        // X.509 expects", and `x509::assemble` wrote the bytes into the
        // signatureValue unexamined. Every certificate issued by this PKI was
        // therefore unverifiable. `assemble` now encodes the pair; the note
        // there records how it surfaced.
        let signature = self
            .kms
            .sign(key_ref, &tbs)
            .await
            .map_err(|e| PkiError::Kms(Box::new(e)))?;
        let der = x509::assemble(&tbs, &signature).map_err(PkiError::Build)?;

        // Read the serial back out of the certificate rather than reusing the
        // draw above. `build_tbs` masks the top bit and DER encodes minimally,
        // so the two differ whenever the masked first byte is zero. Parsing
        // the artefact makes that impossible to get wrong here, and impossible
        // to drift from what api-gw computes on the other end - which parses
        // the same structure with the same decoder.
        let parsed =
            x509_cert::Certificate::from_der(&der).map_err(|_| PkiError::SerialUnreadable)?;
        let serial = parsed.tbs_certificate().serial_number().as_bytes().to_vec();
        let validity = &parsed.tbs_certificate().validity();
        let not_before = cert_time(&validity.not_before)?;
        let not_after = cert_time(&validity.not_after)?;
        if serial.is_empty() {
            // Unreachable: `build_tbs` refuses an all-zero serial. Checked
            // anyway, because an empty serial would be recorded as a row no
            // mTLS lookup can ever match - a certificate admitted by nobody and
            // revocable by nobody.
            return Err(PkiError::SerialUnreadable);
        }

        Ok(SignedCertificate {
            der,
            serial,
            not_before,
            not_after,
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The validity window of a leaf issued at `issued_at` for `ttl_secs`.
///
/// The one arithmetic for it. Whole seconds, because X.509 time has no
/// fraction: a `notBefore` carrying milliseconds would be encoded truncated,
/// and anything compared with the unencoded value would be a second opinion.
/// `ttl_secs` goes through `cert_lifetime::effective_ttl_secs`, so no path can
/// sign a leaf shorter than the minimum that keeps the whitelist check alive.
#[must_use]
pub fn leaf_validity(issued_at: DateTime<Utc>, ttl_secs: u32) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = DateTime::from_timestamp(issued_at.timestamp(), 0).unwrap_or(issued_at);
    let ttl = occam_shared::cert_lifetime::effective_ttl_secs(ttl_secs);
    (start, start + Duration::seconds(i64::from(ttl)))
}

/// An X.509 `Time` as a `DateTime`, for reading a validity back.
fn cert_time(t: &x509_cert::time::Time) -> Result<DateTime<Utc>, PkiError> {
    let secs = i64::try_from(t.to_unix_duration().as_secs()).map_err(|_| PkiError::SerialUnreadable)?;
    DateTime::from_timestamp(secs, 0).ok_or(PkiError::SerialUnreadable)
}

fn parse_dn(dn: &str) -> Result<x509::Name, PkiError> {
    x509::parse_dn(dn).map_err(PkiError::Build)
}

/// The subject an agent leaf carries: `CN=<enclave_id>,O=<tenant_id>`.
///
/// One function because two ends read it: this module signs it, and api-gw's
/// `identity_from_subject_dn` parses `CN` and `O` back out of what nginx
/// reports. Recording it lets an operator see what a certificate claims
/// without holding it.
#[must_use]
pub fn agent_subject_dn(tenant_id: Uuid, enclave_id: Uuid) -> String {
    format!("CN={enclave_id},O={tenant_id}")
}

/// DER to PEM, without pulling in an encoder for four lines of work.
fn to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    use std::fmt::Write as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 64);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        let _ = writeln!(out, "{}", std::str::from_utf8(chunk).unwrap_or(""));
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// The chain an agent presents with a leaf `ca` signed: `ca`, then `root`,
/// as a PEM bundle.
fn chain_pem(ca: &CaRecord, root: &CaRecord) -> Vec<u8> {
    let mut pem = to_pem(&ca.cert_der);
    pem.push_str(&to_pem(&root.cert_der));
    pem.into_bytes()
}

/// A root as a root rotation answer names it, `trusted_until` for a retired one.
fn root_epoch(root: &CaRecord, trusted_until: Option<DateTime<Utc>>) -> RootEpoch {
    RootEpoch {
        epoch: root.epoch,
        key_ref: root.key_ref.clone(),
        subject: root.subject_dn.clone(),
        not_before: root.not_before,
        not_after: root.not_after,
        trusted_until,
        sha256: root_rotation::fingerprint(&root.cert_der),
        root_cert: occam_shared::crypto::base64url_encode(&root.cert_der),
    }
}

/// A CA as a rotation answer names it, `trusted_until` for a retired one.
fn ca_epoch(ca: &CaRecord, trusted_until: Option<DateTime<Utc>>) -> CaEpoch {
    CaEpoch {
        epoch: ca.epoch,
        key_ref: ca.key_ref.clone(),
        subject: ca.subject_dn.clone(),
        not_before: ca.not_before,
        not_after: ca.not_after,
        trusted_until,
        ca_cert: occam_shared::crypto::base64url_encode(&ca.cert_der),
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors arising from PKI operations.
#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    /// The KMS call failed.
    #[error("KMS operation failed")]
    Kms(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The CA certificate store failed.
    #[error("CA certificate store failed")]
    Store(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The certification request was malformed, or its proof of possession
    /// did not verify.
    #[error("certificate request rejected")]
    Csr(#[source] x509::X509Error),

    /// The certificate could not be built or encoded.
    #[error("certificate construction failed")]
    Build(#[source] x509::X509Error),

    /// The certificate was signed and then could not be read back.
    ///
    /// Only reachable if `assemble` produced something `Certificate::from_der`
    /// refuses, which would be a bug in this crate or in `occam_shared::x509`.
    /// An error rather than an `expect` because carrying on would mean issuing
    /// a certificate whose serial is unknown - the exact condition this change
    /// exists to remove. Also returned when the validity window read back is
    /// not representable, for the same reason: the row would then describe a
    /// window the certificate does not carry.
    #[error("the issued certificate could not be parsed back")]
    SerialUnreadable,

    /// The tenant has no live CA, so there is nothing to rotate (2026-10-06).
    ///
    /// No agent of it ever enrolled: its first CA is created at its first
    /// issuance, under epoch 1.
    #[error("the tenant has no CA to rotate")]
    NoTenantCa,

    /// The live CA is not at the epoch the request rotates from
    /// (2026-10-07): a rotation from it committed already - another
    /// request's, or this one's first attempt, whose answer was lost.
    /// Nothing was written.
    #[error("the tenant CA is at epoch {current}, not {asked}; nothing was written")]
    EpochMismatch {
        /// The epoch the request named, `from_epoch`.
        asked: u32,
        /// The live CA's epoch.
        current: u32,
    },

    /// Another rotation of the tenant's CA committed first (2026-10-06).
    ///
    /// The CA the rotation was planned against is no longer the live one;
    /// nothing was written. A root rotation answers it too when the live
    /// root or the set of live tenant CAs is no longer the plan's.
    #[error("the CA was rotated, or a tenant CA created, by another request first; nothing was written")]
    RotatedConcurrently,

    /// The live root is not at the epoch the root rotation names
    /// (S-ROOTROT): a rotation from it committed already. Nothing was
    /// written.
    #[error("the regional root is at epoch {current}, not {asked}; nothing was written")]
    RootEpochMismatch {
        /// The epoch the request named, `from_epoch`.
        asked: u32,
        /// The live root's epoch.
        current: u32,
    },

    /// The region has no root to rotate yet: none was ever created.
    #[error("the region has no root to rotate")]
    NoRoot,

    /// A retirement named a root that is the live one, or one no longer
    /// trusted, or none (S-ROOTROT). Nothing was written.
    #[error("the root at epoch {epoch} cannot be retired (live: {live})")]
    RootNotRetirable {
        /// The epoch named.
        epoch: u32,
        /// Whether it is the live root.
        live: bool,
    },

    /// A retirement while agent certificates still chain to the root
    /// (S-ROOTROT). Nothing was written.
    #[error("{certificates} agent certificates still chain to the root at epoch {epoch}; nothing was written")]
    RootStillInUse {
        /// The epoch named.
        epoch: u32,
        /// The unrevoked, unexpired agent certificates chaining to it.
        certificates: u64,
    },
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::MockKmsClient;
    use x509_cert::der::{Decode, Encode};
    use x509_cert::Certificate;

    /// The TTL the tests ask for when the number itself is not under test.
    const TTL: u32 = 14_400;

    fn manager() -> PkiManager<MockKmsClient> {
        PkiManager::new(
            Arc::new(MockKmsClient::new()),
            Arc::new(InMemoryCaStore::new()),
            "test-region".to_owned(),
            86_400,
        )
    }

    /// A genuine PKCS#10, the way the agent produces one.
    fn agent_csr() -> Vec<u8> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["node-1".to_string()]).unwrap();
        params.serialize_request(&kp).unwrap().der().to_vec()
    }

    #[tokio::test]
    async fn the_root_is_created_once_and_reused() {
        let pki = manager();
        let a = pki.root_ca().await.expect("root is created on first use");
        let b = pki.root_ca().await.expect("root is reused");

        assert_eq!(
            a.cert_der, b.cert_der,
            "a second call must not mint a second root"
        );
        assert_eq!(a.tenant_id, None);
        assert_eq!(a.kind, "root");
        assert!(
            Certificate::from_der(&a.cert_der).is_ok(),
            "the root is a parseable certificate"
        );
    }

    #[tokio::test]
    async fn a_tenant_ca_is_issued_by_the_root_not_by_itself() {
        let pki = manager();
        let root = pki.root_ca().await.unwrap();
        let tenant_id = Uuid::new_v4();
        let ca = pki.tenant_ca(tenant_id).await.unwrap();

        let cert = Certificate::from_der(&ca.cert_der).unwrap();
        assert_eq!(
            cert.tbs_certificate().issuer().to_der().unwrap(),
            x509::parse_dn(&root.subject_dn).unwrap().to_der().unwrap(),
            "the tenant CA must name the root as its issuer"
        );
        assert_ne!(
            cert.tbs_certificate().issuer().to_der().unwrap(),
            cert.tbs_certificate().subject().to_der().unwrap(),
            "a tenant CA that issued itself would defeat the common root"
        );
        assert_eq!(ca.tenant_id, Some(tenant_id));
    }

    #[tokio::test]
    async fn two_tenants_get_different_cas_under_the_same_root() {
        let pki = manager();
        let a = pki.tenant_ca(Uuid::new_v4()).await.unwrap();
        let b = pki.tenant_ca(Uuid::new_v4()).await.unwrap();
        assert_ne!(a.cert_der, b.cert_der);
        assert_ne!(a.subject_dn, b.subject_dn);
    }

    #[tokio::test]
    async fn an_agent_certificate_is_issued_from_a_real_csr() {
        let pki = manager();
        let tenant_id = Uuid::new_v4();
        let enclave_id = Uuid::now_v7();

        let issued = pki
            .issue_agent_cert(tenant_id, enclave_id, &agent_csr(), TTL)
            .await
            .expect("a genuine PKCS#10 must be certified");

        let cert = Certificate::from_der(&issued.der).expect("the issued certificate parses");
        let ca = pki.tenant_ca(tenant_id).await.unwrap();
        assert_eq!(
            cert.tbs_certificate().issuer().to_der().unwrap(),
            x509::parse_dn(&ca.subject_dn).unwrap().to_der().unwrap(),
            "the leaf must be issued by the tenant CA"
        );
        assert!(
            cert.tbs_certificate().extensions().is_some(),
            "a leaf with no extensions carries no identity and no constraints"
        );
    }

    #[tokio::test]
    async fn a_request_without_proof_of_possession_is_refused() {
        let pki = manager();
        let mut csr = agent_csr();
        let last = csr.len() - 1;
        csr[last] ^= 0x01;

        let err = pki
            .issue_agent_cert(Uuid::new_v4(), Uuid::now_v7(), &csr, TTL)
            .await
            .expect_err("a request nobody can prove they hold the key for must be refused");
        assert!(matches!(err, PkiError::Csr(_)));
    }

    #[tokio::test]
    async fn a_self_signed_certificate_is_not_a_certificate_request() {
        // What the agent used to send. It is structurally a Certificate, not a
        // CertificationRequest, and the old code signed it anyway.
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["node-1".to_string()]).unwrap();
        let self_signed = params.self_signed(&kp).unwrap().der().to_vec();

        let pki = manager();
        let err = pki
            .issue_agent_cert(Uuid::new_v4(), Uuid::now_v7(), &self_signed, TTL)
            .await
            .expect_err("a self-signed certificate is not a PKCS#10");
        assert!(matches!(err, PkiError::Csr(_)));
    }

    /// The recorded serial must be the one the certificate carries.
    ///
    /// This is the assertion that keeps `agent_certificates.serial`, nginx's
    /// `$ssl_client_serial` and api-gw's lookup key one value rather than
    /// three. `build_and_sign` returns what it read back out of the finished
    /// certificate, so this compares the returned field against an independent
    /// parse of the same bytes.
    #[tokio::test]
    async fn the_returned_serial_is_the_one_in_the_certificate() {
        let pki = manager();
        let issued = pki
            .issue_agent_cert(Uuid::new_v4(), Uuid::now_v7(), &agent_csr(), TTL)
            .await
            .expect("a genuine PKCS#10 must be certified");

        let cert = Certificate::from_der(&issued.der).expect("the issued certificate parses");
        assert_eq!(
            issued.serial,
            cert.tbs_certificate().serial_number().as_bytes().to_vec(),
            "the serial handed to the caller is not the serial in the certificate"
        );
        assert!(
            !issued.serial.is_empty() && issued.serial.len() <= 20,
            "a serial must be a positive integer of at most 20 octets, got {} octets",
            issued.serial.len()
        );
        assert_eq!(
            issued.serial[0] & 0x80,
            0,
            "the leading octet must have its sign bit clear, or the INTEGER is negative"
        );
    }

    /// Two certificates never share a serial.
    ///
    /// `agent_certificates.serial` is UNIQUE, so a repeat would make an
    /// enrolment fail rather than quietly make one certificate's revocation
    /// apply to another. Twenty draws is not a probabilistic test of 159 bits -
    /// it is a test that the serial is drawn per call at all, which is the way
    /// this could actually break (hoisting the draw out of `build_and_sign`).
    #[tokio::test]
    async fn every_issued_certificate_gets_its_own_serial() {
        let pki = manager();
        let tenant_id = Uuid::new_v4();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20 {
            let issued = pki
                .issue_agent_cert(tenant_id, Uuid::now_v7(), &agent_csr(), TTL)
                .await
                .expect("certified");
            assert!(
                seen.insert(issued.serial),
                "a serial was issued twice"
            );
        }
    }

    /// The subject the certificate carries is the one `agent_subject_dn`
    /// spells, because the recording path writes that string into
    /// `agent_certificates.subject_dn`.
    #[tokio::test]
    async fn the_subject_is_the_one_the_helper_spells() {
        let pki = manager();
        let tenant_id = Uuid::new_v4();
        let enclave_id = Uuid::now_v7();
        let issued = pki
            .issue_agent_cert(tenant_id, enclave_id, &agent_csr(), TTL)
            .await
            .expect("certified");

        let cert = Certificate::from_der(&issued.der).expect("parses");
        assert_eq!(
            cert.tbs_certificate().subject().to_der().unwrap(),
            x509::parse_dn(&agent_subject_dn(tenant_id, enclave_id))
                .unwrap()
                .to_der()
                .unwrap(),
            "the recorded subject_dn would not describe the certificate"
        );
    }

    /// The certificate's own `notAfter` is `notBefore + ttl_secs`, for the TTL
    /// the caller passed - not `default_cert_ttl`.
    ///
    /// The manager is configured with a day; the leaf is asked for five hours.
    /// Until 2026-09-24 `issue_agent_cert` took no TTL and this certificate
    /// would have said a day, while `cert_expires_at` and the agent said five
    /// hours.
    #[tokio::test]
    async fn the_signed_not_after_follows_the_requested_ttl() {
        let pki = manager();
        let requested = 5 * 3600;
        assert_ne!(requested, pki.default_cert_ttl(), "the test says nothing if the two are equal");

        let issued = pki
            .issue_agent_cert(Uuid::new_v4(), Uuid::now_v7(), &agent_csr(), requested)
            .await
            .expect("certified");
        let cert = Certificate::from_der(&issued.der).expect("parses");
        let v = &cert.tbs_certificate().validity();
        let nb = v.not_before.to_unix_duration().as_secs();
        let na = v.not_after.to_unix_duration().as_secs();
        assert_eq!(na - nb, u64::from(requested), "notAfter must be notBefore + the requested TTL");

        // And what the caller records is what the certificate carries.
        assert_eq!(issued.not_before.timestamp(), i64::try_from(nb).unwrap());
        assert_eq!(issued.not_after.timestamp(), i64::try_from(na).unwrap());
    }

    /// A TTL under the minimum is signed at the minimum.
    ///
    /// Below it every re-enrolment is a renewal and the MRENCLAVE whitelist is
    /// never consulted again; see `occam_shared::cert_lifetime`.
    #[tokio::test]
    async fn a_ttl_below_the_minimum_is_signed_at_the_minimum() {
        let pki = manager();
        let floor = occam_shared::cert_lifetime::minimum_ttl_secs();
        let issued = pki
            .issue_agent_cert(Uuid::new_v4(), Uuid::now_v7(), &agent_csr(), 60)
            .await
            .expect("certified");
        assert_eq!(
            (issued.not_after - issued.not_before).num_seconds(),
            i64::from(floor),
            "a 60-second request must be raised to the minimum, not honoured"
        );
    }

    /// `leaf_validity` is in whole seconds, because the certificate is.
    #[test]
    fn leaf_validity_is_whole_seconds_and_the_ttl() {
        let issued_at = DateTime::from_timestamp(1_800_000_000, 750_000_000).unwrap();
        let (nb, na) = leaf_validity(issued_at, TTL);
        assert_eq!(nb.timestamp_subsec_nanos(), 0);
        assert_eq!(nb.timestamp(), 1_800_000_000);
        assert_eq!((na - nb).num_seconds(), i64::from(TTL));
    }

    /// The chain an issuance hands out (`IssuedCertificate::ca_chain_pem`,
    /// which replaced `PkiManager::ca_chain_pem` on 2026-10-06): the CA
    /// that signed, then the root.
    #[tokio::test]
    async fn the_ca_chain_is_the_tenant_ca_then_the_root() {
        let pki = manager();
        let tenant_id = Uuid::new_v4();
        let issued = pki
            .issue_agent_cert(tenant_id, Uuid::now_v7(), &agent_csr(), TTL)
            .await
            .unwrap();
        let text = String::from_utf8(issued.ca_chain_pem).unwrap();

        assert_eq!(
            text.matches("-----BEGIN CERTIFICATE-----").count(),
            2,
            "a relying party needs the tenant CA and the root it chains to"
        );
        let certs = Certificate::load_pem_chain(text.as_bytes()).expect("the bundle parses as PEM");
        let root = pki.root_ca().await.unwrap();
        assert_eq!(
            certs[1].to_der().unwrap(),
            root.cert_der,
            "the root comes last, as a chain is ordered leafwards-first"
        );
    }

    #[tokio::test]
    async fn the_default_cert_ttl_is_what_was_configured() {
        assert_eq!(manager().default_cert_ttl(), 86_400);
    }

    /// Reading a tenant CA twice reads the stored one; it does not mint a
    /// second. Since 2026-10-06 every call reads the store (a rotation by
    /// another replica must be seen), which must not become every call
    /// creating.
    #[tokio::test]
    async fn a_tenant_ca_read_again_is_the_stored_one() {
        let pki = manager();
        let tenant_id = Uuid::new_v4();
        let before = pki.tenant_ca(tenant_id).await.unwrap();
        let after = pki.tenant_ca(tenant_id).await.unwrap();

        assert_eq!(
            before.cert_der, after.cert_der,
            "a second read must find the stored CA, not mint a new one"
        );
        assert_eq!(before.id, after.id);
        assert_eq!(before.epoch, 1, "a tenant's first CA is epoch 1");
        assert_eq!(
            before.key_ref,
            KeyRef::pki_ca(tenant_id, "test-region").as_str(),
            "epoch 1 keeps the name every tenant CA had"
        );
    }
}

#[cfg(test)]
mod ca_rotation_tests {
    //! Rotating a tenant CA (2026-10-06): a new key and a new CA, the
    //! previous one retired, every later leaf the new CA's.

    use super::{CaStore, InMemoryCaStore, KeyRef, PkiError, PkiManager};
    use occam_shared::ca_rotation::{self, tenant_ca_subject_dn, RotationMode};
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::x509;
    use occam_shared::ActorType;
    use std::sync::Arc;
    use uuid::Uuid;
    use x509_cert::der::{Decode, Encode};
    use x509_cert::Certificate;

    const REGION: &str = "eu-west-gra";
    const TTL: u32 = 14_400;

    fn manager(store: Arc<InMemoryCaStore>) -> PkiManager<MockKmsClient> {
        PkiManager::new(Arc::new(MockKmsClient::new()), store, REGION.to_owned(), 86_400)
    }

    fn agent_csr() -> Vec<u8> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["node-1".to_string()]).unwrap();
        params.serialize_request(&kp).unwrap().der().to_vec()
    }

    /// Whether `cert_der`'s signature verifies under `issuer_der`'s key.
    ///
    /// `MockKmsClient` signs with a real P-256 key derived from the key's
    /// name, so this tells a leaf of one epoch's CA from another's.
    fn signed_by(cert_der: &[u8], issuer_der: &[u8]) -> bool {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{DerSignature, VerifyingKey};
        let cert = Certificate::from_der(cert_der).expect("the certificate parses");
        let issuer = Certificate::from_der(issuer_der).expect("the issuer parses");
        let key = VerifyingKey::from_sec1_bytes(
            issuer
                .tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .raw_bytes(),
        )
        .expect("a P-256 key");
        let tbs = cert.tbs_certificate().to_der().expect("the TBS encodes");
        let Some(signature) = cert.signature().as_bytes() else {
            return false;
        };
        DerSignature::try_from(signature).is_ok_and(|sig| key.verify(&tbs, &sig).is_ok())
    }

    /// The certificates of a PEM bundle, in order, as DER.
    fn chain(pem: &[u8]) -> Vec<Vec<u8>> {
        Certificate::load_pem_chain(pem)
            .expect("the chain is PEM")
            .iter()
            .map(|c| c.to_der().expect("encodes"))
            .collect()
    }

    /// The issuer name a leaf carries, DER.
    fn issuer_of(cert_der: &[u8]) -> Vec<u8> {
        Certificate::from_der(cert_der)
            .expect("parses")
            .tbs_certificate()
            .issuer()
            .to_der()
            .expect("encodes")
    }

    /// A planned rotation: the next epoch's key, a CA under the next
    /// epoch's name signed by the regional root, and the previous CA
    /// retired with a trust horizon.
    #[tokio::test]
    async fn a_rotation_creates_the_next_epochs_key_and_a_ca_the_root_signs() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let tenant = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        let first = pki.tenant_ca(tenant).await.expect("the first CA");
        let root = pki.root_ca().await.expect("the root");

        let plan = pki.plan_rotation(tenant).await.expect("a CA to rotate");
        assert_eq!(plan.next_epoch, 2);
        assert_eq!(plan.next_key, KeyRef::pki_ca_at(tenant, REGION, 2));
        let done = pki
            .rotate(&plan, RotationMode::Planned, plan.previous.epoch, "ops-1")
            .await
            .expect("the rotation");

        assert_eq!(done.tenant_id, tenant);
        assert_eq!(done.previous.epoch, 1);
        assert_eq!(done.previous.key_ref, first.key_ref);
        assert!(done.previous.trusted_until.is_some(), "a retired CA states its horizon");
        assert_eq!(done.current.epoch, 2);
        assert_eq!(done.current.key_ref, "T_eu-west-gra_a1b2c3d4_E2_PKI");
        assert_eq!(done.current.subject, tenant_ca_subject_dn(tenant, 2));
        assert!(done.current.trusted_until.is_none());
        assert_eq!(done.certificates_revoked, 0, "a planned rotation revokes nothing");
        assert!(done.audited);

        let live = pki.tenant_ca(tenant).await.expect("the live CA");
        assert_eq!(live.epoch, 2, "the store hands back the new CA as live");
        assert!(signed_by(&live.cert_der, &root.cert_der), "the root signs the new CA");
        assert!(!signed_by(&live.cert_der, &first.cert_der));
        let parsed = Certificate::from_der(&live.cert_der).expect("parses");
        assert_eq!(
            parsed.tbs_certificate().issuer().to_der().unwrap(),
            x509::parse_dn(&root.subject_dn).unwrap().to_der().unwrap(),
            "the new CA names the root as its issuer, as the first did"
        );

        let rows = store.rows().await;
        assert_eq!(rows.len(), 3, "the root, the retired CA and the new one");
        let retired = rows.iter().find(|r| r.record.id == first.id).expect("kept");
        assert_eq!(retired.superseded_reason, Some("ca_rotation"));
    }

    /// Every leaf issued after the rotation is the new CA's - signed by its
    /// key, naming it as issuer, recorded against its row and handed out
    /// with its chain - and every leaf before it stays the previous CA's.
    #[tokio::test]
    async fn after_a_rotation_every_leaf_is_the_new_cas_and_carries_its_chain() {
        let pki = manager(Arc::new(InMemoryCaStore::new()));
        let tenant = Uuid::new_v4();
        let before = pki
            .issue_agent_cert(tenant, Uuid::now_v7(), &agent_csr(), TTL)
            .await
            .expect("issued under epoch 1");
        let first = pki.tenant_ca(tenant).await.unwrap();
        assert_eq!(before.issuer_ca_id, first.id);
        assert_eq!(chain(&before.ca_chain_pem)[0], first.cert_der);

        let plan = pki.plan_rotation(tenant).await.unwrap();
        pki.rotate(&plan, RotationMode::Planned, plan.previous.epoch, "ops-1").await.unwrap();
        let second = pki.tenant_ca(tenant).await.unwrap();
        let root = pki.root_ca().await.unwrap();

        let after = pki
            .issue_agent_cert(tenant, Uuid::now_v7(), &agent_csr(), TTL)
            .await
            .expect("issued under epoch 2");
        assert_eq!(after.issuer_ca_id, second.id, "recorded against the new CA's row");
        assert!(signed_by(&after.der, &second.cert_der), "signed by the new CA's key");
        assert!(!signed_by(&after.der, &first.cert_der), "a leaf of the retired key");
        assert_eq!(
            issuer_of(&after.der),
            x509::parse_dn(&second.subject_dn).unwrap().to_der().unwrap(),
            "the leaf names the new CA, which is how api-gw tells the two apart"
        );
        assert_ne!(issuer_of(&after.der), issuer_of(&before.der));
        // What api-gw's admission compares (`ca_rotation::issuer_is`), on the
        // leaves the PKI really issued: each under the CA recorded for it and
        // not the other, and a row recorded before `issuer_ca_id` existed
        // read as epoch 1's (`ca_rotation::recorded_issuer`).
        assert!(ca_rotation::issuer_is(&issuer_of(&after.der), &second.subject_dn));
        assert!(!ca_rotation::issuer_is(&issuer_of(&after.der), &first.subject_dn));
        assert!(ca_rotation::issuer_is(&issuer_of(&before.der), &first.subject_dn));
        let legacy = ca_rotation::recorded_issuer(tenant, None, None).expect("epoch 1's subject");
        assert!(ca_rotation::issuer_is(&issuer_of(&before.der), &legacy));
        assert!(!ca_rotation::issuer_is(&issuer_of(&after.der), &legacy));
        assert_eq!(
            chain(&after.ca_chain_pem),
            vec![second.cert_der.clone(), root.cert_der.clone()],
            "the chain handed out is the signing CA's, then the root"
        );
        assert!(signed_by(&before.der, &first.cert_der), "the earlier leaf is unchanged");
    }

    /// Two replicas over one store: a rotation by one is what the other
    /// issues under at its next issuance - no restart, no cache to drop.
    #[tokio::test]
    async fn a_rotation_by_another_replica_is_seen_at_the_next_issuance() {
        let store = Arc::new(InMemoryCaStore::new());
        let replica_a = manager(Arc::clone(&store));
        let replica_b = manager(Arc::clone(&store));
        let tenant = Uuid::new_v4();
        let first = replica_b
            .issue_agent_cert(tenant, Uuid::now_v7(), &agent_csr(), TTL)
            .await
            .expect("replica B issues under epoch 1");

        let plan = replica_a.plan_rotation(tenant).await.unwrap();
        let done = replica_a
            .rotate(&plan, RotationMode::Planned, plan.previous.epoch, "ops-1")
            .await
            .unwrap();

        let next = replica_b
            .issue_agent_cert(tenant, Uuid::now_v7(), &agent_csr(), TTL)
            .await
            .expect("replica B issues again");
        assert_ne!(next.issuer_ca_id, first.issuer_ca_id, "replica B signed with the retired CA");
        let live = replica_b.tenant_ca(tenant).await.unwrap();
        assert_eq!(live.epoch, done.current.epoch);
        assert!(signed_by(&next.der, &live.cert_der));
    }

    /// A rotation planned against a CA another rotation retired writes
    /// nothing: one new CA, never two. Since 2026-10-07 it is told the
    /// epoch in force: what a retry of a committed rotation meets.
    #[tokio::test]
    async fn a_second_rotation_from_the_same_plan_is_refused_and_writes_nothing() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let tenant = Uuid::new_v4();
        pki.tenant_ca(tenant).await.unwrap();

        let plan = pki.plan_rotation(tenant).await.unwrap();
        let stale = plan.clone();
        pki.rotate(&plan, RotationMode::Planned, plan.previous.epoch, "ops-1").await.unwrap();
        let err = pki
            .rotate(&stale, RotationMode::Compromise, stale.previous.epoch, "ops-2")
            .await
            .expect_err("the plan's CA is no longer the live one");
        // The epoch is checked first (2026-10-07): the stale plan names
        // epoch 1, and the live CA is at 2.
        assert!(matches!(err, PkiError::EpochMismatch { asked: 1, current: 2 }), "{err:?}");
        let tenant_rows = store
            .rows()
            .await
            .into_iter()
            .filter(|r| r.record.tenant_id == Some(tenant))
            .count();
        assert_eq!(tenant_rows, 2, "the refused rotation added a CA");
        assert_eq!(pki.tenant_ca(tenant).await.unwrap().epoch, 2);
    }

    /// The live CA a rotation finds under its lock must be at the epoch the
    /// request names - checked first, so a repeated request is told the
    /// epoch in force - and be the plan's row: a root rotation re-creates a
    /// CA at the same epoch under a new row (2026-10-07).
    ///
    /// To watch it fail: compare the rows alone in `live_matches`.
    #[test]
    fn a_rotation_is_held_to_the_epoch_it_names_then_to_the_planned_row() {
        let (planned, recreated) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(super::live_matches(1, planned, 1, planned).is_ok());
        assert!(matches!(
            super::live_matches(2, recreated, 1, planned),
            Err(PkiError::EpochMismatch { asked: 1, current: 2 })
        ));
        assert!(matches!(
            super::live_matches(2, planned, 1, planned),
            Err(PkiError::EpochMismatch { asked: 1, current: 2 })
        ));
        assert!(matches!(
            super::live_matches(1, recreated, 1, planned),
            Err(PkiError::RotatedConcurrently)
        ));
    }

    /// A tenant no agent ever enrolled into has no CA, and none is created
    /// to be rotated.
    #[tokio::test]
    async fn a_tenant_without_a_ca_has_nothing_to_rotate() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let err = pki
            .plan_rotation(Uuid::new_v4())
            .await
            .expect_err("nothing to rotate");
        assert!(matches!(err, PkiError::NoTenantCa), "{err:?}");
        assert!(store.rows().await.is_empty(), "planning created a CA");
    }

    /// A root rotation re-creates a rotated tenant CA under the key of its
    /// epoch - not the first key, not a new one - and the next tenant
    /// rotation counts from there.
    #[tokio::test]
    async fn a_root_rotation_keeps_a_rotated_tenant_ca_at_its_epoch() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let tenant = Uuid::new_v4();
        pki.tenant_ca(tenant).await.unwrap();
        let plan = pki.plan_rotation(tenant).await.unwrap();
        pki.rotate(&plan, RotationMode::Planned, plan.previous.epoch, "ops-1").await.unwrap();

        // What `rotate_root_to_canonical` does to the store.
        assert_eq!(store.supersede_region(REGION).await.unwrap(), 2);
        let recreated = pki.tenant_ca(tenant).await.expect("re-created");
        assert_eq!(recreated.epoch, 2);
        assert_eq!(recreated.key_ref, KeyRef::pki_ca_at(tenant, REGION, 2).as_str());
        assert_eq!(recreated.subject_dn, tenant_ca_subject_dn(tenant, 2));

        let again = pki.plan_rotation(tenant).await.unwrap();
        assert_eq!(again.next_epoch, 3, "an epoch, and its key, would be used twice");
    }

    /// The entry stored before the rotation names the mode and both keys.
    #[tokio::test]
    async fn the_rotation_entry_names_both_keys() {
        let pki = manager(Arc::new(InMemoryCaStore::new()));
        let tenant = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        pki.tenant_ca(tenant).await.unwrap();
        let plan = pki.plan_rotation(tenant).await.unwrap();
        assert_eq!(
            plan.audit_details(RotationMode::Compromise),
            "mode=compromise from=T_eu-west-gra_a1b2c3d4_PKI from_epoch=1 \
             to=T_eu-west-gra_a1b2c3d4_E2_PKI to_epoch=2"
        );
    }

    /// A plan lists the keys earlier rotations retired that are still in
    /// OKMS (2026-10-07) - what bounds a tenant's own rotations - and stops
    /// listing one an administrator deleted. A root rotation, which signs
    /// again under the key it retired, adds none.
    #[tokio::test]
    async fn a_plan_lists_the_retired_keys_still_in_okms() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let tenant = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        pki.tenant_ca(tenant).await.unwrap();
        let listed = |plan: &super::RotationPlan| {
            let mut keys = plan.retired_keys_in_okms.clone();
            keys.sort();
            keys
        };
        { let left = &listed(&pki.plan_rotation(tenant).await.unwrap()); assert!(left.is_empty(), "not empty: {left:?}"); }

        store.supersede_region(REGION).await.unwrap();
        pki.tenant_ca(tenant).await.expect("re-created under the root that replaced it");
        assert!(
            listed(&pki.plan_rotation(tenant).await.unwrap()).is_empty(),
            "a root rotation counted as a retired key"
        );

        for mode in [RotationMode::Planned, RotationMode::Compromise] {
            let plan = pki.plan_rotation(tenant).await.unwrap();
            pki.rotate(&plan, mode, plan.previous.epoch, "ops-1").await.unwrap();
        }
        let first = KeyRef::pki_ca_at(tenant, REGION, 1).as_str().to_owned();
        let second = KeyRef::pki_ca_at(tenant, REGION, 2).as_str().to_owned();
        let mut both = vec![first.clone(), second.clone()];
        both.sort();
        let plan = pki.plan_rotation(tenant).await.unwrap();
        assert_eq!(listed(&plan), both);
        assert!(!plan.retired_keys_in_okms.contains(&plan.previous.key_ref), "the live key listed");
        assert!(!ca_rotation::may_rotate(&ActorType::User, plan.retired_keys_in_okms.len()));
        assert!(ca_rotation::may_rotate(&ActorType::Admin, plan.retired_keys_in_okms.len()));

        store.delete_key(&first).await;
        assert_eq!(listed(&pki.plan_rotation(tenant).await.unwrap()), vec![second]);
    }

    /// The retired keys are read with SELECT alone, over the CAs a tenant CA
    /// rotation retired and the inventory still lists - what a planned and
    /// a compromise rotation write as `superseded_reason`, bound rather than
    /// spelled - and never over a root rotation's.
    #[test]
    fn the_retired_keys_are_the_rotated_cas_the_inventory_still_lists() {
        let flat = super::RETIRED_KEYS_IN_OKMS
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(flat.starts_with("SELECT DISTINCT p.key_ref FROM pki_certificates p"), "{flat}");
        assert!(flat.contains("AND p.kind = 'tenant_ca' AND p.superseded_reason IN ($3, $4)"), "{flat}");
        assert!(
            flat.contains("AND EXISTS (SELECT 1 FROM kms_keys k WHERE k.name = p.key_ref)"),
            "{flat}"
        );
        assert!(!flat.contains("root_rotation"), "{flat}");
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_enrollment", "kms_keys").contains("SELECT"));
    }

    /// The rotation's statements need only what enrollment-svc's role holds, and a
    /// compromise revokes expired certificates too. Read off the statements
    /// and the schema, without a database: a test run as the superuser
    /// cannot see a missing grant (CLAUDE.md, 2026-09-27), and the
    /// `pg_integration` tests run as one.
    #[test]
    fn the_rotation_statements_need_only_what_enrollment_svc_holds() {
        let schema = occam_shared::schema_fixture::SCHEMA;
        let held = |table: &str| occam_shared::schema_fixture::granted(schema, "occam_enrollment", table);
        for table in ["pki_certificates", "agent_certificates", "tenants"] {
            assert!(
                held(table).contains("UPDATE") && held(table).contains("SELECT"),
                "the rotation writes {table}, and `FOR UPDATE` needs UPDATE"
            );
        }
        // The inventory is appended to, `DO NOTHING`: INSERT is enough.
        assert!(held("kms_keys").contains("INSERT"), "the rotation lists its new key");
        let flat = |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ");
        for sql in [
            super::ROTATION_LOCK_LIVE,
            super::ROTATION_RETIRE,
            super::ROTATION_TENANT_KEY,
            super::ROTATION_KEY_INVENTORY,
            super::ROTATION_REVOKE_ALL,
            super::ROOT_ROTATION_SUPERSEDE,
            super::ROOT_ROTATION_END_TRUST,
        ] {
            assert!(!flat(sql).contains("DO UPDATE"), "an upsert: {sql}");
        }
        assert!(flat(super::ROTATION_KEY_INVENTORY).ends_with("ON CONFLICT (name) DO NOTHING"));
        assert!(flat(super::ROTATION_LOCK_LIVE).ends_with("AND superseded_at IS NULL FOR UPDATE"));
        let revoke_all = flat(super::ROTATION_REVOKE_ALL);
        assert!(
            revoke_all.ends_with("WHERE tenant_id = $1 AND region = $4 AND revoked_at IS NULL"),
            "a compromise must revoke the tenant's expired certificates too: {revoke_all}"
        );
    }
}

#[cfg(test)]
mod root_rotation_tests {
    use super::{CaStore, InMemoryCaStore, KeyRef, KeyType, PkiManager};
    use async_trait::async_trait;
    use occam_shared::errors::KmsError;
    use occam_shared::kms_client::{KmsClient, KmsKeyEntry, MockKmsClient};
    use occam_shared::types::SecretBytes;
    use std::collections::HashSet;
    use std::sync::Arc;
    use tokio::sync::RwLock;

    /// Un OKMS dont on connait le contenu et qui accepte d'y ajouter.
    ///
    /// `MockKmsClient` dit oui a `key_exists` pour tout nom, donc il ne peut
    /// pas jouer le seul etat qui compte ici : la cle canonique absente et
    /// l'ancienne presente. Tout le reste lui est delegue, pour que la
    /// reconstruction de la racine apres rotation marche vraiment.
    struct Okms(RwLock<HashSet<String>>);

    impl Okms {
        fn holding(names: &[&str]) -> Self {
            Self(RwLock::new(
                names.iter().map(|n| (*n).to_string()).collect(),
            ))
        }
    }

    #[async_trait]
    impl KmsClient for Okms {
        async fn key_exists(&self, k: &KeyRef) -> Result<bool, KmsError> {
            Ok(self.0.read().await.contains(k.as_str()))
        }
        async fn create_key(&self, k: &KeyRef, _: KeyType) -> Result<bool, KmsError> {
            Ok(self.0.write().await.insert(k.as_str().to_string()))
        }
        async fn sign(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.sign(k, d).await
        }
        async fn verify(&self, k: &KeyRef, d: &[u8], sg: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.verify(k, d, sg).await
        }
        async fn encrypt(&self, k: &KeyRef, p: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.encrypt(k, p).await
        }
        async fn decrypt(&self, k: &KeyRef, c: &[u8]) -> Result<SecretBytes, KmsError> {
            MockKmsClient.decrypt(k, c).await
        }
        async fn get_public_key(&self, k: &KeyRef) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.get_public_key(k).await
        }
        async fn hmac(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.hmac(k, d).await
        }
        async fn hmac_verify(&self, k: &KeyRef, d: &[u8], m: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.hmac_verify(k, d, m).await
        }
        async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
            MockKmsClient.list_keys().await
        }
        async fn get_key_id(&self, k: &KeyRef) -> Result<Option<String>, KmsError> {
            MockKmsClient.get_key_id(k).await
        }
        async fn rotate_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            MockKmsClient.rotate_key(k).await
        }
        async fn delete_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            // Retire aussi le nom de l'ensemble : ce double est le seul endroit
            // qui sait ce qu'OKMS contient, et le laisser mentir sur une
            // suppression donnerait un `key_exists` faux au test suivant.
            self.0.write().await.remove(k.as_str());
            Ok(())
        }
    }

    const REGION: &str = "eu-west-gra";
    const LEGACY: &str = "R_eu-west-gra_ROOT_PKI";
    const CANONICAL: &str = "REGION_eu-west-gra_ROOT_PKI";

    fn manager(kms: Arc<Okms>, store: Arc<InMemoryCaStore>) -> PkiManager<Okms> {
        PkiManager::new(kms, store, REGION.to_owned(), 86_400)
    }

    #[tokio::test]
    async fn rotating_retires_the_old_root_and_its_tenant_cas() {
        let kms = Arc::new(Okms::holding(&[LEGACY]));
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&kms), Arc::clone(&store));

        // Une racine et une AC de tenant existent sous l'ancien nom.
        let tenant = uuid::Uuid::from_u128(0x42);
        pki.tenant_ca(tenant).await.expect("tenant CA");
        assert_eq!(
            pki.root_ca().await.expect("root").key_ref,
            LEGACY,
            "la racine de depart doit porter l'ancien nom"
        );

        let done = pki
            .rotate_root_to_canonical()
            .await
            .expect("rotation")
            .expect("quelque chose a faire");

        assert_eq!(done.from, LEGACY);
        assert_eq!(done.to, CANONICAL);
        assert_eq!(
            done.superseded, 2,
            "la racine ET l'AC de tenant, parce qu'une AC signee par une racine retiree ne verifie plus rien"
        );

        // Le test qui compte : la racine reconstruite porte le nouveau nom.
        assert_eq!(pki.root_ca().await.expect("new root").key_ref, CANONICAL);
    }

    #[tokio::test]
    async fn rotating_twice_does_nothing_the_second_time() {
        // L'operation se desarme seule : son premier acte cree la cle
        // canonique, donc le second appel la resout et n'a rien a faire. Sans
        // cela, un declencheur laisse arme ferait tourner la racine a chaque
        // demarrage - et chaque rotation refuse le mTLS de tous les agents.
        let kms = Arc::new(Okms::holding(&[LEGACY]));
        let pki = manager(kms, Arc::new(InMemoryCaStore::new()));

        assert!(pki.rotate_root_to_canonical().await.unwrap().is_some());
        assert!(pki.rotate_root_to_canonical().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_fresh_install_has_nothing_to_rotate() {
        let kms = Arc::new(Okms::holding(&[]));
        let pki = manager(kms, Arc::new(InMemoryCaStore::new()));
        // Rien dans OKMS : le resolveur rend le nom canonique, donc la racine
        // est deja bien nommee et la rotation n'a pas lieu.
        assert!(pki.rotate_root_to_canonical().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_retired_ca_is_no_longer_handed_back_as_current() {
        // La propriete dont depend toute la reconstruction : apres retrait, le
        // magasin ne rend plus la racine comme courante. Sans elle, `build_root`
        // ne serait jamais rappelee et la rotation ne produirait aucune
        // nouvelle racine - elle se contenterait de marquer une ligne.
        let store = Arc::new(InMemoryCaStore::new());
        let kms = Arc::new(Okms::holding(&[LEGACY]));
        let pki = manager(kms, Arc::clone(&store));

        let _ = pki.root_ca().await.expect("root");
        assert!(
            store.get(REGION, None).await.unwrap().is_some(),
            "la racine doit d'abord etre la, sinon le test qui suit ne dit rien"
        );

        assert_eq!(store.supersede_region(REGION).await.unwrap(), 1);
        assert!(store.get(REGION, None).await.unwrap().is_none());

        // Et une autre region n'est pas touchee : le retrait est par region,
        // pas global.
        assert_eq!(store.supersede_region("eu-west-sbg").await.unwrap(), 0);
    }
}

#[cfg(test)]
mod s_rootrot_tests {
    //! Rotating the regional root (S-ROOTROT, 2026-11-12): a new root key
    //! and root, every live tenant CA re-issued under it with its key and
    //! subject, the old root trusted until it is retired.

    use super::{CaStore, InMemoryCaStore, KeyRef, PkiError, PkiManager};
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::root_rotation::{self, root_subject_dn, RootRotationMode};
    use std::sync::Arc;
    use uuid::Uuid;
    use x509_cert::der::{Decode, Encode};
    use x509_cert::Certificate;

    const REGION: &str = "eu-west-gra";
    const TTL: u32 = 14_400;

    fn manager(store: Arc<InMemoryCaStore>) -> PkiManager<MockKmsClient> {
        PkiManager::new(Arc::new(MockKmsClient::new()), store, REGION.to_owned(), 86_400)
    }

    fn agent_csr() -> Vec<u8> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["node-1".to_string()]).unwrap();
        params.serialize_request(&kp).unwrap().der().to_vec()
    }

    /// Whether `cert_der`'s signature verifies under `issuer_der`'s key
    /// (`MockKmsClient` signs with a real P-256 key derived from the name).
    fn signed_by(cert_der: &[u8], issuer_der: &[u8]) -> bool {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{DerSignature, VerifyingKey};
        let cert = Certificate::from_der(cert_der).expect("the certificate parses");
        let issuer = Certificate::from_der(issuer_der).expect("the issuer parses");
        let key = VerifyingKey::from_sec1_bytes(
            issuer
                .tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .raw_bytes(),
        )
        .expect("a P-256 key");
        let tbs = cert.tbs_certificate().to_der().expect("the TBS encodes");
        let Some(signature) = cert.signature().as_bytes() else {
            return false;
        };
        DerSignature::try_from(signature).is_ok_and(|sig| key.verify(&tbs, &sig).is_ok())
    }

    fn chain(pem: &[u8]) -> Vec<Vec<u8>> {
        Certificate::load_pem_chain(pem)
            .expect("the chain is PEM")
            .iter()
            .map(|c| c.to_der().expect("encodes"))
            .collect()
    }

    /// A planned root rotation creates the next epoch's root under its own
    /// key and name, re-signs every live tenant CA under it with the CA's
    /// key, epoch and subject unchanged, keeps the old root trusted, and
    /// every leaf issued afterwards chains, signature by signature, to the
    /// new root.
    ///
    /// To watch it fail: sign the re-issued CAs with `root_key_ref()`.
    #[tokio::test]
    async fn s_rootrot_a_planned_rotation_reissues_every_tenant_ca_under_the_new_root() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let (a, b) = (Uuid::from_u128(0xA), Uuid::from_u128(0xB));
        let old_root = pki.root_ca().await.unwrap();
        let old_a = pki.tenant_ca(a).await.unwrap();
        let old_b = pki.tenant_ca(b).await.unwrap();
        assert_eq!(old_a.issuer_id, Some(old_root.id), "a tenant CA names the root that signed it");
        let before = pki.issue_agent_cert(a, Uuid::now_v7(), &agent_csr(), TTL).await.unwrap();

        let plan = pki.plan_root_rotation().await.unwrap();
        assert_eq!((plan.previous.id, plan.next_epoch), (old_root.id, 2));
        assert_eq!(plan.next_key, KeyRef::pki_root_at(REGION, 2));
        let done = pki
            .rotate_root(&plan, RootRotationMode::Planned, 1, "pki-rotation:compromise:root:ops-1")
            .await
            .expect("rotated");
        assert_eq!(done.tenant_cas_reissued, 2);
        assert_eq!(done.certificates_revoked, 0);
        assert_eq!((done.previous.epoch, done.current.epoch), (1, 2));
        assert!(
            done.previous.trusted_until.is_some_and(|t| t > chrono::Utc::now()),
            "the old root untrusted at once"
        );
        assert_eq!(done.next_step, root_rotation::INGRESS_STEP);

        let new_root = pki.root_ca().await.unwrap();
        assert_eq!(new_root.epoch, 2);
        assert_eq!(new_root.key_ref, "REGION_eu-west-gra_E2_ROOT_PKI");
        assert_eq!(new_root.subject_dn, root_subject_dn(REGION, 2));
        assert!(signed_by(&new_root.cert_der, &new_root.cert_der), "the new root is self-signed");
        assert!(!signed_by(&new_root.cert_der, &old_root.cert_der));
        for (tenant, old) in [(a, &old_a), (b, &old_b)] {
            let ca = pki.tenant_ca(tenant).await.unwrap();
            assert_ne!(ca.id, old.id, "the tenant CA was not re-issued");
            assert_eq!((ca.epoch, &ca.key_ref, &ca.subject_dn), (old.epoch, &old.key_ref, &old.subject_dn));
            assert_eq!(ca.key_id, old.key_id, "the re-issued CA changed key");
            assert_eq!(ca.issuer_id, Some(new_root.id));
            assert!(signed_by(&ca.cert_der, &new_root.cert_der), "the re-issued CA is not the new root's");
            assert!(!signed_by(&ca.cert_der, &old_root.cert_der));
        }
        // The leaf issued before the rotation still verifies under the CA it
        // names, re-issued or not: same key, same subject.
        let reissued_a = pki.tenant_ca(a).await.unwrap();
        assert!(signed_by(&before.der, &reissued_a.cert_der));

        let after = pki.issue_agent_cert(a, Uuid::now_v7(), &agent_csr(), TTL).await.unwrap();
        assert_eq!(after.issuer_ca_id, reissued_a.id);
        let presented = chain(&after.ca_chain_pem);
        assert_eq!(presented.len(), 2);
        assert!(signed_by(&after.der, &presented[0]));
        assert!(signed_by(&presented[0], &presented[1]));
        assert_eq!(presented[1], new_root.cert_der, "the chain does not end with the new root");

        let rows = store.rows().await;
        let retired_root = rows.iter().find(|r| r.record.id == old_root.id).unwrap();
        assert_eq!(retired_root.superseded_reason, Some("root_rotation"));
        assert!(retired_root.trusted_until.is_some());
    }

    /// A CA read just before a root rotation committed chains to the root
    /// that signed it, not to the root live by then: the ingress builds the
    /// path from the CA the agent presents to the root that signed it.
    ///
    /// To watch it fail: end every chain with `live_root()` in `root_of`.
    #[tokio::test]
    async fn s_rootrot_a_ca_read_before_a_root_rotation_chains_to_its_own_root() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let old_root = pki.root_ca().await.unwrap();
        let stale = pki.tenant_ca(Uuid::from_u128(0xA)).await.unwrap();
        let plan = pki.plan_root_rotation().await.unwrap();
        pki.rotate_root(&plan, RootRotationMode::Planned, 1, "x").await.unwrap();
        let root = pki.root_of(&stale).await.unwrap();
        assert_eq!(root.id, old_root.id, "a stale CA chained to the new root");
        assert!(signed_by(&stale.cert_der, &root.cert_der));
        let fresh = pki.tenant_ca(Uuid::from_u128(0xA)).await.unwrap();
        assert_ne!(pki.root_of(&fresh).await.unwrap().id, old_root.id);
    }

    /// A compromise retires with its own reason and trusts nothing it
    /// retired beyond now.
    #[tokio::test]
    async fn s_rootrot_a_compromise_trusts_the_old_root_until_now() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        pki.tenant_ca(Uuid::from_u128(0xA)).await.unwrap();
        let plan = pki.plan_root_rotation().await.unwrap();
        let done = pki.rotate_root(&plan, RootRotationMode::Compromise, 1, "x").await.unwrap();
        assert!(done.previous.trusted_until.is_some_and(|t| t <= chrono::Utc::now()));
        let rows = store.rows().await;
        assert!(rows
            .iter()
            .filter(|r| r.superseded_reason.is_some())
            .all(|r| r.superseded_reason == Some("root_compromise")));
    }

    /// The same rotation asked twice - a retry after a lost answer -
    /// rotates once: the second names an epoch no longer live, under the
    /// store's check, and nothing is added.
    ///
    /// To watch it fail: compare the rows alone in `root_matches`.
    #[tokio::test]
    async fn s_rootrot_a_repeated_rotation_is_refused_with_the_epoch_in_force() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        pki.tenant_ca(Uuid::from_u128(0xA)).await.unwrap();
        let plan = pki.plan_root_rotation().await.unwrap();
        pki.rotate_root(&plan, RootRotationMode::Planned, 1, "x").await.unwrap();
        let rows = store.rows().await.len();
        let err = pki
            .rotate_root(&plan, RootRotationMode::Planned, 1, "x")
            .await
            .expect_err("rotated twice");
        assert!(matches!(err, PkiError::RootEpochMismatch { asked: 1, current: 2 }), "{err:?}");
        assert_eq!(store.rows().await.len(), rows, "the refused rotation wrote a row");
        let again = pki.plan_root_rotation().await.unwrap();
        assert_eq!((again.previous.epoch, again.next_epoch), (2, 3));
        assert_eq!(again.next_key.as_str(), "REGION_eu-west-gra_E3_ROOT_PKI");
    }

    /// The live tenant CAs a root rotation finds must be the ones it
    /// re-issued: a tenant CA created between the plan and the transaction
    /// refuses it, so no CA stays live under the retired root.
    ///
    /// To watch it fail: make `reissue_matches` answer Ok always.
    #[tokio::test]
    async fn s_rootrot_a_tenant_ca_created_since_the_plan_refuses_the_rotation() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        pki.tenant_ca(Uuid::from_u128(0xA)).await.unwrap();
        let plan = pki.plan_root_rotation().await.unwrap();
        let root = pki.root_ca().await.unwrap();
        let live = store.live_tenant_cas(REGION).await.unwrap();
        let reissue: Vec<super::Reissue> = live
            .iter()
            .map(|ca| super::Reissue {
                replaces: ca.id,
                record: ca.clone(),
            })
            .collect();
        // Another replica creates a tenant's first CA meanwhile.
        pki.tenant_ca(Uuid::from_u128(0xB)).await.unwrap();
        let err = store
            .rotate_root(&root, &root, &reissue, RootRotationMode::Planned, plan.previous.epoch, "x")
            .await
            .expect_err("a CA left live under the retired root");
        assert!(matches!(err, PkiError::RotatedConcurrently), "{err:?}");
        assert_eq!(pki.root_ca().await.unwrap().id, root.id);
    }

    /// The old root is retired explicitly: the live one is refused, the
    /// retired one ends its trust and that of every CA it signed, and a
    /// second retirement has nothing left to retire.
    ///
    /// To watch it fail: drop the `live` refusal in `root_key_at`.
    #[tokio::test]
    async fn s_rootrot_retiring_refuses_the_live_root_and_ends_the_old_ones_trust() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        pki.tenant_ca(Uuid::from_u128(0xA)).await.unwrap();
        let plan = pki.plan_root_rotation().await.unwrap();
        pki.rotate_root(&plan, RootRotationMode::Planned, 1, "x").await.unwrap();

        assert!(matches!(
            pki.root_key_at(2).await,
            Err(PkiError::RootNotRetirable { epoch: 2, live: true })
        ));
        assert!(matches!(
            pki.retire_root(2).await,
            Err(PkiError::RootNotRetirable { epoch: 2, live: true })
        ));
        assert!(matches!(
            pki.root_key_at(7).await,
            Err(PkiError::RootNotRetirable { epoch: 7, live: false })
        ));
        assert_eq!(pki.root_key_at(1).await.unwrap(), KeyRef::pki_root(REGION).as_str());

        let done = pki.retire_root(1).await.expect("retired");
        assert_eq!(done.retired.epoch, 1);
        assert_eq!(done.tenant_cas_untrusted, 1);
        let now = chrono::Utc::now();
        let roots = store.roots(REGION).await.unwrap();
        assert_eq!(roots.iter().filter(|r| r.trusted_at(now)).count(), 1, "only the live root still trusted");
        assert!(matches!(
            pki.retire_root(1).await,
            Err(PkiError::RootNotRetirable { epoch: 1, live: false })
        ));
    }

    /// A tenant CA is signed with the key its root row names, held to the
    /// key id that root's certificate carries: a row whose key is not the
    /// one it was built with signs nothing.
    ///
    /// To watch it fail: drop the key id comparison in `build_ca`.
    #[tokio::test]
    async fn s_rootrot_a_tenant_ca_is_signed_by_the_key_its_root_row_names() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        let mut root = pki.root_ca().await.unwrap();
        root.key_ref = KeyRef::pki_root_at(REGION, 5).as_str().to_owned();
        let err = pki
            .build_tenant_ca(Uuid::from_u128(0xC), 1, &root)
            .await
            .expect_err("signed with a key its certificate does not name");
        assert!(matches!(err, PkiError::Kms(_)), "{err:?}");
    }

    /// A region with no root has nothing to rotate, and planning creates none.
    #[tokio::test]
    async fn s_rootrot_a_region_without_a_root_has_nothing_to_rotate() {
        let store = Arc::new(InMemoryCaStore::new());
        let pki = manager(Arc::clone(&store));
        assert!(matches!(pki.plan_root_rotation().await, Err(PkiError::NoRoot)));
        assert!(store.rows().await.is_empty());
    }

    /// The entry stored before the rotation names the mode and both keys.
    #[tokio::test]
    async fn s_rootrot_the_entry_names_both_root_keys() {
        let pki = manager(Arc::new(InMemoryCaStore::new()));
        pki.root_ca().await.unwrap();
        let plan = pki.plan_root_rotation().await.unwrap();
        assert_eq!(
            plan.audit_details(RootRotationMode::Compromise),
            "mode=compromise from=REGION_eu-west-gra_ROOT_PKI from_epoch=1 to=REGION_eu-west-gra_E2_ROOT_PKI to_epoch=2"
        );
    }

    /// The root rotation's statements write no upsert; the root lock is
    /// `FOR UPDATE`, a tenant CA is inserted under its root's `FOR SHARE`,
    /// and the retirement counts only unrevoked, unexpired certificates.
    #[test]
    fn s_rootrot_the_statements_lock_as_the_design_says() {
        let flat = |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat(super::ROOT_ROTATION_LOCK_ROOT).ends_with("AND superseded_at IS NULL FOR UPDATE"));
        assert!(flat(super::ROOT_ROTATION_LOCK_CAS).ends_with("ORDER BY id FOR UPDATE"));
        assert!(flat(super::TENANT_CA_INSERT).starts_with(
            "WITH issuer AS ( SELECT id FROM pki_certificates WHERE id = $12 AND kind = 'root' AND superseded_at IS NULL FOR SHARE)"
        ));
        assert!(flat(super::ROOT_ROTATION_REVOKE_ALL).ends_with("WHERE region = $1 AND revoked_at IS NULL"));
        for sql in [
            super::ROOT_ROTATION_RETIRE_CAS,
            super::ROOT_ROTATION_RETIRE_ROOT,
            super::ROOT_ROTATION_KEY_INVENTORY,
            super::ROOT_ROTATION_NAME_ISSUER,
            super::ROOT_CERTIFICATES_IN_USE,
            super::ROOT_RETIRE_CAS,
        ] {
            assert!(!flat(sql).contains("DO UPDATE"), "an upsert: {sql}");
        }
        assert!(flat(super::ROOT_CERTIFICATES_IN_USE).contains("c.revoked_at IS NULL AND c.not_after > NOW()"));
    }
}
