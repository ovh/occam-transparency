//! Read a tenant's policies as the tenant signed them, and the signature over
//! them - the one place both are read from PostgreSQL.
//!
//! Two services need exactly this: `api-gw`, which accepts a signature only if
//! it verifies over the rows it holds, and `policy-engine`, which applies only
//! a set that verifies. If each built the [`SignablePolicy`] values from the
//! rows on its own, the first disagreement between the two - a TEE type
//! spelled differently, a whitelist decoded under another format - would make
//! every signature the first accepted fail in the second. So there is one
//! loader, and it is this one.
//!
//! Everything read here comes from the operator's database, and nothing here
//! trusts it: [`load_verified`] returns a set only if the tenant's signature
//! verifies over it, and a row changed after signing makes it fail.
//!
//! # The recorded floor (2026-10-06, written, not built)
//!
//! A signature proves the tenant signed a set; it does not prove the set is
//! the newest. `tenants.policy_set_epoch` is the application's to write, so a
//! writer of the database could put an older epoch back with the rows it
//! covered, and the older signed set verified again. Only the in-memory
//! [`crate::policy_set::EpochFloor`] of a process that had seen the newer
//! epoch refused it, and every restart forgot it.
//!
//! The floor is now recorded in `policy_set_epoch_floor`, which the
//! application's role may only append to (`SELECT, INSERT`). [`put_in_force`],
//! the transaction of `POST /policies/signature`, records an epoch with the
//! statement that puts it in force, and moves the epoch only forward - above
//! the epoch in force and above the floor. [`load_verified`] records an epoch
//! it verified above the floor, which an older build put in force without
//! one. Every reader of the epoch in force - [`load_verified`],
//! [`epoch_in_force`] - reads the floor in the same statement and refuses an
//! epoch below it ([`crate::policy_set::check_floor`]), naming the rollback.
//! A process that also keeps a floor in memory raises it to the recorded
//! ones before it serves ([`seed_epoch_floor`]).
//!
//! The floor is never derived from `policy_set_signatures`. A signature stored
//! at an epoch that was never put in force - a build before 2026-09-27 could
//! leave one, answered 409 since - would be a floor above the tenant's own
//! set, and every attestation of the tenant would be refused. That table is
//! also the application's to append to, signature bytes included.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::kms_client::KmsClient;
use crate::policy_set::{check_floor, verify_set, PolicySetError, SignableGpu, SignablePolicy};

/// A policy set that verified, with what the result must say about it.
#[derive(Debug, Clone)]
pub struct VerifiedSet {
    /// Each policy with the id the service stores it under.
    pub policies: Vec<(Uuid, SignablePolicy)>,
    /// The epoch the signature covers.
    pub epoch: i64,
    /// The tenant's key, as registered: uncompressed SEC1.
    pub public_key: Vec<u8>,
}

/// Why no verified set could be loaded.
#[derive(Debug)]
pub enum LoadError {
    /// The tenant has registered no key: it has not opted into signed
    /// policies, and the caller keeps its previous behaviour - saying so in
    /// the result.
    NoKey,
    /// A key is registered and no signature exists at the current epoch.
    NotSigned {
        /// The epoch in force.
        epoch: i64,
    },
    /// The signature does not verify, or the stored set cannot be encoded.
    Invalid(PolicySetError),
    /// A row could not be read or decrypted. The text says which and why.
    Storage(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoKey => f.write_str("the tenant has registered no policy key"),
            Self::NotSigned { epoch } => write!(
                f,
                "the tenant has a policy key and no signed policy set at epoch {epoch}"
            ),
            Self::Invalid(e) => write!(f, "{e}"),
            Self::Storage(e) => write!(f, "could not read the tenant's policies: {e}"),
        }
    }
}

impl std::error::Error for LoadError {}

/// What starts the text of a [`LoadError::Storage`] raised because OKMS was
/// unavailable - a 429 still refused after the client's retries, a timeout -
/// rather than because a row was wrong.
///
/// A prefix and not a variant, for one reason: `LoadError` is matched
/// exhaustively by api-gw (`hardening.rs`), and a new variant there would be
/// a change to another crate in the same piece of work. Only this module
/// writes the prefix, ahead of any text read from a row, so a row cannot
/// forge it.
const KMS_UNAVAILABLE: &str = "OKMS is unavailable, retry later: ";

/// What starts the text of a [`LoadError::Storage`] raised because a query
/// failed - the pool timed out, the connection dropped, PostgreSQL refused
/// the statement - rather than because a row it returned was wrong. A prefix
/// for the reason [`KMS_UNAVAILABLE`] is one, written by [`database_fault`]
/// alone and ahead of any text read from a row.
///
/// Raised by every query of this module that reads the epoch, the signature
/// or the policies. By the loaders a release calls ([`load_signable_policy`],
/// [`epoch_in_force`]) since the review of 2026-10-05, where a database blip
/// answered 403: a boot-time release gave up on "not authorised" where a 503
/// is retried. By the reads of the signed set ([`signature_state`],
/// [`load_signable`]) since the review of 2026-10-06, where it was a
/// `pass: false` at policy-engine with the query's error as the reason, and
/// the enclave went `stale`: the first statement of every load reads the
/// recorded floor beside the signature, so a new build serving before the
/// schema replay had created `policy_set_epoch_floor` refused every signing
/// tenant instead of answering 503.
const DATABASE_UNAVAILABLE: &str = "the database did not answer, retry later: ";

/// The [`LoadError`] of a query that failed: `what` names the query.
fn database_fault(what: &str, e: &sqlx::Error) -> LoadError {
    LoadError::Storage(format!("{DATABASE_UNAVAILABLE}{what}: {e}"))
}

/// The [`LoadError`] of a key chain that gave no key (2026-10-07).
///
/// Its query failing is a [`database_fault`], transient like every other read
/// of the load; a chain read whole that does not hold is the refusal it always
/// was, with the chain's reason. Until then both were the refusal: a blip on
/// `whitelist_keys` gave a signing tenant `pass: false` and a `stale` enclave.
fn key_chain_error(e: crate::whitelist_key_chain::KeyReadError) -> LoadError {
    match e {
        crate::whitelist_key_chain::KeyReadError::Query(query) => database_fault("SELECT whitelist_keys", &query),
        chain @ crate::whitelist_key_chain::KeyReadError::Chain(_) => LoadError::Storage(chain.to_string()),
    }
}

impl LoadError {
    /// Whether the load failed only because a query did not complete: a
    /// transient fault, for a caller to answer 503, like
    /// [`Self::is_kms_unavailable`].
    #[must_use]
    pub fn is_database_unavailable(&self) -> bool {
        matches!(self, Self::Storage(text) if text.starts_with(DATABASE_UNAVAILABLE))
    }

    /// Whether the load failed on a fault that says nothing about the
    /// tenant's policies - OKMS or the database not answering - and a 503
    /// is the answer, never a verdict.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        self.is_kms_unavailable() || self.is_database_unavailable()
    }

    /// Whether the set could not be loaded only because OKMS did not answer:
    /// a transient fault, for a caller to answer 503 and retry, never a
    /// verdict on the tenant's policies (audit of 2026-10-03: a 429 became
    /// `pass: false` and the enclave `stale`).
    #[must_use]
    pub fn is_kms_unavailable(&self) -> bool {
        matches!(self, Self::Storage(text) if text.starts_with(KMS_UNAVAILABLE))
    }
}

/// How long an opened whitelist is reused, keyed on its ciphertext.
///
/// Evaluating a signed tenant's attestation opened every whitelist of every
/// policy twice - the load, then the re-read that checks nothing changed
/// meanwhile - two OKMS decrypts per policy each time, `4N + 2` per
/// attestation with the evaluation's own (audit of 2026-10-03, *Moyennes*),
/// and a 429 then failed the attestation. A ciphertext opens to one
/// plaintext, so a second opening of the same bytes within a minute is
/// served from memory: the re-read still reads the rows, and a row that
/// changed is a different ciphertext and is opened afresh. A whitelist is a
/// list of measurements, not a secret the tenant releases.
const OPENED_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// At most this many opened whitelists are held; past it, the expired go,
/// then everything.
const OPENED_MAX: usize = 4096;

/// Plaintext whitelists by [`opened_key`], with when they were opened.
type Opened = std::collections::HashMap<[u8; 32], (std::time::Instant, Vec<u8>)>;

fn opened() -> &'static std::sync::Mutex<Opened> {
    static OPENED: std::sync::OnceLock<std::sync::Mutex<Opened>> = std::sync::OnceLock::new();
    OPENED.get_or_init(|| std::sync::Mutex::new(Opened::new()))
}

/// The cache key of a ciphertext: bound to the tenant and region whose key
/// opens it, and to the column and row it is read from (its S-DBAD
/// associated data), so bytes copied into another tenant's row, another
/// policy or the other column are a miss and go to OKMS and the envelope -
/// where they do not open.
fn opened_key(tenant_id: Uuid, region: &str, associated_data: &[u8], stored: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(72 + region.len() + associated_data.len() + stored.len());
    input.extend_from_slice(b"occam/policy-whitelist-opened/v2\0");
    input.extend_from_slice(tenant_id.as_bytes());
    for part in [region.as_bytes(), associated_data] {
        input.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        input.extend_from_slice(part);
    }
    input.extend_from_slice(stored);
    crate::crypto::sha256(&input)
}

fn opened_get(key: &[u8; 32], now: std::time::Instant) -> Option<Vec<u8>> {
    let cache = opened().lock().ok()?;
    cache
        .get(key)
        .filter(|(at, _)| now.saturating_duration_since(*at) < OPENED_TTL)
        .map(|(_, plain)| plain.clone())
}

fn opened_put(key: [u8; 32], plain: Vec<u8>, now: std::time::Instant) {
    let Ok(mut cache) = opened().lock() else {
        return;
    };
    if cache.len() >= OPENED_MAX {
        cache.retain(|_, (at, _)| now.saturating_duration_since(*at) < OPENED_TTL);
        if cache.len() >= OPENED_MAX {
            cache.clear();
        }
    }
    cache.insert(key, (now, plain));
}

/// The `SELECT` every [`SignablePolicy`] is read with, one tenant's rows.
/// [`load_signable`] runs it whole, [`load_signable_policy`] narrowed to one
/// id, so the two can never read a policy differently.
macro_rules! select_signable {
    () => {
        "SELECT id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
                whitelist_format, min_isvsvn, tcb_policy, require_split_secret, \
                require_measured_root, attestation_ttl_secs, cert_ttl_secs, gpu_required, gpu_allowed_models, \
                gpu_cc_mode_required, gpu_co_attestation_req, gpu_spdm_required, \
                gpu_allowed_firmwares, gpu_isolation_modes, gpu_min_driver_version, \
                gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
                (retired_at IS NOT NULL) AS retired, \
                tcb_posture_required, tcb_posture_advisories, k8s_allowlist \
           FROM policies WHERE tenant_id = $1"
    };
}

/// The tenant's policies as [`SignablePolicy`] values, whatever their state.
///
/// # Errors
///
/// [`LoadError::Storage`] with the reason; a query that failed is
/// [`LoadError::is_database_unavailable`], an OKMS that did not answer
/// [`LoadError::is_kms_unavailable`].
pub async fn load_signable<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    tenant_id: Uuid,
    region: &str,
) -> Result<Vec<(Uuid, SignablePolicy)>, LoadError> {
    let rows = sqlx::query(select_signable!())
        .bind(tenant_id)
        .fetch_all(pool)
        .await
        .map_err(|e| database_fault("SELECT policies", &e))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(signable_of_row(kms, tenant_id, region, &row).await?);
    }
    Ok(out)
}

/// One of the tenant's policies as a [`SignablePolicy`], or `None` when the
/// tenant has no policy `policy_id`.
///
/// Read as [`load_signable`] reads every one. One row and at most its two
/// whitelists: what a release costs to re-read the policy a result names
/// ([`claim_still_in_force`]).
///
/// # Errors
///
/// [`LoadError::Storage`] with the reason; a query that failed is
/// [`LoadError::is_database_unavailable`], an OKMS that did not answer
/// [`LoadError::is_kms_unavailable`].
pub async fn load_signable_policy<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    tenant_id: Uuid,
    region: &str,
    policy_id: Uuid,
) -> Result<Option<SignablePolicy>, LoadError> {
    let row = sqlx::query(concat!(select_signable!(), " AND id = $2"))
        .bind(tenant_id)
        .bind(policy_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| database_fault("SELECT policy", &e))?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(signable_of_row(kms, tenant_id, region, &row).await?.1))
}

/// The floor recorded for the tenant `t` of the enclosing statement.
///
/// The highest epoch of `policy_set_epoch_floor`, NULL when none was
/// recorded. One expression, read in the statement that reads or moves the
/// epoch it judges ([`signature_state`], [`epoch_in_force`],
/// [`put_in_force`]).
macro_rules! recorded_floor {
    () => {
        "(SELECT max(f.epoch) FROM policy_set_epoch_floor f WHERE f.tenant_id = t.id)"
    };
}

/// The policy-set epoch in force for the tenant (`tenants.policy_set_epoch`).
///
/// Refused when it is below the floor recorded for the tenant (2026-10-06).
/// It is what a release reads, so a result issued under an older signed set
/// put back releases nothing after a restart either.
///
/// # Errors
///
/// [`LoadError::Storage`] when it cannot be read
/// ([`LoadError::is_database_unavailable`]) or the tenant does not exist (not
/// transient); [`LoadError::Invalid`] with [`PolicySetError::Rollback`] when
/// the epoch is below the recorded floor.
pub async fn epoch_in_force(pool: &PgPool, tenant_id: Uuid) -> Result<i64, LoadError> {
    let (epoch, floor): (i64, Option<i64>) = sqlx::query_as(concat!(
        "SELECT t.policy_set_epoch, ",
        recorded_floor!(),
        " FROM tenants t WHERE t.id = $1"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| database_fault("SELECT tenant policy_set_epoch", &e))?
    .ok_or_else(|| LoadError::Storage(format!("no tenant {tenant_id}")))?;
    if let Some(floor) = floor {
        check_floor(floor, epoch).map_err(LoadError::Invalid)?;
    }
    Ok(epoch)
}

/// Whether the signed-policy claim of an Attestation Result still names the
/// policy in force.
///
/// The tenant's epoch in force is the claim's `set_epoch`, and the policy
/// stored under the claim's id, as it is NOW, encodes to the claim's
/// `digest` (`policy_set::policy_digest`).
///
/// Read at release (api-gw `secrets.rs`, 2026-10-05). The result proves the
/// tenant had signed, at `set_epoch`, a set holding this policy with this
/// digest; these two facts are what make the row as it now stands that same
/// signed policy, for the cost of one row:
///
/// - **the digest** catches any edit of the row since the result was issued -
///   a whitelist, a TTL, `require_split_secret`, `retired_at` set or
///   cleared - whether the tenant signed it or the table's owner wrote it;
/// - **the epoch** catches the edit the digest cannot: a retirement signed
///   after the result, then cleared by the table's owner, puts the row back
///   to the bytes the result was issued under. The tenant's re-signing moved
///   the epoch, and a result of an older epoch releases nothing.
///
/// What it costs a tenant: any re-signing of its set - a retirement, an
/// edit, a measurement withdrawn - ends the release power of the results
/// issued before it, until the next attestation (the agent attests every
/// minute). A table owner rewriting the epoch back to the result's own is a
/// rollback, which only an epoch floor can see: [`epoch_in_force`] refuses an
/// epoch below the recorded one (2026-10-06), and the release keeps a
/// [`crate::policy_set::EpochFloor`] of its own as well.
#[must_use]
pub fn claim_still_in_force(
    claim: &crate::types::SignedPolicyClaim,
    epoch_now: i64,
    policy_now: Option<&SignablePolicy>,
) -> bool {
    if claim.set_epoch != epoch_now {
        return false;
    }
    let Some(policy) = policy_now else {
        return false;
    };
    crate::policy_set::policy_digest(policy).is_ok_and(|digest| {
        crate::policy_whitelist::to_hex(&digest).eq_ignore_ascii_case(&claim.digest)
    })
}

/// Whether the signed-policy claim of an Attestation Result was signed by
/// the tenant's key in force now.
///
/// Its `signer` is the RFC 7638 thumbprint ([`key_thumbprint`]) of
/// `key_now`, the key [`signature_state`] reads from the tenant's chain held
/// to its column.
///
/// Read at release (api-gw `secrets.rs`, S-LOW1212, X-c56b894219 of the core
/// security audit of 2026-12-12), beside [`claim_still_in_force`]: a key
/// rotation changes only the key chain, not the epoch nor the rows, so until
/// that day a result issued under a set the retired key signed kept
/// releasing the tenant's secrets until it expired, while every new
/// attestation was already refused (the set no longer verifies under the new
/// key). Now it releases nothing once the key rotated, until the tenant signs
/// its set under the new key and the enclave attests again. No key in force
/// (`None`, or a value that is not a P-256 point) holds no claim.
#[must_use]
pub fn claim_signed_by_key_in_force(claim: &crate::types::SignedPolicyClaim, key_now: Option<&[u8]>) -> bool {
    key_now.and_then(key_thumbprint).is_some_and(|thumbprint| thumbprint == claim.signer)
}

/// A `policies` row, read by `select_signable!`, as the tenant signs it.
async fn signable_of_row<K: KmsClient + ?Sized>(
    kms: &K,
    tenant_id: Uuid,
    region: &str,
    row: &sqlx::postgres::PgRow,
) -> Result<(Uuid, SignablePolicy), LoadError> {
    let id: Uuid = row.get("id");
    let name: String = row.get("name");
    let format: i16 = row.get("whitelist_format");
    let shape = crate::policy_whitelist::stored_shape(format).ok_or_else(|| {
        LoadError::Storage(format!("policy {name:?} has whitelist_format {format}, unknown to this build"))
    })?;

    let mrenclave = open_whitelist(
        kms,
        (tenant_id, id, crate::column_binding::POLICIES_MRENCLAVE_WHITELIST),
        region,
        row.get("mrenclave_whitelist_enc"),
        shape.mrenclave_encrypted,
        format,
        &name,
    )
    .await?;
    let mrsigner = open_whitelist(
        kms,
        (tenant_id, id, crate::column_binding::POLICIES_MRSIGNER_WHITELIST),
        region,
        row.get("mrsigner_whitelist_enc"),
        shape.mrsigner_encrypted,
        format,
        &name,
    )
    .await?;

    // Normalised through the one parser and the one printer, so a row
    // written before the canonical spelling existed encodes as the tenant
    // writes it today - or is refused, never silently spelled otherwise.
    let raw_tee: Vec<String> = row.get("tee_types");
    let mut tee_types = Vec::with_capacity(raw_tee.len());
    for t in raw_tee {
        let parsed = crate::policy_rules::parse_tee_type(&t)
            .map_err(|_| LoadError::Storage(format!("policy {name:?} names an unknown TEE type {t:?}")))?;
        tee_types.push(crate::policy_rules::tee_type_to_str(parsed));
    }

    let columns = crate::policy_rules::GpuColumns::from_row(row)
        .map_err(|e| LoadError::Storage(format!("policy {name:?}: its GPU columns: {e}")))?;
    let gpu = signable_gpu_of(&columns).map_err(|e| LoadError::Storage(format!("policy {name:?}: {e}")))?;
    // Read as stored through the one reading of the two columns (TCB-POSTURE
    // P8), never defaulted: a requirement the operator cleared, changed or
    // wrote alone encodes as stored and the signature refuses it; a pair the
    // reading refuses fails the load, never a rule dropped.
    let tcb_posture = crate::tcb_posture_requirement::TcbPostureRequirement::from_columns(
        &row.get::<String, _>("tcb_posture_required"),
        &row.get::<Vec<String>, _>("tcb_posture_advisories"),
    )
    .map_err(|e| LoadError::Storage(format!("policy {name:?}: its TCB posture requirement: {e}")))?;

    Ok((
        id,
        SignablePolicy {
            name,
            tee_types,
            mrenclave,
            mrsigner,
            min_isvsvn: row
                .get::<Option<i16>, _>("min_isvsvn")
                .map_or(0, |v| u16::try_from(v).unwrap_or(0)),
            tcb_policy: row.get("tcb_policy"),
            require_split_secret: row.get("require_split_secret"),
            // Read as stored, never defaulted here: a row the operator
            // flipped must encode as flipped, so the signature refuses it.
            require_measured_root: row.get("require_measured_root"),
            // Likewise: a retirement the operator cleared, or one it
            // wrote alone, encodes as stored and the signature refuses it.
            retired: row.get("retired"),
            attestation_ttl_secs: u32::try_from(row.get::<i32, _>("attestation_ttl_secs")).unwrap_or(0),
            cert_ttl_secs: u32::try_from(row.get::<i32, _>("cert_ttl_secs")).unwrap_or(0),
            gpu,
            // Read as stored, never defaulted from anything else (K8S-5b):
            // an allowlist the operator changed, cleared or wrote alone
            // encodes as stored, and the signature refuses it. NULL is none.
            k8s_allowlist: row.get::<Option<Vec<u8>>, _>("k8s_allowlist").unwrap_or_default(),
            tcb_posture,
        },
    ))
}

impl crate::policy_rules::GpuColumns {
    /// The GPU columns of a `policies` row, each read by its own name: the
    /// one mapping of a row onto [`crate::policy_rules::GpuColumns`], shared
    /// by this loader and policy-engine's reader (lot B300-07/08). Two copies
    /// of these eleven lines could disagree on one, and the loader would sign
    /// a GPU part the evaluator never applied.
    ///
    /// # Errors
    ///
    /// A column missing from the row, or of another type.
    pub fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            required: row.try_get("gpu_required")?,
            constrained: row.try_get("gpu_constrained")?,
            allowed_models: row.try_get("gpu_allowed_models")?,
            cc_mode_required: row.try_get("gpu_cc_mode_required")?,
            co_attestation_required: row.try_get("gpu_co_attestation_req")?,
            spdm_required: row.try_get("gpu_spdm_required")?,
            allowed_firmwares: row.try_get("gpu_allowed_firmwares")?,
            isolation_modes: row.try_get("gpu_isolation_modes")?,
            min_driver_version: row.try_get("gpu_min_driver_version")?,
            min_count: row.try_get("gpu_min_count")?,
            dev_mode_refused: row.try_get("gpu_dev_mode_refused")?,
        })
    }
}


/// The GPU part a row signs, `None` without one
/// (`policy_rules::gpu_constraints_apply`, lot B300-07/08).
///
/// Read with [`crate::policy_rules::gpu_policy_of`] first, so that a row the
/// evaluator would refuse - a model other than `B300`, `mig`, a count or a
/// version out of form - fails the load too, with the same reason, rather
/// than being signed and then evaluated otherwise. What is signed is the
/// strings as stored, as the tenant wrote them, and the three trailer fields
/// (D4): `dev_mode_allowed` is the column `gpu_dev_mode_refused` negated,
/// `constrained_only` is `gpu_constrained` without `gpu_required`.
fn signable_gpu_of(columns: &crate::policy_rules::GpuColumns) -> Result<Option<SignableGpu>, String> {
    let Some(spec) = crate::policy_rules::gpu_policy_of(columns)? else {
        return Ok(None);
    };
    Ok(Some(SignableGpu {
        allowed_models: columns.allowed_models.clone().unwrap_or_default(),
        cc_mode_required: columns.cc_mode_required,
        min_driver_version: columns.min_driver_version.clone(),
        allowed_firmware_versions: columns.allowed_firmwares.clone().unwrap_or_default(),
        isolation_modes: columns.isolation_modes.clone().unwrap_or_default(),
        co_attestation_required: columns.co_attestation_required,
        spdm_required: columns.spdm_required,
        dev_mode_allowed: !spec.dev_mode_refused,
        min_count: spec.min_count,
        constrained_only: columns.constrained && !columns.required,
    }))
}

/// One whitelist `column` of the policy `(tenant_id, policy_id)`, opened
/// bound to that row and column (S-DBAD) when the row's shape says it is
/// sealed.
async fn open_whitelist<K: KmsClient + ?Sized>(
    kms: &K,
    (tenant_id, policy_id, column): (Uuid, Uuid, crate::column_binding::Column),
    region: &str,
    stored: Vec<u8>,
    encrypted: bool,
    format: i16,
    name: &str,
) -> Result<Vec<crate::measurement::Measurement>, LoadError> {
    if stored.is_empty() {
        return Ok(Vec::new());
    }
    let plain = if encrypted {
        let row = crate::column_binding::tenant_row(tenant_id, policy_id);
        let key = opened_key(tenant_id, region, &crate::column_binding::associated_data(column, &row), &stored);
        if let Some(plain) = opened_get(&key, std::time::Instant::now()) {
            plain
        } else {
            let plain = crate::column_binding::open_for_tenant(kms, tenant_id, region, column, &row, &stored)
                .await
                .map_err(|e| match e {
                    crate::errors::KmsError::Unavailable => LoadError::Storage(format!(
                        "{KMS_UNAVAILABLE}policy {name:?}: a whitelist could not be decrypted"
                    )),
                    other => LoadError::Storage(format!(
                        "policy {name:?}: decrypting a whitelist failed: {other}"
                    )),
                })?
                .as_bytes()
                .to_vec();
            opened_put(key, plain.clone(), std::time::Instant::now());
            plain
        }
    } else {
        stored
    };
    // Read in the row's own format: 1 and 2 are 32-byte concatenations, 3 is
    // length-prefixed (2026-09-28). Never guessed from the buffer.
    crate::policy_whitelist::deserialize(&plain, format)
        .map_err(|e| LoadError::Storage(format!("policy {name:?}: a whitelist is malformed: {e}")))
}

/// What every reader of a signed set reads first, in one statement.
///
/// The key, the epoch in force, the signature at that epoch, and the floor
/// recorded beside them - before any policy is read or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureState {
    /// The tenant's key, from its signed chain; `None` when it has registered
    /// none.
    pub public_key: Option<Vec<u8>>,
    /// The epoch in force, `tenants.policy_set_epoch`.
    pub epoch: i64,
    /// The signature stored at that epoch, if any.
    pub signature: Option<Vec<u8>>,
    /// The highest epoch recorded in `policy_set_epoch_floor` for the tenant,
    /// `None` when none was (2026-10-06).
    pub floor: Option<i64>,
}

impl SignatureState {
    /// Whether the epoch in force is below the recorded floor: an older
    /// signed set was put back, and every load refuses it.
    #[must_use]
    pub fn below_floor(&self) -> bool {
        self.floor.is_some_and(|floor| check_floor(floor, self.epoch).is_err())
    }
}

/// The statement [`signature_state`] runs.
const SIGNATURE_STATE_SQL: &str = concat!(
    "SELECT t.whitelist_pubkey, t.policy_set_epoch, s.signature, ",
    recorded_floor!(),
    " AS epoch_floor FROM tenants t ",
    "LEFT JOIN policy_set_signatures s ON s.tenant_id = t.id AND s.epoch = t.policy_set_epoch ",
    "WHERE t.id = $1"
);

/// The tenant's [`SignatureState`], the key from its signed chain.
///
/// Public for `GET` and `POST /policies/signature` in api-gw, which read the
/// same state before they verify or store anything: until 2026-10-06 api-gw
/// held its own copy of this `SELECT`, and a floor read here alone would have
/// let it put in force an epoch every load then refused.
///
/// # Errors
///
/// [`LoadError::Storage`] when the statement failed, a transient fault
/// ([`LoadError::is_database_unavailable`]) whatever the cause (a
/// `policy_set_epoch_floor` the schema replay has not created yet among
/// them), and so is a failure of the key chain's own query (2026-10-07,
/// [`key_chain_error`]). Also [`LoadError::Storage`], not transient, when
/// there is no such tenant or its key chain does not hold.
pub async fn signature_state(pool: &PgPool, tenant_id: Uuid) -> Result<SignatureState, LoadError> {
    let row = sqlx::query(SIGNATURE_STATE_SQL)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| database_fault("SELECT tenant signature state", &e))?
        .ok_or_else(|| LoadError::Storage(format!("no tenant {tenant_id}")))?;
    // The key from its signed chain, never from the column alone (audit H2,
    // 2026-10-03): a column rewritten by a database writer is a refusal.
    let column: Option<Vec<u8>> = row.get("whitelist_pubkey");
    let public_key = crate::whitelist_key_chain::read_trusted_key(pool, tenant_id, column.as_deref())
        .await
        .map_err(key_chain_error)?
        .map(|(k, _)| k);
    Ok(SignatureState {
        public_key,
        epoch: row.get("policy_set_epoch"),
        signature: row.get("signature"),
        floor: row.get("epoch_floor"),
    })
}

/// The key and the signature to verify, or why there is no set to verify.
///
/// In this order: no key is [`LoadError::NoKey`], the tenant has not opted
/// in - unless a floor is recorded for it, which only a set verified under
/// its key ever wrote: its key chain was then erased from the database, and
/// the load is refused ([`PolicySetError::KeyGone`], S-KCHAINERASE, the core
/// security audit of 2026-12-12), never read as unsigned. A tenant's purge
/// is the only legitimate removal of a key, and a purged tenant has no
/// enclave left to attest. An epoch in force below the recorded floor is the
/// rollback, refused before any whitelist is opened - no OKMS call is spent on a replayed set -
/// and named as such even when the epoch was written back to one with no
/// signature. No signature at the epoch is [`LoadError::NotSigned`].
fn to_verify(state: SignatureState) -> Result<(Vec<u8>, Vec<u8>), LoadError> {
    let Some(public_key) = state.public_key else {
        return Err(state
            .floor
            .map_or(LoadError::NoKey, |floor| LoadError::Invalid(PolicySetError::KeyGone { floor })));
    };
    if let Some(floor) = state.floor {
        check_floor(floor, state.epoch).map_err(LoadError::Invalid)?;
    }
    let Some(signature) = state.signature else {
        return Err(LoadError::NotSigned { epoch: state.epoch });
    };
    Ok((public_key, signature))
}

/// The one statement that raises a tenant's recorded floor (2026-10-06).
///
/// An INSERT, and `ON CONFLICT DO NOTHING` for an epoch already recorded,
/// which needs the INSERT privilege alone. The table is append-only by grant
/// (`SELECT, INSERT` for `occam`): an upsert needs UPDATE and would be refused
/// live (CLAUDE.md, 2026-09-27), and no statement anywhere lowers a floor.
pub const EPOCH_FLOOR_INSERT: &str = concat!(
    "INSERT INTO policy_set_epoch_floor (tenant_id, epoch) VALUES ($1, $2) ",
    "ON CONFLICT (tenant_id, epoch) DO NOTHING"
);

/// Record that `epoch` was put in force for `tenant_id`: the floor becomes at
/// least `epoch`.
///
/// On a pool, or inside the transaction that puts the epoch in force
/// ([`put_in_force`]).
///
/// # Errors
///
/// The database's.
pub async fn raise_floor<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
    epoch: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(EPOCH_FLOOR_INSERT)
        .bind(tenant_id)
        .bind(epoch)
        .execute(executor)
        .await?;
    Ok(())
}

/// The signature row of `POST /policies/signature`, at an epoch not yet in
/// force.
///
/// A plain INSERT, never an upsert: the table is append-only by grant
/// (`SELECT, INSERT` for `occam`), because each row is an approval the tenant
/// gave. `ON CONFLICT DO UPDATE` needs the UPDATE privilege even when nothing
/// conflicts, and refused every submission from the deploy of 2026-09-27
/// until it was put back; `DO NOTHING` had kept a stale row silently before
/// that. A conflict reaches the route as an error, which it answers 409.
/// api-gw's until 2026-10-06, when the transaction moved here.
pub const POLICY_SIGNATURE_INSERT: &str = concat!(
    "INSERT INTO policy_set_signatures (tenant_id, epoch, signature, policy_count) ",
    "VALUES ($1, $2, $3, $4)"
);

/// The statement [`put_in_force`] moves the epoch with: only forward.
///
/// Above the epoch in force, and above the recorded floor, in the statement
/// itself: two submissions of one tenant that read the same epoch in force
/// race to it, and the slower one, at the lower epoch, would otherwise put
/// its epoch back below the floor the faster one recorded - every load would
/// then refuse the tenant's own set as a rollback (2026-10-06). The row lock
/// of this UPDATE orders them, and the second re-reads the row the first
/// committed.
const PUT_IN_FORCE_UPDATE: &str = concat!(
    "UPDATE tenants t SET policy_set_epoch = $1 WHERE t.id = $2 ",
    "AND t.policy_set_epoch < $1 ",
    "AND $1 > COALESCE(",
    recorded_floor!(),
    ", 0)"
);

/// What [`put_in_force`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutInForce {
    /// The signature is stored, its epoch is in force, and the floor
    /// records it.
    InForce,
    /// Nothing was written: when the epoch was to be put in force, the epoch
    /// in force or the recorded floor was no longer below it. Another
    /// submission went first.
    Overtaken,
}

/// Store a policy-set signature and put its epoch in force with its floor,
/// in one transaction.
///
/// The transaction of `POST /policies/signature`, here since 2026-10-06 so
/// that its database test runs the very statements the route runs, under the
/// application role's grants. The signature row ([`POLICY_SIGNATURE_INSERT`]),
/// the epoch moved only forward (`PUT_IN_FORCE_UPDATE`), and the floor
/// ([`raise_floor`]): all three, or none. The caller has verified the
/// signature and written its audit entry first.
///
/// # Errors
///
/// The database's. A signature already stored at `epoch` is a unique
/// violation, which the route answers 409: the row of a submission at the
/// same epoch that committed first - the INSERT waits for its transaction,
/// then meets it - or one never put in force, left by a build before
/// 2026-09-27. The route tells the two apart from the state it reads
/// afterwards (review of 2026-10-06; the race played with two transactions
/// on a PostgreSQL 16.2 on the workstation).
pub async fn put_in_force(
    pool: &PgPool,
    tenant_id: Uuid,
    epoch: i64,
    signature: &[u8],
    policy_count: i32,
) -> Result<PutInForce, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(POLICY_SIGNATURE_INSERT)
        .bind(tenant_id)
        .bind(epoch)
        .bind(signature)
        .bind(policy_count)
        .execute(&mut *tx)
        .await?;
    let moved = sqlx::query(PUT_IN_FORCE_UPDATE)
        .bind(epoch)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if moved != 1 {
        tx.rollback().await?;
        return Ok(PutInForce::Overtaken);
    }
    raise_floor(&mut *tx, tenant_id, epoch).await?;
    tx.commit().await?;
    Ok(PutInForce::InForce)
}

/// Every tenant's recorded floor: the highest epoch of each.
async fn recorded_floors(pool: &PgPool) -> Result<Vec<(Uuid, i64)>, LoadError> {
    sqlx::query_as("SELECT tenant_id, max(epoch) FROM policy_set_epoch_floor GROUP BY tenant_id")
        .fetch_all(pool)
        .await
        .map_err(|e| database_fault("SELECT policy_set_epoch_floor", &e))
}

/// Raise a process's [`crate::policy_set::EpochFloor`] to every floor
/// recorded in `policy_set_epoch_floor`, once, before it serves (2026-10-06).
///
/// The one seeding for policy-engine's floor and api-gw's release floor.
/// Until then both started empty - every decision-plane guest at every
/// `after-deploy` - and a rollback written while nothing ran was accepted.
/// Every load now reads the recorded floor itself ([`load_verified`],
/// [`epoch_in_force`]); held in memory as well, a floor recorded when the
/// process started is not lowered by what is done to the table afterwards,
/// by the database superuser or by a table of that name the application's
/// role puts ahead of it on a search path - which every service pins to
/// `public` at connection since 2026-10-07 ([`crate::db_session`]). Returns
/// how many tenants have a recorded floor.
///
/// # Errors
///
/// [`LoadError::Storage`] when the floors could not be read
/// ([`LoadError::is_database_unavailable`]); `floor` is then left as it was.
pub async fn seed_epoch_floor(pool: &PgPool, floor: &crate::policy_set::EpochFloor) -> Result<usize, LoadError> {
    let floors = recorded_floors(pool).await?;
    for (tenant_id, epoch) in &floors {
        floor.raise(*tenant_id, *epoch);
    }
    Ok(floors.len())
}

/// Raise the recorded floor to an epoch [`load_verified`] has just verified
/// above it.
///
/// An epoch put in force without its floor - by a build before 2026-10-06,
/// while a roll-out has not reached every service - is recorded at its first
/// load. Logged, never a refusal: the submission records the floor in its
/// own transaction ([`put_in_force`]), and this is the backstop for what it
/// did not record. A failure leaves the floor where it was, which still
/// refuses everything below it.
async fn record_verified_epoch(pool: &PgPool, tenant_id: Uuid, epoch: i64) {
    if let Err(e) = raise_floor(pool, tenant_id, epoch).await {
        tracing::error!(
            %tenant_id,
            epoch,
            error = %e,
            "the policy-set epoch floor was not raised to an epoch just verified"
        );
    }
}

/// The tenant's policies, only if the tenant's signature verifies over them,
/// at an epoch not below the floor recorded for the tenant.
///
/// A set that verifies above the recorded floor raises it, in a statement of
/// its own after the verification: an epoch an older build put in force
/// without its floor is recorded at its first load.
///
/// # Errors
///
/// [`LoadError::NoKey`] when the tenant has not opted in; otherwise every
/// other variant is a refusal: [`LoadError::Invalid`] with
/// [`PolicySetError::Rollback`] for an epoch in force below the recorded
/// floor.
pub async fn load_verified<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    tenant_id: Uuid,
    region: &str,
) -> Result<VerifiedSet, LoadError> {
    load_verified_signed(pool, kms, tenant_id, region).await.map(|(set, _)| set)
}

/// [`load_verified`], and the signature that verified (lot K8S-5b).
///
/// The sister function a node's route needs: `GET /v1/policy-set` serves the
/// signature with the set, so that the node verifies it itself under the key
/// it pins (`occam_shared::policy_set_wire`). The same load, the same floor,
/// the same refusals: [`load_verified`] is this one without the signature.
///
/// # Errors
///
/// As [`load_verified`].
pub async fn load_verified_signed<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    tenant_id: Uuid,
    region: &str,
) -> Result<(VerifiedSet, Vec<u8>), LoadError> {
    let state = signature_state(pool, tenant_id).await?;
    let (epoch, floor) = (state.epoch, state.floor);
    let (public_key, signature) = to_verify(state)?;
    let policies = load_signable(pool, kms, tenant_id, region).await?;
    let plain: Vec<SignablePolicy> = policies.iter().map(|(_, p)| p.clone()).collect();
    verify_set(&public_key, tenant_id, epoch, &plain, &signature).map_err(LoadError::Invalid)?;
    if floor.is_none_or(|recorded| recorded < epoch) {
        record_verified_epoch(pool, tenant_id, epoch).await;
    }
    Ok((VerifiedSet { policies, epoch, public_key }, signature))
}

/// RFC 7638 thumbprint of the tenant's key, which the result names so a
/// Relying Party can pin it.
#[must_use]
pub fn key_thumbprint(sec1: &[u8]) -> Option<String> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return None;
    }
    let x = crate::crypto::base64url_encode(&sec1[1..33]);
    let y = crate::crypto::base64url_encode(&sec1[33..65]);
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    Some(crate::crypto::base64url_encode(&crate::crypto::sha256(canonical.as_bytes())))
}

#[cfg(test)]
mod k8s_allowlist_tests {
    /// K8S-5b: the one loader selects `k8s_allowlist` and puts the column of
    /// that name, as stored, into the policy it signs: a loader that dropped
    /// it, or defaulted it, would let the operator clear a tenant's signed
    /// allowlist with every signature still verifying. Read in the source,
    /// since a `PgRow` is only made by a database (the `pg_integration` test
    /// runs it).
    #[test]
    fn select_signable_reads_the_allowlist() {
        let src = include_str!("policy_set_store.rs");
        let start = src.find("macro_rules! select_signable").expect("the macro");
        let select = &src[start..start + src[start..].find("};").expect("its end")];
        assert!(select.contains(" k8s_allowlist "), "select_signable! does not select k8s_allowlist");
        let start = src.find("async fn signable_of_row").expect("the reader");
        let reader = &src[start..start + src[start..].find("\n}\n").expect("its end")];
        assert!(
            reader.contains(r#"k8s_allowlist: row.get::<Option<Vec<u8>>, _>("k8s_allowlist").unwrap_or_default(),"#),
            "signable_of_row does not read the column k8s_allowlist as stored"
        );
    }

    /// TCB-POSTURE P8: the one loader selects both posture columns and reads
    /// them through `TcbPostureRequirement::from_columns` into the policy it
    /// signs, its refusal failing the load.
    #[test]
    fn tcb_posture_p8_select_signable_reads_the_posture_requirement() {
        let src = include_str!("policy_set_store.rs").replace("\r\n", "\n");
        let src = src.as_str();
        let start = src.find("macro_rules! select_signable").expect("the macro");
        let select = &src[start..start + src[start..].find("};").expect("its end")];
        assert!(
            select.contains(" tcb_posture_required, tcb_posture_advisories, k8s_allowlist "),
            "select_signable! does not select the posture columns"
        );
        let start = src.find("async fn signable_of_row").expect("the reader");
        let reader = &src[start..start + src[start..].find("\n}\n").expect("its end")];
        for line in [
            r#"&row.get::<String, _>("tcb_posture_required"),"#,
            r#"&row.get::<Vec<String>, _>("tcb_posture_advisories"),"#,
            ".map_err(|e| LoadError::Storage(",
            "            tcb_posture,\n",
        ] {
            assert!(reader.contains(line), "signable_of_row lacks {line:?}");
        }
    }
}

#[cfg(test)]
mod signable_gpu_tests {
    use super::{signable_gpu_of, SignableGpu};
    use crate::policy_rules::GpuColumns;

    fn row() -> GpuColumns {
        GpuColumns {
            required: true,
            allowed_models: Some(vec!["B300".to_owned()]),
            cc_mode_required: true,
            co_attestation_required: true,
            spdm_required: true,
            min_driver_version: Some("595.58.03".to_owned()),
            dev_mode_refused: true,
            ..GpuColumns::default()
        }
    }

    /// `GpuColumns::from_row` reads each field from the column of its name,
    /// and every field: the loader and policy-engine share it (lot
    /// B300-07/08), so a field read from another column, or set to a
    /// constant, would make both read the row otherwise than it was written.
    /// Read in the source, since a `PgRow` is only made by a database.
    #[test]
    fn from_row_reads_each_field_from_its_own_column() {
        let src = include_str!("policy_set_store.rs");
        let start = src.find("pub fn from_row(").expect("from_row is here");
        let end = start + src[start..].find("\n    }\n").expect("its end");
        let body = &src[start..end];
        let pairs: Vec<(&str, &str)> = body
            .lines()
            .filter_map(|l| {
                let (field, rest) = l.trim().split_once(": ")?;
                let column = rest.strip_prefix("row.try_get(\"")?.split('"').next()?;
                Some((field, column))
            })
            .collect();
        assert_eq!(
            pairs,
            [
                ("required", "gpu_required"),
                ("constrained", "gpu_constrained"),
                ("allowed_models", "gpu_allowed_models"),
                ("cc_mode_required", "gpu_cc_mode_required"),
                ("co_attestation_required", "gpu_co_attestation_req"),
                ("spdm_required", "gpu_spdm_required"),
                ("allowed_firmwares", "gpu_allowed_firmwares"),
                ("isolation_modes", "gpu_isolation_modes"),
                ("min_driver_version", "gpu_min_driver_version"),
                ("min_count", "gpu_min_count"),
                ("dev_mode_refused", "gpu_dev_mode_refused"),
            ]
        );
        let fields = body
            .lines()
            .filter(|l| l.trim_end().ends_with(',') && l.contains(": "))
            .count();
        assert_eq!(fields, pairs.len(), "a field of from_row is not read from a column");
    }

    /// D4: a row with `gpu_constrained` and without `gpu_required` signs a
    /// GPU part with its `0x05` trailer; with both, no `0x05`.
    #[test]
    fn a_constrained_row_signs_a_gpu_part_with_its_trailer() {
        let only = signable_gpu_of(&GpuColumns { required: false, constrained: true, ..row() })
            .expect("readable")
            .expect("a GPU part");
        assert!(only.constrained_only);
        let both = signable_gpu_of(&GpuColumns { constrained: true, ..row() })
            .expect("readable")
            .expect("a GPU part");
        assert!(!both.constrained_only);
        assert_eq!(signable_gpu_of(&GpuColumns { required: false, ..row() }), Ok(None));
    }

    /// C-24: a stored model this service no longer knows fails the load and
    /// names the value, rather than signing a policy the evaluator reads
    /// otherwise.
    #[test]
    fn a_row_naming_h100_is_unreadable() {
        let err = signable_gpu_of(&GpuColumns { allowed_models: Some(vec!["H100".to_owned()]), ..row() })
            .expect_err("H100 is unknown");
        assert!(err.contains("H100"), "{err}");
        let err = signable_gpu_of(&GpuColumns { isolation_modes: Some(vec!["mig".to_owned()]), ..row() })
            .expect_err("mig is unknown");
        assert!(err.contains("mig"), "{err}");
    }

    /// A row at the new columns' defaults signs exactly the GPU part it
    /// signed before lot B300-07/08, so no stored signature moved.
    #[test]
    fn a_row_at_its_new_defaults_signs_what_it_signed_before() {
        let signed = signable_gpu_of(&row()).expect("readable").expect("a GPU part");
        let before = SignableGpu {
            allowed_models: vec!["B300".to_owned()],
            cc_mode_required: true,
            min_driver_version: Some("595.58.03".to_owned()),
            allowed_firmware_versions: vec![],
            isolation_modes: vec![],
            co_attestation_required: true,
            spdm_required: true,
            ..SignableGpu::default()
        };
        assert_eq!(signed, before);
        let flipped = signable_gpu_of(&GpuColumns { dev_mode_refused: false, min_count: 8, ..row() })
            .expect("readable")
            .expect("a GPU part");
        assert!(flipped.dev_mode_allowed);
        assert_eq!(flipped.min_count, 8);
    }
}

#[cfg(test)]
mod opened_whitelist_tests {
    use super::{open_whitelist, LoadError};
    use crate::errors::KmsError;
    use crate::kms_client::{EncryptingMockKmsClient, KmsClient};
    use crate::measurement::Measurement;
    use crate::policy_whitelist::{serialize, FORMAT_LENGTH_PREFIXED};
    use crate::types::{KeyRef, SecretBytes};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use uuid::Uuid;

    const REGION: &str = "eu-west-gra";

    /// An OKMS that counts its decrypts, and answers Unavailable when told.
    #[derive(Default)]
    struct Counting {
        inner: EncryptingMockKmsClient,
        decrypts: AtomicUsize,
        down: AtomicBool,
    }

    #[async_trait::async_trait]
    impl KmsClient for Counting {
        async fn decrypt(&self, k: &KeyRef, c: &[u8]) -> Result<SecretBytes, KmsError> {
            self.decrypts.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(KmsError::Unavailable);
            }
            self.inner.decrypt(k, c).await
        }
        async fn encrypt(&self, k: &KeyRef, p: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.encrypt(k, p).await
        }
        async fn sign(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.sign(k, d).await
        }
        async fn verify(&self, k: &KeyRef, d: &[u8], s: &[u8]) -> Result<bool, KmsError> {
            self.inner.verify(k, d, s).await
        }
        async fn get_public_key(&self, k: &KeyRef) -> Result<Vec<u8>, KmsError> {
            self.inner.get_public_key(k).await
        }
        async fn hmac(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.hmac(k, d).await
        }
        async fn hmac_verify(&self, k: &KeyRef, d: &[u8], m: &[u8]) -> Result<bool, KmsError> {
            self.inner.hmac_verify(k, d, m).await
        }
        async fn key_exists(&self, k: &KeyRef) -> Result<bool, KmsError> {
            self.inner.key_exists(k).await
        }
        async fn create_key(&self, k: &KeyRef, t: crate::types::KeyType) -> Result<bool, KmsError> {
            self.inner.create_key(k, t).await
        }
        async fn list_keys(&self) -> Result<Vec<crate::kms_client::KmsKeyEntry>, KmsError> {
            self.inner.list_keys().await
        }
        async fn get_key_id(&self, k: &KeyRef) -> Result<Option<String>, KmsError> {
            self.inner.get_key_id(k).await
        }
        async fn rotate_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            self.inner.rotate_key(k).await
        }
        async fn delete_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            self.inner.delete_key(k).await
        }
    }

    /// A list sealed bound to `POLICY`'s MRENCLAVE column, as the writers
    /// seal it: an unbound one is refused since S-DBAD's closure.
    async fn sealed(kms: &Counting, tenant: Uuid, byte: u8) -> (Vec<u8>, Vec<Measurement>) {
        let list = vec![Measurement::from_bytes(&[byte; 48]).unwrap()];
        let row = crate::column_binding::tenant_row(tenant, POLICY);
        let blob = crate::column_binding::seal_for_tenant(kms, tenant, REGION, MRENCLAVE, &row, &serialize(&list))
            .await
            .unwrap();
        (blob, list)
    }

    /// S-DBAD's closure: a list sealed unbound (OKMS-direct, the form before
    /// 2026-12-11) is refused in the column, OKMS not asked, and the
    /// refusal is not an OKMS outage.
    #[tokio::test]
    async fn an_unbound_whitelist_is_refused() {
        let kms = Counting::default();
        let tenant = Uuid::new_v4();
        let list = vec![Measurement::from_bytes(&[0xd4; 48]).unwrap()];
        let blob = crate::tenant_crypto::seal(&kms, tenant, REGION, &serialize(&list)).await.unwrap();
        let err = open_whitelist(&kms, (tenant, POLICY, MRENCLAVE), REGION, blob, true, FORMAT_LENGTH_PREFIXED, "p")
            .await
            .unwrap_err();
        assert!(!err.is_kms_unavailable(), "{err}");
        assert_eq!(kms.decrypts.load(Ordering::SeqCst), 0, "OKMS was asked for an unbound blob");
    }

    /// The same ciphertext opened twice costs one decrypt: the load and the
    /// re-read of one attestation, and the attestations of the next minute.
    #[tokio::test]
    async fn a_whitelist_opened_twice_costs_one_decrypt() {
        let kms = Counting::default();
        let tenant = Uuid::new_v4();
        let (blob, list) = sealed(&kms, tenant, 0xa1).await;
        for _ in 0..3 {
            let got = open_whitelist(&kms, (tenant, POLICY, MRENCLAVE), REGION, blob.clone(), true, FORMAT_LENGTH_PREFIXED, "p")
                .await
                .unwrap();
            assert_eq!(got, list);
        }
        assert_eq!(kms.decrypts.load(Ordering::SeqCst), 1);

        // Another tenant presenting the same bytes is not served from it.
        let other = Uuid::new_v4();
        let refused = open_whitelist(&kms, (other, POLICY, MRENCLAVE), REGION, blob, true, FORMAT_LENGTH_PREFIXED, "p").await;
        assert!(refused.is_err(), "another tenant's ciphertext opened");
        assert_eq!(kms.decrypts.load(Ordering::SeqCst), 2, "a miss, one decrypt refused");
    }

    const POLICY: Uuid = Uuid::from_u128(0x5db1_0001);
    const MRENCLAVE: crate::column_binding::Column = crate::column_binding::POLICIES_MRENCLAVE_WHITELIST;

    /// S-DBAD: a bound list opened (and cached) for its policy, copied into
    /// another policy of the same tenant or into the other column, is a
    /// cache miss and does not open.
    #[tokio::test]
    async fn a_bound_whitelist_moved_to_another_policy_misses_the_cache_and_does_not_open() {
        let kms = Counting::default();
        let tenant = Uuid::new_v4();
        let list = vec![Measurement::from_bytes(&[0xc3; 48]).unwrap()];
        let row = crate::column_binding::tenant_row(tenant, POLICY);
        let blob = crate::column_binding::seal_for_tenant(&kms, tenant, REGION, MRENCLAVE, &row, &serialize(&list))
            .await
            .unwrap();
        let got = open_whitelist(&kms, (tenant, POLICY, MRENCLAVE), REGION, blob.clone(), true, FORMAT_LENGTH_PREFIXED, "p")
            .await
            .unwrap();
        assert_eq!(got, list);
        let other_policy = Uuid::from_u128(0x5db1_0002);
        let moved = open_whitelist(&kms, (tenant, other_policy, MRENCLAVE), REGION, blob.clone(), true, FORMAT_LENGTH_PREFIXED, "p").await;
        assert!(moved.is_err(), "a list moved to another policy opened");
        let mrsigner = crate::column_binding::POLICIES_MRSIGNER_WHITELIST;
        let moved = open_whitelist(&kms, (tenant, POLICY, mrsigner), REGION, blob, true, FORMAT_LENGTH_PREFIXED, "p").await;
        assert!(moved.is_err(), "a list moved to the other column opened");
    }

    /// An OKMS that does not answer is a transient fault the caller can
    /// tell apart; a ciphertext that does not open is not.
    #[tokio::test]
    async fn an_unavailable_okms_is_told_apart_from_a_bad_row() {
        let kms = Counting::default();
        let tenant = Uuid::new_v4();
        let (blob, _) = sealed(&kms, tenant, 0xb2).await;
        kms.down.store(true, Ordering::SeqCst);
        let err = open_whitelist(&kms, (tenant, POLICY, MRENCLAVE), REGION, blob, true, FORMAT_LENGTH_PREFIXED, "p")
            .await
            .unwrap_err();
        assert!(err.is_kms_unavailable(), "{err}");

        kms.down.store(false, Ordering::SeqCst);
        let err = open_whitelist(
            &kms,
            (tenant, POLICY, MRENCLAVE),
            REGION,
            b"not a ciphertext".to_vec(),
            true,
            FORMAT_LENGTH_PREFIXED,
            "p",
        )
            .await
            .unwrap_err();
        assert!(!err.is_kms_unavailable(), "{err}");

        // A row cannot forge the prefix: it comes after `policy "…"`.
        let named = LoadError::Storage("policy \"OKMS is unavailable, retry later: \": x".to_owned());
        assert!(!named.is_kms_unavailable());
        assert!(!LoadError::NoKey.is_kms_unavailable());
    }

    /// A query that failed is transient, so a release answers 503 and the
    /// boot that asked retries (review of 2026-10-05); a row that decodes to
    /// nothing, a missing tenant and a forged prefix are not.
    #[test]
    fn a_failed_query_is_transient_and_a_bad_row_is_not() {
        let fault = super::database_fault("SELECT policy", &sqlx::Error::PoolTimedOut);
        assert!(fault.is_database_unavailable(), "{fault}");
        assert!(fault.is_transient(), "{fault}");
        assert!(!fault.is_kms_unavailable(), "{fault}");

        let okms = LoadError::Storage(format!("{}x", super::KMS_UNAVAILABLE));
        assert!(okms.is_transient() && !okms.is_database_unavailable());

        let bad_row = LoadError::Storage("policy \"p\" has whitelist_format 9, unknown to this build".to_owned());
        assert!(!bad_row.is_transient(), "{bad_row}");
        let no_tenant = LoadError::Storage(format!("no tenant {}", Uuid::nil()));
        assert!(!no_tenant.is_transient(), "{no_tenant}");
        let forged = LoadError::Storage("policy \"the database did not answer, retry later: \": x".to_owned());
        assert!(!forged.is_transient());
        assert!(!LoadError::NoKey.is_transient());
    }
}

#[cfg(test)]
mod claim_in_force_tests {
    use super::claim_still_in_force;
    use crate::measurement::Measurement;
    use crate::policy_set::{policy_digest, SignablePolicy};
    use crate::policy_whitelist::to_hex;
    use crate::types::SignedPolicyClaim;
    use uuid::Uuid;

    fn policy(retired: bool) -> SignablePolicy {
        SignablePolicy {
            name: "prod".to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![Measurement::from([0x5a; 48])],
            mrsigner: vec![],
            min_isvsvn: 0,
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            require_measured_root: false,
            retired,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            gpu: None,
            k8s_allowlist: Vec::new(),
            tcb_posture: crate::tcb_posture_requirement::TcbPostureRequirement::None,
        }
    }

    /// The claim policy-engine writes for `p` at `epoch`.
    fn claim(p: &SignablePolicy, epoch: i64) -> SignedPolicyClaim {
        SignedPolicyClaim {
            id: Uuid::nil(),
            name: p.name.clone(),
            digest: to_hex(&policy_digest(p).expect("encodes")),
            set_epoch: epoch,
            signer: "thumbprint".to_owned(),
        }
    }

    /// Nothing changed since the result: it still releases.
    #[test]
    fn an_unchanged_policy_at_the_claimed_epoch_is_in_force() {
        let p = policy(false);
        assert!(claim_still_in_force(&claim(&p, 7), 7, Some(&p)));
        // The digest's case is not a difference.
        let mut upper = claim(&p, 7);
        upper.digest = upper.digest.to_uppercase();
        assert!(claim_still_in_force(&upper, 7, Some(&p)));
    }

    /// Any edit of the row since the result - here the split requirement
    /// dropped by the table's owner - and the result releases nothing.
    #[test]
    fn an_edited_row_is_not_in_force() {
        let p = policy(false);
        let mut edited = p.clone();
        edited.require_split_secret = false;
        assert!(!claim_still_in_force(&claim(&p, 7), 7, Some(&edited)));
        assert!(!claim_still_in_force(&claim(&p, 7), 7, None), "the policy is gone");
    }

    /// The gap of 2026-10-05: a result issued before a signed retirement,
    /// whose `retired_at` the table's owner then cleared. The row encodes
    /// again to the result's own digest; the epoch the retirement moved is
    /// what refuses it.
    #[test]
    fn a_retirement_cleared_after_the_result_is_not_in_force() {
        let before = policy(false);
        let issued = claim(&before, 7);
        // Retired and re-signed at 8, then `retired_at` cleared by the owner:
        // the row reads as `before` again, at epoch 8.
        assert!(!claim_still_in_force(&issued, 8, Some(&before)));
        // And while retired, the digest refuses it too.
        assert!(!claim_still_in_force(&issued, 8, Some(&policy(true))));
        assert!(!claim_still_in_force(&issued, 7, Some(&policy(true))));
    }
}

/// The recorded floor without a database (2026-10-06): what a load decides
/// from the state it read, and the statements and grants that keep the floor
/// from going down and the epoch from going back.
#[cfg(test)]
mod floor_tests {
    use super::{
        to_verify, LoadError, SignatureState, EPOCH_FLOOR_INSERT, POLICY_SIGNATURE_INSERT, PUT_IN_FORCE_UPDATE,
    };
    use crate::policy_set::PolicySetError;

    const SCHEMA: &str = crate::schema_fixture::SCHEMA;

    fn state(key: bool, epoch: i64, signed: bool, floor: Option<i64>) -> SignatureState {
        SignatureState {
            public_key: key.then(|| vec![0x04; 65]),
            epoch,
            signature: signed.then(|| vec![0x30; 70]),
            floor,
        }
    }

    /// The defect of S-FLOOR, without the database: an epoch in force below
    /// the recorded floor is the rollback, refused before any whitelist is
    /// opened - even when it was written back to an epoch with no signature,
    /// which would otherwise read as "not signed".
    ///
    /// To watch it fail: drop the floor check from `to_verify`.
    #[test]
    fn an_epoch_below_the_recorded_floor_is_refused_as_a_rollback() {
        let refused = to_verify(state(true, 3, true, Some(5))).expect_err("an older signed set was loaded");
        assert!(
            matches!(refused, LoadError::Invalid(PolicySetError::Rollback { seen: 5, offered: 3 })),
            "{refused}"
        );
        assert!(refused.to_string().contains("an older signed set is being replayed"), "{refused}");
        let unsigned = to_verify(state(true, 0, false, Some(5))).expect_err("epoch 0 was loaded");
        assert!(
            matches!(unsigned, LoadError::Invalid(PolicySetError::Rollback { seen: 5, offered: 0 })),
            "{unsigned}"
        );
        assert!(state(true, 3, true, Some(5)).below_floor());
    }

    /// At or above the floor, and with no floor recorded, a load goes on as
    /// before the floor existed; no key and no floor is the unsigned mode,
    /// and no signature at a legitimate epoch is "not signed".
    #[test]
    fn at_or_above_the_floor_the_load_goes_on_as_before() {
        for at in [state(true, 5, true, Some(5)), state(true, 6, true, Some(5)), state(true, 6, true, None)] {
            assert!(!at.below_floor(), "{at:?}");
            let (key, signature) = to_verify(at).expect("the set is verified");
            assert_eq!((key.len(), signature.len()), (65, 70));
        }
        assert!(matches!(to_verify(state(false, 3, true, None)), Err(LoadError::NoKey)));
        assert!(matches!(to_verify(state(false, 0, false, None)), Err(LoadError::NoKey)));
        assert!(matches!(to_verify(state(true, 6, false, Some(5))), Err(LoadError::NotSigned { epoch: 6 })));
    }

    /// S-KCHAINERASE (the core security audit of 2026-12-12): a tenant with
    /// a recorded floor had a key - only a set verified under it records
    /// one - so no key there is a key chain erased from the database,
    /// refused, never the unsigned mode. Whatever the epoch in force says,
    /// and before the rollback is judged.
    ///
    /// To watch it fail: answer `LoadError::NoKey` for no key again.
    #[test]
    fn no_key_under_a_recorded_floor_is_refused_never_unsigned() {
        for gone in [state(false, 5, true, Some(5)), state(false, 3, false, Some(5)), state(false, 0, false, Some(5))] {
            let refused = to_verify(gone).expect_err("an erased key chain read as unsigned");
            assert!(matches!(refused, LoadError::Invalid(PolicySetError::KeyGone { floor: 5 })), "{refused}");
            assert!(refused.to_string().contains("that key is gone from the database"), "{refused}");
            assert!(!refused.is_transient(), "{refused}");
        }
    }

    /// The table is append-only for the services' roles: the three that
    /// raise it hold SELECT and INSERT on it and nothing else, nobody else
    /// holds anything, and the one statement that writes it needs INSERT
    /// alone - an upsert would need UPDATE and be refused live, as the two
    /// signature tables were on 2026-09-27.
    ///
    /// To watch it fail: grant UPDATE on the table in a migration, or make
    /// the statement `DO UPDATE`.
    #[test]
    fn the_floor_is_append_only_and_its_statement_needs_no_more() {
        use crate::schema_fixture::{granted, grantees, set};
        let raisers = ["occam_api_gw", "occam_enrollment", "occam_policy"];
        assert_eq!(grantees(SCHEMA, "policy_set_epoch_floor"), set(&raisers));
        for role in raisers {
            assert_eq!(granted(SCHEMA, role, "policy_set_epoch_floor"), set(&["SELECT", "INSERT"]), "{role}");
        }
        assert!(EPOCH_FLOOR_INSERT.starts_with("INSERT INTO policy_set_epoch_floor (tenant_id, epoch) VALUES"));
        assert!(EPOCH_FLOOR_INSERT.contains("DO NOTHING"), "{EPOCH_FLOOR_INSERT}");
        assert!(!EPOCH_FLOOR_INSERT.contains("UPDATE"), "{EPOCH_FLOOR_INSERT}");
    }

    /// The table is append-only by grant, so the statement must need no more
    /// than INSERT: an upsert refused every submission live, and a silent
    /// `DO NOTHING` was the defect before it. A conflict must reach the
    /// route as an error, which answers 409. In api-gw until 2026-10-06,
    /// when the submission's transaction moved here with its statement.
    ///
    /// To watch it fail: add `ON CONFLICT … DO NOTHING` to the statement.
    #[test]
    fn a_signature_is_inserted_never_upserted_or_dropped() {
        assert!(!POLICY_SIGNATURE_INSERT.contains("ON CONFLICT"), "{POLICY_SIGNATURE_INSERT}");
        assert!(POLICY_SIGNATURE_INSERT.starts_with("INSERT INTO policy_set_signatures "));
        assert_eq!(
            crate::schema_fixture::granted(SCHEMA, "occam_api_gw", "policy_set_signatures"),
            crate::schema_fixture::set(&["SELECT", "INSERT"])
        );
    }

    /// The submission moves the epoch only forward, in the statement that
    /// moves it: above the epoch in force, and above the recorded floor -
    /// read by the one expression every reader reads it with. Two
    /// submissions racing from one epoch in force cannot leave the slower,
    /// lower one in force below the floor the faster one recorded
    /// (2026-10-06). `pg_integration` runs the statement.
    ///
    /// To watch it fail: drop either condition from `PUT_IN_FORCE_UPDATE`.
    #[test]
    fn the_epoch_is_put_in_force_only_forward() {
        assert!(PUT_IN_FORCE_UPDATE.starts_with("UPDATE tenants t SET policy_set_epoch = $1 WHERE t.id = $2 "));
        assert!(PUT_IN_FORCE_UPDATE.contains(" AND t.policy_set_epoch < $1 "), "{PUT_IN_FORCE_UPDATE}");
        let above_the_floor = concat!(" AND $1 > COALESCE(", recorded_floor!(), ", 0)");
        assert!(PUT_IN_FORCE_UPDATE.ends_with(above_the_floor), "{PUT_IN_FORCE_UPDATE}");
    }
}

/// A database that does not answer, without a database (review of
/// 2026-10-06): every read of the signed set is a transient fault, which
/// policy-engine answers 503 and a release 503, never a verdict.
#[cfg(test)]
mod database_fault_tests {
    use super::{epoch_in_force, load_signable, load_verified, signature_state};
    use crate::kms_client::EncryptingMockKmsClient;
    use uuid::Uuid;

    const REGION: &str = "eu-west-gra";

    /// A pool whose every query fails the way a database that is down makes
    /// it fail: `connect_lazy` opens nothing at construction, and the first
    /// query dials 127.0.0.1:1 and is refused until `acquire_timeout`.
    fn unreachable_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached")
    }

    /// The signature state with its recorded floor - the first statement of
    /// every load, which also fails while the schema replay has not created
    /// `policy_set_epoch_floor` - the policies, and the epoch a release
    /// reads: over a database that does not answer, each is a transient
    /// fault. Until the review of 2026-10-06 the first two were a plain
    /// `LoadError::Storage`, which policy-engine answered `pass: false`, and
    /// the enclave went `stale`.
    ///
    /// To watch it fail: classify the failed query of `signature_state`, or
    /// of `load_signable`, as a plain `LoadError::Storage` again.
    #[tokio::test]
    async fn a_database_that_does_not_answer_is_transient_at_every_read() {
        let pool = unreachable_pool();
        let kms = EncryptingMockKmsClient::new();
        let tenant = Uuid::new_v4();
        let state = signature_state(&pool, tenant).await.expect_err("no database answered");
        assert!(state.is_database_unavailable(), "{state}");
        let loaded = load_verified(&pool, &kms, tenant, REGION).await.expect_err("no database answered");
        assert!(loaded.is_transient(), "{loaded}");
        let policies = load_signable(&pool, &kms, tenant, REGION).await.expect_err("no database answered");
        assert!(policies.is_database_unavailable(), "{policies}");
        let epoch = epoch_in_force(&pool, tenant).await.expect_err("no database answered");
        assert!(epoch.is_transient(), "{epoch}");
    }

    /// The key chain's own query failing is a database fault, transient like
    /// every other read of the load, and a chain that does not hold stays the
    /// refusal it was, with its reason (2026-10-07). Until then the chain
    /// answered in text and both were the refusal: `pass: false` at
    /// policy-engine, the enclave `stale`. The read itself is held to the
    /// two causes by `whitelist_key_chain`'s own test over the same
    /// unreachable pool; this holds the load's answer to each.
    ///
    /// To watch it fail: map `KeyReadError::Query` to a plain
    /// `LoadError::Storage` in `key_chain_error`.
    #[test]
    fn a_failed_key_chain_query_is_transient_and_a_broken_chain_is_not() {
        use crate::whitelist_key_chain::{ChainError, KeyReadError};
        let fault = super::key_chain_error(KeyReadError::Query(sqlx::Error::PoolTimedOut));
        assert!(fault.is_database_unavailable(), "{fault}");
        assert!(fault.is_transient(), "{fault}");
        assert!(fault.to_string().contains("SELECT whitelist_keys"), "{fault}");

        let broken = super::key_chain_error(KeyReadError::Chain(ChainError::ColumnDiffers));
        assert!(!broken.is_transient(), "{broken}");
        assert_eq!(
            broken.to_string(),
            format!("could not read the tenant's policies: {}", ChainError::ColumnDiffers)
        );
    }
}

/// The release's SQL against a real PostgreSQL: [`load_signable_policy`]
/// reads the row [`load_signable`] reads, and [`epoch_in_force`] the epoch.
/// And the recorded floor (2026-10-06): an older signed set put back is
/// refused after a restart, a submission moves the epoch only forward, the
/// floor is raised and never lowered under the application role's grants
/// alone, and a signature never put in force is no floor.
///
/// # Running them
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-shared --lib -- --ignored pg_integration
/// ```
///
/// The arrangement of policy-engine's `pg_integration`: a fresh schema per
/// test, the reference DDL's `CREATE TABLE` and `CREATE INDEX` statements
/// applied into it, plus the two `ALTER`s that add `tenants.policy_set_epoch`
/// and `tenants.whitelist_pubkey` (columns no `CREATE TABLE` declares),
/// dropped afterwards. Every test is `#[ignore]`, and `it_actually_ran` fails
/// when no database is configured. The test under the grants needs a
/// superuser: it creates a role, and drops it.
#[cfg(test)]
mod pg_integration {
    use super::{
        claim_signed_by_key_in_force, claim_still_in_force, epoch_in_force, key_thumbprint, load_signable,
        load_signable_policy, load_verified, load_verified_signed, put_in_force, raise_floor, recorded_floors,
        signature_state, LoadError, PutInForce, POLICY_SIGNATURE_INSERT,
    };
    use crate::kms_client::EncryptingMockKmsClient;
    use crate::measurement::Measurement;
    use crate::policy_set::{set_signing_input, PolicySetError, SignablePolicy};
    use crate::policy_whitelist::{serialize, to_hex, FORMAT_LENGTH_PREFIXED};
    use crate::types::SignedPolicyClaim;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use sqlx::postgres::PgPoolOptions;
    use sqlx::PgPool;
    use uuid::Uuid;

    const ENV_URL: &str = "OCCAM_TEST_DATABASE_URL";
    const SCHEMA: &str = crate::schema_fixture::SCHEMA;
    const REGION: &str = "eu-west-gra";
    /// The column the release reads and the one the key chain is held to, as
    /// the migration's CREATE TABLE writes them.
    const COLUMNS: [&str; 2] = ["    policy_set_epoch bigint DEFAULT 0 NOT NULL,", "    whitelist_pubkey bytea,"];
    /// The tables a load and a submission touch: the role under test holds
    /// the grants of the three services' roles that load or submit a set on
    /// these (their union), and nothing else.
    const GRANTED_TABLES: [&str; 5] =
        ["tenants", "policies", "whitelist_keys", "policy_set_signatures", "policy_set_epoch_floor"];

    fn url() -> Option<String> {
        match std::env::var(ENV_URL) {
            Ok(u) if !u.trim().is_empty() => Some(u),
            _ => {
                println!("SKIPPED: {ENV_URL} is not set, so this test executed no SQL at all.");
                None
            }
        }
    }

    fn ddl() -> Vec<String> {
        crate::schema_fixture::ddl(SCHEMA)
    }

    async fn fixture(url: &str) -> (PgPool, String) {
        let schema = format!("occam_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(url)
            .await
            .expect("the database accepts a connection");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("creating a schema");
        admin.close().await;

        let on_connect = schema.clone();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let schema = on_connect.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public")))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection");
        let current: (String,) = sqlx::query_as("SELECT current_schema()")
            .fetch_one(&pool)
            .await
            .expect("current_schema()");
        assert_eq!(current.0, schema, "search_path did not take - refusing to apply DDL");
        for stmt in &ddl() {
            sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        (pool, schema)
    }

    async fn teardown(pool: PgPool, schema: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA IF EXISTS {schema} CASCADE")))
            .execute(&pool)
            .await
            .expect("dropping the schema");
        pool.close().await;
    }

    /// A tenant at policy-set epoch `epoch`.
    async fn a_tenant(pool: &PgPool, epoch: i64) -> Uuid {
        let id = Uuid::new_v4();
        let suffix = id.simple().to_string();
        sqlx::query(concat!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref, policy_set_epoch) ",
            "VALUES ($1, $2, $3, $4, $5, $6)"
        ))
        .bind(id)
        .bind(format!("t-{suffix}"))
        .bind(REGION)
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .bind(epoch)
        .execute(pool)
        .await
        .expect("the tenants INSERT matches the tenants table");
        id
    }

    /// A format-3 policy whose MRENCLAVE list is one measurement of `byte`.
    async fn a_policy(pool: &PgPool, kms: &EncryptingMockKmsClient, tenant_id: Uuid, name: &str, byte: u8) -> Uuid {
        let mrenclave = serialize(&[Measurement::from([byte; 48])]);
        let mrsigner = serialize(&[]);
        // Sealed bound to the row, as the writers seal (S-DBAD).
        let id = Uuid::new_v4();
        let row = crate::column_binding::tenant_row(tenant_id, id);
        let mrenclave_enc = crate::column_binding::seal_for_tenant(
            kms, tenant_id, REGION, crate::column_binding::POLICIES_MRENCLAVE_WHITELIST, &row, &mrenclave,
        )
        .await
        .expect("sealing succeeds");
        let mrsigner_enc = crate::column_binding::seal_for_tenant(
            kms, tenant_id, REGION, crate::column_binding::POLICIES_MRSIGNER_WHITELIST, &row, &mrsigner,
        )
        .await
        .expect("sealing succeeds");
        sqlx::query(concat!(
            "INSERT INTO policies (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, ",
            "mrsigner_whitelist_enc, whitelist_format, created_by) ",
            "VALUES ($1, $2, $3, ARRAY['SEV_SNP'], $4, $5, $6, 'test')"
        ))
        .bind(id)
        .bind(tenant_id)
        .bind(name)
        .bind(&mrenclave_enc)
        .bind(&mrsigner_enc)
        .bind(FORMAT_LENGTH_PREFIXED)
        .execute(pool)
        .await
        .expect("the policies INSERT matches the policies table");
        id
    }

    /// The schema's guard of lot B300-07/08 (the `DO` block that stops the
    /// replay on a policy this build cannot read) refuses exactly the rows
    /// the readers refuse: `policy_rules::parse_tee_type` on each TEE type,
    /// `GpuColumns::from_row` then `policy_rules::gpu_policy_of`, and, on
    /// every row whether it has a GPU part or not, what api-gw reads there:
    /// `GpuIsolationKind::parse_str` on each isolation mode (its
    /// `to_response`, which answers 500 on a mode it cannot read, the whole
    /// listing with it) and `policy_rules::parse_gpu_model` on each model
    /// (its `PUT`, which answers 400, so that a policy written back as read
    /// is refused). Each row is alone in the table when the block runs, so a
    /// refusal names it.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_schema_guard_refuses_what_the_reader_refuses() {
        // (tee_types, (gpu_required, gpu_constrained), models, isolation, driver, firmwares)
        type Case = (&'static [&'static str], (bool, bool), &'static [&'static str], &'static [&'static str], Option<&'static str>, &'static [&'static str]);
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let tenant_id = a_tenant(&pool, 0).await;
        let guard = schema_guard();

        let gpu = |required: bool, constrained: bool| (required, constrained);
        let cases: Vec<Case> = vec![
            (&["SEV_SNP"], gpu(false, false), &[], &[], None, &[]),
            (&["sev_snp", " TDX "], gpu(false, false), &[], &[], None, &[]),
            (&["NVIDIA_H100_CC"], gpu(false, false), &[], &[], None, &[]),
            (&["SEV_SNP", "NVIDIA_B200_CC"], gpu(false, false), &[], &[], None, &[]),
            (&["NVIDIA-H200-CC"], gpu(false, false), &[], &[], None, &[]),
            (&["SGX"], gpu(false, false), &[], &[], None, &[]),
            (&[""], gpu(false, false), &[], &[], None, &[]),
            (&["AMD_MI300X", "NVIDIA_B300_CC", "TDX_WITH_NVIDIA_GPU", "SEV_SNP_WITH_NVIDIA_GPU"], gpu(false, false), &[], &[], None, &[]),
            (&["SEV_SNP"], gpu(true, false), &["B300"], &[], None, &[]),
            (&["SEV_SNP"], gpu(true, false), &[" b300 "], &[], None, &[]),
            (&["SEV_SNP"], gpu(true, false), &["H100"], &[], None, &[]),
            (&["SEV_SNP"], gpu(false, true), &["MI300X"], &[], None, &[]),
            (&["SEV_SNP"], gpu(false, false), &["H100"], &["mig"], Some("r550"), &["xyz"]),
            // A CPU policy: its models and modes are still read by api-gw,
            // its versions by nothing.
            (&["SEV_SNP"], gpu(false, false), &[], &["MIG"], None, &[]),
            (&["TDX"], gpu(false, false), &[], &["passthrough"], None, &[]),
            (&["SEV_SNP"], gpu(false, false), &["H100"], &[], None, &[]),
            (&["SEV_SNP"], gpu(false, false), &["MI300X"], &[], None, &[]),
            (&["SEV_SNP"], gpu(false, false), &[" b300 "], &["Dedicated", "MultiGpu"], None, &[]),
            (&["SEV_SNP"], gpu(false, false), &[], &[], Some("r550"), &["xyz"]),
            (&["SEV_SNP"], gpu(true, false), &[], &["dedicated", "multi_gpu", "Multi-GPU", "MULTI GPU"], None, &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &["mig"], None, &[]),
            (&["SEV_SNP"], gpu(false, true), &[], &["MIG"], None, &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &["passthrough"], None, &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("595.58.03"), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("595"), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("1.2.3.4"), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("1.2.3.4.5"), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("r550"), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("1234567890"), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("595.58."), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some(""), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], Some("595.58.03 "), &[]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], None, &["97.00.82.00.0F", "96.00.5e.00.01"]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], None, &["1.2.3.4.5.6"]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], None, &["1.2.3.4.5.6.7"]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], None, &["123456789"]),
            (&["SEV_SNP"], gpu(true, false), &[], &[], None, &["0x97"]),
            (&["SEV_SNP"], gpu(false, true), &[], &[], None, &["g7"]),
        ];
        let mut refusals = 0;
        for (tee_types, (required, constrained), models, isolation, driver, firmwares) in &cases {
            sqlx::query("DELETE FROM policies").execute(&pool).await.expect("empties the table");
            let id = Uuid::new_v4();
            sqlx::query(concat!(
                "INSERT INTO policies (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, ",
                "mrsigner_whitelist_enc, created_by, gpu_required, gpu_constrained, gpu_allowed_models, ",
                "gpu_isolation_modes, gpu_min_driver_version, gpu_allowed_firmwares) ",
                "VALUES ($1, $2, 'p', $3, '\\x00', '\\x00', 'test', $4, $5, $6, $7, $8, $9)"
            ))
            .bind(id)
            .bind(tenant_id)
            .bind(tee_types.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .bind(required)
            .bind(constrained)
            .bind(models.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .bind(isolation.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .bind(driver)
            .bind(firmwares.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .execute(&pool)
            .await
            .expect("the row is stored");
            let row = sqlx::query("SELECT * FROM policies WHERE id = $1").bind(id).fetch_one(&pool).await.expect("the row");
            let columns = crate::policy_rules::GpuColumns::from_row(&row).expect("its GPU columns");
            let reader_refuses = tee_types.iter().any(|t| crate::policy_rules::parse_tee_type(t).is_err())
                || crate::policy_rules::gpu_policy_of(&columns).is_err()
                || columns
                    .isolation_modes
                    .iter()
                    .flatten()
                    .any(|k| crate::types::GpuIsolationKind::parse_str(k).is_none())
                || columns
                    .allowed_models
                    .iter()
                    .flatten()
                    .any(|m| crate::policy_rules::parse_gpu_model(m).is_none());
            let guard_refuses = match sqlx::raw_sql(guard).execute(&pool).await {
                Ok(_) => false,
                Err(e) => {
                    let text = e.to_string();
                    assert!(text.contains("lot B300-07/08") && text.contains(&id.to_string()), "{text}");
                    true
                }
            };
            assert_eq!(
                guard_refuses, reader_refuses,
                "{tee_types:?} required={required} constrained={constrained} {models:?} {isolation:?} {driver:?} {firmwares:?}"
            );
            refusals += usize::from(guard_refuses);
        }
        assert!(refusals > 10 && refusals < cases.len() - 5, "{refusals} of {} refused", cases.len());
        teardown(pool, &schema).await;
    }

    /// The deploy's guard of B300-07/08, between its two marker lines in
    /// `deployment/control-plane/lib/policy-readability-guard.sql`, which
    /// `check_stored_policies_readable` runs first, read-only.
    fn schema_guard() -> &'static str {
        const FILE: &str = include_str!("../../../deployment/control-plane/lib/policy-readability-guard.sql");
        let marker = FILE.find("-- BEGIN policy-readability-guard").expect("the guard's first marker");
        let start = marker + FILE[marker..].find('\n').expect("its line") + 1;
        let end = start + FILE[start..].find("-- END policy-readability-guard").expect("its last marker");
        let guard = FILE[start..end].trim();
        assert!(guard.starts_with("DO $$") && guard.ends_with("$$;"), "{guard}");
        assert!(guard.contains("RAISE EXCEPTION 'lot B300-07/08"), "{guard}");
        guard
    }

    /// The guard runs before the deploy changes anything, so it meets the
    /// databases of before: one without `policies` (a new database),
    /// which it passes, and one whose `policies` predates the lot's
    /// `gpu_constrained`, which it reads, refusing what the reader refuses.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_schema_guard_reads_a_database_of_before() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let guard = schema_guard();

        let empty = format!("occam_it_empty_{}", Uuid::new_v4().simple());
        let mut conn = pool.acquire().await.expect("a connection");
        for statement in [format!("CREATE SCHEMA {empty}"), format!("SET search_path TO {empty}")] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement)).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        let on_nothing = sqlx::raw_sql(guard).execute(&mut *conn).await;
        // A view named `policies`, which the owner of a schema could put
        // there, is not read.
        sqlx::query("CREATE VIEW policies AS SELECT 1 AS planted").execute(&mut *conn).await.expect("a view");
        let on_a_view = sqlx::raw_sql(guard).execute(&mut *conn).await;
        // The same for `enclaves`, alone in that schema.
        sqlx::query("DROP VIEW policies").execute(&mut *conn).await.expect("the view dropped");
        sqlx::query("CREATE VIEW enclaves AS SELECT 1 AS planted").execute(&mut *conn).await.expect("a view");
        let on_an_enclaves_view = sqlx::raw_sql(guard).execute(&mut *conn).await;
        for statement in [format!("SET search_path TO {schema}, public"), format!("DROP SCHEMA {empty} CASCADE")] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement)).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        drop(conn);
        on_nothing.expect("the guard passes a database without policies");
        let text = on_a_view.expect_err("a view named policies is refused").to_string();
        assert!(text.contains("policies is not a table"), "{text}");
        let text = on_an_enclaves_view.expect_err("a view named enclaves is refused").to_string();
        assert!(text.contains("enclaves is not a table"), "{text}");

        sqlx::query("ALTER TABLE policies DROP COLUMN gpu_constrained").execute(&pool).await.expect("the schema of before");
        let tenant_id = a_tenant(&pool, 0).await;
        let insert = |models: &'static [&'static str]| {
            let id = Uuid::new_v4();
            let pool = pool.clone();
            async move {
                sqlx::query(concat!(
                    "INSERT INTO policies (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, ",
                    "mrsigner_whitelist_enc, created_by, gpu_required, gpu_allowed_models) ",
                    "VALUES ($1, $2, $3, '{SEV_SNP}', '\\x00', '\\x00', 'test', TRUE, $4)"
                ))
                .bind(id)
                .bind(tenant_id)
                .bind(id.simple().to_string())
                .bind(models.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .execute(&pool)
                .await
                .expect("the row is stored");
                id
            }
        };
        insert(&["B300"]).await;
        sqlx::raw_sql(guard).execute(&pool).await.expect("a readable row of before passes");
        let unreadable = insert(&["H100"]).await;
        let text = sqlx::raw_sql(guard).execute(&pool).await.expect_err("an H100 row of before is refused").to_string();
        assert!(text.contains("lot B300-07/08") && text.contains(&unreadable.to_string()), "{text}");
        teardown(pool, &schema).await;
    }

    /// An enclave recorded under a TEE type the schema's CHECK no longer lists
    /// (lot B300-07/08 removed four) is refused by the deploy's guard, named,
    /// before anything is applied. The guard refuses exactly the rows the
    /// migration's own `enclaves_tee_type_check` refuses, added back here
    /// to a table without it, then rolled back.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_schema_guard_refuses_an_enclave_the_check_refuses() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let guard = schema_guard();
        let enclaves = crate::schema_fixture::create_table(SCHEMA, "enclaves");
        let check = enclaves
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("CONSTRAINT enclaves_tee_type_check CHECK "))
            .expect("the migration's CHECK on the TEE type");
        let readd = format!("ALTER TABLE enclaves ADD {}", check.trim_end_matches(','));
        let tenant_id = a_tenant(&pool, 0).await;
        // The database of before, whose CHECK admitted the four.
        sqlx::query("ALTER TABLE enclaves DROP CONSTRAINT IF EXISTS enclaves_tee_type_check")
            .execute(&pool)
            .await
            .expect("the CHECK of before");

        let cases: [(&str, bool); 11] = [
            ("SEV_SNP", false),
            ("TDX", false),
            ("NVIDIA_B300_CC", false),
            ("AMD_MI300X", false),
            ("SEV_SNP_WITH_NVIDIA_GPU", false),
            ("TDX_WITH_NVIDIA_GPU", false),
            ("NVIDIA_H100_CC", true),
            ("NVIDIA_H200_CC", true),
            ("NVIDIA_B100_CC", true),
            ("NVIDIA_B200_CC", true),
            // No CHECK of before admitted it; the CHECK compares exactly, and
            // so does the guard.
            ("sev_snp", true),
        ];
        for (tee_type, refused) in cases {
            sqlx::query("DELETE FROM enclaves").execute(&pool).await.expect("empties the table");
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status) \
                 VALUES ($1, $2, $3, $4, $5, 'revoked')",
            )
            .bind(id)
            .bind(tenant_id)
            .bind(format!("N_{}", id.simple()))
            .bind(REGION)
            .bind(tee_type)
            .execute(&pool)
            .await
            .expect("the row is stored");
            let mut tx = pool.begin().await.expect("a transaction");
            let check_refuses = sqlx::raw_sql(sqlx::AssertSqlSafe(&*readd)).execute(&mut *tx).await.is_err();
            tx.rollback().await.expect("rolled back");
            let guard_refuses = match sqlx::raw_sql(guard).execute(&pool).await {
                Ok(_) => false,
                Err(e) => {
                    let text = e.to_string();
                    assert!(
                        text.contains("lot B300-07/08")
                            && text.contains("these enclaves")
                            && text.contains(&id.to_string())
                            && text.contains("revoke then delete the enclaves"),
                        "{text}"
                    );
                    true
                }
            };
            assert_eq!(check_refuses, refused, "{tee_type}: the schema's CHECK");
            assert_eq!(guard_refuses, refused, "{tee_type}: the guard");
        }
        teardown(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn it_actually_ran() {
        assert!(
            std::env::var(ENV_URL).is_ok_and(|u| !u.trim().is_empty()),
            "{ENV_URL} is not set: every other test in this module passes without executing SQL"
        );
    }

    /// The release's two reads cross real rows: the one policy is the row the
    /// whole set reads, another tenant's id reads as no policy, the epoch is
    /// the tenant's, a missing tenant is not a transient fault, and a
    /// retirement written to the row reaches the claim check.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_release_reads_the_row_the_signed_set_reads() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = EncryptingMockKmsClient::new();
        let tenant = a_tenant(&pool, 7).await;
        let other = a_tenant(&pool, 3).await;
        let prod = a_policy(&pool, &kms, tenant, "prod", 0x5a).await;
        a_policy(&pool, &kms, tenant, "staging", 0x5b).await;
        let foreign = a_policy(&pool, &kms, other, "prod", 0x5c).await;

        let set = load_signable(&pool, &kms, tenant, REGION).await.expect("the set loads");
        let from_set = set
            .iter()
            .find(|(id, _)| *id == prod)
            .map(|(_, p)| p.clone())
            .expect("prod is in the set");
        let one = load_signable_policy(&pool, &kms, tenant, REGION, prod).await.expect("the row loads");
        assert_eq!(one.as_ref(), Some(&from_set), "the release reads the policy differently from the set");
        let theirs = load_signable_policy(&pool, &kms, tenant, REGION, foreign).await.expect("the query runs");
        assert!(theirs.is_none(), "another tenant's policy was read as this tenant's");

        assert_eq!(epoch_in_force(&pool, tenant).await.expect("the epoch reads"), 7);
        let missing = epoch_in_force(&pool, Uuid::new_v4()).await.expect_err("no such tenant");
        assert!(!missing.is_transient(), "{missing}");

        let claim = SignedPolicyClaim {
            id: prod,
            name: "prod".to_owned(),
            digest: to_hex(&crate::policy_set::policy_digest(&from_set).expect("encodes")),
            set_epoch: 7,
            signer: "thumbprint".to_owned(),
        };
        assert!(claim_still_in_force(&claim, 7, one.as_ref()));
        sqlx::query("UPDATE policies SET retired_at = NOW() WHERE id = $1")
            .bind(prod)
            .execute(&pool)
            .await
            .expect("retiring the row");
        let retired = load_signable_policy(&pool, &kms, tenant, REGION, prod).await.expect("the row loads");
        assert!(retired.as_ref().is_some_and(|p| p.retired), "the retirement was not read");
        assert!(!claim_still_in_force(&claim, 7, retired.as_ref()), "a retired row is still in force");

        teardown(pool, &schema).await;
    }

    // ── The recorded floor (2026-10-06) ─────────────────────────────────────

    /// The tenant's signing key in these tests.
    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x42; 32]).expect("a scalar")
    }

    fn sec1(key: &SigningKey) -> Vec<u8> {
        key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// The GRANT statements that give `role` what the roles of api-gw,
    /// enrollment-svc and policy-engine hold on [`GRANTED_TABLES`], their
    /// union.
    fn grant_lines(role: &str) -> Vec<String> {
        GRANTED_TABLES
            .iter()
            .map(|table| {
                let mut held = std::collections::BTreeSet::new();
                for service in ["occam_api_gw", "occam_enrollment", "occam_policy"] {
                    held.extend(crate::schema_fixture::granted(SCHEMA, service, table));
                }
                assert!(!held.is_empty(), "the migration grants nothing on {table}");
                format!("GRANT {} ON TABLE {table} TO {role}", held.into_iter().collect::<Vec<_>>().join(","))
            })
            .collect()
    }

    /// The fixture applies the two `tenants` columns as the migration writes
    /// them, and the role of the tests under the grants holds the floor's
    /// two privileges. Runs without a database.
    #[test]
    fn the_fixture_is_the_schemas_own_text() {
        let applied = ddl();
        let tenants = applied.iter().find(|s| s.starts_with("CREATE TABLE tenants (")).expect("the tenants table");
        for column in COLUMNS {
            assert!(tenants.lines().any(|l| l == column), "the fixture does not apply {column}");
        }
        assert!(grant_lines("r").contains(&"GRANT INSERT,SELECT ON TABLE policy_set_epoch_floor TO r".to_owned()), "{:?}", grant_lines("r"));
    }

    /// A tenant at epoch 0 that has registered `key`: the first link of its
    /// chain, and the column held to it.
    async fn a_signing_tenant(pool: &PgPool, key: &SigningKey) -> Uuid {
        let tenant = a_tenant(pool, 0).await;
        let public = sec1(key);
        sqlx::query("INSERT INTO whitelist_keys (tenant_id, key_epoch, pubkey) VALUES ($1, 1, $2)")
            .bind(tenant)
            .bind(&public)
            .execute(pool)
            .await
            .expect("the first link of the key chain");
        sqlx::query("UPDATE tenants SET whitelist_pubkey = $1 WHERE id = $2")
            .bind(&public)
            .bind(tenant)
            .execute(pool)
            .await
            .expect("the key column");
        tenant
    }

    /// S-LOW1212 (X-c56b894219 of the core security audit of 2026-12-12):
    /// the release's signer check against real rows. A claim signed by the
    /// tenant's first key holds while that key is in force; once the chain
    /// rotates to a second key (a link signed by the first, the column moved
    /// with it), the key [`signature_state`] reads is the second, and the
    /// claim the first key signed holds no more, while one the second signed
    /// does. A tenant without a key holds no claim.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_a_rotated_key_ends_the_claims_its_predecessor_signed() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let first = signing_key();
        let second = SigningKey::from_slice(&[0x43; 32]).expect("a scalar");
        let tenant = a_signing_tenant(&pool, &first).await;
        let claim_of = |key: &SigningKey| SignedPolicyClaim {
            id: Uuid::new_v4(),
            name: "prod".to_owned(),
            digest: "00".repeat(32),
            set_epoch: 1,
            signer: key_thumbprint(&sec1(key)).expect("a P-256 point"),
        };
        let (by_first, by_second) = (claim_of(&first), claim_of(&second));

        let before = signature_state(&pool, tenant).await.expect("the state reads").public_key;
        assert!(claim_signed_by_key_in_force(&by_first, before.as_deref()), "the key in force refused its own claim");
        assert!(!claim_signed_by_key_in_force(&by_second, before.as_deref()), "another key's claim held");

        let message = crate::whitelist_integrity::key_rotation_signing_input(tenant, 2, &sec1(&first), &sec1(&second));
        let rotation: Signature = first.sign(&message);
        sqlx::query("INSERT INTO whitelist_keys (tenant_id, key_epoch, pubkey, rotation_signature) VALUES ($1, 2, $2, $3)")
            .bind(tenant)
            .bind(sec1(&second))
            .bind(rotation.to_bytes().to_vec())
            .execute(&pool)
            .await
            .expect("the rotation's link");
        sqlx::query("UPDATE tenants SET whitelist_pubkey = $1 WHERE id = $2")
            .bind(sec1(&second))
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("the key column");
        let after = signature_state(&pool, tenant).await.expect("the state reads").public_key;
        assert_eq!(after.as_deref(), Some(sec1(&second).as_slice()), "the rotation was not read");
        assert!(!claim_signed_by_key_in_force(&by_first, after.as_deref()), "a claim of the retired key still holds");
        assert!(claim_signed_by_key_in_force(&by_second, after.as_deref()), "the new key's claim refused");

        let keyless = a_tenant(&pool, 0).await;
        let none = signature_state(&pool, keyless).await.expect("the state reads").public_key;
        assert!(!claim_signed_by_key_in_force(&by_first, none.as_deref()), "a tenant without a key held a claim");

        teardown(pool, &schema).await;
    }

    /// One measurement of `byte`, sealed as `policy`'s MRENCLAVE list,
    /// bound to its row (S-DBAD).
    async fn sealed_list(kms: &EncryptingMockKmsClient, tenant: Uuid, policy: Uuid, byte: u8) -> Vec<u8> {
        let row = crate::column_binding::tenant_row(tenant, policy);
        crate::column_binding::seal_for_tenant(
            kms,
            tenant,
            REGION,
            crate::column_binding::POLICIES_MRENCLAVE_WHITELIST,
            &row,
            &serialize(&[Measurement::from([byte; 48])]),
        )
        .await
        .expect("sealing succeeds")
    }

    /// The policy's MRENCLAVE list, as stored.
    async fn stored_whitelist(pool: &PgPool, policy: Uuid) -> Result<Vec<u8>, String> {
        sqlx::query_scalar("SELECT mrenclave_whitelist_enc FROM policies WHERE id = $1")
            .bind(policy)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("reading the whitelist: {e}"))
    }

    /// Store `whitelist` as the policy's MRENCLAVE list.
    async fn write_whitelist(pool: &PgPool, policy: Uuid, whitelist: &[u8]) -> Result<(), String> {
        sqlx::query("UPDATE policies SET mrenclave_whitelist_enc = $1 WHERE id = $2")
            .bind(whitelist)
            .bind(policy)
            .execute(pool)
            .await
            .map(drop)
            .map_err(|e| format!("writing the whitelist: {e}"))
    }

    /// The tenant's policies as stored, as it signs them.
    async fn signable(pool: &PgPool, kms: &EncryptingMockKmsClient, tenant: Uuid) -> Result<Vec<SignablePolicy>, String> {
        load_signable(pool, kms, tenant, REGION)
            .await
            .map(|set| set.into_iter().map(|(_, p)| p).collect())
            .map_err(|e| format!("loading the set: {e}"))
    }

    /// The tenant's policies as stored, signed at `epoch` with `key`: the
    /// signature and the policy count a submission carries.
    async fn signed_at(
        pool: &PgPool,
        kms: &EncryptingMockKmsClient,
        key: &SigningKey,
        tenant: Uuid,
        epoch: i64,
    ) -> Result<(Vec<u8>, i32), String> {
        let set = signable(pool, kms, tenant).await?;
        let input = set_signing_input(tenant, epoch, &set).map_err(|e| e.to_string())?;
        let signature: Signature = key.sign(&input);
        Ok((signature.to_bytes().to_vec(), i32::try_from(set.len()).unwrap_or(i32::MAX)))
    }

    /// Sign the stored set at `epoch` and submit it as `POST
    /// /policies/signature` does: through [`put_in_force`], the route's own
    /// statements.
    async fn submit(
        pool: &PgPool,
        kms: &EncryptingMockKmsClient,
        key: &SigningKey,
        tenant: Uuid,
        epoch: i64,
    ) -> Result<PutInForce, String> {
        let (signature, count) = signed_at(pool, kms, key, tenant, epoch).await?;
        put_in_force(pool, tenant, epoch, &signature, count)
            .await
            .map_err(|e| format!("submitting {epoch}: {e}"))
    }

    /// Put `epoch` in force as a build before 2026-10-06 did: the signature
    /// and the epoch in one transaction, with no floor and no forward-only
    /// condition. The older statements, copied on purpose: they are what such
    /// a build left behind.
    async fn put_in_force_as_before(
        pool: &PgPool,
        kms: &EncryptingMockKmsClient,
        key: &SigningKey,
        tenant: Uuid,
        epoch: i64,
    ) -> Result<(), String> {
        let (signature, count) = signed_at(pool, kms, key, tenant, epoch).await?;
        let mut tx = pool.begin().await.map_err(|e| format!("a transaction: {e}"))?;
        sqlx::query(POLICY_SIGNATURE_INSERT)
            .bind(tenant)
            .bind(epoch)
            .bind(&signature)
            .bind(count)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("storing the signature at {epoch}: {e}"))?;
        sqlx::query("UPDATE tenants SET policy_set_epoch = $1 WHERE id = $2")
            .bind(epoch)
            .bind(tenant)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("putting {epoch} in force: {e}"))?;
        tx.commit().await.map_err(|e| format!("committing {epoch}: {e}"))
    }

    /// What a writer of the database does to replay an older signed set: the
    /// epoch in force written back, and the row as that set covered it.
    async fn put_back(pool: &PgPool, tenant: Uuid, epoch: i64, policy: Uuid, whitelist: &[u8]) -> Result<(), String> {
        sqlx::query("UPDATE tenants SET policy_set_epoch = $1 WHERE id = $2")
            .bind(epoch)
            .bind(tenant)
            .execute(pool)
            .await
            .map_err(|e| format!("writing the epoch back to {epoch}: {e}"))?;
        write_whitelist(pool, policy, whitelist).await
    }

    /// The tenant's recorded floor, `None` when none.
    async fn floor_of(pool: &PgPool, tenant: Uuid) -> Result<Option<i64>, String> {
        sqlx::query_scalar("SELECT max(epoch) FROM policy_set_epoch_floor WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("reading the floor: {e}"))
    }

    /// The tenant's epoch in force, as stored.
    async fn stored_epoch(pool: &PgPool, tenant: Uuid) -> Result<i64, String> {
        sqlx::query_scalar("SELECT policy_set_epoch FROM tenants WHERE id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("reading the epoch in force: {e}"))
    }

    /// How many signatures are stored for the tenant at `epoch`.
    async fn signatures_at(pool: &PgPool, tenant: Uuid, epoch: i64) -> Result<i64, String> {
        sqlx::query_scalar("SELECT count(*) FROM policy_set_signatures WHERE tenant_id = $1 AND epoch = $2")
            .bind(tenant)
            .bind(epoch)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("counting the signatures at {epoch}: {e}"))
    }

    /// The defect of S-FLOOR. Epoch 1, then epoch 2 over another measurement,
    /// each submitted through the route's statements; then a writer of the
    /// database puts epoch 1 back with the row it covered, so the signature
    /// stored at 1 verifies again. `load_verified` keeps nothing between
    /// calls - each call is a process just started - and until 2026-10-06 it
    /// returned the older set. The floor recorded at 2 refuses it, naming the
    /// rollback, and so does the epoch a release reads.
    ///
    /// To watch it fail: drop the floor check from `to_verify`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn an_older_signed_set_put_back_is_refused_after_a_restart() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = EncryptingMockKmsClient::new();
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        let prod = a_policy(&pool, &kms, tenant, "prod", 0x61).await;
        let first = submit(&pool, &kms, &key, tenant, 1).await.expect("epoch 1 submitted");
        assert_eq!(first, PutInForce::InForce);
        assert_eq!(load_verified(&pool, &kms, tenant, REGION).await.expect("epoch 1 verifies").epoch, 1);

        let at_one = stored_whitelist(&pool, prod).await.expect("the row at 1");
        let moved = sealed_list(&kms, tenant, prod, 0x62).await;
        write_whitelist(&pool, prod, &moved).await.expect("the tenant's change");
        let second = submit(&pool, &kms, &key, tenant, 2).await.expect("epoch 2 submitted");
        assert_eq!(second, PutInForce::InForce);
        assert_eq!(load_verified(&pool, &kms, tenant, REGION).await.expect("epoch 2 verifies").epoch, 2);
        assert_eq!(recorded_floors(&pool).await.expect("the floors read"), vec![(tenant, 2)]);

        put_back(&pool, tenant, 1, prod, &at_one).await.expect("the writer's rollback");
        let refused = load_verified(&pool, &kms, tenant, REGION)
            .await
            .expect_err("the older signed set was loaded after a restart");
        assert!(
            matches!(refused, LoadError::Invalid(PolicySetError::Rollback { seen: 2, offered: 1 })),
            "{refused}"
        );
        let release = epoch_in_force(&pool, tenant).await.expect_err("a release read the older epoch");
        assert!(
            matches!(release, LoadError::Invalid(PolicySetError::Rollback { seen: 2, offered: 1 })),
            "{release}"
        );
        assert!(!release.is_transient(), "{release}");
        assert!(signature_state(&pool, tenant).await.expect("the state reads").below_floor());

        teardown(pool, &schema).await;
    }

    /// K8S-5b: a row's `k8s_allowlist` loads as the bytes stored and a NULL as
    /// none, the set signed over them verifies, `load_verified_signed` hands
    /// back the very signature stored, and the column changed by a writer of
    /// the database after the signature makes the load fail.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn an_allowlist_row_loads_as_stored() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = EncryptingMockKmsClient::new();
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        let with = a_policy(&pool, &kms, tenant, "image-0123456789ab", 0x71).await;
        a_policy(&pool, &kms, tenant, "prod", 0x72).await;
        let allowlist = br#"{"schema":"occam-k8s-allowlist/v1"}"#.to_vec();
        sqlx::query("UPDATE policies SET k8s_allowlist = $1 WHERE id = $2")
            .bind(&allowlist)
            .bind(with)
            .execute(&pool)
            .await
            .expect("the column is stored");
        let mut set = signable(&pool, &kms, tenant).await.expect("the set loads");
        set.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(set[0].k8s_allowlist, allowlist);
        assert!(set[1].k8s_allowlist.is_empty(), "NULL is none");

        assert_eq!(submit(&pool, &kms, &key, tenant, 1).await.expect("submitted"), PutInForce::InForce);
        let stored: Vec<u8> = sqlx::query_scalar("SELECT signature FROM policy_set_signatures WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("the signature stored");
        let (loaded, signature) = load_verified_signed(&pool, &kms, tenant, REGION).await.expect("epoch 1 verifies");
        assert_eq!(signature, stored);
        assert_eq!(loaded.epoch, 1);

        sqlx::query("UPDATE policies SET k8s_allowlist = NULL WHERE id = $1")
            .bind(with)
            .execute(&pool)
            .await
            .expect("the writer clears it");
        let refused = load_verified(&pool, &kms, tenant, REGION).await.expect_err("a cleared allowlist verified");
        assert!(matches!(refused, LoadError::Invalid(PolicySetError::SignatureMismatch)), "{refused}");

        teardown(pool, &schema).await;
    }

    /// TCB-POSTURE P8: a row's posture requirement loads as stored (the
    /// default `none` for a row that names none), the set signed over it
    /// verifies, the requirement cleared by a writer of the database after
    /// the signature makes the load fail, and a pair the one reading refuses
    /// fails the load.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_tcb_posture_p8_a_posture_requirement_loads_as_stored() {
        use crate::tcb_posture_requirement::TcbPostureRequirement;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = EncryptingMockKmsClient::new();
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        let with = a_policy(&pool, &kms, tenant, "prod", 0x73).await;
        a_policy(&pool, &kms, tenant, "canary", 0x74).await;
        sqlx::query(
            "UPDATE policies SET tcb_posture_required = 'advisories', \
             tcb_posture_advisories = ARRAY['INTEL-SA-01036','AMD-SB-3059'] WHERE id = $1",
        )
        .bind(with)
        .execute(&pool)
        .await
        .expect("the columns are stored");
        let mut set = signable(&pool, &kms, tenant).await.expect("the set loads");
        set.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(set[0].tcb_posture, TcbPostureRequirement::None, "a row naming none is none");
        assert_eq!(
            set[1].tcb_posture,
            TcbPostureRequirement::Advisories(vec!["AMD-SB-3059".to_owned(), "INTEL-SA-01036".to_owned()])
        );
        assert_eq!(submit(&pool, &kms, &key, tenant, 1).await.expect("submitted"), PutInForce::InForce);
        assert!(load_verified(&pool, &kms, tenant, REGION).await.is_ok(), "the signed requirement verifies");

        sqlx::query("UPDATE policies SET tcb_posture_required = 'none', tcb_posture_advisories = '{}' WHERE id = $1")
            .bind(with)
            .execute(&pool)
            .await
            .expect("the writer clears it");
        let refused = load_verified(&pool, &kms, tenant, REGION).await.expect_err("a cleared requirement verified");
        assert!(matches!(refused, LoadError::Invalid(PolicySetError::SignatureMismatch)), "{refused}");

        // The schema's CHECK refuses an inconsistent pair; a superuser
        // dropping it is refused by the one reading at load.
        sqlx::query("ALTER TABLE policies DROP CONSTRAINT IF EXISTS policies_tcb_posture_check")
            .execute(&pool)
            .await
            .expect("the CHECK dropped by the superuser");
        sqlx::query("UPDATE policies SET tcb_posture_required = 'current', tcb_posture_advisories = ARRAY['X'] WHERE id = $1")
            .bind(with)
            .execute(&pool)
            .await
            .expect("an inconsistent pair written");
        let refused = signable(&pool, &kms, tenant).await.expect_err("an inconsistent pair loaded");
        assert!(refused.contains("TCB posture requirement"), "{refused}");

        teardown(pool, &schema).await;
    }

    /// A submission moves the epoch only forward, in its own transaction
    /// (2026-10-06).
    ///
    /// Two submissions of one tenant that read the same epoch in force race,
    /// and the slower one, at the lower epoch, must not put it back below the
    /// floor the faster one recorded: every load would then refuse the
    /// tenant's own set as a rollback. The race is played here in order.
    /// Epoch 3 is in force, put there by an older build, with no floor: a
    /// submission at 2 is overtaken and writes nothing - no signature, no
    /// epoch, no floor. A floor at 6, above the epoch in force: a submission
    /// at 5 is overtaken too. At 7 the submission is put in force with its
    /// floor, and loads.
    ///
    /// To watch it fail: drop either condition from `PUT_IN_FORCE_UPDATE`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_submission_moves_the_epoch_only_forward() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = EncryptingMockKmsClient::new();
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        a_policy(&pool, &kms, tenant, "prod", 0x91).await;
        put_in_force_as_before(&pool, &kms, &key, tenant, 3)
            .await
            .expect("epoch 3, as an older build left it");

        let late = submit(&pool, &kms, &key, tenant, 2).await.expect("the submission at 2 runs");
        assert_eq!(late, PutInForce::Overtaken, "an epoch below the one in force was put in force");
        assert_eq!(signatures_at(&pool, tenant, 2).await.expect("the signatures read"), 0, "a signature left at 2");
        assert_eq!(stored_epoch(&pool, tenant).await.expect("the epoch reads"), 3);
        assert_eq!(floor_of(&pool, tenant).await.expect("the floor reads"), None);

        raise_floor(&pool, tenant, 6).await.expect("a floor above the epoch in force");
        let below = submit(&pool, &kms, &key, tenant, 5).await.expect("the submission at 5 runs");
        assert_eq!(below, PutInForce::Overtaken, "an epoch below the recorded floor was put in force");
        assert_eq!(signatures_at(&pool, tenant, 5).await.expect("the signatures read"), 0, "a signature left at 5");
        assert_eq!(stored_epoch(&pool, tenant).await.expect("the epoch reads"), 3);

        let next = submit(&pool, &kms, &key, tenant, 7).await.expect("the submission at 7 runs");
        assert_eq!(next, PutInForce::InForce);
        assert_eq!(stored_epoch(&pool, tenant).await.expect("the epoch reads"), 7);
        assert_eq!(floor_of(&pool, tenant).await.expect("the floor reads"), Some(7));
        assert_eq!(signatures_at(&pool, tenant, 7).await.expect("the signatures read"), 1);
        assert_eq!(load_verified(&pool, &kms, tenant, REGION).await.expect("epoch 7 verifies").epoch, 7);

        teardown(pool, &schema).await;
    }

    /// A role holding the services' grants on [`GRANTED_TABLES`] and
    /// nothing else.
    async fn a_role_with_the_grants(pool: &PgPool, schema: &str) -> String {
        let role = format!("{schema}_app");
        let mut statements = vec![
            format!("CREATE ROLE {role} NOLOGIN"),
            format!("GRANT USAGE ON SCHEMA {schema} TO {role}"),
        ];
        statements.extend(grant_lines(&role));
        for statement in &statements {
            sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                .execute(pool)
                .await
                .unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        role
    }

    /// A pool on `schema` whose every connection acts as `role`.
    async fn pool_as(url: &str, schema: &str, role: &str) -> PgPool {
        let setup = [format!("SET search_path TO {schema}, public"), format!("SET ROLE {role}")];
        PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let setup = setup.clone();
                Box::pin(async move {
                    for statement in &setup {
                        sqlx::query(sqlx::AssertSqlSafe(statement.as_str())).execute(&mut *conn).await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection")
    }

    /// The floor under the application role's grants alone: a test run as
    /// the superuser cannot see a grant (CLAUDE.md, 2026-09-27). A role
    /// holding exactly the schema's GRANT lines submits epoch 1 through
    /// `put_in_force` - the route's own statements, signature, epoch and
    /// floor - then puts epoch 2 in force the way a build before 2026-10-06
    /// did, with no floor, and the next load records it. The role cannot
    /// lower the floor: UPDATE, DELETE and TRUNCATE are refused by the
    /// grants. It can write the epoch in force back (the column is the
    /// application's), and the load refuses that.
    ///
    /// To watch it fail: drop the floor raise from `load_verified`, and the
    /// floor stays at 1 once epoch 2 is loaded, which the test checks before
    /// the rollback.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_floor_is_raised_and_never_lowered_under_the_grants() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = EncryptingMockKmsClient::new();
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        let prod = a_policy(&pool, &kms, tenant, "prod", 0x71).await;
        let role = a_role_with_the_grants(&pool, &schema).await;
        let app = pool_as(&url, &schema, &role).await;
        let outcome = exercise_the_floor(&app, &kms, &key, tenant, prod, &role).await;
        app.close().await;
        teardown_role(pool, &schema, &role).await;
        outcome.expect("the floor was raised, and never lowered, under the grants alone");
    }

    /// Drop the schema, then the role, as the superuser.
    async fn teardown_role(pool: PgPool, schema: &str, role: &str) {
        for statement in [
            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
            format!("DROP OWNED BY {role}"),
            format!("DROP ROLE {role}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        pool.close().await;
    }

    /// The steps of the test under the grants, run as `role`; `Err` names
    /// the step that went wrong, so the role is dropped whatever happens.
    async fn exercise_the_floor(
        app: &PgPool,
        kms: &EncryptingMockKmsClient,
        key: &SigningKey,
        tenant: Uuid,
        prod: Uuid,
        role: &str,
    ) -> Result<(), String> {
        let acting: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(app)
            .await
            .map_err(|e| format!("current_user: {e}"))?;
        if acting != role {
            return Err(format!("the statements ran as {acting}, not as {role}"));
        }
        if submit(app, kms, key, tenant, 1).await? != PutInForce::InForce {
            return Err("the submission at 1 was not put in force under the grants".to_owned());
        }
        let at_one = stored_whitelist(app, prod).await?;
        write_whitelist(app, prod, &sealed_list(kms, tenant, prod, 0x72).await).await?;
        put_in_force_as_before(app, kms, key, tenant, 2).await?;
        if floor_of(app, tenant).await? != Some(1) {
            return Err("epoch 2 was put in force without a floor, and one was recorded".to_owned());
        }
        let loaded = load_verified(app, kms, tenant, REGION).await.map_err(|e| format!("loading 2: {e}"))?;
        let after = floor_of(app, tenant).await?;
        if loaded.epoch != 2 || after != Some(2) {
            return Err(format!("loaded epoch {}, floor {after:?}: the load did not record 2", loaded.epoch));
        }
        for forbidden in [
            "UPDATE policy_set_epoch_floor SET epoch = 0",
            "DELETE FROM policy_set_epoch_floor",
            "TRUNCATE policy_set_epoch_floor",
            // S-FLOOREQ (2026-12-23): the signature in force at an epoch is
            // never replaced by another signed at it, so a second set at the
            // epoch of the floor needs the superuser, across a restart too.
            "UPDATE policy_set_signatures SET signature = '\\x00'",
            "DELETE FROM policy_set_signatures",
            "TRUNCATE policy_set_signatures",
        ] {
            match sqlx::query(forbidden).execute(app).await {
                Err(e) if e.to_string().contains("permission denied") => {}
                other => return Err(format!("{forbidden}: {other:?}, not a permission error")),
            }
        }
        match submit(app, kms, key, tenant, 2).await {
            Err(e) if e.contains("policy_set_signatures_pkey") => {}
            other => return Err(format!("a second signature at epoch 2: {other:?}, not the primary key's refusal")),
        }
        put_back(app, tenant, 1, prod, &at_one).await?;
        match load_verified(app, kms, tenant, REGION).await {
            Err(LoadError::Invalid(PolicySetError::Rollback { seen: 2, offered: 1 })) => {}
            Ok(set) => return Err(format!("the set put back at {} was loaded", set.epoch)),
            Err(e) => return Err(format!("refused for another reason: {e}")),
        }
        match epoch_in_force(app, tenant).await {
            Err(LoadError::Invalid(PolicySetError::Rollback { .. })) => Ok(()),
            other => Err(format!("the release read {other:?}")),
        }
    }
}
