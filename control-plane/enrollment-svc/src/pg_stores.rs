//! PostgreSQL-backed implementations of enrollment stores.
//!
//! Replaces the in-memory mock stores with real database persistence.
//! The `occam` DB role has BYPASSRLS; tenant isolation is enforced via
//! explicit `WHERE tenant_id = $N` bindings on every query.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::column_binding;
use occam_shared::errors::EnrollmentError;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{ActorType, AuditAction, EnclaveStatus, KeyRef, TeeType};
use occam_shared::Measurement;

use crate::enrollment::{
    AgentCertificateRecord, CredentialAdmission, DefaultPolicyCreator, EnclaveRecord,
    EnclaveStore, TenantRecord, TenantStore,
};
use occam_shared::enrolment_credential::StoredCredential;
use crate::mrenclave_registry::{MrenclaveRegistry, MrenclaveRegistryError};

// ── Helpers ──────────────────────────────────────────────────────────────────

/// The all-zeros value [`EnclaveRecord::mrenclave`] documents as
/// "unavailable": 32 zero bytes, as it has always been.
fn unavailable_measurement() -> Measurement {
    Measurement::from_bytes(&[0u8; Measurement::SHA256_LEN])
        .unwrap_or_else(|_| unreachable!("32 bytes is a measurement"))
}

/// A `measurement_format` 1 column: plaintext, written before 2026-09-19,
/// always 32 bytes by the only code that ever wrote it.
///
/// Padded or truncated to 32, as it always was, because this is a legacy
/// column of unknown provenance and the value is a record, not a gate: the
/// enrolment decision is made on the verifier's measurement, never on this
/// column. Only format 1 is read this way; every newer format refuses any
/// length it did not write.
fn legacy_plaintext_measurement(v: Option<Vec<u8>>) -> Measurement {
    let mut arr = [0u8; Measurement::SHA256_LEN];
    if let Some(data) = v {
        let copy_len = data.len().min(Measurement::SHA256_LEN);
        arr[..copy_len].copy_from_slice(&data[..copy_len]);
    }
    Measurement::from_bytes(&arr).unwrap_or_else(|_| unreachable!("32 bytes is a measurement"))
}

const fn tee_type_to_db(t: TeeType) -> &'static str {
    match t {
        TeeType::SevSnp => "SEV_SNP",
        TeeType::Tdx => "TDX",
        TeeType::NvidiaB300Cc => "NVIDIA_B300_CC",
        TeeType::AmdMi300x => "AMD_MI300X",
        TeeType::SevSnpWithNvidiaGpu => "SEV_SNP_WITH_NVIDIA_GPU",
        TeeType::TdxWithNvidiaGpu => "TDX_WITH_NVIDIA_GPU",
    }
}

/// The TEE type a stored `enclaves.tee_type` names, or an error.
///
/// Fails closed. Until 2026-10-02 an unknown value was logged and read as
/// SGX - attributing the enclave to a TEE nobody had named. SGX was removed
/// that day (the user's decision), so a row that still says `SGX` is now
/// itself an unknown value: refused, never read as another TEE. The column
/// is CHECK-constrained without SGX, so this is reached only if the schema
/// and this table have drifted.
/// `NVIDIA_H100_CC`, `NVIDIA_H200_CC`, `NVIDIA_B100_CC` and `NVIDIA_B200_CC`
/// are such values since lot B300-07/08 (the user's decision of 2026-10-13).
fn db_to_tee_type(s: &str) -> Result<TeeType, EnrollmentError> {
    match s {
        "SEV_SNP" => Ok(TeeType::SevSnp),
        "TDX" => Ok(TeeType::Tdx),
        "NVIDIA_B300_CC" => Ok(TeeType::NvidiaB300Cc),
        "AMD_MI300X" => Ok(TeeType::AmdMi300x),
        "SEV_SNP_WITH_NVIDIA_GPU" => Ok(TeeType::SevSnpWithNvidiaGpu),
        "TDX_WITH_NVIDIA_GPU" => Ok(TeeType::TdxWithNvidiaGpu),
        other => {
            tracing::error!(value = %other, "unknown tee_type in database: the enclave row is refused");
            Err(EnrollmentError::Internal(anyhow::anyhow!(
                "enclaves.tee_type is {other:?}, which names no TEE type this build supports"
            )))
        }
    }
}

fn db_to_status(s: &str) -> EnclaveStatus {
    match s {
        "enrolled" => EnclaveStatus::Enrolled,
        "verified" => EnclaveStatus::Verified,
        "stale" => EnclaveStatus::Stale,
        "revoked" => EnclaveStatus::Revoked,
        other => {
            tracing::error!(value = %other, "unknown enclave status in database - defaulting to enrolled");
            EnclaveStatus::Enrolled
        }
    }
}

// ── PgEnclaveStore ───────────────────────────────────────────────────────────

// The stored form of `enclaves.mrenclave_enc` and `enclaves.mrsigner_enc`.
//
// # Why a column says which form a row is in
//
// Both columns held **plaintext** until 2026-09-19: the INSERT below bound
// `record.mrenclave.as_slice()` straight into a column whose name says
// otherwise, and no KMS call existed anywhere on the path. Every row written
// before that date is 32 raw bytes; every row written after is an OKMS
// ciphertext. An upgraded deployment holds both.
//
// The two cannot be told apart by looking at them. An OKMS ciphertext is a
// JWE compact token, today longer than 32 bytes and ASCII - but neither is a
// property OKMS promises, and "32 bytes, so it must be plaintext" is a rule
// that anyone able to write this table can satisfy deliberately. So the row
// states which form it is in, exactly as `policies.whitelist_format` does for
// the policy whitelists, and for exactly the same reason.
//
// # Why a decryption failure is never read as "it must have been plaintext"
//
// That fallback is a downgrade an attacker can force: corrupt one byte of a
// ciphertext and the reader hands back attacker-chosen bytes as an attested
// measurement. There is none here. A row declaring [`MEASUREMENT_FORMAT_ENCRYPTED`]
// is decrypted or the read fails, and a format this build does not know is an
// error rather than a guess.
//
// What an attacker keeps is the ability to rewrite the format column itself -
// which is write access to `enclaves`, and that already lets them rewrite the
// measurement directly. Reading the form from the row grants nothing that
// column write access did not already grant; guessing it from the bytes would
// have granted something new.
//
// # Why these constants are here and not in `occam_shared`
//
// `policy_whitelist::stored_shape` lives in the shared crate because **two**
// services write the `policies` table and had already drifted apart about the
// MRSIGNER column. These two columns have one writer and one reader, both in
// this file. If api-gw or any other crate ever selects `mrenclave_enc`, this
// knowledge moves to `occam_shared` before that second reader is written, not
// after.

/// `measurement_format` 1: both columns hold the raw 32-byte measurement.
///
/// The DEFAULT in the schema, and therefore what every row that predates the
/// column reads as. That default is correct by construction rather than by
/// convention: writing ciphertext requires the code that also sets this
/// column, so anything that inserts without setting it has stored plaintext.
const MEASUREMENT_FORMAT_PLAINTEXT: i16 = 1;

/// `measurement_format` 2: both columns hold OKMS ciphertext under
/// [`KeyRef::tenant_encryption`] for the row's own `tenant_id`, of exactly 32
/// bytes - the first half of a SEV-SNP or TDX value, which is what the
/// verifier handed on until 2026-09-28.
const MEASUREMENT_FORMAT_ENCRYPTED: i16 = 2;

/// `measurement_format` 3 (2026-09-28): the same ciphertext, of the **full**
/// digest - 48 bytes for SEV-SNP and TDX, 32 for a SHA-256 value
/// (`docs/architecture/measurement-length.md`). The length is the
/// plaintext's own; nothing else is accepted.
const MEASUREMENT_FORMAT_FULL: i16 = 3;

/// The format this build writes. Every INSERT binds it explicitly; nothing
/// relies on the schema default.
const MEASUREMENT_FORMAT_CURRENT: i16 = MEASUREMENT_FORMAT_FULL;

/// One row of the enclave projection the three read paths share.
///
/// Named and shared rather than repeated per query: the three `SELECT`s below
/// select the same columns in the same order, and a measurement decrypted on
/// one path and not on another is the defect this whole change exists to
/// remove. One tuple, one mapping function, three callers.
type EnclaveRow = (
    Uuid,
    Uuid,
    String,
    String,
    String,
    chrono::DateTime<Utc>,
    chrono::DateTime<Utc>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    // encryption_pubkey, NULL when the agent registered none.
    Option<Vec<u8>>,
    i16,
    // encryption_pubkey_xwing (2026-10-24, lot PQ-2), NULL when the agent
    // registered none. Last, after measurement_format, for the reason the
    // INSERT gives: a column slotted in mid-tuple shifts every one after it.
    Option<Vec<u8>>,
    // encryption_pubkey_mlkem1024p384 (2026-12-02, lot PQ-4-KEM), NULL when
    // the agent registered none; last, for the same reason.
    Option<Vec<u8>>,
);

/// The column list every read path selects, in [`EnclaveRow`]'s order.
const ENCLAVE_COLUMNS: &str = "id, tenant_id, node_id, tee_type, status, created_at, \
     COALESCE(cert_expires_at, created_at) AS cert_expires_at, \
     mrenclave_enc, mrsigner_enc, encryption_pubkey, measurement_format, \
     encryption_pubkey_xwing, encryption_pubkey_mlkem1024p384";

/// Where one sealed measurement lives: its tenant, its enclave's id and its
/// column, the three its S-DBAD binding names (`column_binding`).
type MeasurementPlace = (Uuid, Uuid, column_binding::Column);

/// PostgreSQL-backed enclave store.
///
/// No `Debug`: it holds an `Arc<dyn KmsClient>`, which is not `Debug` -
/// the same reason `PgDefaultPolicyCreator` below derives only `Clone`.
#[derive(Clone)]
pub struct PgEnclaveStore {
    pool: PgPool,
    region: String,
    /// The tenant encryption key lives in OKMS and nowhere else, so both
    /// measurement columns are a KMS round trip on write and on read.
    kms: Arc<dyn KmsClient>,
}

impl PgEnclaveStore {
    /// Create a new PG enclave store.
    #[must_use]
    pub fn new(pool: PgPool, region: String, kms: Arc<dyn KmsClient>) -> Self {
        Self { pool, region, kms }
    }

    /// Encrypt one measurement for storage, under the tenant's own key.
    ///
    /// # Errors
    ///
    /// A KMS failure, and nothing else. It is deliberately **not** recoverable:
    /// storing the plaintext when OKMS is unreachable is the defect this
    /// replaces, and a column named `_enc` that sometimes is not is worse than
    /// one that never was, because the reader can no longer tell.
    async fn seal_measurement(
        &self,
        (tenant_id, enclave_id, column): MeasurementPlace,
        region: &str,
        measurement: &Measurement,
    ) -> Result<Vec<u8>, EnrollmentError> {
        // Bound to its column of this enclave's row (S-DBAD): the id is the
        // record's, chosen before the INSERT.
        let row = column_binding::tenant_row(tenant_id, enclave_id);
        column_binding::seal_for_tenant(&*self.kms, tenant_id, region, column, &row, measurement.as_bytes())
            .await
            .map_err(|e| {
                tracing::error!(
                    error = %e,
                    "KMS encrypt failed for an enclave measurement - nothing is written"
                );
                EnrollmentError::Internal(anyhow::anyhow!("KMS encrypt failed"))
            })
    }

    /// Read one measurement column back, in whichever form the row declares.
    ///
    /// A NULL or empty column is all-zeros in either form, which is what
    /// [`EnclaveRecord::mrenclave`] documents as "unavailable". That predates
    /// this change and is left alone: no row this build writes can produce it,
    /// because both columns are always written with a whole measurement.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::Internal`] for a KMS failure, for a ciphertext that
    /// decrypts to something other than 32 bytes under format 2 or other than
    /// 32 or 48 under format 3, and for a
    /// `measurement_format` this build does not know. See the note above
    /// [`MEASUREMENT_FORMAT_PLAINTEXT`] for why none of those falls back to a
    /// plaintext read.
    /// Prend le tenant et sa region plutot qu'un `KeyRef`, pour avoir le repli
    /// de `tenant_crypto::open` : une mesure scellee avant le passage au nom
    /// regional se relit encore.
    async fn open_measurement(
        &self,
        (tenant_id, enclave_id, column): MeasurementPlace,
        region: &str,
        stored: Option<Vec<u8>>,
        format: i16,
    ) -> Result<Measurement, EnrollmentError> {
        match format {
            MEASUREMENT_FORMAT_PLAINTEXT => Ok(legacy_plaintext_measurement(stored)),
            MEASUREMENT_FORMAT_ENCRYPTED | MEASUREMENT_FORMAT_FULL => {
                let Some(ciphertext) = stored.filter(|c| !c.is_empty()) else {
                    return Ok(unavailable_measurement());
                };
                // Bound to this row and column (S-DBAD): a measurement moved
                // from another enclave does not open, nor an unbound one.
                let row = column_binding::tenant_row(tenant_id, enclave_id);
                let plaintext =
                    column_binding::open_for_tenant(&*self.kms, tenant_id, region, column, &row, &ciphertext)
                        .await
                        .map_err(|e| {
                            tracing::error!(
                                error = %e,
                                "KMS decrypt failed for an enclave measurement"
                            );
                            EnrollmentError::Internal(anyhow::anyhow!("KMS decrypt failed"))
                        })?;
                // Not `legacy_plaintext_measurement`: that pads and truncates,
                // which is right for a legacy column of unknown provenance and
                // wrong for a ciphertext this build wrote itself from a whole
                // measurement. A different length means the row is corrupt, and
                // a corrupt measurement read as a padded one is a measurement
                // nobody can trace. Format 2 was only ever written from 32
                // bytes; format 3 from 32 or 48, which `from_bytes` enforces.
                let bytes = plaintext.as_bytes();
                let length_ok =
                    format == MEASUREMENT_FORMAT_FULL || bytes.len() == Measurement::SHA256_LEN;
                length_ok
                    .then(|| Measurement::from_bytes(bytes).ok())
                    .flatten()
                    .ok_or_else(|| {
                        tracing::error!(
                            len = bytes.len(),
                            format,
                            "an enclave measurement decrypted to the wrong length"
                        );
                        EnrollmentError::Internal(anyhow::anyhow!(
                            "stored enclave measurement decrypted to the wrong length"
                        ))
                    })
            }
            other => Err(EnrollmentError::Internal(anyhow::anyhow!(
                "enclaves.measurement_format is {other}, which this build does not know"
            ))),
        }
    }

    /// Turn one selected row into a record, decrypting what the row says is
    /// encrypted.
    ///
    /// # Errors
    ///
    /// Whatever [`Self::open_measurement`] reports for either column.
    async fn record_from_row(&self, row: EnclaveRow) -> Result<EnclaveRecord, EnrollmentError> {
        let (
            id,
            tenant_id,
            node_id,
            tee_type,
            status,
            created_at,
            cert_expires_at,
            me,
            ms,
            epk,
            format,
            epk_xwing,
            epk_mlkem1024p384,
        ) = row;
        // The key is the row's tenant's own, so a row read under the wrong
        // tenant cannot decrypt - the same scoping `PgPolicyStore` uses.
        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?
            .unwrap_or_default();
        Ok(EnclaveRecord {
            enclave_id: id,
            tenant_id,
            node_id,
            tee_type: db_to_tee_type(&tee_type)?,
            status: db_to_status(&status),
            enrolled_at: created_at,
            cert_expires_at,
            mrenclave: self
                .open_measurement((tenant_id, id, column_binding::ENCLAVES_MRENCLAVE), &region, me, format)
                .await?,
            mrsigner: self
                .open_measurement((tenant_id, id, column_binding::ENCLAVES_MRSIGNER), &region, ms, format)
                .await?,
            encryption_pubkey: epk,
            encryption_pubkey_xwing: epk_xwing,
            encryption_pubkey_mlkem1024p384: epk_mlkem1024p384,
        })
    }
}

// ── Re-sealing the rows written in the clear (known gap 06) ─────────────────
//
// Every enclave enrolled before 2026-09-19 still holds its two measurements
// as 32 raw bytes (`measurement_format` 1), and nothing converted them: the
// reissue path does not touch the columns, so such a row stayed plaintext
// until its enclave was revoked. From 2026-09-28 each enrollment-svc start
// seals them, in place, under the row's own tenant key.
//
// What a row reads as does not change. A format-1 column is read padded or
// truncated to 32 bytes (`legacy_plaintext_measurement`); the job seals
// exactly that value, and format 2 is "ciphertext of 32 bytes", so the same
// measurement comes back. A NULL or empty column reads as "unavailable" in
// both formats and is left as it is. Format 2 and not 3 on purpose: 3 means
// the full digest, and a format-1 SEV-SNP row holds the first 32 bytes of a
// 48-byte measurement - calling it full would be a claim the reader believes.
//
// The key region is the tenant's home region, `tenant_region::lookup`, as on
// every read and on the INSERT - not the row's `region` column, which names
// the enrolling service's region and not the key. A tenant without one keeps
// its rows in the clear rather than having them sealed under a guessed name
// that nothing reopens.
//
// Audited like every change since 2026-09-28: one entry per tenant concerned,
// under that tenant, before any of its rows is rewritten. A tenant whose entry
// is refused keeps its rows for the next start.
//
// Safe across replicas and against a concurrent writer: the UPDATE matches
// only a row still in format 1 and still holding the bytes that were read, so
// two replicas re-seal a row once and a row changed in between is left alone.
// enrollment-svc's role holds UPDATE on `enclaves` (the schema's migration,
// held by the `grants` tests below).

/// Rows selected per batch.
const RESEAL_BATCH: i64 = 100;

/// The `actor_id` of the audit entries the job writes.
const RESEAL_ACTOR: &str = "enrollment-svc:reseal";

/// How many format-1 rows each tenant has: what the entries name. No bind.
const RESEAL_DUE_PER_TENANT: &str = "SELECT tenant_id, count(*) FROM enclaves \
     WHERE measurement_format = 1 GROUP BY tenant_id";

/// One batch of format-1 rows of the tenants whose entry was stored, after
/// `$2` by id. Three binds: those tenants, the last id seen, the batch size.
/// Keyset by `id`, so a row that could not be sealed is passed over and the
/// job ends rather than selecting it again forever.
const RESEAL_SELECT_BATCH: &str = "SELECT id, tenant_id, mrenclave_enc, mrsigner_enc \
     FROM enclaves \
     WHERE measurement_format = 1 AND tenant_id = ANY($1) AND id > $2 \
     ORDER BY id LIMIT $3";

/// The rewrite of one row. Five binds: the id, the two sealed columns, and
/// the two columns as they were read - compare-and-swap, so a row rewritten
/// by anybody since the SELECT is not overwritten.
const RESEAL_UPDATE: &str = "UPDATE enclaves \
     SET mrenclave_enc = $2, mrsigner_enc = $3, measurement_format = 2 \
     WHERE id = $1 AND measurement_format = 1 \
     AND mrenclave_enc IS NOT DISTINCT FROM $4 \
     AND mrsigner_enc IS NOT DISTINCT FROM $5";

/// One row of [`RESEAL_SELECT_BATCH`].
type ResealRow = (Uuid, Uuid, Option<Vec<u8>>, Option<Vec<u8>>);

/// What a run of the re-sealing job did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResealOutcome {
    /// Rows rewritten from format 1 to format 2.
    pub resealed: u64,
    /// Rows of an entitled tenant left in format 1: no home region, a KMS
    /// failure, or a row another writer changed first. The next start
    /// retries them.
    pub left: u64,
    /// Tenants whose audit entry was refused; none of their rows was read.
    pub tenants_refused: u64,
}

/// What a format-1 column is sealed as: `None` for a NULL or empty column,
/// which both formats read as "unavailable" and which is kept as it is;
/// otherwise the measurement format 1 reads it as, so the row reads back the
/// same value after the rewrite as before.
fn reseal_input(stored: Option<&[u8]>) -> Option<Measurement> {
    stored
        .filter(|b| !b.is_empty())
        .map(|b| legacy_plaintext_measurement(Some(b.to_vec())))
}

/// The details of a re-seal entry: a count and the rule, never a value.
fn reseal_details(count: i64) -> String {
    format!(
        "requested: seal the measurements of {count} enclave row(s) stored in the clear \
         under this tenant's encryption key (measurement_format 1 -> 2); the values do not change"
    )
}

impl PgEnclaveStore {
    /// Whether the credential `record` was admitted with is revoked (or its
    /// row gone), read after [`AGENT_CERTIFICATE_INSERT`] recorded nothing:
    /// what tells that refusal from a CA rotated meanwhile. `false` for a
    /// record no credential admitted.
    ///
    /// # Errors
    ///
    /// The SELECT's.
    async fn admitting_credential_revoked(&self, record: &AgentCertificateRecord) -> Result<bool, EnrollmentError> {
        let Some(id) = record.enrolment_credential_id else {
            return Ok(false);
        };
        let revoked: Option<bool> = sqlx::query_scalar(CREDENTIAL_REVOKED)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        Ok(revoked != Some(false))
    }

    /// Seal one format-1 column, or keep it as it is when it holds nothing.
    ///
    /// # Errors
    ///
    /// A KMS failure, from [`Self::seal_measurement`].
    async fn reseal_column(
        &self,
        place: MeasurementPlace,
        region: &str,
        stored: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, EnrollmentError> {
        let Some(measurement) = reseal_input(stored) else {
            return Ok(stored.map(<[u8]>::to_vec));
        };
        self.seal_measurement(place, region, &measurement)
            .await
            .map(Some)
    }

    /// Seal and rewrite one format-1 row under its tenant's key. `Ok(true)`
    /// when the row was rewritten, `Ok(false)` when it was left as it is: no
    /// home region, a KMS failure, or a row changed since it was read.
    ///
    /// # Errors
    ///
    /// The UPDATE failing.
    async fn reseal_row(&self, row: ResealRow, region: Option<&str>) -> Result<bool, sqlx::Error> {
        let (id, tenant_id, mrenclave, mrsigner) = row;
        let Some(region) = region else {
            tracing::error!(
                tenant_id = %tenant_id,
                enclave_id = %id,
                "enclave measurement re-seal: the tenant has no home region; the row stays"
            );
            return Ok(false);
        };
        let (Ok(mrenclave_sealed), Ok(mrsigner_sealed)) = (
            self.reseal_column((tenant_id, id, column_binding::ENCLAVES_MRENCLAVE), region, mrenclave.as_deref())
                .await,
            self.reseal_column((tenant_id, id, column_binding::ENCLAVES_MRSIGNER), region, mrsigner.as_deref())
                .await,
        ) else {
            tracing::error!(
                tenant_id = %tenant_id,
                enclave_id = %id,
                "enclave measurement re-seal: sealing failed; the row stays"
            );
            return Ok(false);
        };
        let done = sqlx::query(RESEAL_UPDATE)
            .bind(id)
            .bind(mrenclave_sealed.as_deref())
            .bind(mrsigner_sealed.as_deref())
            .bind(mrenclave.as_deref())
            .bind(mrsigner.as_deref())
            .execute(&self.pool)
            .await?
            .rows_affected();
        if done != 1 {
            tracing::debug!(
                enclave_id = %id,
                "enclave measurement re-seal: the row changed since it was read; left alone"
            );
        }
        Ok(done == 1)
    }

    /// Seal every `measurement_format` 1 row under its tenant's key, in
    /// batches of [`RESEAL_BATCH`]. See the note above [`RESEAL_BATCH`].
    ///
    /// # Errors
    ///
    /// The first statement that fails; rows rewritten before it stay
    /// rewritten, and the next start resumes.
    pub async fn reseal_plaintext_measurements(
        &self,
        audit: &AuditClient,
    ) -> Result<ResealOutcome, sqlx::Error> {
        let mut outcome = ResealOutcome::default();
        let due: Vec<(Uuid, i64)> = sqlx::query_as(RESEAL_DUE_PER_TENANT)
            .fetch_all(&self.pool)
            .await?;
        let mut entitled: Vec<Uuid> = Vec::with_capacity(due.len());
        for (tenant_id, count) in due {
            let entry = AuditEntry {
                tenant_id,
                actor: ActorType::System,
                actor_id: RESEAL_ACTOR.to_owned(),
                action: AuditAction::EnclaveMeasurementsResealed,
                enclave_id: None,
                details_plaintext: reseal_details(count).into_bytes(),
            };
            if audit.require(entry).await.is_ok() {
                entitled.push(tenant_id);
            } else {
                outcome.tenants_refused += 1;
                tracing::error!(
                    tenant_id = %tenant_id,
                    rows = count,
                    "enclave measurement re-seal: the audit entry was not stored; \
                     this tenant's rows stay in the clear until the next start"
                );
            }
        }
        if entitled.is_empty() {
            return Ok(outcome);
        }

        let mut regions: HashMap<Uuid, Option<String>> = HashMap::new();
        let mut after = Uuid::nil();
        loop {
            let rows: Vec<ResealRow> = sqlx::query_as(RESEAL_SELECT_BATCH)
                .bind(&entitled)
                .bind(after)
                .bind(RESEAL_BATCH)
                .fetch_all(&self.pool)
                .await?;
            let Some(&(last, ..)) = rows.last() else {
                break;
            };
            after = last;
            let full_batch = rows.len() == usize::try_from(RESEAL_BATCH).unwrap_or(usize::MAX);

            for row in rows {
                let tenant_id = row.1;
                let region = match regions.entry(tenant_id) {
                    Entry::Occupied(e) => e.get().clone(),
                    Entry::Vacant(v) => v
                        .insert(occam_shared::tenant_region::lookup(&self.pool, tenant_id).await?)
                        .clone(),
                };
                if self.reseal_row(row, region.as_deref()).await? {
                    outcome.resealed += 1;
                } else {
                    outcome.left += 1;
                }
            }
            if !full_batch {
                break;
            }
        }
        Ok(outcome)
    }
}

/// Run [`PgEnclaveStore::reseal_plaintext_measurements`] once, at start-up,
/// and log what it did. Never fatal: a failure leaves rows readable as they
/// were, and the next start tries again.
pub async fn reseal_at_startup(store: Arc<PgEnclaveStore>, audit: AuditClient) {
    match store.reseal_plaintext_measurements(&audit).await {
        Ok(o) => tracing::info!(
            resealed = o.resealed,
            left = o.left,
            tenants_refused = o.tenants_refused,
            "enclave measurement re-seal: rows stored in the clear sealed under their tenant key"
        ),
        Err(e) => tracing::error!(
            error = %e,
            "enclave measurement re-seal failed; the rows not yet rewritten stay readable \
             in the clear, and the next start resumes"
        ),
    }
}

#[async_trait]
impl EnclaveStore for PgEnclaveStore {
    async fn insert(&self, record: &EnclaveRecord) -> Result<(), EnrollmentError> {
        // Before the statement, not inside it: a KMS failure must fail the
        // enrolment with nothing written, rather than leave the row half
        // sealed. Two calls, one per column, matching `PgPolicyStore::create`.
        // Un tenant inconnu fait refuser plutot que deviner : une mesure
        // scellee sous un nom construit avec une region par defaut serait
        // illisible, et l'echec n'apparaitrait qu'a la relecture de l'enclave.
        let Some(region) = occam_shared::tenant_region::lookup(&self.pool, record.tenant_id)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?
        else {
            return Err(EnrollmentError::Internal(anyhow::anyhow!(
                "unknown tenant: no home region to derive the encryption key from"
            )));
        };
        let mrenclave_enc = self
            .seal_measurement(
                (record.tenant_id, record.enclave_id, column_binding::ENCLAVES_MRENCLAVE),
                &region,
                &record.mrenclave,
            )
            .await?;
        let mrsigner_enc = self
            .seal_measurement(
                (record.tenant_id, record.enclave_id, column_binding::ENCLAVES_MRSIGNER),
                &region,
                &record.mrsigner,
            )
            .await?;

        // `measurement_format` is appended rather than slotted in beside the
        // columns it describes, deliberately: sqlx binds positionally, so a
        // column inserted mid-statement shifts every `$N` after it and this
        // repository has paid for that before. $1..$11 are untouched; the new
        // column is $12 and is bound last.
        //
        // S-LOW1212 (2026-12-12): the row is written only while the node has
        // no outstanding revocation, in the statement itself. Step 2b of the
        // enrolment reads `node_revocations` once, before the whitelist and
        // the signature; a revocation of the node's enclave committed after
        // that read made `find_by_node` skip the revoked row, and the node
        // was enrolled again as a new enclave. A revocation that step 4 saw
        // committed is visible here, so that window is closed; zero rows is
        // answered as step 2b answers.
        let res = sqlx::query(
            "INSERT INTO enclaves \
             (id, tenant_id, node_id, region, tee_type, status, cert_expires_at, \
              created_at, updated_at, mrenclave_enc, mrsigner_enc, \
              encryption_pubkey, measurement_format, encryption_pubkey_xwing, \
              encryption_pubkey_mlkem1024p384) \
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $10, $11, $12, $13, $14 \
             WHERE NOT EXISTS (SELECT 1 FROM node_revocations r \
                 WHERE r.tenant_id = $2 AND r.node_id = $3 AND r.reinstated_at IS NULL)",
        )
        .bind(record.enclave_id)
        .bind(record.tenant_id)
        .bind(&record.node_id)
        .bind(&self.region)
        .bind(tee_type_to_db(record.tee_type))
        .bind("enrolled")
        .bind(record.cert_expires_at)
        .bind(record.enrolled_at)
        .bind(&mrenclave_enc)
        .bind(&mrsigner_enc)
        // NULL when the agent registered none, which is what a release then
        // checks to decide whether it can wrap.
        .bind(record.encryption_pubkey.as_deref())
        .bind(MEASUREMENT_FORMAT_CURRENT)
        // $13, last: the X-Wing key bound with the P-256 one (binding v3).
        .bind(record.encryption_pubkey_xwing.as_deref())
        // $14, last: the MLKEM1024-P384 key (binding v4, 2026-12-02).
        .bind(record.encryption_pubkey_mlkem1024p384.as_deref())
        .execute(&self.pool)
        .await;

        match res {
            Ok(done) if done.rows_affected() == 1 => Ok(()),
            Ok(_) => {
                let revoked = self.outstanding_node_revocation(record.tenant_id, &record.node_id).await?;
                tracing::warn!(
                    tenant_id = %record.tenant_id,
                    node_id = %record.node_id,
                    revoked_enclave = ?revoked,
                    "Enrolment refused at the insert: this node was revoked meanwhile and has not been reinstated"
                );
                Err(EnrollmentError::EnclaveRevoked {
                    enclave_id: revoked.unwrap_or_else(Uuid::nil),
                })
            }
            Err(e) => {
                // SQLSTATE 23505 = unique_violation - two concurrent requests raced past the
                // pre-check and both tried to INSERT. The DB constraint wins.
                // Look up the winning enclave_id so callers get a meaningful UUID in logs.
                if let Some(db_err) = e.as_database_error() {
                    if db_err.code().as_deref() == Some("23505") {
                        let winner: Option<(Uuid,)> = sqlx::query_as(
                            "SELECT id FROM enclaves \
                             WHERE tenant_id = $1 AND node_id = $2 AND status != 'revoked'",
                        )
                        .bind(record.tenant_id)
                        .bind(&record.node_id)
                        .fetch_optional(&self.pool)
                        .await
                        .ok()
                        .flatten();
                        let enclave_id = winner.map_or_else(Uuid::nil, |(id,)| id);
                        tracing::warn!(
                            tenant_id = %record.tenant_id,
                            node_id = %record.node_id,
                            enclave_id = %enclave_id,
                            "Concurrent enrollment detected via UNIQUE constraint - AlreadyEnrolled"
                        );
                        return Err(EnrollmentError::AlreadyEnrolled { enclave_id });
                    }
                }
                tracing::error!(error = %e, "Failed to insert enclave");
                Err(EnrollmentError::DatabaseError(Box::new(e)))
            }
        }
    }

    async fn find_by_id(&self, enclave_id: Uuid) -> Result<Option<EnclaveRecord>, EnrollmentError> {
        let row = sqlx::query_as::<_, EnclaveRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {ENCLAVE_COLUMNS} FROM enclaves WHERE id = $1"
        )))
        .bind(enclave_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "find_by_id query failed");
            EnrollmentError::DatabaseError(Box::new(e))
        })?;

        match row {
            Some(row) => Ok(Some(self.record_from_row(row).await?)),
            None => Ok(None),
        }
    }

    async fn find_by_node(
        &self,
        tenant_id: Uuid,
        node_id: &str,
    ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
        let row = sqlx::query_as::<_, EnclaveRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {ENCLAVE_COLUMNS} FROM enclaves \
             WHERE tenant_id = $1 AND node_id = $2 AND status != 'revoked'"
        )))
        .bind(tenant_id)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;

        match row {
            Some(row) => Ok(Some(self.record_from_row(row).await?)),
            None => Ok(None),
        }
    }

    async fn find_by_node_id(
        &self,
        node_id: &str,
    ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
        let row = sqlx::query_as::<_, EnclaveRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {ENCLAVE_COLUMNS} FROM enclaves \
             WHERE node_id = $1 AND status != 'revoked' \
             ORDER BY created_at DESC LIMIT 1"
        )))
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "find_by_node_id query failed");
            EnrollmentError::DatabaseError(Box::new(e))
        })?;

        match row {
            Some(row) => Ok(Some(self.record_from_row(row).await?)),
            None => Ok(None),
        }
    }

    async fn outstanding_node_revocation(
        &self,
        tenant_id: Uuid,
        node_id: &str,
    ) -> Result<Option<Uuid>, EnrollmentError> {
        // `node_revocations`, filled by the trigger on `enclaves` and granted
        // SELECT to `occam` right after its CREATE TABLE. The partial index
        // `idx_node_revocations_outstanding` is this query. The newest
        // revocation is named, so the refusal points at the enclave an
        // operator would recognise; reinstating clears every one of them.
        sqlx::query_scalar::<_, Uuid>(
            "SELECT enclave_id FROM node_revocations \
             WHERE tenant_id = $1 AND node_id = $2 AND reinstated_at IS NULL \
             ORDER BY revoked_at DESC LIMIT 1",
        )
        .bind(tenant_id)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "node revocation lookup failed");
            EnrollmentError::DatabaseError(Box::new(e))
        })
    }

    async fn renew_cert(
        &self,
        enclave_id: Uuid,
        new_cert_expires_at: chrono::DateTime<chrono::Utc>,
        encryption_pubkey: Option<&[u8]>,
        encryption_pubkey_xwing: Option<&[u8]>,
        encryption_pubkey_mlkem1024p384: Option<&[u8]>,
    ) -> Result<(), EnrollmentError> {
        // COALESCE, not an unconditional SET: `None` means the agent offered
        // no key and the stored one must survive. See the trait for why this
        // column has to move at all - the agent's key is ephemeral and it
        // restarts on every renewal, so a control plane that keeps the first
        // one wraps every secret to a key nobody holds.
        //
        // Never out of 'revoked'. The enrolment read the row several OKMS
        // round trips ago; until 2026-09-27 a revocation in that window was
        // undone here - status back to 'enrolled', the new certificate
        // recorded and returned, the enclave admitted and attesting again
        // while every revocation surface reported it revoked.
        let updated = sqlx::query(
            "UPDATE enclaves \
             SET cert_expires_at = $1, status = 'enrolled', updated_at = NOW(), \
                 encryption_pubkey = COALESCE($3, encryption_pubkey), \
                 encryption_pubkey_xwing = CASE WHEN $3::bytea IS NULL \
                     THEN encryption_pubkey_xwing ELSE $4::bytea END, \
                 encryption_pubkey_mlkem1024p384 = CASE WHEN $3::bytea IS NULL \
                     THEN encryption_pubkey_mlkem1024p384 ELSE $5::bytea END \
             WHERE id = $2 AND status != 'revoked'",
        )
        .bind(new_cert_expires_at)
        .bind(enclave_id)
        .bind(encryption_pubkey)
        // The X-Wing key moves with the P-256 one, NULL included (the trait,
        // 2026-10-24): an agent enrolled again without one holds none.
        .bind(encryption_pubkey_xwing)
        // The MLKEM1024-P384 key moves the same way (2026-12-02).
        .bind(encryption_pubkey_mlkem1024p384)
        .execute(&self.pool)
        .await
        .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        if updated.rows_affected() == 0 {
            return Err(EnrollmentError::EnclaveRevoked { enclave_id });
        }
        Ok(())
    }

    async fn policy_cert_ttl(
        &self,
        tenant_id: Uuid,
        enclave_id: Option<Uuid>,
        mrenclave: &Measurement,
    ) -> Result<Option<u32>, EnrollmentError> {
        // The signed reading first: for a tenant with a key, the verified set
        // decides and the bound policy row is never read (2026-10-05).
        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?
            .unwrap_or_default();
        let loaded =
            occam_shared::policy_set_store::load_verified(&self.pool, &*self.kms, tenant_id, &region).await;
        match signed_cert_ttl(&loaded, mrenclave) {
            Ok(SignedCertTtl::Signed(secs)) => return Ok(Some(secs)),
            Ok(SignedCertTtl::Ungoverned(reason)) => {
                tracing::warn!(
                    %tenant_id,
                    enclave_id = ?enclave_id,
                    %reason,
                    "no signed policy governs this enclave; its certificate gets the deployment TTL"
                );
                return Ok(None);
            }
            Err(reason) => {
                tracing::error!(
                    %tenant_id,
                    %reason,
                    "the signed policies could not be read; refusing the certificate until they can"
                );
                return Err(EnrollmentError::DatabaseError(Box::new(std::io::Error::other(reason))));
            }
            Ok(SignedCertTtl::Unsigned) => {}
        }
        let Some(enclave_id) = enclave_id else {
            return Ok(None);
        };

        // An INNER JOIN, so an enclave with no policy and an enclave whose
        // policy has been deleted both come back as no row - which is the same
        // answer and the same fallback.
        let row: Option<(i32,)> = sqlx::query_as(
            "SELECT p.cert_ttl_secs FROM enclaves e \
             JOIN policies p ON p.id = e.policy_id \
             WHERE e.id = $1",
        )
        .bind(enclave_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;

        // A negative or absurd value is refused at write time, but this row
        // may predate that check. `try_from` failing is the same answer as no
        // policy: fall back rather than issue something nonsensical.
        Ok(row.and_then(|(secs,)| u32::try_from(secs).ok()))
    }

    async fn record_agent_certificate(
        &self,
        record: &AgentCertificateRecord,
    ) -> Result<(), EnrollmentError> {
        // Eleven columns, eleven binds, $1..$11 in the order they are
        // written. No column is inserted mid-statement here and none should
        // be: sqlx binds positionally and slotting one in shifts every `$N`
        // after it, which this repository has paid for before. Append, and
        // bind last: `issued_via` and `enrolment_credential_id` were appended
        // on 2026-10-05, `issuer_ca_id` on 2026-10-06.
        let res = sqlx::query(AGENT_CERTIFICATE_INSERT)
            .bind(&record.serial)
            .bind(record.enclave_id)
            .bind(record.tenant_id)
            .bind(&record.region)
            .bind(&record.subject_dn)
            .bind(record.not_before)
            .bind(record.not_after)
            .bind(Utc::now())
            .bind(record.issued_via.as_str())
            .bind(record.enrolment_credential_id)
            .bind(record.issuer_ca_id)
            .execute(&self.pool)
            .await;

        if matches!(&res, Ok(done) if done.rows_affected() == 0) && self.admitting_credential_revoked(record).await? {
            // S-CREDREVOKE (2026-12-12): the credential this admission
            // consumed was revoked since. Recording the certificate would
            // leave an enclave `revoke_enclaves=true` had not seen; the agent
            // is answered as a retry would be, the credential refused.
            tracing::warn!(
                enclave_id = %record.enclave_id,
                credential_id = ?record.enrolment_credential_id,
                serial = %hex::encode_upper(&record.serial),
                "The admitting enrolment credential was revoked while this certificate was issued: not recorded"
            );
            return Err(EnrollmentError::CredentialRefused {
                cause: occam_shared::enrolment_credential::Refusal::Revoked.cause(),
            });
        }
        match res {
            Ok(done) if done.rows_affected() == 1 => Ok(()),
            Ok(_) => {
                // The CA that signed it is no longer the tenant's live one: a
                // rotation committed between the signature and this INSERT
                // (2026-10-06). Recording it would admit a certificate of a
                // retired CA; the agent is answered 503 and retries, and its
                // next attempt is signed by the new CA.
                tracing::warn!(
                    enclave_id = %record.enclave_id,
                    issuer_ca_id = %record.issuer_ca_id,
                    serial = %hex::encode_upper(&record.serial),
                    "Certificate signed by a CA retired since: not recorded, the enrolment is refused for a retry"
                );
                Err(EnrollmentError::CertSigningFailed(Box::new(std::io::Error::other(
                    "the tenant CA was rotated while this certificate was issued; nothing was recorded",
                ))))
            }
            Err(e) => {
                // SQLSTATE 23505 on `ux_agent_certificates_serial`: two
                // certificates drew the same 159-bit serial. This has never
                // happened and will not, but if it ever does the right outcome
                // is the enrolment failing here - the agent retries and draws
                // again - rather than two certificates sharing one revocation
                // row, where revoking either would revoke both and the mTLS
                // lookup would have two answers.
                if e.as_database_error()
                    .and_then(|d| d.code().map(std::borrow::Cow::into_owned))
                    .as_deref()
                    == Some("23505")
                {
                    tracing::error!(
                        enclave_id = %record.enclave_id,
                        serial = %hex::encode_upper(&record.serial),
                        "Certificate serial collision - refusing the enrolment"
                    );
                } else {
                    tracing::error!(
                        error = %e,
                        enclave_id = %record.enclave_id,
                        "Failed to record the issued agent certificate - the \
                         enrolment is refused rather than handing out a \
                         certificate nothing can revoke and nothing will admit"
                    );
                }
                Err(EnrollmentError::DatabaseError(Box::new(e)))
            }
        }
    }

    async fn revoke_superseded_certificates(
        &self,
        enclave_id: Uuid,
        current_serial: &[u8],
    ) -> Result<u64, EnrollmentError> {
        // Four binds, $1..$4 in the order they appear.
        //
        // `issued_at <=` the current row's, not "every other serial": two
        // renewals racing for one enclave each revoke only what is older than
        // themselves, so the newer certificate survives whichever commits
        // last. The scalar subquery is NULL when `current_serial` is not on
        // file, the comparison is then NULL, and nothing is revoked - a
        // replacement that was never recorded must not cost the agent the
        // certificate it holds. `revoked_at IS NULL` keeps the first
        // revocation's reason and instant, as `POST /pki/certificates/
        // {serial}/revoke` does.
        let done = sqlx::query(
            "UPDATE agent_certificates \
             SET revoked_at = NOW(), revoke_reason = $3, revoked_by = $4 \
             WHERE enclave_id = $1 AND revoked_at IS NULL AND serial <> $2 \
               AND issued_at <= (SELECT issued_at FROM agent_certificates WHERE serial = $2)",
        )
        .bind(enclave_id)
        .bind(current_serial)
        .bind(crate::enrollment::SUPERSEDED_REVOKE_REASON)
        .bind(crate::enrollment::SUPERSEDED_REVOKED_BY)
        .execute(&self.pool)
        .await
        .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        Ok(done.rows_affected())
    }

    async fn presented_successors(
        &self,
        now: chrono::DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<crate::supersession::PresentedSuccessor>, EnrollmentError> {
        let rows: Vec<(Uuid, Uuid, Vec<u8>)> = sqlx::query_as(PRESENTED_SUCCESSORS)
            .bind(now)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        Ok(rows
            .into_iter()
            .map(|(tenant_id, enclave_id, serial)| crate::supersession::PresentedSuccessor {
                tenant_id,
                enclave_id,
                serial,
            })
            .collect())
    }

    async fn unpresented_renewals(
        &self,
        now: chrono::DateTime<Utc>,
        grace_secs: i64,
    ) -> Result<u64, EnrollmentError> {
        let (count,): (i64,) = sqlx::query_as(UNPRESENTED_RENEWALS)
            .bind(now)
            .bind(grace_secs)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn supersession_lease(
        &self,
    ) -> Result<Option<crate::supersession::SweepLease>, EnrollmentError> {
        // A transaction-scoped lock: released when the transaction ends,
        // which dropping the lease does: sqlx 0.8.6 queues a ROLLBACK when an
        // open transaction is dropped, and the pool's on-release ping flushes
        // it as the connection goes back (`pool/connection.rs`, read
        // 2026-10-05). A session lock on a pooled connection would
        // outlive the sweep on whatever borrowed the connection next.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        let (held,): (bool,) = sqlx::query_as(SUPERSESSION_LOCK)
            .bind(SUPERSESSION_LOCK_NAME)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        Ok(held.then(|| crate::supersession::SweepLease::holding(tx)))
    }

    async fn spend_enrolment_nonce(
        &self,
        nonce: &[u8; occam_shared::enrolment_nonce::NONCE_LEN],
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, EnrollmentError> {
        // `DO NOTHING`, never `DO UPDATE`: enrollment-svc's role holds
        // SELECT, INSERT and DELETE on `enrolment_nonces_spent` (the
        // migration's GRANT), and PostgreSQL requires UPDATE for any upsert. One
        // statement, so the first presentation wins across replicas.
        let done = sqlx::query(ENROLMENT_NONCE_SPEND)
            .bind(nonce.as_slice())
            .bind(expires_at)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "could not spend the enrolment nonce - refusing it");
                EnrollmentError::DatabaseError(Box::new(e))
            })?;
        Ok(done.rows_affected() == 1)
    }

    async fn enrolment_credential(
        &self,
        id: Uuid,
    ) -> Result<Option<StoredCredential>, EnrollmentError> {
        let row: Option<CredentialRow> = sqlx::query_as(ENROLMENT_CREDENTIAL_SELECT)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        row.map(stored_credential).transpose()
    }

    async fn recovery_certificate(
        &self,
        serial: &[u8],
    ) -> Result<Option<crate::enrollment::RecoveryCertificate>, EnrollmentError> {
        let row: Option<(Uuid, Uuid, Option<Uuid>, bool, bool)> = sqlx::query_as(RECOVERY_CERTIFICATE)
            .bind(serial)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        Ok(row.map(|(enclave_id, tenant_id, issuer_ca_id, revoked, newest)| {
            crate::enrollment::RecoveryCertificate {
                enclave_id,
                tenant_id,
                issuer_ca_id,
                revoked,
                newest,
            }
        }))
    }

    async fn admit_with_credential(
        &self,
        id: Uuid,
        node_id: &str,
    ) -> Result<CredentialAdmission, EnrollmentError> {
        let db = |e: sqlx::Error| EnrollmentError::DatabaseError(Box::new(e));
        let mut tx = self.pool.begin().await.map_err(db)?;
        let new_node = sqlx::query(CREDENTIAL_NODE_INSERT)
            .bind(id)
            .bind(node_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected()
            == 1;
        let counted = sqlx::query(if new_node {
            CREDENTIAL_COUNT_NEW_NODE
        } else {
            CREDENTIAL_TOUCH_KNOWN_NODE
        })
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected()
            == 1;
        if counted {
            tx.commit().await.map_err(db)?;
            return Ok(CredentialAdmission::Admitted { first: new_node });
        }
        // Nothing admitted: the node row goes with the transaction.
        tx.rollback().await.map_err(db)?;
        if !new_node {
            return Ok(CredentialAdmission::Gone);
        }
        let gone: Option<(bool,)> = sqlx::query_as(CREDENTIAL_GONE)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        Ok(match gone {
            Some((false,)) => CredentialAdmission::Exhausted,
            _ => CredentialAdmission::Gone,
        })
    }
}

/// Record an agent certificate only while the CA that signed it (`$11`) is
/// the tenant's live one (2026-10-06).
///
/// The CTE takes that `pki_certificates` row `FOR SHARE` and keeps it only
/// while `superseded_at IS NULL`. A tenant CA rotation locks the same row
/// `FOR UPDATE` before retiring it, so it either waits for this INSERT to
/// commit - and then counts the certificate in the retired CA's horizon, or
/// revokes it for a compromise - or commits first, and then the row no
/// longer qualifies and nothing is inserted: zero rows, which the caller
/// refuses. No certificate of a retired CA is recorded after the rotation
/// that retired it, whichever replica signed it. `occam_enrollment` holds
/// SELECT, INSERT, UPDATE and DELETE on both tables; `FOR SHARE` needs UPDATE
/// on `pki_certificates`.
///
/// S-CREDREVOKE (2026-12-12), two more rules, both for `DELETE
/// /enrolment-credentials/{id}?revoke_enclaves=true`, which finds the
/// enclaves a credential admitted by `enrolment_credential_id`:
///
/// - A certificate no credential admitted (`$10` NULL: a renewal over mTLS, a
///   re-issue on a tenant header) carries the credential of the enclave's
///   latest certificate that names one. Until that day only the first
///   certificate named it, the retention sweep deletes that row 90 days after
///   it expired, and the revocation then found nothing to revoke while the
///   enclave renewed on.
/// - A certificate a credential admitted (`$10` set) is recorded only while
///   that credential is unrevoked: the CTE `admitting` takes its row `FOR
///   SHARE`, and the credential's revocation (`UPDATE ... SET revoked_at`)
///   either waits for this INSERT to commit, and then lists the certificate,
///   or commits first, and then nothing is recorded: zero rows, which the
///   caller refuses as the credential refused (`admitting_credential_revoked`).
///   `FOR SHARE` needs UPDATE on one column of `enrolment_credentials`:
///   `occam_enrollment` holds UPDATE on `nodes_admitted` and `last_used_at`.
///   A renewal (`$10` NULL) takes no lock and is never refused this way: the
///   enclaves of a credential revoked without `revoke_enclaves` renew on.
const AGENT_CERTIFICATE_INSERT: &str = "WITH issuer AS ( \
         SELECT id FROM pki_certificates WHERE id = $11 AND superseded_at IS NULL FOR SHARE) \
     , admitting AS ( \
         SELECT id FROM enrolment_credentials WHERE id = $10 AND revoked_at IS NULL FOR SHARE) \
     INSERT INTO agent_certificates \
         (serial, enclave_id, tenant_id, region, subject_dn, \
          not_before, not_after, issued_at, issued_via, enrolment_credential_id, issuer_ca_id) \
     SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, \
            COALESCE($10, (SELECT p.enrolment_credential_id FROM agent_certificates p \
                            WHERE p.enclave_id = $2 AND p.enrolment_credential_id IS NOT NULL \
                            ORDER BY p.issued_at DESC LIMIT 1)), \
            issuer.id FROM issuer \
     WHERE $10::uuid IS NULL OR EXISTS (SELECT 1 FROM admitting)";

/// A certificate presented for a recovery (R-AGENTRECOVER, 2026-12-21), by
/// its serial: its enclave, tenant and CA row, whether it is revoked, and
/// whether no certificate of its enclave issued after it was ever presented.
///
/// `first_presented_at` (api-gw's mTLS serial check writes it) since
/// 2026-12-22: a certificate is recorded before its answer leaves, so one
/// whose answer was lost is on file and in nobody's hands. Counted, it
/// refused every retry of the agent that never received it. It is the rule
/// `PRESENTED_SUCCESSORS` revokes by.
///
/// `SELECT` on `agent_certificates` only. One bind, the serial.
pub const RECOVERY_CERTIFICATE: &str = "SELECT c.enclave_id, c.tenant_id, c.issuer_ca_id, \
     c.revoked_at IS NOT NULL, \
     NOT EXISTS (SELECT 1 FROM agent_certificates n \
                 WHERE n.enclave_id = c.enclave_id AND n.issued_at > c.issued_at \
                   AND n.first_presented_at IS NOT NULL) \
     FROM agent_certificates c WHERE c.serial = $1";

/// After [`AGENT_CERTIFICATE_INSERT`] recorded nothing for a certificate a
/// credential admitted: is that credential revoked? One bind, its id.
const CREDENTIAL_REVOKED: &str = "SELECT revoked_at IS NOT NULL FROM enrolment_credentials WHERE id = $1";

/// One `enrolment_credentials` row as [`ENROLMENT_CREDENTIAL_SELECT`] reads
/// it: `occam_shared::enrolment_credential::StoredRow`, api-gw's reading too.
type CredentialRow = occam_shared::enrolment_credential::StoredRow;

/// A credential's row (2026-10-05): the expiry in Unix seconds, and whether
/// it is revoked. The expiry is read as
/// `enrolment_credential::EXPIRES_AT_UNIX_SQL` reads it - rounded down, the
/// second the tenant signed - and a test holds the two to one spelling.
const ENROLMENT_CREDENTIAL_SELECT: &str = "SELECT id, tenant_id, public_key, \
     floor(extract(epoch FROM expires_at))::bigint, max_nodes, measurements, tenant_signature, \
     revoked_at IS NOT NULL FROM enrolment_credentials WHERE id = $1";

/// The node a credential admits, recorded once. `DO NOTHING`, never `DO
/// UPDATE`: `occam` holds SELECT and INSERT on `enrolment_credential_nodes`
/// and nothing else, and PostgreSQL requires UPDATE for any upsert.
const CREDENTIAL_NODE_INSERT: &str = "INSERT INTO enrolment_credential_nodes \
     (credential_id, node_id) VALUES ($1, $2) ON CONFLICT (credential_id, node_id) DO NOTHING";

/// A node new to the credential: counted, under `max_nodes`, while the
/// credential is unrevoked and unexpired. Two UPDATEs racing for the last slot
/// are serialised on the row lock, and the second re-reads the count.
const CREDENTIAL_COUNT_NEW_NODE: &str = "UPDATE enrolment_credentials \
     SET nodes_admitted = nodes_admitted + 1, last_used_at = NOW() \
     WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW() \
     AND (max_nodes IS NULL OR nodes_admitted < max_nodes)";

/// A node the credential already admitted (a reboot): not counted again.
const CREDENTIAL_TOUCH_KNOWN_NODE: &str = "UPDATE enrolment_credentials \
     SET last_used_at = NOW() \
     WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW()";

/// After a refused count: was the credential revoked or expired (`true`), or
/// is it full (`false`)?
const CREDENTIAL_GONE: &str = "SELECT revoked_at IS NOT NULL OR expires_at <= NOW() \
     FROM enrolment_credentials WHERE id = $1";

/// The row, as the shared module judges it
/// (`occam_shared::enrolment_credential::stored_from_row`, the one reading
/// api-gw makes too). A row that cannot be read admits nothing.
fn stored_credential(row: CredentialRow) -> Result<StoredCredential, EnrollmentError> {
    occam_shared::enrolment_credential::stored_from_row(row)
        .map_err(|e| EnrollmentError::DatabaseError(Box::from(e)))
}

/// The listing `supersession` revokes from (2026-10-05). Two binds: now, and
/// the most enclaves to list.
///
/// Per enclave, its newest certificate api-gw has seen presented
/// (`first_presented_at`, written by its mTLS serial check) that still has an
/// older certificate - issued no later than it, the predicate
/// `revoke_superseded_certificates` revokes by - unrevoked and unexpired. An
/// expired predecessor is left alone: TLS refuses it already, and listing it
/// would keep a pre-existing backlog in every sweep. The successor itself is
/// bounded to unexpired certificates too (`n.not_after > $1`), so each sweep
/// reads the last few hours of certificates through
/// `idx_agent_certificates_expiry` rather than ninety days of them; a
/// presented successor already expired supersedes nothing a TLS handshake
/// would still accept for long. Only `SELECT` on `agent_certificates`; the
/// revocation is the UPDATE above.
pub const PRESENTED_SUCCESSORS: &str = "SELECT DISTINCT ON (n.enclave_id) n.tenant_id, n.enclave_id, n.serial \
       FROM agent_certificates n \
      WHERE n.first_presented_at IS NOT NULL \
        AND n.not_after > $1 \
        AND EXISTS (SELECT 1 FROM agent_certificates o \
                     WHERE o.enclave_id = n.enclave_id AND o.revoked_at IS NULL \
                       AND o.serial <> n.serial AND o.issued_at <= n.issued_at \
                       AND o.not_after > $1) \
      ORDER BY n.enclave_id, n.issued_at DESC \
      LIMIT $2";

/// The count `supersession` warns on (2026-10-05). Two binds: now, and the
/// grace in seconds.
///
/// Per enclave not revoked, its newest unexpired certificate, unrevoked and
/// never presented, while the enclave attested more than the grace after it
/// was issued. Bounded like `PRESENTED_SUCCESSORS` to unexpired rows. Only
/// `SELECT`, on `agent_certificates` and `enclaves`.
pub const UNPRESENTED_RENEWALS: &str = "SELECT COUNT(*) FROM \
       (SELECT DISTINCT ON (c.enclave_id) c.enclave_id, c.issued_at, c.first_presented_at, c.revoked_at \
          FROM agent_certificates c \
         WHERE c.not_after > $1 \
         ORDER BY c.enclave_id, c.issued_at DESC) n \
       JOIN enclaves e ON e.id = n.enclave_id \
      WHERE n.first_presented_at IS NULL AND n.revoked_at IS NULL \
        AND e.status <> 'revoked' \
        AND e.last_attestation_at > n.issued_at + ($2::double precision * INTERVAL '1 second')";

/// The supersession sweep's lock, transaction-scoped. One bind: its name,
/// hashed as audit-svc names its own (`hashtextextended(…, 0)`), so the two
/// key spaces share a form and a distinct name.
pub const SUPERSESSION_LOCK: &str = "SELECT pg_try_advisory_xact_lock(hashtextextended($1::text, 0))";

/// The name the supersession lock is taken under.
pub const SUPERSESSION_LOCK_NAME: &str = "occam/enrollment-svc/supersession";

/// What a tenant's signed policy set says about an enclave's certificate TTL.
#[derive(Debug, PartialEq, Eq)]
pub enum SignedCertTtl {
    /// The tenant has registered no policy key: the unsigned rule applies
    /// (the policy bound to the enclave).
    Unsigned,
    /// The `cert_ttl_secs` of the signed policy the measurement selects, as
    /// signed (the caller floors it).
    Signed(u32),
    /// The tenant signs and no signed policy governs this measurement - no
    /// set at the current epoch, a signature that does not verify, none or
    /// several policies listing it, only retired ones. The deployment
    /// default applies; the attestation that follows refuses on the same
    /// grounds, with this reason.
    Ungoverned(String),
}

/// The signed reading of `policy_cert_ttl`, from what `load_verified`
/// answered - the decision without the database, so it is tested here.
///
/// The selection is `occam_shared::policy_set::select`, the one policy-engine
/// evaluates the attestation under: the TTL comes from the policy the result
/// will name, never from another one.
///
/// # Errors
///
/// The reason, when the policies could not be read or opened (a
/// `LoadError::Storage`, OKMS unavailable included): a transient fault, for
/// the caller to refuse and the agent to retry, never a TTL chosen for it.
pub fn signed_cert_ttl(
    loaded: &Result<occam_shared::policy_set_store::VerifiedSet, occam_shared::policy_set_store::LoadError>,
    mrenclave: &Measurement,
) -> Result<SignedCertTtl, String> {
    use occam_shared::policy_set_store::LoadError;
    match loaded {
        Ok(set) => {
            let plain: Vec<occam_shared::policy_set::SignablePolicy> =
                set.policies.iter().map(|(_, p)| p.clone()).collect();
            Ok(occam_shared::policy_set::select(&plain, mrenclave).map_or_else(
                |e| SignedCertTtl::Ungoverned(e.to_string()),
                |p| SignedCertTtl::Signed(p.cert_ttl_secs),
            ))
        }
        Err(LoadError::NoKey) => Ok(SignedCertTtl::Unsigned),
        Err(e @ LoadError::Storage(_)) => Err(e.to_string()),
        Err(e) => Ok(SignedCertTtl::Ungoverned(e.to_string())),
    }
}

/// The spend of an enrolment nonce (2026-09-29). Two binds: the 32 bytes and
/// the instant past which they are refused on age alone.
pub const ENROLMENT_NONCE_SPEND: &str =
    "INSERT INTO enrolment_nonces_spent (nonce, expires_at) VALUES ($1, $2) \
     ON CONFLICT (nonce) DO NOTHING";

// ── PgTenantStore ────────────────────────────────────────────────────────────

/// PostgreSQL-backed tenant store.
#[derive(Debug, Clone)]
pub struct PgTenantStore {
    pool: PgPool,
}

impl PgTenantStore {
    /// Create a new PG tenant store.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl TenantStore for PgTenantStore {
    async fn create(&self, record: &TenantRecord) -> Result<(), EnrollmentError> {
        // Generate KMS key references for the new tenant.
        let enc_key_ref = KeyRef::tenant_encryption_in(record.id, &record.region).to_string();
        let pki_key_ref = KeyRef::pki_ca(record.id, &record.region).to_string();

        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (name) WHERE status <> ALL (ARRAY['deleted','suspended','pending_deletion']) DO NOTHING",
        )
        .bind(record.id)
        .bind(&record.name)
        .bind(&record.region)
        .bind(&enc_key_ref)
        .bind(&pki_key_ref)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            // Postgres error code 23505 = unique_violation.
            // A violation on key_ref columns means a duplicate KMS key pair
            // was attempted - this must never happen and requires immediate attention.
            if let Some(db_err) = e.as_database_error() {
                if db_err.code().as_deref() == Some("23505") {
                    let constraint = db_err.constraint().unwrap_or("unknown");
                    if constraint.contains("key_ref") {
                        tracing::error!(
                            tenant_id = %record.id,
                            tenant_name = %record.name,
                            constraint = %constraint,
                            encryption_key_ref = %enc_key_ref,
                            pki_ca_key_ref = %pki_key_ref,
                            "DUPLICATE KMS KEY DETECTED: tenant key pair already exists in DB - \
                             possible state corruption or concurrent enrollment bug"
                        );
                        return EnrollmentError::DuplicateKmsKey { tenant_id: record.id };
                    }
                }
            }
            tracing::error!(error = %e, "Failed to insert tenant");
            EnrollmentError::DatabaseError(Box::new(e))
        })?;
        Ok(())
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<TenantRecord>, EnrollmentError> {
        let row = sqlx::query_as::<_, (Uuid, String, String)>(
            "SELECT id, name, home_region FROM tenants WHERE id = $1 AND status = 'active'",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;

        Ok(row.map(|(id, name, region)| TenantRecord { id, name, region }))
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<TenantRecord>, EnrollmentError> {
        let row = sqlx::query_as::<_, (Uuid, String, String)>(
            "SELECT id, name, home_region FROM tenants WHERE name = $1 AND status = 'active'",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;

        Ok(row.map(|(id, name, region)| TenantRecord { id, name, region }))
    }

    async fn spend_bootstrap_token(
        &self,
        jti: &str,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, EnrollmentError> {
        // `DO NOTHING`, never `DO UPDATE`: enrollment-svc's role holds SELECT
        // and INSERT on `bootstrap_tokens_spent` and nothing else (the
        // migration's GRANT), and PostgreSQL requires UPDATE for any upsert. One
        // statement, so the first presentation wins across replicas: the row
        // count is 1 for it and 0 for every later one.
        let done = sqlx::query(
            "INSERT INTO bootstrap_tokens_spent (jti, expires_at) VALUES ($1, $2) \
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "could not spend the bootstrap token - refusing it");
            EnrollmentError::DatabaseError(Box::new(e))
        })?;
        Ok(done.rows_affected() == 1)
    }

    async fn register_kms_key(
        &self,
        key_name: &str,
        okms_type: &str,
        tenant_id: Uuid,
        region: &str,
    ) -> Result<(), EnrollmentError> {
        sqlx::query(
            "INSERT INTO kms_keys (name, okms_type, scope, tenant_id, region, status)
             VALUES ($1, $2, 'tenant', $3, $4, 'active')
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(key_name)
        .bind(okms_type)
        .bind(tenant_id)
        .bind(region)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, key_name = %key_name, "Failed to register KMS key");
            EnrollmentError::DatabaseError(Box::new(e))
        })?;
        Ok(())
    }

    async fn enrolment_credential_required(&self, tenant_id: Uuid) -> Result<bool, EnrollmentError> {
        let row: Option<(bool,)> =
            sqlx::query_as("SELECT enrolment_credential_required FROM tenants WHERE id = $1")
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        row.map(|(required,)| required).ok_or_else(|| {
            EnrollmentError::DatabaseError(Box::from(format!("no tenant {tenant_id}")))
        })
    }

    async fn signing_key(&self, tenant_id: Uuid) -> Result<Option<Vec<u8>>, EnrollmentError> {
        let column: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT whitelist_pubkey FROM tenants WHERE id = $1")
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?;
        let column = column.and_then(|(k,)| k);
        // Either cause refuses: a chain that does not hold, and one that
        // could not be read (2026-10-07, `KeyReadError`) - nothing is issued
        // on a key nobody could check.
        occam_shared::whitelist_key_chain::read_trusted_key(&self.pool, tenant_id, column.as_deref())
            .await
            .map(|key| key.map(|(sec1, _epoch)| sec1))
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))
    }
}

// ── PgMrenclaveRegistry ──────────────────────────────────────────────────────

/// PostgreSQL-backed MRENCLAVE whitelist registry.
///
/// Uses a dedicated `mrenclave_whitelist` table for fast lookups.
///
/// **Ne cree pas la table.** Elle etait declaree ici en dur jusqu'au
/// 2026-09-21 ; la migration du schema la decrit et `deployment/control-plane/06-deploy.sh`
/// l'applique avant que les charges redemarrent dessus.
///
/// Pas de `Debug` derive : la structure porte un `Arc<dyn KmsClient>`, que le
/// trait n'implemente pas - et rendre une cle KMS dans une sortie de debogage
/// ne serait pas le genre de commodite qu'on veut. Les autres magasins a KMS
/// de ce module font pareil.
#[derive(Clone)]
pub struct PgMrenclaveRegistry {
    pool: PgPool,
    kms: Arc<dyn KmsClient>,
    /// Si une ligne non authentifiee doit faire echouer l'enrolement.
    ///
    /// `OCCAM_REQUIRE_AUTHENTICATED_WHITELIST`, faux par defaut, sur le modele
    /// du plancher `OCCAM_SNP_MIN_TCB` : une contrainte que l'operateur pose,
    /// pas un defaut qui casse chaque deploiement existant le jour de la mise
    /// a jour. Toute ligne ecrite depuis la porte 1 porte un MAC ; celles qui
    /// n'en portent pas datent d'avant et sont journalisees a chaque lecture.
    require_authenticated: bool,
}

impl PgMrenclaveRegistry {
    /// Construit le registre.
    ///
    /// **Ne cree plus la table.** Elle etait redeclaree ici en dur, sans
    /// `source`, `source_ref`, `mac` ni `mac_scheme` - une seconde source de
    /// verite pour la forme d'une table que la migration du schema decrit deja,
    /// et que l'outil de derive de schema d'alors ne voyait pas. Le schema a un seul
    /// endroit, applique par `deployment/control-plane/06-deploy.sh` avant que les charges
    /// redemarrent dessus.
    ///
    /// Ne rend pas de `Result` : il n'y a plus rien qui echoue. Il en rendait
    /// un tant que le constructeur creait la table, et le garder « par
    /// symetrie avec les magasins voisins » etait une signature qui promettait
    /// une erreur impossible - `clippy::unnecessary_wraps` a eu raison.
    #[must_use]
    pub fn new(pool: PgPool, kms: Arc<dyn KmsClient>) -> Self {
        let require_authenticated = std::env::var("OCCAM_REQUIRE_AUTHENTICATED_WHITELIST")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        if require_authenticated {
            tracing::info!("whitelist gate 1 is strict: an unauthenticated row will refuse");
        }
        Self {
            pool,
            kms,
            require_authenticated,
        }
    }
}

impl PgMrenclaveRegistry {
    /// Porte 2 : la mesure est-elle dans l'ensemble que le CLIENT a signe ?
    ///
    /// Rend `Ok(())` quand le tenant n'exige rien - la porte 2 est optionnelle
    /// par tenant, et un deploiement qui ne l'a pas demandee ne change pas de
    /// comportement.
    ///
    /// Ce que cette porte arrete et que la porte 1 ne peut pas : **oCCAM
    /// lui-meme**. La cle du MAC de ligne est la notre ; celle de cette
    /// signature ne quitte pas la machine du client. Une mesure qu'oCCAM
    /// ajoute porte un MAC valide et n'est pas dans l'ensemble signe.
    ///
    /// Echec ferme partout : une signature absente, une cle absente, une
    /// lecture qui echoue ou une verification qui ne passe pas refusent
    /// l'enrolement. Un tenant qui a **demande** cette garantie ne doit pas la
    /// perdre parce qu'une requete a echoue.
    async fn gate_two(&self, tenant_id: Uuid, mrenclave: &Measurement) -> Result<(), &'static str> {
        use occam_shared::whitelist_gate_two::{read_tenant, verify_signed_set, ReadError, SetVerdict};

        // The three reads are `occam_shared::whitelist_gate_two`'s since
        // 2026-09-28, shared with api-gw's signature-state route and its
        // hardening report; what stays here is this caller's answer to each
        // outcome, and its log lines, unchanged.
        let tenant = read_tenant(&self.pool, tenant_id).await.map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "gate 2: tenant read failed");
            "tenant unreadable"
        })?;

        let Some(tenant) = tenant else {
            return Err("no such tenant");
        };
        if !tenant.required {
            return Ok(());
        }

        let in_force = tenant.in_force();
        let Some(pubkey) = tenant.public_key else {
            // Impossible par l'API : exiger la porte 2 est refuse tant
            // qu'aucune signature ne correspond, et une signature demande une
            // cle. Arriver ici veut dire que la colonne a ete posee a la main.
            tracing::error!(
                tenant_id = %tenant_id,
                "gate 2 required with no registered key - refusing rather than admitting"
            );
            return Err("no whitelist key");
        };
        let epoch = tenant.epoch;

        // Every row at its stored length, 32 or 48: the v2 set message
        // length-prefixes each entry, so a tenant's signature covers exactly
        // the values the table holds. A row of any other length is refused,
        // not cut or padded to fit. The epoch in force is judged with the
        // floor read beside it (2026-10-07): below it, the rollback.
        let verdict = verify_signed_set(&self.pool, tenant_id, &pubkey, in_force)
            .await
            .map_err(|e| match e {
                ReadError::Signature(e) => {
                    tracing::error!(tenant_id = %tenant_id, error = %e, "gate 2: signature read failed");
                    "signature unreadable"
                }
                ReadError::Whitelist(e) | ReadError::Tenant(e) => {
                    tracing::error!(tenant_id = %tenant_id, error = %e, "gate 2: set read failed");
                    "whitelist unreadable"
                }
                ReadError::KeyChain(e) if e.is_transient() => {
                    tracing::error!(tenant_id = %tenant_id, error = %e, "gate 2: key chain read failed");
                    "whitelist key chain unreadable"
                }
                ReadError::KeyChain(e) => {
                    tracing::error!(tenant_id = %tenant_id, error = %e, "gate 2: key chain refused");
                    "whitelist key chain refused"
                }
            })?;

        // La signature couvre l'ENSEMBLE, donc elle est verifiee sur
        // l'ensemble, puis l'appartenance est verifiee separement. Verifier
        // seulement la signature laisserait passer une mesure absente de
        // l'ensemble signe ; verifier seulement l'appartenance ne prouverait
        // rien sur l'origine de l'ensemble. `SetVerdict::admits` fait les deux.
        match verdict {
            SetVerdict::MalformedRow => Err("malformed row"),
            SetVerdict::Rollback { floor, epoch } => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    floor,
                    epoch,
                    reason = %occam_shared::whitelist_gate_two::rollback_reason(floor, epoch),
                    "GATE 2: THE WHITELIST EPOCH IN FORCE IS BELOW ITS RECORDED FLOOR - an older \
                     signed set was put back in the database; refusing"
                );
                Err("whitelist epoch below its recorded floor")
            }
            SetVerdict::NoSignature => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    epoch,
                    "gate 2 required and no signature is on record for the current epoch"
                );
                Err("no signature")
            }
            SetVerdict::DoesNotVerify => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    epoch,
                    "GATE 2: THE SIGNED SET DOES NOT MATCH THE WHITELIST - a measurement was added \
                     or withdrawn without the client re-signing, or oCCAM widened the list"
                );
                Err("set signature does not verify")
            }
            holds @ SetVerdict::Holds(_) => {
                if holds.admits(mrenclave) {
                    Ok(())
                } else {
                    // Ne devrait pas arriver : la porte 1 a deja trouve la
                    // ligne, donc elle est dans la table et donc dans
                    // l'ensemble. Garde par principe plutot que par necessite.
                    tracing::error!(tenant_id = %tenant_id, "gate 2: measurement absent from the signed set");
                    Err("measurement not in the signed set")
                }
            }
        }
    }

    /// Gate 1's row for this measurement, or `None` (absent, or the lookup
    /// failed - logged, and a refusal either way).
    ///
    /// `root_hash` since 2026-09-25: scheme 2 covers it, so gate 1 cannot be
    /// checked on a scheme-2 row without it. `mrenclave` since 2026-09-28, so
    /// that the match is also decided in Rust, on the whole value, and not
    /// only by the SQL equality.
    async fn whitelist_row(&self, tenant_id: Uuid, mrenclave: &Measurement) -> Option<WhitelistRow> {
        sqlx::query_as(
            "SELECT mrenclave, source, source_ref, root_hash, mac, mac_scheme \
             FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave = $2",
        )
        .bind(tenant_id)
        // The whole digest, 32 or 48 bytes. A 32-byte row that is the prefix
        // of a 48-byte measurement is a different BYTEA and matches nothing:
        // the cutover of `docs/architecture/measurement-length.md`.
        .bind(mrenclave.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "whitelist lookup failed");
            None
        })
    }
}

/// `mrenclave, source, source_ref, root_hash, mac, mac_scheme` of one
/// `mrenclave_whitelist` row.
type WhitelistRow = (Vec<u8>, Option<String>, Option<String>, Option<String>, Option<Vec<u8>>, i16);

#[async_trait]
impl MrenclaveRegistry for PgMrenclaveRegistry {
    /// Porte 1 : la ligne existe-t-elle, **et** est-elle celle qu'oCCAM a
    /// ecrite ?
    ///
    /// Trois refus, chacun avec sa raison dans le journal, parce qu'un
    /// enrolement refuse est quelque chose qu'un operateur doit pouvoir
    /// diagnostiquer :
    ///
    /// - la ligne n'existe pas - la mesure n'est pas approuvee ;
    /// - le MAC ne correspond pas - **quelqu'un a touche la base**, et c'est
    ///   l'evenement que cette porte existe pour rendre visible ;
    /// - la ligne n'a pas de MAC - elle precede la porte 1. Admise avec un
    ///   avertissement, ou refusee si `OCCAM_REQUIRE_AUTHENTICATED_WHITELIST`
    ///   est pose.
    ///
    /// Une panne de base ou de KMS rend `false` : echec ferme. Un enrolement
    /// qu'on ne peut pas autoriser n'est pas un enrolement qu'on autorise.
    async fn is_whitelisted(&self, tenant_id: Uuid, mrenclave: &Measurement) -> bool {
        use occam_shared::whitelist_integrity::{
            load_or_create_key, verify_row, StoredRow, WhitelistIntegrityError,
        };

        let Some((stored, source, source_ref, root_hash, mac, mac_scheme)) =
            self.whitelist_row(tenant_id, mrenclave).await
        else {
            return false;
        };
        if !whitelist_row_matches(&stored, mrenclave) {
            tracing::error!(
                tenant_id = %tenant_id,
                stored_len = stored.len(),
                measured_len = mrenclave.len(),
                "whitelist lookup returned a row that is not the measurement - refusing"
            );
            return false;
        }

        let key = match load_or_create_key(&self.pool, &*self.kms, tenant_id).await {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    error = %e,
                    "whitelist MAC key unavailable; refusing rather than admitting unchecked"
                );
                return false;
            }
        };

        let gate_one = verify_row(
            &key,
            tenant_id,
            mrenclave,
            &StoredRow {
                source: source.as_deref(),
                source_ref: source_ref.as_deref(),
                root_hash: root_hash.as_deref(),
                mac: mac.as_deref(),
                mac_scheme,
            },
        );

        // La porte 2 est consultee meme quand la porte 1 tolere une ligne
        // ancienne : un tenant qui a demande la signature du client l'obtient
        // quel que soit l'age de la ligne.
        let gate_two_ok = match self.gate_two(tenant_id, mrenclave).await {
            Ok(()) => true,
            Err(reason) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    reason,
                    "gate 2 refused this enrolment"
                );
                false
            }
        };
        if !gate_two_ok {
            return false;
        }

        match gate_one {
            Ok(()) => true,
            Err(WhitelistIntegrityError::UnauthenticatedRow { scheme }) => {
                if self.require_authenticated {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        mac_scheme = scheme,
                        "whitelist row predates gate 1 and the strict floor is set: refusing"
                    );
                    false
                } else {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        mac_scheme = scheme,
                        "whitelist row predates gate 1: admitted unverified. Re-register the \
                         measurement to authenticate it, or set \
                         OCCAM_REQUIRE_AUTHENTICATED_WHITELIST to refuse instead"
                    );
                    true
                }
            }
            Err(e) => {
                // Le seul cas qui compte vraiment : la ligne est la, elle
                // porte un MAC, et il ne correspond pas.
                tracing::error!(
                    tenant_id = %tenant_id,
                    error = %e,
                    "WHITELIST ROW DOES NOT MATCH ITS MAC - the row was altered outside oCCAM"
                );
                false
            }
        }
    }

    async fn add(
        &self,
        tenant_id: Uuid,
        mrenclave: Measurement,
    ) -> Result<(), MrenclaveRegistryError> {
        // Troisieme site d'ecriture de cette table, apres les deux d'api-gw,
        // et il portait le meme defaut : une ligne sans MAC est une ligne que
        // la porte 1 ne peut pas verifier. Aucun chemin n'insere plus sans.
        //
        // `source` reste NULL ici : cette voie ne sait pas d'ou vient la
        // mesure, et ecrire `observed` serait une supposition presentee comme
        // un fait. Le MAC couvre ce NULL, donc le promouvoir dans la base ne
        // passe pas davantage.
        let key = occam_shared::whitelist_integrity::load_or_create_key(
            &self.pool,
            &*self.kms,
            tenant_id,
        )
        .await
        .map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "whitelist MAC key unavailable");
            MrenclaveRegistryError::StoreUnavailable(Box::new(e))
        })?;

        // Scheme 3 (length-prefixed), which `authenticate_row` always writes
        // since 2026-09-28: no provenance and no root hash on this path.
        let (scheme, mac) = occam_shared::whitelist_integrity::authenticate_row(
            &key, tenant_id, &mrenclave, None, None, None,
        );

        sqlx::query(
            // `DO NOTHING` et non l'upsert conditionnel qu'api-gw fait : cette
            // voie n'apporte aucune provenance - `source` reste NULL - donc
            // promouvoir une ligne ancienne d'ici ecraserait un `source` que
            // quelqu'un avait renseigne. Le chemin de migration d'une ligne
            // non authentifiee est l'API, qui sait ce qu'elle approuve.
            "INSERT INTO mrenclave_whitelist (tenant_id, mrenclave, mac, mac_scheme)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(mrenclave.as_bytes())
        .bind(mac.as_slice())
        .bind(scheme.as_i16())
        .execute(&self.pool)
        .await
        .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?;

        tracing::info!(tenant_id = %tenant_id, "MRENCLAVE entry added to whitelist");
        Ok(())
    }

    async fn remove(
        &self,
        tenant_id: Uuid,
        mrenclave: &Measurement,
    ) -> Result<(), MrenclaveRegistryError> {
        sqlx::query("DELETE FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave = $2")
            .bind(tenant_id)
            .bind(mrenclave.as_bytes())
            .execute(&self.pool)
            .await
            .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?;

        tracing::info!(tenant_id = %tenant_id, "MRENCLAVE entry removed from whitelist");
        Ok(())
    }

    async fn list(&self, tenant_id: Uuid) -> Result<Vec<Measurement>, MrenclaveRegistryError> {
        let rows = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT mrenclave FROM mrenclave_whitelist WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?;

        // 32 or 48 bytes each, as stored; the CHECK admits no other length,
        // and a row that somehow has one is left out rather than reshaped.
        Ok(rows
            .into_iter()
            .filter_map(|v| Measurement::from_bytes(&v).ok())
            .collect())
    }

    /// The two readings of a retired policy (2026-10-05), each through the
    /// shared function that decides it everywhere else: the bound policy's
    /// `retired_at` through `policy_retirement::refusal`, and the policies
    /// listing the measurement through `policy_set::select`. Read as stored
    /// and not verified against the tenant's signature: a refusal is the
    /// only answer that matters here, and an operator who wrote a retirement
    /// alone denies a service it could deny anyway; one who cleared it gains
    /// nothing either, since the attestation that follows verifies the set.
    ///
    /// Cost, since the review of 2026-10-05: an enclave bound to a policy (a
    /// renewal, the common case) costs the one JOIN and nothing else, retired
    /// or not; the policies are decrypted (one OKMS call per row) only for an
    /// enclave bound to none, and then only when the tenant has at least one
    /// retired policy (one `EXISTS`). Nothing is cached.
    async fn retired_policy_refusal(
        &self,
        tenant_id: Uuid,
        enclave_id: Option<Uuid>,
        mrenclave: &Measurement,
    ) -> Result<Option<String>, MrenclaveRegistryError> {
        if let Some(enclave_id) = enclave_id {
            let bound: Option<(String, Option<chrono::DateTime<Utc>>)> = sqlx::query_as(
                "SELECT p.name, p.retired_at FROM enclaves e \
                 JOIN policies p ON p.id = e.policy_id AND p.tenant_id = e.tenant_id \
                 WHERE e.id = $1 AND e.tenant_id = $2",
            )
            .bind(enclave_id)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?;
            if let Some((name, at)) = bound {
                // Bound: that policy governs the renewal, and policy-engine
                // refuses its attestations if it is retired anyway.
                return Ok(occam_shared::policy_retirement::refusal(&name, at));
            }
        }

        let any_retired: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM policies \
             WHERE tenant_id = $1 AND retired_at IS NOT NULL)",
        )
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?;
        if !any_retired {
            return Ok(None);
        }

        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?
            .unwrap_or_default();
        let policies =
            occam_shared::policy_set_store::load_signable(&self.pool, &*self.kms, tenant_id, &region)
                .await
                .map_err(|e| MrenclaveRegistryError::StoreUnavailable(Box::new(e)))?;
        let plain: Vec<occam_shared::policy_set::SignablePolicy> =
            policies.into_iter().map(|(_, p)| p).collect();
        Ok(occam_shared::policy_set::select(&plain, mrenclave)
            .err()
            .filter(|e| matches!(e, occam_shared::policy_set::SelectError::Retired(_)))
            .as_ref()
            .map(ToString::to_string))
    }
}

/// Whether a `mrenclave_whitelist.mrenclave` value is the measurement: the
/// same length and every byte (`docs/architecture/measurement-length.md`).
///
/// The SQL already selects on `mrenclave = $2`, and a BYTEA equality is
/// length-exact, so this is the second statement of the rule, in the code a
/// reader of gate 1 reads. What it refuses is the one comparison the cutover
/// abolished: a 32-byte SEV-SNP or TDX row, written before 2026-09-28, that
/// is the first half of the 48-byte value the verifier now reports.
fn whitelist_row_matches(stored: &[u8], measured: &Measurement) -> bool {
    stored == measured.as_bytes()
}

// ── PgDefaultPolicyCreator ───────────────────────────────────────────────────

/// PostgreSQL-backed default policy creator.
///
/// On first enrollment of a new tenant, inserts a `standard` policy scoped to
/// the detected TEE type with the verified MRENCLAVE pre-whitelisted.
/// The INSERT is idempotent via `ON CONFLICT (tenant_id, name) DO NOTHING`.
#[derive(Clone)]
pub struct PgDefaultPolicyCreator {
    pool: PgPool,
    kms: Arc<dyn KmsClient>,
}

impl PgDefaultPolicyCreator {
    /// Creates a new `PgDefaultPolicyCreator`.
    #[must_use]
    pub fn new(pool: PgPool, kms: Arc<dyn KmsClient>) -> Self {
        Self { pool, kms }
    }
}

// 108 lines against clippy's 100. The allow sits on the impl block rather
// than the method because `async_trait` rewrites the function into a boxed
// future and the lint is then reported against the impl, where a
// method-level attribute cannot reach it - same reason as `OvhKmsClient::sign`
// in occam-shared.
#[allow(clippy::too_many_lines)]
#[async_trait]
impl DefaultPolicyCreator for PgDefaultPolicyCreator {
    async fn create_default_policy(
        &self,
        tenant_id: Uuid,
        tee_type: TeeType,
        mrenclave: &Measurement,
    ) -> Result<Uuid, EnrollmentError> {
        let tee_str = tee_type_to_db(tee_type);
        // e.g. "default-sev-snp", "default-tdx", "default-nvidia-h100-cc"
        let policy_name = format!("default-{}", tee_str.to_lowercase().replace('_', "-"));
        let policy_id = Uuid::new_v4();
        let now = Utc::now();

        // Try to encrypt the MRENCLAVE whitelist via KMS.
        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?
            .unwrap_or_default();
        // `whitelist_format` 3: one length-prefixed entry, the whole digest.
        // Format 3 encrypts BOTH columns, so the empty MRSIGNER list is
        // sealed too (`policy_whitelist::stored_shape`).
        let plaintext = occam_shared::policy_whitelist::serialize(std::slice::from_ref(mrenclave));
        let empty_list = occam_shared::policy_whitelist::serialize(&[]);

        // Both bound to this policy's row (S-DBAD): its id is chosen above.
        let row = column_binding::tenant_row(tenant_id, policy_id);
        let sealed = match column_binding::seal_for_tenant(
            &*self.kms,
            tenant_id,
            &region,
            column_binding::POLICIES_MRENCLAVE_WHITELIST,
            &row,
            &plaintext,
        )
        .await
        {
            Ok(me) => column_binding::seal_for_tenant(
                &*self.kms,
                tenant_id,
                &region,
                column_binding::POLICIES_MRSIGNER_WHITELIST,
                &row,
                &empty_list,
            )
            .await
            .map(|ms| (me, ms)),
            Err(e) => Err(e),
        };

        match sealed {
            Ok((encrypted, mrsigner_bytes)) => {
                // KMS available - insert specific policy with encrypted MRENCLAVE whitelist.
                let tee_types: Vec<String> = vec![tee_str.to_owned()];

                sqlx::query(
                    "INSERT INTO policies \
                     (id, tenant_id, name, tee_types, \
                      mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
                      min_isvsvn, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
                      gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
                      gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
                      created_at, updated_at, created_by, whitelist_format) \
                     VALUES ($1, $2, $3, $4, $5, $6, \
                             NULL, 'standard', 3600, 86400, \
                             FALSE, NULL, TRUE, TRUE, FALSE, NULL, NULL, \
                             $7, $7, 'system', $8) \
                     ON CONFLICT (tenant_id, name) DO NOTHING",
                )
                .bind(policy_id)
                .bind(tenant_id)
                .bind(&policy_name)
                .bind(&tee_types)
                .bind(&encrypted)
                .bind(&mrsigner_bytes)
                .bind(now)
                .bind(occam_shared::policy_whitelist::FORMAT_LENGTH_PREFIXED)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        policy_name = %policy_name,
                        error = %e,
                        "Failed to insert default policy"
                    );
                    EnrollmentError::DatabaseError(Box::new(e))
                })?;

                tracing::info!(
                    tenant_id = %tenant_id,
                    policy_id = %policy_id,
                    policy_name = %policy_name,
                    tee_type = %tee_str,
                    "Default policy provisioned (MRENCLAVE check enabled)"
                );
            }
            Err(kms_err) => {
                // KMS unavailable - fall back to system template (empty MRENCLAVE whitelist
                // = skip MRENCLAVE check at attestation time). The operator must update this
                // policy with a real MRENCLAVE whitelist once the KMS is back online.
                tracing::warn!(
                    tenant_id = %tenant_id,
                    tee_type = %tee_str,
                    error = %kms_err,
                    "KMS unavailable during policy creation - using template policy \
                     (no MRENCLAVE check enforced). \
                     Update this policy via policy-engine API when KMS is available."
                );

                let tee_types: Vec<String> = vec![tee_str.to_owned()];
                let empty: Vec<u8> = vec![]; // empty whitelist = MRENCLAVE check skipped

                // Copy GPU/TCB settings from the system policy_template for this TEE type;
                // use empty bytea for both MRENCLAVE and MRSIGNER whitelists (no KMS needed).
                sqlx::query(
                    "INSERT INTO policies \
                     (id, tenant_id, name, tee_types, \
                      mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
                      min_isvsvn, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
                      gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
                      gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
                      created_at, updated_at, created_by) \
                     SELECT $1, $2, $3, $4, \
                            $5, $5, \
                            0, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
                            gpu_required, NULL, gpu_cc_mode_required, gpu_co_attestation_req, \
                            gpu_spdm_required, NULL, NULL, \
                            $6, $6, 'system:template-fallback' \
                     FROM policy_templates \
                     WHERE tee_type = $7 \
                     ON CONFLICT (tenant_id, name) DO NOTHING",
                )
                .bind(policy_id)
                .bind(tenant_id)
                .bind(&policy_name)
                .bind(&tee_types)
                .bind(&empty)
                .bind(now)
                .bind(tee_str)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        policy_name = %policy_name,
                        error = %e,
                        "Failed to insert template fallback policy"
                    );
                    EnrollmentError::DatabaseError(Box::new(e))
                })?;

                tracing::info!(
                    tenant_id = %tenant_id,
                    policy_id = %policy_id,
                    policy_name = %policy_name,
                    tee_type = %tee_str,
                    "Template fallback policy provisioned \
                     (no MRENCLAVE check - update when KMS available)"
                );
            }
        }

        Ok(policy_id)
    }
}

// =============================================================================
// Integration tests - a real PostgreSQL, or nothing
// =============================================================================

/// Round-trips the real queries against a real database.
///
/// # Why this exists
///
/// **No SQL in this repository is checked at compile time.** There is not one
/// `sqlx::query!` macro in the workspace: every statement is a string handed
/// to `sqlx::query`, so a wrong column name, a placeholder count that does not
/// match the binds, or a type that does not fit is discovered when a customer
/// triggers that path.
///
/// The `enclaves` INSERT above has eleven placeholders and gained a column on
/// 2026-09-08. Until this module existed it had never touched a database.
///
/// # Running it
///
/// ```sh
/// kubectl -n occam-system port-forward svc/occam-db-rw 5432:5432 &
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-enrollment-svc --bins -- pg_integration --nocapture
/// ```
///
/// Each test creates its own PostgreSQL schema, applies the reference DDL into
/// it, and drops it afterwards, so it never touches the deployment's tables.
///
/// # Why every test here is `#[ignore]`
///
/// So that they are never *silently* green. `cargo test` skips them and
/// claims nothing; `cargo test --bins -- --ignored pg_integration` runs them
/// and **fails** if no database is configured, because `it_actually_ran`
/// asserts the variable is set.
///
/// The first attempt got this wrong in the other direction: the tests were
/// not ignored, so `it_actually_ran` failed on every machine without a
/// database and made the whole workspace suite permanently red. A suite that
/// is always red is a suite nobody reads, which is a worse failure than the
/// one it was guarding against - a skipped test that looks like a passing
/// one. `#[ignore]` gets both: nothing is claimed by default, and asking for
/// them is a positive check rather than a hopeful one.
#[cfg(test)]
mod pg_integration {
    use super::*;
    use occam_shared::ca_rotation::RotationMode;
    use sqlx::postgres::PgPoolOptions;

    const ENV_URL: &str = "OCCAM_TEST_DATABASE_URL";

    /// The reference DDL, embedded so the test applies what the repository
    /// says rather than whatever the target database happens to hold.
    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    fn url() -> Option<String> {
        match std::env::var(ENV_URL) {
            Ok(u) if !u.trim().is_empty() => Some(u),
            _ => {
                println!(
                    "SKIPPED: {ENV_URL} is not set, so this test executed no SQL \
                     at all. See the module documentation for how to run it."
                );
                None
            }
        }
    }

    /// The schema lists the TEE types twice - the CHECKs of
    /// `policy_templates.tee_type` and of `enclaves.tee_type` - and each list
    /// must be exactly what `tee_type_to_db` writes, in the enum's order.
    /// Written when SGX was removed (2026-10-02): until then the lists and
    /// the enum agreed only because nobody had changed either. A third list
    /// is a subset on purpose: `published_firmware.tee_type` (2026-10-05,
    /// F-FW), since a firmware is published only for the TEE types whose
    /// launch measurement starts with an OVMF. (Four lists until 2026-12-11:
    /// the convergent schema re-added the two CHECKs on a live database.)
    /// Runs without a database.
    #[test]
    fn the_schema_lists_the_tee_types_the_enum_writes() {
        let listed = [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ]
        .map(|t| format!("'{}'::text", tee_type_to_db(t)))
        .join(", ");
        let expected = format!("CHECK ((tee_type = ANY (ARRAY[{listed}])))");
        let firmware = format!(
            "CHECK ((tee_type = ANY (ARRAY['{}'::text, '{}'::text])))",
            tee_type_to_db(TeeType::SevSnp),
            tee_type_to_db(TeeType::Tdx)
        );
        assert_eq!(SCHEMA.matches("CHECK ((tee_type = ANY (ARRAY[").count(), 3, "two lists of every type, and the firmware's");
        assert_eq!(SCHEMA.matches(expected.as_str()).count(), 2, "every list must be {expected}");
        assert_eq!(SCHEMA.matches(firmware.as_str()).count(), 1, "the firmware's list is {firmware}");
        assert!(!expected.contains("SGX"));
    }

    /// The statements worth applying, by allow-list.
    ///
    /// An allow-list rather than a deny-list on purpose: the reference also
    /// carries role, grant and `DO $$ ... $$` blocks that CNPG performs
    /// itself, and splitting those on `;` produces fragments that a deny-list
    /// keyed on their first word would happily let through as garbage.
    fn ddl() -> Vec<String> {
        occam_shared::schema_fixture::ddl(SCHEMA)
    }

    /// A pool whose `search_path` is a fresh schema, and that schema's name.
    async fn fixture(url: &str) -> (sqlx::PgPool, String) {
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

        // Prove the search_path took before applying anything, or the DDL
        // would land in `public` and this test would rewrite the deployment.
        let current: (String,) = sqlx::query_as("SELECT current_schema()")
            .fetch_one(&pool)
            .await
            .expect("current_schema()");
        assert_eq!(
            current.0, schema,
            "search_path did not take - refusing to apply DDL, it would land \
             in the deployment's own schema"
        );

        let statements = ddl();
        assert!(
            statements.len() > 30,
            "the allow-list found only {} statements in the schema's migration, which \
             means the reference changed shape and this module is no longer \
             applying it",
            statements.len()
        );
        for stmt in &statements {
            sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }

        (pool, schema)
    }

    async fn teardown(pool: sqlx::PgPool, schema: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA IF EXISTS {schema} CASCADE")))
            .execute(&pool)
            .await
            .expect("dropping the schema");
        pool.close().await;
    }

    /// Insert the tenant an enclave's foreign key needs.
    async fn a_tenant(pool: &sqlx::PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let suffix = id.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'GRA', $3, $4)",
        )
        .bind(id)
        .bind(format!("t-{suffix}"))
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .execute(pool)
        .await
        .expect("the tenants INSERT matches the tenants table");
        id
    }

    /// Insert the live CA an agent certificate's recording requires
    /// (2026-10-06): `agent_certificates.issuer_ca_id` must name a live
    /// `pki_certificates` row, or the INSERT records nothing.
    async fn a_tenant_ca(pool: &sqlx::PgPool, tenant_id: Uuid) -> Uuid {
        a_ca_row(pool, tenant_id, 1).await
    }

    /// A tenant CA row at `epoch`, live, with a certificate nothing parses:
    /// what the store's SQL reads and writes, not what a PKI signs with.
    async fn a_ca_row(pool: &sqlx::PgPool, tenant_id: Uuid, epoch: i32) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO pki_certificates (id, kind, region, tenant_id, key_ref, subject_dn, \
             key_id, cert_der, not_before, not_after, epoch) \
             VALUES ($1, 'tenant_ca', 'GRA', $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(occam_shared::types::KeyRef::pki_ca_at(tenant_id, "GRA", u32::try_from(epoch).unwrap()).as_str().to_owned())
        .bind(occam_shared::ca_rotation::tenant_ca_subject_dn(tenant_id, u32::try_from(epoch).unwrap()))
        .bind(vec![0x01_u8; 20])
        .bind(vec![0x30_u8, 0x00])
        .bind(now)
        .bind(now + chrono::Duration::days(1825))
        .bind(epoch)
        .execute(pool)
        .await
        .expect("the pki_certificates INSERT matches the table");
        id
    }

    fn a_record(tenant_id: Uuid, encryption_pubkey: Option<Vec<u8>>) -> EnclaveRecord {
        let now = Utc::now();
        EnclaveRecord {
            enclave_id: Uuid::new_v4(),
            tenant_id,
            node_id: "node-integration".to_owned(),
            tee_type: TeeType::SevSnp,
            status: EnclaveStatus::Enrolled,
            enrolled_at: now,
            cert_expires_at: now + chrono::Duration::seconds(86_400),
            // A SEV-SNP record carries the whole 48-byte MEASUREMENT and
            // ID_KEY_DIGEST since 2026-09-28.
            mrenclave: Measurement::from_bytes(&[0xAA; 48]).unwrap(),
            mrsigner: Measurement::from_bytes(&[0xBB; 48]).unwrap(),
            encryption_pubkey,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
        }
    }

    /// The KMS these tests store measurements through.
    ///
    /// `EncryptingMockKmsClient` and not `MockKmsClient`: the latter's
    /// `encrypt` returns `b"mock_enc_" ‖ plaintext`, so a test asserting that
    /// the stored column is not the measurement would pass against it while
    /// the measurement sat in the column, which is the exact defect being
    /// fixed. A double that does not do the operation it doubles tests
    /// nothing.
    fn a_kms() -> Arc<dyn KmsClient> {
        Arc::new(occam_shared::kms_client::EncryptingMockKmsClient::new())
    }

    /// Fails when the database is not configured, so a green run of the tests
    /// below cannot be mistaken for a run that did something.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn it_actually_ran() {
        assert!(
            std::env::var(ENV_URL).is_ok_and(|u| !u.trim().is_empty()),
            "{ENV_URL} is not set. Every other test in this module passes \
             without executing any SQL; this one exists so that fact is \
             visible rather than comfortable. See the module documentation."
        );
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_enclaves_insert_matches_the_enclaves_table() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        // The real store and the real statement - eleven placeholders, one of
        // them a column added on 2026-09-08.
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let key = vec![0x04; 65];
        let record = a_record(tenant_id, Some(key.clone()));

        store.insert(&record).await.expect("the INSERT executes");

        let found = store
            .find_by_id(record.enclave_id)
            .await
            .expect("the SELECT executes")
            .expect("the row is there");

        assert_eq!(found.enclave_id, record.enclave_id);
        assert_eq!(found.tenant_id, tenant_id);
        assert_eq!(found.node_id, "node-integration");
        assert_eq!(found.tee_type, TeeType::SevSnp);
        assert_eq!(found.mrenclave.as_bytes(), &[0xAA; 48][..]);
        assert_eq!(found.mrsigner.as_bytes(), &[0xBB; 48][..]);
        assert_eq!(
            found.encryption_pubkey,
            Some(key),
            "the column added on 2026-09-08 must survive the round trip - the \
             assertion this whole module was written for"
        );

        teardown(pool, &schema).await;
    }

    /// The statement text of one trigger function and its trigger, out of the
    /// migration: `ddl()` applies tables, constraints and indexes only.
    fn trigger_sql(function: &str, trigger: &str) -> (String, String) {
        (
            occam_shared::schema_fixture::function(SCHEMA, function),
            schema_statement(&format!("CREATE TRIGGER {trigger} ")),
        )
    }

    /// Consumption against the real tables and the real one-way trigger
    /// (2026-10-05): a node admitted once is admitted again without counting,
    /// a second node is refused at `max_nodes: 1`, a revoked credential admits
    /// no one - and the application can neither clear the revocation nor
    /// lower the count.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_credential_admits_its_bound_and_a_revocation_is_final() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let (function, trigger) =
            trigger_sql("enrolment_credentials_one_way", "trg_enrolment_credentials_one_way");
        sqlx::query(sqlx::AssertSqlSafe(&*function)).execute(&pool).await.expect("the trigger function");
        sqlx::query(sqlx::AssertSqlSafe(&*trigger)).execute(&pool).await.expect("the trigger");

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let id = Uuid::new_v4();
        // u8, or the literals default to i32 and the key is bound as integer[]
        // (seen on the reference host, 2026-10-07, the first run of this test).
        let mut key = vec![0x04_u8];
        key.extend_from_slice(&[0x11; 64]);
        sqlx::query(
            "INSERT INTO enrolment_credentials \
             (id, tenant_id, public_key, expires_at, max_nodes, measurements, created_by) \
             VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', 1, $4, 'test')",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(&key)
        .bind(vec![vec![0xAA_u8; 48]])
        .execute(&pool)
        .await
        .expect("the credential row");

        let read = store.enrolment_credential(id).await.expect("read").expect("there");
        assert_eq!(read.tenant_id, tenant_id);
        assert_eq!(read.max_nodes, Some(1));
        assert_eq!(read.measurements.len(), 1);
        assert!(!read.revoked);

        assert_eq!(
            store.admit_with_credential(id, "node-a").await.expect("admit"),
            CredentialAdmission::Admitted { first: true }
        );
        assert_eq!(
            store.admit_with_credential(id, "node-a").await.expect("admit again"),
            CredentialAdmission::Admitted { first: false },
            "a reboot of the admitted node is admitted without counting"
        );
        assert_eq!(
            store.admit_with_credential(id, "node-b").await.expect("a second node"),
            CredentialAdmission::Exhausted
        );
        let (count, nodes): (i32, i64) = sqlx::query_as(
            "SELECT nodes_admitted, (SELECT count(*) FROM enrolment_credential_nodes WHERE credential_id = $1) \
             FROM enrolment_credentials WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("counts");
        assert_eq!((count, nodes), (1, 1), "the refused node left no row behind");

        sqlx::query("UPDATE enrolment_credentials SET revoked_at = NOW(), revoked_by = 't' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("revoke");
        assert_eq!(
            store.admit_with_credential(id, "node-a").await.expect("after revocation"),
            CredentialAdmission::Gone
        );
        for (what, statement) in [
            ("clear the revocation", "UPDATE enrolment_credentials SET revoked_at = NULL, revoked_by = NULL WHERE id = $1"),
            ("lower the count", "UPDATE enrolment_credentials SET nodes_admitted = 0 WHERE id = $1"),
        ] {
            let refused = sqlx::query(statement).bind(id).execute(&pool).await;
            assert!(refused.is_err(), "the trigger let the application {what}");
        }

        teardown(pool, &schema).await;
    }

    /// PQ-2 (2026-10-24): the X-Wing key round-trips through the INSERT and
    /// the three reads, moves with the P-256 key at a renewal (cleared by a
    /// renewal offering a P-256 key without one, kept by one offering
    /// neither), and the table refuses one that is not 1216 bytes.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_x_wing_key_round_trips_and_moves_with_the_p256_key() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let mut record = a_record(tenant_id, Some(vec![0x04; 65]));
        record.encryption_pubkey_xwing = Some(vec![0x5a; 1216]);
        store.insert(&record).await.expect("the INSERT executes");
        let read = |id| {
            let store = &store;
            async move {
                store
                    .find_by_id(id)
                    .await
                    .expect("the SELECT executes")
                    .expect("the row is there")
                    .encryption_pubkey_xwing
            }
        };
        assert_eq!(read(record.enclave_id).await, Some(vec![0x5a; 1216]));

        store
            .renew_cert(record.enclave_id, chrono::Utc::now(), None, None, None)
            .await
            .expect("renews");
        assert_eq!(read(record.enclave_id).await, Some(vec![0x5a; 1216]), "no key offered: kept");

        store
            .renew_cert(record.enclave_id, chrono::Utc::now(), Some(&[0x04; 65]), Some(&[0x6b; 1216]), None)
            .await
            .expect("renews");
        assert_eq!(read(record.enclave_id).await, Some(vec![0x6b; 1216]), "replaced");

        store
            .renew_cert(record.enclave_id, chrono::Utc::now(), Some(&[0x04; 65]), None, None)
            .await
            .expect("renews");
        assert_eq!(read(record.enclave_id).await, None, "a P-256 key alone clears it");

        let refused = sqlx::query("UPDATE enclaves SET encryption_pubkey_xwing = $1 WHERE id = $2")
            .bind(vec![0x01u8; 65])
            .bind(record.enclave_id)
            .execute(&pool)
            .await;
        assert!(refused.is_err(), "the table took an X-Wing key of 65 bytes");

        teardown(pool, &schema).await;
    }

    /// PQ-4-KEM (2026-12-02): the MLKEM1024-P384 key round-trips, moves with
    /// the P-256 key as the X-Wing key does, and the table refuses one that
    /// is not 1665 bytes.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_mlkem1024_p384_key_round_trips_and_moves_with_the_p256_key() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let mut record = a_record(tenant_id, Some(vec![0x04; 65]));
        record.encryption_pubkey_xwing = Some(vec![0x5a; 1216]);
        record.encryption_pubkey_mlkem1024p384 = Some(vec![0x6c; 1665]);
        store.insert(&record).await.expect("the INSERT executes");
        let read = |id| {
            let store = &store;
            async move {
                let r = store.find_by_id(id).await.expect("the SELECT executes").expect("the row is there");
                (r.encryption_pubkey_xwing, r.encryption_pubkey_mlkem1024p384)
            }
        };
        assert_eq!(read(record.enclave_id).await, (Some(vec![0x5a; 1216]), Some(vec![0x6c; 1665])));

        store
            .renew_cert(record.enclave_id, chrono::Utc::now(), None, None, None)
            .await
            .expect("renews");
        assert_eq!(read(record.enclave_id).await.1, Some(vec![0x6c; 1665]), "no key offered: kept");

        store
            .renew_cert(record.enclave_id, chrono::Utc::now(), Some(&[0x04; 65]), Some(&[0x6b; 1216]), Some(&[0x7d; 1665]))
            .await
            .expect("renews");
        assert_eq!(read(record.enclave_id).await, (Some(vec![0x6b; 1216]), Some(vec![0x7d; 1665])), "replaced");

        store
            .renew_cert(record.enclave_id, chrono::Utc::now(), Some(&[0x04; 65]), Some(&[0x6b; 1216]), None)
            .await
            .expect("renews");
        assert_eq!(read(record.enclave_id).await.1, None, "a P-256 key without it clears it");

        let refused = sqlx::query("UPDATE enclaves SET encryption_pubkey_mlkem1024p384 = $1 WHERE id = $2")
            .bind(vec![0x01u8; 1216])
            .bind(record.enclave_id)
            .execute(&pool)
            .await;
        assert!(refused.is_err(), "the table took an MLKEM1024-P384 key of 1216 bytes");

        teardown(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_renewal_never_brings_a_revoked_enclave_back() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let record = a_record(tenant_id, None);
        store.insert(&record).await.expect("the INSERT executes");
        sqlx::query("UPDATE enclaves SET status = 'revoked' WHERE id = $1")
            .bind(record.enclave_id)
            .execute(&pool)
            .await
            .expect("the revocation executes");

        let renewed = store
            .renew_cert(record.enclave_id, chrono::Utc::now(), None, None, None)
            .await;
        assert!(
            matches!(renewed, Err(EnrollmentError::EnclaveRevoked { .. })),
            "a renewal of a revoked enclave must be refused, got {renewed:?}"
        );
        let status: String = sqlx::query_scalar("SELECT status FROM enclaves WHERE id = $1")
            .bind(record.enclave_id)
            .fetch_one(&pool)
            .await
            .expect("the row is there");
        assert_eq!(status, "revoked");

        teardown(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn an_enclave_without_an_encryption_key_reads_back_as_none() {
        // The compatibility path. `None` here has to mean "registered none"
        // rather than "the query did not ask", which is why the three read
        // paths select the column instead of defaulting it.
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let record = a_record(tenant_id, None);

        store.insert(&record).await.expect("the INSERT executes");
        let found = store
            .find_by_id(record.enclave_id)
            .await
            .expect("the SELECT executes")
            .expect("the row is there");
        assert_eq!(found.encryption_pubkey, None);

        teardown(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn every_tee_type_the_enum_can_produce_passes_the_check_constraint() {
        // The schema carries a CHECK listing eleven TEE types. If a value
        // `tee_type_to_db` produces ever falls outside it, every enrolment of
        // that type fails at the database - and nothing but a real database
        // can say whether the two lists agree.
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let tenant_id = a_tenant(&pool).await;
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());

        for tee in [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ] {
            let mut record = a_record(tenant_id, None);
            record.tee_type = tee;
            // A node_id of its own per iteration. `a_record` gives them all
            // the same one, and `uq_enclaves_active_node` is UNIQUE on
            // (tenant_id, node_id) for every non-revoked row - so the second
            // iteration failed with AlreadyEnrolled and this test asserted
            // that the CHECK constraint rejects SEV_SNP. It is `#[ignore]`d,
            // so nothing had ever run it to find out.
            record.node_id = format!("node-{tee}");
            store.insert(&record).await.unwrap_or_else(|e| {
                panic!("the CHECK constraint rejects {tee}, which the enum produces: {e}")
            });
        }

        // And a value the enum cannot produce is refused, so the constraint is
        // doing something rather than accepting anything - `SGX` included,
        // since its removal on 2026-10-02.
        for foreign in ["NOT_A_TEE", "SGX"] {
            let refused = sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type) \
                 VALUES ($1, $2, 'n', 'GRA', $3)",
            )
            .bind(Uuid::new_v4())
            .bind(tenant_id)
            .bind(foreign)
            .execute(&pool)
            .await;
            assert!(refused.is_err(), "the CHECK constraint accepts {foreign}");
        }

        teardown(pool, &schema).await;
    }

    /// The assertion this change exists for: what lands in the column is not
    /// the measurement.
    ///
    /// A round-trip test alone would have passed against the defective code -
    /// it wrote plaintext and read plaintext, and agreed with itself. So this
    /// reads the raw BYTEA back with its own query and compares it with the
    /// bytes that went in.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_measurement_never_reaches_the_column_in_the_clear() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let record = a_record(tenant_id, None);
        store.insert(&record).await.expect("the INSERT executes");

        let (stored_mrenclave, stored_mrsigner, format): (Vec<u8>, Vec<u8>, i16) = sqlx::query_as(
            "SELECT mrenclave_enc, mrsigner_enc, measurement_format \
             FROM enclaves WHERE id = $1",
        )
        .bind(record.enclave_id)
        .fetch_one(&pool)
        .await
        .expect("the row is there");

        assert_ne!(
            stored_mrenclave,
            record.mrenclave.as_bytes().to_vec(),
            "mrenclave_enc holds the measurement itself - the column name is a lie again"
        );
        assert_ne!(
            stored_mrsigner,
            record.mrsigner.as_bytes().to_vec(),
            "mrsigner_enc holds the signer itself"
        );
        assert_eq!(
            format, MEASUREMENT_FORMAT_FULL,
            "the row must declare the form it is actually in"
        );

        // And it still reads back as what was written.
        let found = store
            .find_by_id(record.enclave_id)
            .await
            .expect("the SELECT executes")
            .expect("the row is there");
        assert_eq!(found.mrenclave, record.mrenclave);
        assert_eq!(found.mrsigner, record.mrsigner);

        teardown(pool, &schema).await;
    }

    /// The upgrade case. A deployment upgraded in place holds rows written
    /// before 2026-09-19, whose columns are 32 raw bytes and whose
    /// `measurement_format` the schema defaulted to 1.
    ///
    /// Both rows are in one table and are read by one code path, because the
    /// failure mode being guarded against is a reader that handles the form it
    /// was tested with and mangles the other.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_table_holding_both_forms_reads_both_of_them_correctly() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;

        // The old row, written exactly as the defective INSERT wrote it: raw
        // bytes, and no `measurement_format` at all so the schema default is
        // what decides. If that default were 2, this row would be unreadable.
        let legacy_id = Uuid::new_v4();
        let legacy_mrenclave = [0x11_u8; 32];
        let legacy_mrsigner = [0x22_u8; 32];
        sqlx::query(
            "INSERT INTO enclaves \
             (id, tenant_id, node_id, region, tee_type, status, mrenclave_enc, mrsigner_enc) \
             VALUES ($1, $2, 'node-legacy', 'GRA', 'SEV_SNP', 'enrolled', $3, $4)",
        )
        .bind(legacy_id)
        .bind(tenant_id)
        .bind(legacy_mrenclave.as_slice())
        .bind(legacy_mrsigner.as_slice())
        .execute(&pool)
        .await
        .expect("the legacy INSERT executes");

        // The new row, through the store.
        let mut fresh = a_record(tenant_id, None);
        fresh.node_id = "node-fresh".to_owned();
        store.insert(&fresh).await.expect("the INSERT executes");

        let old = store
            .find_by_id(legacy_id)
            .await
            .expect("the SELECT executes")
            .expect("the legacy row is there");
        assert_eq!(
            old.mrenclave.as_bytes(),
            &legacy_mrenclave[..],
            "a plaintext row read as ciphertext gives garbage or an error, and \
             every enclave enrolled before this change is one"
        );
        assert_eq!(old.mrsigner.as_bytes(), &legacy_mrsigner[..]);

        let new = store
            .find_by_id(fresh.enclave_id)
            .await
            .expect("the SELECT executes")
            .expect("the new row is there");
        assert_eq!(new.mrenclave, fresh.mrenclave);
        assert_eq!(new.mrsigner, fresh.mrsigner);

        // The other two read paths reach the same rows by other keys, and a
        // decrypt missing from one of them is precisely the shape of bug this
        // change is removing.
        let by_node = store
            .find_by_node(tenant_id, "node-fresh")
            .await
            .expect("the SELECT executes")
            .expect("the row is there");
        assert_eq!(by_node.mrenclave, fresh.mrenclave);
        let by_node_id = store
            .find_by_node_id("node-legacy")
            .await
            .expect("the SELECT executes")
            .expect("the row is there");
        assert_eq!(by_node_id.mrenclave.as_bytes(), &legacy_mrenclave[..]);

        teardown(pool, &schema).await;
    }

    /// A ciphertext one byte short of itself must fail the read, not fall back
    /// to being read as a measurement.
    ///
    /// That fallback would be a downgrade anyone with write access to this
    /// table could force, by corrupting a row until the decrypt gives up and
    /// the reader accepts whatever is in the column.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_corrupted_ciphertext_fails_the_read_rather_than_downgrading() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let record = a_record(tenant_id, None);
        store.insert(&record).await.expect("the INSERT executes");

        // Replace the ciphertext with an attacker-chosen measurement, leaving
        // the row declaring format 3.
        sqlx::query("UPDATE enclaves SET mrenclave_enc = $2 WHERE id = $1")
            .bind(record.enclave_id)
            .bind([0xFF_u8; 32].as_slice())
            .execute(&pool)
            .await
            .expect("the UPDATE executes");

        let read = store.find_by_id(record.enclave_id).await;
        assert!(
            read.is_err(),
            "a row that says it is encrypted and is not must fail the read; \
             reading it as plaintext would hand back 0xFF..FF as an attested \
             measurement"
        );

        teardown(pool, &schema).await;
    }

    /// Insert an enclave row exactly as the INSERT before 2026-09-19 wrote
    /// it: raw bytes, and no `measurement_format`, so the schema default (1)
    /// decides.
    async fn a_plaintext_row(
        pool: &sqlx::PgPool,
        tenant_id: Uuid,
        node_id: &str,
        mrenclave: &[u8],
        mrsigner: &[u8],
    ) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enclaves \
             (id, tenant_id, node_id, region, tee_type, status, mrenclave_enc, mrsigner_enc) \
             VALUES ($1, $2, $3, 'GRA', 'SEV_SNP', 'enrolled', $4, $5)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(node_id)
        .bind(mrenclave)
        .bind(mrsigner)
        .execute(pool)
        .await
        .expect("the legacy INSERT executes");
        id
    }

    /// The two measurement columns and the format, as stored.
    async fn raw_row(pool: &sqlx::PgPool, id: Uuid) -> (Vec<u8>, Vec<u8>, i16) {
        sqlx::query_as(
            "SELECT mrenclave_enc, mrsigner_enc, measurement_format FROM enclaves WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the row is there")
    }

    /// Known gap 06: a row stored in the clear is sealed in place, reads back
    /// the same measurements, and a newer row is not touched. A second run
    /// finds nothing, which is what makes the job safe on every start and in
    /// every replica.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_plaintext_row_is_sealed_in_place_and_reads_the_same() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let legacy_mrenclave = [0x31_u8; 32];
        let legacy_mrsigner = [0x42_u8; 32];
        let legacy_id =
            a_plaintext_row(&pool, tenant_id, "node-legacy", &legacy_mrenclave, &legacy_mrsigner)
                .await;
        let mut fresh = a_record(tenant_id, None);
        fresh.node_id = "node-fresh".to_owned();
        store.insert(&fresh).await.expect("the INSERT executes");
        let fresh_before = raw_row(&pool, fresh.enclave_id).await;

        let outcome = store
            .reseal_plaintext_measurements(&AuditClient::accept_all())
            .await
            .expect("the job runs");
        assert_eq!(
            outcome,
            ResealOutcome { resealed: 1, left: 0, tenants_refused: 0 },
            "exactly the one plaintext row is rewritten"
        );

        let (mrenclave, mrsigner, format) = raw_row(&pool, legacy_id).await;
        assert_ne!(mrenclave, legacy_mrenclave.to_vec(), "mrenclave_enc is still the measurement");
        assert_ne!(mrsigner, legacy_mrsigner.to_vec(), "mrsigner_enc is still the signer");
        assert_eq!(format, MEASUREMENT_FORMAT_ENCRYPTED, "a 32-byte ciphertext is format 2");

        let read = store
            .find_by_id(legacy_id)
            .await
            .expect("the SELECT executes")
            .expect("the row is there");
        assert_eq!(read.mrenclave.as_bytes(), &legacy_mrenclave[..]);
        assert_eq!(read.mrsigner.as_bytes(), &legacy_mrsigner[..]);

        assert_eq!(
            raw_row(&pool, fresh.enclave_id).await,
            fresh_before,
            "a format-3 row is not rewritten"
        );

        let again = store
            .reseal_plaintext_measurements(&AuditClient::accept_all())
            .await
            .expect("the job runs again");
        assert_eq!(again, ResealOutcome::default(), "nothing is left in the clear");

        teardown(pool, &schema).await;
    }

    /// No entry, no rewrite: a tenant whose audit entry is refused keeps its
    /// rows exactly as they were, for the next start.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_refused_audit_entry_leaves_the_rows_in_the_clear() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let legacy_id =
            a_plaintext_row(&pool, tenant_id, "node-legacy", &[0x53_u8; 32], &[0x64_u8; 32]).await;

        let outcome = store
            .reseal_plaintext_measurements(&AuditClient::refuse_all())
            .await
            .expect("the job runs");
        assert_eq!(outcome, ResealOutcome { resealed: 0, left: 0, tenants_refused: 1 });
        assert_eq!(
            raw_row(&pool, legacy_id).await,
            ([0x53_u8; 32].to_vec(), [0x64_u8; 32].to_vec(), MEASUREMENT_FORMAT_PLAINTEXT),
            "a row was rewritten without its audit entry"
        );

        teardown(pool, &schema).await;
    }
    /// `record_agent_certificate` writes columns `agent_certificates` has.
    ///
    /// Eight placeholders against eight columns. The point of running it
    /// against a real PostgreSQL is that a bind in the wrong position, or a
    /// column name that no longer exists, is invisible to `cargo check` -
    /// sqlx's unprepared `query()` is a string until the server sees it.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_certificate_insert_matches_the_agent_certificates_table() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let ca_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store
            .insert(&enclave)
            .await
            .expect("the enclave row exists");

        let now = Utc::now();
        let cert = AgentCertificateRecord {
            serial: vec![0x01, 0x02, 0x03, 0x04],
            enclave_id: enclave.enclave_id,
            tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={},O={tenant_id}", enclave.enclave_id),
            not_before: now,
            not_after: now + chrono::Duration::seconds(14_400),
            issued_via: crate::enrollment::IssuedVia::Credential,
            enrolment_credential_id: None,
            issuer_ca_id: ca_id,
        };
        store
            .record_agent_certificate(&cert)
            .await
            .expect("the INSERT executes");

        let found: (Vec<u8>, Uuid, Uuid, String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
            "SELECT serial, enclave_id, tenant_id, subject_dn, revoked_at \
             FROM agent_certificates WHERE serial = $1",
        )
        .bind(&cert.serial)
        .fetch_one(&pool)
        .await
        .expect("the row is there");

        assert_eq!(found.0, cert.serial);
        assert_eq!(found.1, enclave.enclave_id);
        assert_eq!(found.2, tenant_id);
        assert_eq!(found.3, cert.subject_dn);
        assert!(
            found.4.is_none(),
            "a newly issued certificate must not be born revoked"
        );

        // The unique index is what makes "is this serial revoked" a question
        // with one answer. Asserted rather than assumed.
        let again = store.record_agent_certificate(&cert).await;
        assert!(
            again.is_err(),
            "two rows for one serial would give the mTLS lookup two answers"
        );

        teardown(pool, &schema).await;
    }

    /// The CHECK on `revoke_reason` rejects the `Debug` spelling.
    ///
    /// `POST /enclaves/{id}/revoke` had never once succeeded because the
    /// handler wrote `{:?}` - `AdminRevoked` - into a column constrained to
    /// `admin_revoked`, and the violation surfaced on a table the failing
    /// statement did not name. The certificate revocation path writes into a
    /// column with the same closed set, so it can fail the same way. This is
    /// the constraint proving it will.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_revoke_reason_check_refuses_the_debug_spelling() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let ca_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store
            .insert(&enclave)
            .await
            .expect("the enclave row exists");

        let now = Utc::now();
        let cert = AgentCertificateRecord {
            serial: vec![0x0A, 0x0B],
            enclave_id: enclave.enclave_id,
            tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={},O={tenant_id}", enclave.enclave_id),
            not_before: now,
            not_after: now + chrono::Duration::seconds(14_400),
            issued_via: crate::enrollment::IssuedVia::Credential,
            enrolment_credential_id: None,
            issuer_ca_id: ca_id,
        };
        store.record_agent_certificate(&cert).await.unwrap();

        let debug_form = sqlx::query(
            "UPDATE agent_certificates \
             SET revoked_at = NOW(), revoke_reason = $2, revoked_by = 'test' \
             WHERE serial = $1",
        )
        .bind(&cert.serial)
        .bind(format!(
            "{:?}",
            occam_shared::types::RevocationReason::AdminRevoked
        ))
        .execute(&pool)
        .await;
        assert!(
            debug_form.is_err(),
            "the CHECK must refuse `AdminRevoked`, or the trap that cost this \
             repository a working revoke is open again on this table"
        );

        let display_form = sqlx::query(
            "UPDATE agent_certificates \
             SET revoked_at = NOW(), revoke_reason = $2, revoked_by = 'test' \
             WHERE serial = $1",
        )
        .bind(&cert.serial)
        .bind(occam_shared::types::RevocationReason::AdminRevoked.to_string())
        .execute(&pool)
        .await
        .expect("the Display spelling is the one the column allows");
        assert_eq!(display_form.rows_affected(), 1);

        // And the completeness constraint: a revocation instant with no reason
        // cannot be published and must not be storable.
        let half =
            sqlx::query("UPDATE agent_certificates SET revoke_reason = NULL WHERE serial = $1")
                .bind(&cert.serial)
                .execute(&pool)
                .await;
        assert!(
            half.is_err(),
            "a revoked row with no reason would serve a public answer with a \
             missing field"
        );

        teardown(pool, &schema).await;
    }

    /// `revoke_superseded_certificates` revokes the older certificate, keeps
    /// the current one, touches no other enclave, and writes a reason the
    /// CHECK on `revoke_reason` admits.
    ///
    /// The last clause is the one only a database can check: the reason is a
    /// string constant, and a value outside the CHECK's five would make every
    /// renewal log a failed revocation while the unit tests, against the
    /// in-memory double, stayed green.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_reissue_revokes_the_older_certificate_and_only_it() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let ca_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");
        let mut other = a_record(tenant_id, None);
        other.node_id = format!("{}-other", other.node_id);
        store.insert(&other).await.expect("a second enclave");

        let now = Utc::now();
        let cert = |serial: Vec<u8>, enclave_id: Uuid| AgentCertificateRecord {
            serial,
            enclave_id,
            tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={enclave_id},O={tenant_id}"),
            not_before: now,
            not_after: now + chrono::Duration::seconds(14_400),
            issued_via: crate::enrollment::IssuedVia::Credential,
            enrolment_credential_id: None,
            issuer_ca_id: ca_id,
        };
        let old = cert(vec![0x11], enclave.enclave_id);
        let neighbour = cert(vec![0x22], other.enclave_id);
        let current = cert(vec![0x33], enclave.enclave_id);
        store.record_agent_certificate(&old).await.unwrap();
        store.record_agent_certificate(&neighbour).await.unwrap();
        store.record_agent_certificate(&current).await.unwrap();

        // A serial not on file revokes nothing.
        let none = store
            .revoke_superseded_certificates(enclave.enclave_id, &[0x99])
            .await
            .expect("the UPDATE executes");
        assert_eq!(none, 0, "an unrecorded replacement must not revoke the certificate in use");

        let n = store
            .revoke_superseded_certificates(enclave.enclave_id, &current.serial)
            .await
            .expect("the UPDATE executes, so the reason passes the CHECK");
        assert_eq!(n, 1);

        let state = |serial: Vec<u8>| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (Option<String>, Option<String>)>(
                    "SELECT revoke_reason, revoked_by FROM agent_certificates WHERE serial = $1",
                )
                .bind(serial)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        assert_eq!(
            state(old.serial.clone()).await,
            (
                Some(crate::enrollment::SUPERSEDED_REVOKE_REASON.to_owned()),
                Some(crate::enrollment::SUPERSEDED_REVOKED_BY.to_owned())
            )
        );
        assert_eq!(state(current.serial.clone()).await, (None, None), "the replacement stays live");
        assert_eq!(state(neighbour.serial.clone()).await, (None, None), "another enclave is untouched");

        teardown(pool, &schema).await;
    }

    /// `PRESENTED_SUCCESSORS` against the real table (2026-10-05): nothing
    /// is listed until the newer certificate is presented, then its enclave
    /// is, once; and after the revocation, nothing again.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_successor_is_listed_only_once_presented() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let ca_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");
        let now = Utc::now();
        let cert = |serial: Vec<u8>| AgentCertificateRecord {
            serial,
            enclave_id: enclave.enclave_id,
            tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={},O={tenant_id}", enclave.enclave_id),
            not_before: now,
            not_after: now + chrono::Duration::seconds(14_400),
            issued_via: crate::enrollment::IssuedVia::Credential,
            enrolment_credential_id: None,
            issuer_ca_id: ca_id,
        };
        let held = cert(vec![0x41]);
        let renewed = cert(vec![0x42]);
        store.record_agent_certificate(&held).await.unwrap();
        store.record_agent_certificate(&renewed).await.unwrap();

        assert!(
            store.presented_successors(now, 10).await.expect("the SELECT executes").is_empty(),
            "the renewed certificate was never presented: the held one is not superseded yet"
        );
        sqlx::query("UPDATE agent_certificates SET first_presented_at = NOW() WHERE serial = $1")
            .bind(&renewed.serial)
            .execute(&pool)
            .await
            .expect("the column exists");
        let due = store.presented_successors(now, 10).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].serial, renewed.serial);
        assert_eq!(
            store.revoke_superseded_certificates(enclave.enclave_id, &renewed.serial).await.unwrap(),
            1
        );
        { let left = &store.presented_successors(now, 10).await.unwrap(); assert!(left.is_empty(), "not empty: {left:?}"); }

        teardown(pool, &schema).await;
    }

    /// The heart of the supersession fix against the real table
    /// (2026-10-05): the held certificate presented, a renewal whose
    /// response was lost never presented, a third presented - both older
    /// ones revoked, the third kept. And the never-presented count: the lost
    /// one is counted while it is the newest and its enclave attests past
    /// the grace; and one lease at a time.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_lost_renewal_is_revoked_with_the_held_one_once_the_next_is_presented() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let ca_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");
        let now = Utc::now();
        let cert = |serial: Vec<u8>| AgentCertificateRecord {
            serial,
            enclave_id: enclave.enclave_id,
            tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={},O={tenant_id}", enclave.enclave_id),
            not_before: now,
            not_after: now + chrono::Duration::seconds(14_400),
            issued_via: crate::enrollment::IssuedVia::Credential,
            enrolment_credential_id: None,
            issuer_ca_id: ca_id,
        };
        let present = |serial: Vec<u8>| {
            let pool = pool.clone();
            async move {
                sqlx::query("UPDATE agent_certificates SET first_presented_at = NOW() WHERE serial = $1")
                    .bind(serial)
                    .execute(&pool)
                    .await
                    .expect("the column exists");
            }
        };
        let (held, lost, third) = (cert(vec![0x51]), cert(vec![0x52]), cert(vec![0x53]));
        store.record_agent_certificate(&held).await.unwrap();
        present(held.serial.clone()).await;
        store.record_agent_certificate(&lost).await.unwrap();

        // The enclave attests, on the held certificate, long after the lost
        // one was issued: counted.
        sqlx::query("UPDATE enclaves SET last_attestation_at = NOW() + INTERVAL '10 minutes' WHERE id = $1")
            .bind(enclave.enclave_id)
            .execute(&pool)
            .await
            .expect("enclaves.last_attestation_at exists");
        assert_eq!(store.unpresented_renewals(now, 300).await.expect("the count executes"), 1);
        assert!(store.presented_successors(now, 10).await.unwrap().is_empty(), "the lost one supersedes nothing");

        store.record_agent_certificate(&third).await.unwrap();
        present(third.serial.clone()).await;
        assert_eq!(store.unpresented_renewals(now, 300).await.unwrap(), 0, "the newest is presented");
        let due = store.presented_successors(now, 10).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].serial, third.serial);
        assert_eq!(
            store.revoke_superseded_certificates(enclave.enclave_id, &third.serial).await.unwrap(),
            2,
            "the held one and the lost one"
        );
        let live: Vec<(Vec<u8>,)> = sqlx::query_as(
            "SELECT serial FROM agent_certificates WHERE enclave_id = $1 AND revoked_at IS NULL",
        )
        .bind(enclave.enclave_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(live, vec![(third.serial.clone(),)]);

        let first = store.supersession_lease().await.expect("the lock query executes");
        assert!(first.is_some(), "a free lock is taken");
        assert!(store.supersession_lease().await.unwrap().is_none(), "held: another sweep skips");
        drop(first);
        // The ROLLBACK that releases it is flushed as the connection returns.
        let mut freed = false;
        for _ in 0..20 {
            if store.supersession_lease().await.unwrap().is_some() {
                freed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(freed, "a dropped lease releases the lock");

        teardown(pool, &schema).await;
    }

    /// The CA a rotation would install after `previous`, at `epoch`: a new
    /// row and the epoch's key and name, the rest as the previous one's (the
    /// SQL under test never reads the certificate).
    fn next_ca(previous: &crate::pki::CaRecord, epoch: u32) -> crate::pki::CaRecord {
        let tenant_id = previous.tenant_id.expect("a tenant CA");
        crate::pki::CaRecord {
            id: Uuid::new_v4(),
            key_ref: occam_shared::types::KeyRef::pki_ca_at(tenant_id, &previous.region, epoch)
                .as_str()
                .to_owned(),
            subject_dn: occam_shared::ca_rotation::tenant_ca_subject_dn(tenant_id, epoch),
            epoch,
            ..previous.clone()
        }
    }

    /// An agent certificate of `enclave`, signed by the CA row `issuer_ca_id`.
    fn a_certificate(
        enclave: &EnclaveRecord,
        serial: u8,
        issuer_ca_id: Uuid,
        not_after: chrono::DateTime<Utc>,
    ) -> AgentCertificateRecord {
        AgentCertificateRecord {
            serial: vec![serial],
            enclave_id: enclave.enclave_id,
            tenant_id: enclave.tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={},O={}", enclave.enclave_id, enclave.tenant_id),
            not_before: not_after - chrono::Duration::seconds(14_400),
            not_after,
            issued_via: crate::enrollment::IssuedVia::Credential,
            enrolment_credential_id: None,
            issuer_ca_id,
        }
    }

    /// A planned tenant CA rotation against the real tables (2026-10-06):
    /// the previous CA retired with its reason and a horizon at the last
    /// `notAfter` of the certificates it issued, the next one live, the
    /// tenant row and the key inventory naming the new key, nothing revoked -
    /// and from then on a certificate of the retired CA is not recorded while
    /// one of the new CA is: the fence `AGENT_CERTIFICATE_INSERT` holds.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_planned_rotation_retires_the_ca_keeps_its_certificates_and_fences_it() {
        use crate::pki::CaStore as _;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let cas = crate::pki::PgCaStore::new(pool.clone());
        let tenant_id = a_tenant(&pool).await;
        let first_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");
        let horizon = Utc::now() + chrono::Duration::seconds(14_400);
        store
            .record_agent_certificate(&a_certificate(&enclave, 0x51, first_id, horizon))
            .await
            .expect("recorded under the live CA");

        let previous = cas.get("GRA", Some(tenant_id)).await.unwrap().expect("the live CA");
        assert_eq!(previous.id, first_id);
        let next = next_ca(&previous, 2);
        let written = cas
            .rotate(&previous, &next, RotationMode::Planned, previous.epoch, "test")
            .await
            .expect("the rotation commits");
        assert_eq!(written.certificates_revoked, 0, "a planned rotation revoked a certificate");
        assert!(
            (written.trusted_until - horizon).num_seconds().abs() <= 1,
            "the horizon is the last certificate's notAfter, not {}",
            written.trusted_until
        );

        let live = cas.get("GRA", Some(tenant_id)).await.unwrap().expect("a live CA");
        assert_eq!((live.id, live.epoch), (next.id, 2));
        let (reason, until): (Option<String>, Option<chrono::DateTime<Utc>>) =
            sqlx::query_as("SELECT superseded_reason, trusted_until FROM pki_certificates WHERE id = $1")
                .bind(first_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(reason.as_deref(), Some(RotationMode::Planned.superseded_reason()));
        assert_eq!(until, Some(written.trusted_until));
        let key: String = sqlx::query_scalar("SELECT pki_ca_key_ref FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(key, next.key_ref, "the tenant row names the retired key");
        let listed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM kms_keys WHERE name = $1)")
            .bind(&next.key_ref)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(listed, "the new key is not in the inventory");
        let revoked: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT revoked_at FROM agent_certificates WHERE serial = $1")
                .bind(vec![0x51_u8])
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(revoked.is_none(), "the previous CA's certificate was revoked");

        assert!(
            store
                .record_agent_certificate(&a_certificate(&enclave, 0x52, first_id, horizon))
                .await
                .is_err(),
            "a certificate of the retired CA was recorded after the rotation"
        );
        store
            .record_agent_certificate(&a_certificate(&enclave, 0x53, next.id, horizon))
            .await
            .expect("recorded under the new CA");
        let fenced: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_certificates WHERE serial = $1")
            .bind(vec![0x52_u8])
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(fenced, 0);

        teardown(pool, &schema).await;
    }

    /// A compromise against the real tables: every certificate of the tenant
    /// in the region not yet revoked is revoked, an expired one included,
    /// under the rotation's caller; one revoked before keeps its reason;
    /// another tenant's is untouched; the retired CA is trusted until now.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_compromise_revokes_every_certificate_of_the_tenant_expired_ones_included() {
        use crate::pki::CaStore as _;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let cas = crate::pki::PgCaStore::new(pool.clone());
        let tenant_id = a_tenant(&pool).await;
        let ca_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");
        let other_tenant = a_tenant(&pool).await;
        let other_ca = a_tenant_ca(&pool, other_tenant).await;
        let other = a_record(other_tenant, None);
        store.insert(&other).await.expect("the other enclave row exists");

        let now = Utc::now();
        for (serial, not_after) in [
            (0x61, now + chrono::Duration::seconds(14_400)),
            (0x62, now - chrono::Duration::seconds(3_600)),
            (0x63, now + chrono::Duration::seconds(7_200)),
        ] {
            store
                .record_agent_certificate(&a_certificate(&enclave, serial, ca_id, not_after))
                .await
                .expect("recorded");
        }
        sqlx::query(
            "UPDATE agent_certificates SET revoked_at = NOW(), revoke_reason = 'superseded', \
             revoked_by = 'test' WHERE serial = $1",
        )
        .bind(vec![0x63_u8])
        .execute(&pool)
        .await
        .unwrap();
        store
            .record_agent_certificate(&a_certificate(&other, 0x64, other_ca, now + chrono::Duration::seconds(14_400)))
            .await
            .expect("recorded for the other tenant");

        let previous = cas.get("GRA", Some(tenant_id)).await.unwrap().expect("the live CA");
        let by = occam_shared::ca_rotation::revoked_by("ops-1");
        let written = cas
            .rotate(&previous, &next_ca(&previous, 2), RotationMode::Compromise, previous.epoch, &by)
            .await
            .expect("the rotation commits");
        assert_eq!(written.certificates_revoked, 2, "the live and the expired certificate");
        assert!(written.trusted_until <= Utc::now(), "a compromised CA trusted into the future");

        let row = |serial: u8| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (Option<String>, Option<String>)>(
                    "SELECT revoke_reason, revoked_by FROM agent_certificates WHERE serial = $1",
                )
                .bind(vec![serial])
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        for serial in [0x61, 0x62] {
            assert_eq!(
                row(serial).await,
                (Some("admin_revoked".to_owned()), Some(by.clone())),
                "certificate {serial:#x} is not revoked by the rotation"
            );
        }
        assert_eq!(row(0x63).await, (Some("superseded".to_owned()), Some("test".to_owned())));
        assert_eq!(row(0x64).await, (None, None), "another tenant's certificate was revoked");

        teardown(pool, &schema).await;
    }

    /// A rotation planned against a CA another rotation has retired writes
    /// nothing; a root rotation afterwards ends the trust of the CA the
    /// tenant rotation retired, since that CA is signed by the root retired.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_stale_rotation_writes_nothing_and_a_root_rotation_ends_the_old_cas_trust() {
        use crate::pki::CaStore as _;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let cas = crate::pki::PgCaStore::new(pool.clone());
        let tenant_id = a_tenant(&pool).await;
        let first_id = a_tenant_ca(&pool, tenant_id).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");
        let horizon = Utc::now() + chrono::Duration::seconds(14_400);
        store
            .record_agent_certificate(&a_certificate(&enclave, 0x71, first_id, horizon))
            .await
            .expect("recorded");

        let previous = cas.get("GRA", Some(tenant_id)).await.unwrap().expect("the live CA");
        cas.rotate(&previous, &next_ca(&previous, 2), RotationMode::Planned, previous.epoch, "test")
            .await
            .expect("the first rotation commits");
        let stale = cas
            .rotate(&previous, &next_ca(&previous, 2), RotationMode::Compromise, previous.epoch, "test")
            .await;
        // The same request again, as a retry after a lost answer sends it
        // (2026-10-07): the epoch it names is no longer the live CA's, read
        // under the transaction's lock.
        assert!(
            matches!(stale, Err(crate::pki::PkiError::EpochMismatch { asked: 1, current: 2 })),
            "{stale:?}"
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM pki_certificates WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 2, "the refused rotation wrote a CA");
        let revoked: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT revoked_at FROM agent_certificates WHERE serial = $1")
                .bind(vec![0x71_u8])
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(revoked.is_none(), "the refused compromise revoked a certificate");

        cas.supersede_region("GRA").await.expect("the root rotation's retirement");
        let until: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT trusted_until FROM pki_certificates WHERE id = $1")
                .bind(first_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            until.is_some_and(|u| u <= Utc::now()),
            "a CA signed by the retired root still trusted until {until:?}"
        );

        teardown(pool, &schema).await;
    }

    /// The retired keys a tenant's own rotations are bounded by, against the
    /// real tables (2026-10-07): a key a tenant CA rotation retired counts
    /// while `kms_keys` lists it, and stops once its row is deleted, as
    /// `DELETE /kms/keys/{name}` deletes it; a root rotation's retirement
    /// never counts.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_retired_keys_counted_are_those_the_inventory_still_lists() {
        use crate::pki::CaStore as _;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let cas = crate::pki::PgCaStore::new(pool.clone());
        let tenant_id = a_tenant(&pool).await;
        a_tenant_ca(&pool, tenant_id).await;
        let previous = cas.get("GRA", Some(tenant_id)).await.unwrap().expect("the live CA");
        cas.rotate(&previous, &next_ca(&previous, 2), RotationMode::Planned, previous.epoch, "test")
            .await
            .expect("the rotation commits");

        // `a_tenant_ca` listed no key in the inventory: nothing to count yet.
        { let left = &cas.retired_keys_in_okms("GRA", tenant_id).await.unwrap(); assert!(left.is_empty(), "not empty: {left:?}"); }
        sqlx::query(
            "INSERT INTO kms_keys (name, okms_type, scope, tenant_id, region, status) VALUES ($1, 'EC', 'tenant', $2, 'GRA', 'active')",
        )
        .bind(&previous.key_ref)
        .bind(tenant_id)
        .execute(&pool)
        .await
        .expect("the inventory row");
        let listed = vec![previous.key_ref.clone()];
        assert_eq!(cas.retired_keys_in_okms("GRA", tenant_id).await.unwrap(), listed);

        // The live epoch-2 CA retired by a root rotation, its key listed by
        // the rotation above: not a retired key, it signs again.
        cas.supersede_region("GRA").await.expect("the root rotation's retirement");
        assert_eq!(cas.retired_keys_in_okms("GRA", tenant_id).await.unwrap(), listed);

        sqlx::query("DELETE FROM kms_keys WHERE name = $1")
            .bind(&previous.key_ref)
            .execute(&pool)
            .await
            .expect("the key deleted");
        { let left = &cas.retired_keys_in_okms("GRA", tenant_id).await.unwrap(); assert!(left.is_empty(), "not empty: {left:?}"); }

        teardown(pool, &schema).await;
    }

    /// The PKI over the real tables, its keys from `MockKmsClient` (real
    /// P-256 signatures, keys derived from the names), region `GRA` as the
    /// rows these tests write name it.
    fn a_pki(pool: &sqlx::PgPool) -> crate::pki::PkiManager<occam_shared::kms_client::MockKmsClient> {
        crate::pki::PkiManager::new(
            Arc::new(occam_shared::kms_client::MockKmsClient::new()),
            Arc::new(crate::pki::PgCaStore::new(pool.clone())),
            "GRA".to_owned(),
            86_400,
        )
    }

    /// S-ROOTROT against the real tables (2026-11-12): a planned root
    /// rotation retires the root and the tenant CA with `root_rotation`,
    /// keeps them trusted until the last certificate chaining to them
    /// expires, re-issues the CA under the new root with its key and
    /// subject, lists the new root key, and from then on a certificate is
    /// recorded only under the re-issued CA. The retirement of the old root
    /// is refused while that certificate is unrevoked and unexpired, and
    /// goes through once it is revoked, ending the trust of the root and of
    /// the CA it signed. `GET /pki/root`'s predicate publishes both roots
    /// during the overlap and one after.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn s_rootrot_a_planned_root_rotation_overlaps_then_retires_only_when_nothing_chains() {
        use crate::pki::CaStore as _;
        use occam_shared::root_rotation::RootRotationMode;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let cas = crate::pki::PgCaStore::new(pool.clone());
        let pki = a_pki(&pool);
        let tenant_id = a_tenant(&pool).await;
        let enclave = a_record(tenant_id, None);
        store.insert(&enclave).await.expect("the enclave row exists");

        let old_root = pki.root_ca().await.expect("the first root");
        let old_ca = pki.tenant_ca(tenant_id).await.expect("the tenant's first CA");
        assert_eq!(old_ca.issuer_id, Some(old_root.id), "the CA row names its root");
        let horizon = Utc::now() + chrono::Duration::seconds(14_400);
        store
            .record_agent_certificate(&a_certificate(&enclave, 0x81, old_ca.id, horizon))
            .await
            .expect("recorded under the first CA");

        let plan = pki.plan_root_rotation().await.expect("a plan");
        let done = pki
            .rotate_root(&plan, RootRotationMode::Planned, 1, "test")
            .await
            .expect("the root rotation commits");
        assert_eq!((done.previous.epoch, done.current.epoch, done.tenant_cas_reissued), (1, 2, 1));
        assert_eq!(done.certificates_revoked, 0);
        let until = done.previous.trusted_until.expect("a horizon");
        assert!((until - horizon).num_seconds().abs() <= 1, "the root trusted until {until}, not {horizon}");

        let (reason, ca_until): (Option<String>, Option<chrono::DateTime<Utc>>) =
            sqlx::query_as("SELECT superseded_reason, trusted_until FROM pki_certificates WHERE id = $1")
                .bind(old_ca.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(reason.as_deref(), Some("root_rotation"));
        assert!(ca_until.is_some_and(|u| (u - horizon).num_seconds().abs() <= 1));
        let new_ca = cas.get("GRA", Some(tenant_id)).await.unwrap().expect("the re-issued CA");
        let new_root = cas.get("GRA", None).await.unwrap().expect("the new root");
        assert_eq!((new_root.epoch, new_root.key_ref.as_str()), (2, "REGION_gra_E2_ROOT_PKI"));
        assert_eq!((new_ca.epoch, &new_ca.key_ref, &new_ca.subject_dn), (1, &old_ca.key_ref, &old_ca.subject_dn));
        assert_eq!(new_ca.issuer_id, Some(new_root.id));
        let listed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM kms_keys WHERE name = $1 AND scope = 'region')")
            .bind(&new_root.key_ref)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(listed, "the new root key is not in the inventory");
        let trusted_roots: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pki_certificates WHERE region = 'GRA' AND kind = 'root' \
             AND (superseded_at IS NULL OR trusted_until > NOW())",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(trusted_roots, 2, "the overlap publishes both roots");

        assert!(
            store
                .record_agent_certificate(&a_certificate(&enclave, 0x82, old_ca.id, horizon))
                .await
                .is_err(),
            "a certificate of the CA the root rotation retired was recorded"
        );
        store
            .record_agent_certificate(&a_certificate(&enclave, 0x83, new_ca.id, horizon))
            .await
            .expect("recorded under the re-issued CA");

        let refused = cas.retire_root("GRA", 1).await;
        assert!(
            matches!(refused, Err(crate::pki::PkiError::RootStillInUse { epoch: 1, certificates: 1 })),
            "{refused:?}"
        );
        sqlx::query("UPDATE agent_certificates SET revoked_at = NOW(), revoke_reason = 'superseded', revoked_by = 'test' WHERE serial = $1")
            .bind(vec![0x81_u8])
            .execute(&pool)
            .await
            .unwrap();
        let retired = cas.retire_root("GRA", 1).await.expect("nothing chains to the old root now");
        assert_eq!(retired.root.id, old_root.id);
        assert_eq!(retired.tenant_cas_untrusted, 1);
        let trusted_roots: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pki_certificates WHERE region = 'GRA' AND kind = 'root' \
             AND (superseded_at IS NULL OR trusted_until > NOW())",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(trusted_roots, 1, "the retired root still published");
        assert!(matches!(
            cas.retire_root("GRA", 2).await,
            Err(crate::pki::PkiError::RootNotRetirable { epoch: 2, live: true })
        ));

        teardown(pool, &schema).await;
    }

    /// S-ROOTROT: a root compromise revokes every certificate of the region
    /// not yet revoked - expired ones and every tenant's included - under
    /// the stream's prefix, and trusts nothing it retired beyond now; a
    /// tenant CA recorded before `issuer_id` existed is named under the root
    /// retired. A rotation asked again from epoch 1 is refused under the
    /// lock and writes nothing.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn s_rootrot_a_root_compromise_revokes_the_region_and_a_repeat_writes_nothing() {
        use crate::pki::CaStore as _;
        use occam_shared::root_rotation::{self, RootRotationMode};
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let pki = a_pki(&pool);
        let old_root = pki.root_ca().await.expect("the first root");
        let (t1, t2) = (a_tenant(&pool).await, a_tenant(&pool).await);
        // A tenant CA as the code wrote it before S-ROOTROT: no issuer_id.
        let legacy = a_tenant_ca(&pool, t1).await;
        let second = pki.tenant_ca(t2).await.expect("a CA naming its root");
        let (e1, e2) = (a_record(t1, None), a_record(t2, None));
        store.insert(&e1).await.unwrap();
        store.insert(&e2).await.unwrap();
        let now = Utc::now();
        for (enclave, serial, ca, not_after) in [
            (&e1, 0x91, legacy, now + chrono::Duration::seconds(14_400)),
            (&e1, 0x92, legacy, now - chrono::Duration::seconds(60)),
            (&e2, 0x93, second.id, now + chrono::Duration::seconds(14_400)),
        ] {
            store
                .record_agent_certificate(&a_certificate(enclave, serial, ca, not_after))
                .await
                .expect("recorded");
        }

        let plan = pki.plan_root_rotation().await.unwrap();
        let by = root_rotation::revoked_by("ops-1");
        let done = pki
            .rotate_root(&plan, RootRotationMode::Compromise, 1, &by)
            .await
            .expect("the compromise commits");
        assert_eq!(done.certificates_revoked, 3, "every certificate of the region, expired included");
        assert_eq!(done.tenant_cas_reissued, 2);
        assert!(done.previous.trusted_until.is_some_and(|t| t <= Utc::now()));
        let revoked: Vec<(Option<String>,)> =
            sqlx::query_as("SELECT revoked_by FROM agent_certificates ORDER BY serial")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(revoked.iter().all(|(b,)| b.as_deref() == Some(by.as_str())), "{revoked:?}");
        assert!(by.starts_with(occam_shared::ca_rotation::COMPROMISE_REVOKED_BY_PREFIX));
        let named: Option<Uuid> = sqlx::query_scalar("SELECT issuer_id FROM pki_certificates WHERE id = $1")
            .bind(legacy)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(named, Some(old_root.id), "the legacy CA is not named under the root retired");
        let still: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pki_certificates WHERE superseded_at IS NOT NULL AND trusted_until > NOW()",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(still, 0, "a compromise left a retired CA or root trusted");

        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM pki_certificates").fetch_one(&pool).await.unwrap();
        let repeat = pki.rotate_root(&plan, RootRotationMode::Compromise, 1, &by).await;
        assert!(
            matches!(repeat, Err(crate::pki::PkiError::RootEpochMismatch { asked: 1, current: 2 })),
            "{repeat:?}"
        );
        let after: i64 = sqlx::query_scalar("SELECT count(*) FROM pki_certificates").fetch_one(&pool).await.unwrap();
        assert_eq!(after, rows, "the refused rotation wrote a row");
        let _ = pki.plan_root_rotation().await.expect("a plan from epoch 2");
        let _ = crate::pki::PgCaStore::new(pool.clone()).roots("GRA").await.expect("the roots read");

        teardown(pool, &schema).await;
    }

    /// S-ROOTROT: a tenant CA is inserted only while the root it names is
    /// live - one built against a root a rotation retired meanwhile is not
    /// inserted, so no CA becomes live under a retired root.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn s_rootrot_a_tenant_ca_is_not_inserted_under_a_retired_root() {
        use crate::pki::CaStore as _;
        use occam_shared::root_rotation::RootRotationMode;
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let cas = crate::pki::PgCaStore::new(pool.clone());
        let pki = a_pki(&pool);
        let old_root = pki.root_ca().await.unwrap();
        let tenant = a_tenant(&pool).await;
        let plan = pki.plan_root_rotation().await.unwrap();
        pki.rotate_root(&plan, RootRotationMode::Planned, 1, "test").await.unwrap();

        let stale = crate::pki::CaRecord {
            id: Uuid::new_v4(),
            kind: "tenant_ca".to_owned(),
            region: "GRA".to_owned(),
            tenant_id: Some(tenant),
            key_ref: occam_shared::types::KeyRef::pki_ca(tenant, "GRA").as_str().to_owned(),
            subject_dn: occam_shared::ca_rotation::tenant_ca_subject_dn(tenant, 1),
            key_id: vec![0x01; 20],
            cert_der: vec![0x30, 0x00],
            not_before: Utc::now(),
            not_after: Utc::now() + chrono::Duration::days(1),
            epoch: 1,
            issuer_id: Some(old_root.id),
        };
        cas.put(&stale).await.expect("the statement runs");
        assert!(
            cas.get("GRA", Some(tenant)).await.unwrap().is_none(),
            "a tenant CA became live under the retired root"
        );
        let ca = pki.tenant_ca(tenant).await.expect("created under the live root");
        assert_eq!(ca.issuer_id, Some(cas.get("GRA", None).await.unwrap().unwrap().id));

        teardown(pool, &schema).await;
    }

    /// Gate 1 against the real table: a 32-byte row that is the first half
    /// of a 48-byte SEV-SNP measurement admits nothing, and the 48-byte row
    /// does - the cutover of `docs/architecture/measurement-length.md`, with
    /// the row MAC (scheme 3) and the length CHECK both in the path.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn gate_one_matches_the_whole_measurement_and_never_its_prefix() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let registry = PgMrenclaveRegistry::new(pool.clone(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let mut full = [0x5C_u8; 48];
        full[32..].fill(0xE7);
        let full = Measurement::from_bytes(&full).unwrap();
        let prefix = Measurement::from_bytes(&full.as_bytes()[..32]).unwrap();

        registry.add(tenant_id, prefix.clone()).await.expect("a 32-byte row is admitted");
        assert!(registry.is_whitelisted(tenant_id, &prefix).await, "32 matches 32");
        assert!(
            !registry.is_whitelisted(tenant_id, &full).await,
            "a 32-byte prefix row admitted the 48-byte measurement"
        );

        registry.add(tenant_id, full.clone()).await.expect("a 48-byte row is admitted");
        assert!(registry.is_whitelisted(tenant_id, &full).await, "48 matches 48");
        let listed = registry.list(tenant_id).await.expect("the list reads");
        assert!(listed.contains(&full) && listed.contains(&prefix));

        teardown(pool, &schema).await;
    }

    /// The migration's statement that starts with `head`, as written - for
    /// the function and trigger bodies the allow-listed `ddl()` leaves out.
    /// Taken from the file rather than restated, so the test runs the
    /// trigger the deployment runs.
    fn schema_statement(head: &str) -> String {
        occam_shared::schema_fixture::statements(SCHEMA)
            .into_iter()
            .find(|s| s.starts_with(head))
            .unwrap_or_else(|| panic!("the migration has no `{head}`"))
    }

    /// The trigger that records a revoked node, applied into the fixture.
    async fn apply_node_revocation_trigger(pool: &sqlx::PgPool) {
        for stmt in [
            occam_shared::schema_fixture::function(SCHEMA, "record_node_revocation"),
            schema_statement("CREATE TRIGGER trg_enclaves_node_revocation "),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..40]));
        }
    }

    /// A revocation refuses the node through the trigger, the refusal
    /// survives the enclave's deletion, and a reinstatement lifts it.
    ///
    /// Run as whoever `OCCAM_TEST_DATABASE_URL` names - usually a superuser,
    /// who cannot see a missing grant; the grant is held by
    /// `api-gw`'s `reinstating_is_a_plain_update_of_one_nodes_outstanding_revocations`
    /// and by `node_revocations_and_bootstrap_tokens_are_granted` below.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_revoked_node_is_outstanding_until_reinstated_even_once_deleted() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        apply_node_revocation_trigger(&pool).await;

        let store = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let record = a_record(tenant_id, None);
        store.insert(&record).await.expect("the INSERT executes");
        assert_eq!(
            store
                .outstanding_node_revocation(tenant_id, &record.node_id)
                .await
                .expect("the lookup executes"),
            None,
            "an enrolled node is not refused"
        );

        sqlx::query("UPDATE enclaves SET status = 'revoked', revoke_reason = 'admin_revoked' WHERE id = $1")
            .bind(record.enclave_id)
            .execute(&pool)
            .await
            .expect("the revocation executes, trigger included");
        assert_eq!(
            store
                .outstanding_node_revocation(tenant_id, &record.node_id)
                .await
                .unwrap(),
            Some(record.enclave_id),
            "the trigger must have recorded the node"
        );
        assert_eq!(
            store
                .outstanding_node_revocation(Uuid::new_v4(), &record.node_id)
                .await
                .unwrap(),
            None,
            "another tenant's node of the same name is not refused"
        );

        sqlx::query("DELETE FROM enclaves WHERE id = $1")
            .bind(record.enclave_id)
            .execute(&pool)
            .await
            .expect("a revoked enclave can be deleted");
        assert_eq!(
            store
                .outstanding_node_revocation(tenant_id, &record.node_id)
                .await
                .unwrap(),
            Some(record.enclave_id),
            "deleting the revoked enclave must not readmit its node"
        );

        sqlx::query(
            "UPDATE node_revocations SET reinstated_at = NOW(), reinstated_by = 'test' \
             WHERE tenant_id = $1 AND node_id = $2 AND reinstated_at IS NULL",
        )
        .bind(tenant_id)
        .bind(&record.node_id)
        .execute(&pool)
        .await
        .expect("the reinstatement executes");
        assert_eq!(
            store
                .outstanding_node_revocation(tenant_id, &record.node_id)
                .await
                .unwrap(),
            None,
            "a reinstated node is admitted"
        );

        teardown(pool, &schema).await;
    }

    /// A bootstrap token's `jti` is spent once; the column's length CHECK is
    /// the service's own bound.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_bootstrap_token_is_spent_once() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;

        let store = PgTenantStore::new(pool.clone());
        let exp = Utc::now() + chrono::Duration::hours(1);
        assert!(store.spend_bootstrap_token("tok-a", exp).await.expect("the INSERT executes"));
        assert!(
            !store.spend_bootstrap_token("tok-a", exp).await.expect("the INSERT executes"),
            "a spent jti must not be spendable again"
        );
        assert!(store.spend_bootstrap_token("tok-b", exp).await.unwrap());

        let too_long = "j".repeat(crate::enrollment::BOOTSTRAP_JTI_MAX_LEN + 1);
        assert!(
            store.spend_bootstrap_token(&too_long, exp).await.is_err(),
            "the CHECK refuses what the service refuses"
        );
        let longest = "j".repeat(crate::enrollment::BOOTSTRAP_JTI_MAX_LEN);
        assert!(store.spend_bootstrap_token(&longest, exp).await.unwrap());

        teardown(pool, &schema).await;
    }

    /// The tables the stale revocation sweep touches: its SELECTs, its
    /// two UPDATEs (the enclave, and its agent certificates since S-ENCREVCERT),
    /// the blacklist's INSERT and the two triggers' INSERTs. The role under test holds enrollment-svc's grants on
    /// them, as the migration writes them.
    const STALE_SWEEP_TABLES: [&str; 6] = [
        "tenants",
        "enclaves",
        "agent_certificates",
        "attestation_records",
        "revocation_list",
        "node_revocations",
    ];

    /// The two revocation triggers, a role holding the sweep's grants alone,
    /// and a pool of two connections that runs as it: a test run as the
    /// superuser cannot see a missing grant (CLAUDE.md, 2026-09-27).
    async fn as_the_sweeps_role(url: &str, pool: &sqlx::PgPool, schema: &str) -> (sqlx::PgPool, String) {
        let triggers: [String; 2] = trigger_sql("insert_revocation_record", "trg_enclaves_revocation_list").into();
        for stmt in triggers {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(pool).await.expect("the revocation_list trigger");
        }
        apply_node_revocation_trigger(pool).await;
        let role = format!("{schema}_r");
        for stmt in [format!("CREATE ROLE {role} NOLOGIN"), format!("GRANT USAGE ON SCHEMA {schema} TO {role}")] {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(pool).await.unwrap_or_else(|e| panic!("{stmt}: {e}"));
        }
        for stmt in occam_shared::schema_fixture::grant_statements(SCHEMA, "occam_enrollment", &STALE_SWEEP_TABLES, &role) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(pool).await.unwrap_or_else(|e| panic!("{stmt}: {e}"));
        }
        let (on_schema, on_role) = (schema.to_owned(), role.clone());
        let as_role = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let (schema, role) = (on_schema.clone(), on_role.clone());
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(&mut *conn).await?;
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {role}"))).execute(&mut *conn).await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection");
        (as_role, role)
    }

    /// A tenant opted in at `setting` seconds (or not, `None`), in `status`.
    async fn a_tenant_set_to(pool: &sqlx::PgPool, setting: Option<i32>, status: &str) -> Uuid {
        let id = a_tenant(pool).await;
        sqlx::query("UPDATE tenants SET auto_revoke_stale_after_secs = $2, status = $3 WHERE id = $1")
            .bind(id)
            .bind(setting)
            .bind(status)
            .execute(pool)
            .await
            .expect("the setting is written");
        id
    }

    /// An enclave of `tenant` in `status`, last heard `silent` ago.
    async fn an_enclave_heard(pool: &sqlx::PgPool, tenant: Uuid, node: &str, status: &str, silent: chrono::Duration) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status, updated_at) \
             VALUES ($1, $2, $3, 'GRA', 'SEV_SNP', $4, $5)",
        )
        .bind(id)
        .bind(tenant)
        .bind(node)
        .bind(status)
        .bind(Utc::now() - silent)
        .execute(pool)
        .await
        .expect("the enclave row");
        id
    }

    async fn status_of(pool: &sqlx::PgPool, enclave: Uuid) -> (String, Option<String>) {
        sqlx::query_as("SELECT status, revoke_reason FROM enclaves WHERE id = $1")
            .bind(enclave)
            .fetch_one(pool)
            .await
            .expect("the enclave row")
    }

    async fn tear_down_role(pool: sqlx::PgPool, as_role: sqlx::PgPool, role: &str, schema: &str) {
        as_role.close().await;
        for stmt in [format!("DROP OWNED BY {role}"), format!("DROP ROLE {role}")] {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.unwrap_or_else(|e| panic!("{stmt}: {e}"));
        }
        teardown(pool, schema).await;
    }

    /// Turns for the tests that run the stale sweep. Its advisory lock is
    /// per database, not per schema, so two of them sweeping at once skip
    /// each other's sweep (`SweepOutcome { skipped: true, .. }`, seen on
    /// the reference host on 2026-10-07, the first run of these tests).
    static STALE_SWEEP_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The sweep end to end, under its grants (2026-10-06, F-AUTOREV): only
    /// the stale enclave of the active tenant that opted in, unheard for
    /// longer than its setting, is revoked - `stale_heartbeat`, its unexpired
    /// result blacklisted, its node refused - and a second sweep finds
    /// nothing.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_stale_enclave_is_revoked_only_for_a_tenant_that_opted_in() {
        let Some(url) = url() else { return };
        let turn = STALE_SWEEP_TURN.lock().await;
        let (pool, schema) = fixture(&url).await;
        let (as_role, role) = as_the_sweeps_role(&url, &pool, &schema).await;
        let hours = chrono::Duration::hours;

        let opted_in = a_tenant_set_to(&pool, Some(3_600), "active").await;
        let not_in = a_tenant_set_to(&pool, None, "active").await;
        let suspended = a_tenant_set_to(&pool, Some(3_600), "suspended").await;
        let due = an_enclave_heard(&pool, opted_in, "a1", "stale", hours(2)).await;
        let recent = an_enclave_heard(&pool, opted_in, "a2", "stale", chrono::Duration::minutes(30)).await;
        let verified = an_enclave_heard(&pool, opted_in, "a3", "verified", hours(2)).await;
        let never = an_enclave_heard(&pool, not_in, "b1", "stale", chrono::Duration::days(30)).await;
        let frozen = an_enclave_heard(&pool, suspended, "c1", "stale", hours(2)).await;
        let (live_jti, dead_jti) = (Uuid::new_v4(), Uuid::new_v4());
        for (jti, expires) in [(live_jti, Utc::now() + hours(1)), (dead_jti, Utc::now() - hours(1))] {
            sqlx::query(
                "INSERT INTO attestation_records (enclave_id, tenant_id, result, tcb_status, tee_type, jwt_jti, jwt_expires_at) \
                 VALUES ($1, $2, 'pass', 'UpToDate', 'SEV_SNP', $3, $4)",
            )
            .bind(due)
            .bind(opted_in)
            .bind(jti)
            .bind(expires)
            .execute(&pool)
            .await
            .expect("the attestation record");
        }

        sqlx::query(
            "INSERT INTO agent_certificates (serial, enclave_id, tenant_id, region, subject_dn, not_before, not_after) \
             VALUES ('\\xa1', $1, $2, 'GRA', 'CN=a1', NOW() - INTERVAL '3 hours', NOW() + INTERVAL '1 hour')",
        )
        .bind(due)
        .bind(opted_in)
        .execute(&pool)
        .await
        .expect("the agent certificate");

        let store = crate::stale_revocation::PgStaleStore::new(as_role.clone(), "GRA".to_owned());
        // No enclave of any tenant heard in ten minutes - `verified` was
        // last heard two hours ago: the control plane may be the deaf party,
        // and the sweep holds back.
        let held = crate::stale_revocation::sweep_once(&store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("the sweep runs under the grants");
        assert!(held.held_back && held.revoked == 0, "{held:?}");
        assert_eq!(status_of(&pool, due).await.0, "stale", "revoked while nobody was heard");
        // One enclave heard a minute ago, of a tenant that did not opt in.
        an_enclave_heard(&pool, not_in, "b2", "verified", chrono::Duration::minutes(1)).await;

        let outcome = crate::stale_revocation::sweep_once(&store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("the sweep runs under the grants");
        assert_eq!((outcome.listed, outcome.revoked), (1, 1), "{outcome:?}");
        assert_eq!(status_of(&pool, due).await, ("revoked".to_owned(), Some("stale_heartbeat".to_owned())));
        let certificate: Option<String> = sqlx::query_scalar("SELECT revoke_reason FROM agent_certificates WHERE enclave_id = $1")
            .bind(due)
            .fetch_one(&pool)
            .await
            .expect("the certificate row");
        assert_eq!(certificate.as_deref(), Some("stale_heartbeat"), "its certificate is revoked with it");
        for (left, why) in [(recent, "unheard for less"), (never, "not opted in"), (frozen, "suspended tenant")] {
            assert_eq!(status_of(&pool, left).await.0, "stale", "{why}");
        }
        assert_eq!(status_of(&pool, verified).await.0, "verified");

        let listed: Vec<(Option<Uuid>, String, String)> = sqlx::query_as(
            "SELECT jti, reason, revoked_by FROM revocation_list WHERE enclave_id = $1 ORDER BY jti NULLS FIRST",
        )
        .bind(due)
        .fetch_all(&pool)
        .await
        .expect("the revocation list");
        assert_eq!(listed.len(), 2, "the trigger's row and the live result's: {listed:?}");
        assert_eq!((listed[0].0, listed[0].1.as_str()), (None, "stale_heartbeat"));
        assert_eq!(
            (listed[1].0, listed[1].2.as_str()),
            (Some(live_jti), crate::stale_revocation::SWEEP_ACTOR),
            "the expired result is not listed"
        );
        let store_as_admin = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), a_kms());
        assert_eq!(
            store_as_admin.outstanding_node_revocation(opted_in, "a1").await.unwrap(),
            Some(due),
            "sticky: the node is refused until reinstated"
        );

        let again = crate::stale_revocation::sweep_once(&store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("a second sweep");
        assert_eq!((again.listed, again.revoked), (0, 0));

        tear_down_role(pool, as_role, &role, &schema).await;
        drop(turn);
    }

    /// No revocation without its entry; the UPDATE checks its grounds again,
    /// so a heartbeat or the tenant turning the setting off after the listing
    /// revokes nothing; one replica at a time.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_stale_revocation_needs_its_entry_and_rechecks_its_grounds() {
        use crate::stale_revocation::StaleStore as _;

        let Some(url) = url() else { return };
        let turn = STALE_SWEEP_TURN.lock().await;
        let (pool, schema) = fixture(&url).await;
        let (as_role, role) = as_the_sweeps_role(&url, &pool, &schema).await;
        let store = crate::stale_revocation::PgStaleStore::new(as_role.clone(), "GRA".to_owned());
        let tenant = a_tenant_set_to(&pool, Some(3_600), "active").await;
        let two_hours = chrono::Duration::hours(2);
        // The control plane hears the fleet: one enclave heard a minute ago.
        an_enclave_heard(&pool, tenant, "live", "verified", chrono::Duration::minutes(1)).await;

        let refused = an_enclave_heard(&pool, tenant, "a4", "stale", two_hours).await;
        let outcome = crate::stale_revocation::sweep_once(&store, &AuditClient::refuse_all(), Utc::now())
            .await
            .expect("the sweep runs");
        assert_eq!((outcome.listed, outcome.revoked), (1, 0));
        assert_eq!(status_of(&pool, refused).await.0, "stale", "revoked without its entry");
        let outcome = crate::stale_revocation::sweep_once(&store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("the sweep runs");
        assert_eq!(outcome.revoked, 1);

        let heard = an_enclave_heard(&pool, tenant, "a5", "stale", two_hours).await;
        let now = Utc::now();
        let listed = store.due(now, 10).await.expect("the listing");
        let heard_row = listed.iter().find(|e| e.enclave_id == heard).expect("listed while silent");
        sqlx::query("UPDATE enclaves SET updated_at = NOW() WHERE id = $1")
            .bind(heard)
            .execute(&pool)
            .await
            .expect("a heartbeat");
        assert_eq!(store.revoke(heard_row, now).await.expect("the UPDATE runs"), None, "heard from since");
        assert_eq!(status_of(&pool, heard).await.0, "stale");

        let off = an_enclave_heard(&pool, tenant, "a6", "stale", two_hours).await;
        let listed = store.due(now, 10).await.expect("the listing");
        let off_row = listed.iter().find(|e| e.enclave_id == off).expect("listed while opted in");
        sqlx::query("UPDATE tenants SET auto_revoke_stale_after_secs = NULL WHERE id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("the tenant turns it off");
        assert_eq!(store.revoke(off_row, now).await.expect("the UPDATE runs"), None, "turned off since");
        assert_eq!(status_of(&pool, off).await.0, "stale");

        // The requested revocation - api-gw's routes - is the same write
        // without the guard, under the same grants: it revokes the enclave
        // the sweep had to leave alone.
        let requested = occam_shared::enclave_revocation::revoke(
            &as_role,
            &occam_shared::enclave_revocation::EnclaveRevocation {
                enclave_id: off,
                owner: tenant,
                reason: occam_shared::types::RevocationReason::AdminRevoked,
                grounds: occam_shared::enclave_revocation::Grounds::Requested,
                revoked_by: "test-administrator",
                region: "GRA",
            },
        )
        .await
        .expect("the requested UPDATE runs under the grants");
        assert_eq!(requested.map(|r| r.tenant_id), Some(tenant));
        assert_eq!(status_of(&pool, off).await, ("revoked".to_owned(), Some("admin_revoked".to_owned())));

        let first = store.lease().await.expect("the lock query executes");
        assert!(first.is_some(), "a free lock is taken");
        assert!(store.lease().await.unwrap().is_none(), "held: another replica skips");
        let skipped = crate::stale_revocation::sweep_once(&store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("a sweep that skips");
        assert!(skipped.skipped);
        drop(first);

        tear_down_role(pool, as_role, &role, &schema).await;
        drop(turn);
    }
}

// =============================================================================
// The measurement columns, without a database
// =============================================================================

/// Unit tests for the two forms `mrenclave_enc` and `mrsigner_enc` can be in.
///
/// These need no PostgreSQL: the pool is built lazily and never connected,
/// because `seal_measurement` and `open_measurement` execute no SQL. That is
/// deliberate - the format decision is the part that has to be right on every
/// machine, and `cargo test -p occam-enrollment-svc --bins` runs these.
#[cfg(test)]
mod measurement_format {
    /// La region employee par ces tests. Le nom de cle en depend, donc une
    /// seule valeur : deux tests qui en emploieraient deux se croiraient
    /// isoles alors qu'ils testeraient deux cles differentes.
    const REGION: &str = "eu-west-gra";
    use super::*;

    /// The enclave row every case seals and opens in (S-DBAD's row key).
    const ENCLAVE: Uuid = Uuid::from_u128(0x5db1_e001);

    fn m(bytes: &[u8]) -> Measurement {
        Measurement::from_bytes(bytes).expect("32 or 48 bytes")
    }

    /// S-DBAD: a measurement is sealed bound to its enclave's row and its
    /// column. Moved to another enclave of the same tenant, or to the other
    /// column of the same enclave, it does not open; in its place it does.
    #[tokio::test]
    async fn a_measurement_moved_to_another_enclave_or_column_does_not_open() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let here = (tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE);
        let sealed = store
            .seal_measurement(here, REGION, &m(&[0x6B_u8; 48]))
            .await
            .expect("sealed");
        assert!(occam_shared::kms_envelope::is_bound(&sealed), "sealed unbound");
        let back = store
            .open_measurement(here, REGION, Some(sealed.clone()), MEASUREMENT_FORMAT_FULL)
            .await
            .expect("opens in its place");
        assert_eq!(back, m(&[0x6B_u8; 48]));
        let other_enclave = (tenant, Uuid::from_u128(0x5db1_e002), column_binding::ENCLAVES_MRENCLAVE);
        assert!(
            store
                .open_measurement(other_enclave, REGION, Some(sealed.clone()), MEASUREMENT_FORMAT_FULL)
                .await
                .is_err(),
            "opened in another enclave"
        );
        let other_column = (tenant, ENCLAVE, column_binding::ENCLAVES_MRSIGNER);
        assert!(
            store
                .open_measurement(other_column, REGION, Some(sealed), MEASUREMENT_FORMAT_FULL)
                .await
                .is_err(),
            "opened in the other column"
        );
    }

    /// What the re-seal job seals is what format 1 reads: a NULL or empty
    /// column is kept, and any other value is the 32 bytes the legacy reader
    /// hands back - so a rewritten row cannot read differently.
    #[test]
    fn a_plaintext_column_is_sealed_as_what_format_one_reads() {
        assert_eq!(reseal_input(None), None);
        assert_eq!(reseal_input(Some(&[0_u8; 0][..])), None);
        for stored in [&[0x11_u8; 32][..], &[0x22_u8; 40][..], &[0x33_u8; 7][..]] {
            let sealed_as = reseal_input(Some(stored)).expect("a value is sealed");
            assert_eq!(sealed_as, legacy_plaintext_measurement(Some(stored.to_vec())));
            assert_eq!(sealed_as.len(), Measurement::SHA256_LEN, "format 2 holds 32 bytes");
        }
    }

    /// Sealed by the job and read as format 2, a column gives what it gave
    /// as format 1 - with the same key the reader uses.
    #[tokio::test]
    async fn a_resealed_column_opens_as_format_two_to_what_format_one_read() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        for stored in [
            None,
            Some(Vec::new()),
            Some(vec![0x44_u8; 32]),
            Some(vec![0x55_u8; 40]),
        ] {
            let before = store
                .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, stored.clone(), MEASUREMENT_FORMAT_PLAINTEXT)
                .await
                .expect("format 1 reads");
            let resealed = store
                .reseal_column((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, stored.as_deref())
                .await
                .expect("sealing succeeds");
            if stored.as_ref().is_some_and(|v| !v.is_empty()) {
                assert_ne!(resealed, stored, "the column was kept in the clear");
            } else {
                assert_eq!(resealed, stored, "an absent column stays absent");
            }
            let after = store
                .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, resealed, MEASUREMENT_FORMAT_ENCRYPTED)
                .await
                .expect("format 2 reads");
            assert_eq!(after, before);
        }
    }

    /// The statements say what the note above `RESEAL_BATCH` says: only
    /// format-1 rows, only tenants whose entry was stored, keyset by id, and
    /// a compare-and-swap rewrite to format 2.
    #[test]
    fn the_reseal_statements_touch_only_plaintext_rows() {
        assert_eq!(MEASUREMENT_FORMAT_PLAINTEXT, 1);
        assert_eq!(MEASUREMENT_FORMAT_ENCRYPTED, 2);
        assert!(RESEAL_DUE_PER_TENANT.contains("WHERE measurement_format = 1 GROUP BY tenant_id"));
        assert!(
            RESEAL_SELECT_BATCH
                .contains("WHERE measurement_format = 1 AND tenant_id = ANY($1) AND id > $2"),
            "{RESEAL_SELECT_BATCH}"
        );
        assert!(RESEAL_SELECT_BATCH.ends_with("ORDER BY id LIMIT $3"));
        assert!(RESEAL_UPDATE.starts_with("UPDATE enclaves "));
        assert!(
            RESEAL_UPDATE.contains("measurement_format = 2 WHERE id = $1 AND measurement_format = 1"),
            "{RESEAL_UPDATE}"
        );
        assert!(RESEAL_UPDATE.contains("mrenclave_enc IS NOT DISTINCT FROM $4"));
        assert!(RESEAL_UPDATE.contains("mrsigner_enc IS NOT DISTINCT FROM $5"));
        assert_eq!(RESEAL_BATCH, 100);
    }

    /// An entry names a count and never a value.
    #[test]
    fn a_reseal_entry_names_the_count() {
        let d = reseal_details(4);
        assert!(d.starts_with("requested: seal the measurements of 4 enclave row(s)"), "{d}");
        assert!(d.contains("measurement_format 1 -> 2"), "{d}");
    }

    /// Gate 1's match is exact: the same length and every byte. A 32-byte
    /// SEV-SNP row written before 2026-09-28 is the first half of the 48-byte
    /// measurement the verifier now reports, and must not admit it.
    #[test]
    fn gate_one_does_not_match_a_32_byte_prefix_of_a_48_byte_measurement() {
        let mut full = [0x5C_u8; 48];
        full[32..].fill(0xE7);
        let measured = m(&full);
        assert!(whitelist_row_matches(&full, &measured), "48 matches 48");
        assert!(
            !whitelist_row_matches(&full[..32], &measured),
            "a 32-byte prefix row admitted a 48-byte measurement"
        );
        let short = m(&full[..32]);
        assert!(whitelist_row_matches(&full[..32], &short), "32 still matches 32");
        assert!(!whitelist_row_matches(&full, &short), "and 48 is not 32");
    }

    /// Every TEE type the enum writes reads back as itself, and `SGX` -
    /// removed on 2026-10-02 - reads as nothing: an error, where an unknown
    /// value used to be read as SGX.
    #[test]
    fn a_stored_tee_type_reads_back_and_sgx_is_refused() {
        for tee in [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ] {
            assert_eq!(db_to_tee_type(tee_type_to_db(tee)).ok(), Some(tee));
        }
        for foreign in [
            "SGX",
            "sgx",
            "",
            "NOT_A_TEE",
            "NVIDIA_H100_CC",
            "NVIDIA_H200_CC",
            "NVIDIA_B100_CC",
            "NVIDIA_B200_CC",
        ] {
            assert!(db_to_tee_type(foreign).is_err(), "{foreign:?} was read as a TEE type");
        }
    }

    /// A store whose pool is never connected. Every call below is KMS-only.
    fn a_store() -> PgEnclaveStore {
        let pool = PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a lazy pool parses its URL and connects to nothing");
        PgEnclaveStore::new(
            pool,
            "GRA".to_owned(),
            Arc::new(occam_shared::kms_client::EncryptingMockKmsClient::new()),
        )
    }

    #[tokio::test]
    async fn a_sealed_measurement_opens_to_what_was_sealed() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let measurement = m(&[0xAB_u8; 32]);

        let sealed = store
            .seal_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, &measurement)
            .await
            .expect("sealing succeeds");
        assert_ne!(
            sealed,
            measurement.as_bytes().to_vec(),
            "the sealed form is the measurement - the KMS double is not encrypting"
        );

        // A 32-byte plaintext is what format 2 rows hold, so it opens under
        // both encrypted formats.
        for format in [MEASUREMENT_FORMAT_ENCRYPTED, MEASUREMENT_FORMAT_FULL] {
            let opened = store
                .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(sealed.clone()), format)
                .await
                .expect("opening succeeds");
            assert_eq!(opened, measurement);
        }
    }

    /// A 48-byte SEV-SNP or TDX measurement is stored whole and read back
    /// whole under format 3, and a format-2 row that decrypts to 48 bytes is
    /// refused: format 2 was only ever written from 32.
    #[tokio::test]
    async fn a_48_byte_measurement_is_stored_and_read_whole() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let mut bytes = [0x3C_u8; 48];
        bytes[32..].fill(0xD2);
        let measurement = m(&bytes);

        let sealed = store
            .seal_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, &measurement)
            .await
            .expect("sealing succeeds");
        let opened = store
            .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(sealed.clone()), MEASUREMENT_FORMAT_CURRENT)
            .await
            .expect("opening succeeds");
        assert_eq!(opened.as_bytes(), &bytes[..], "all 48 bytes, not the first 32");

        assert!(
            store
                .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(sealed), MEASUREMENT_FORMAT_ENCRYPTED)
                .await
                .is_err(),
            "a format-2 row holding 48 bytes is not a row this service wrote"
        );
    }

    /// The rows already in the database. Format 1 is read as the bytes it
    /// holds, with no KMS call at all.
    #[tokio::test]
    async fn a_format_one_row_is_read_as_the_measurement_it_holds() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let measurement = [0x11_u8; 32];
        assert_eq!(
            store
                .open_measurement(
                    (tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE),
                    REGION,
                    Some(measurement.to_vec()),
                    MEASUREMENT_FORMAT_PLAINTEXT
                )
                .await
                .expect("a plaintext row reads without a KMS round trip"),
            m(&measurement)
        );
    }

    /// The downgrade. A row that says it is encrypted and holds 32 plausible
    /// bytes must not be read as those bytes.
    #[tokio::test]
    async fn a_ciphertext_that_will_not_decrypt_is_never_read_as_plaintext() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let attacker_chosen = [0xFF_u8; 32];
        for format in [MEASUREMENT_FORMAT_ENCRYPTED, MEASUREMENT_FORMAT_FULL] {
            assert!(
                store
                    .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(attacker_chosen.to_vec()), format)
                    .await
                    .is_err(),
                "corrupting a row must not make the reader accept its contents as \
                 a measurement (format {format})"
            );
        }
    }

    /// Sealed under one tenant's key, read under another's. The key is derived
    /// from the row's own `tenant_id`, so this is what a cross-tenant read
    /// would look like, and it fails rather than returning something.
    #[tokio::test]
    async fn a_measurement_does_not_open_under_another_tenants_key() {
        let store = a_store();
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let sealed = store
            .seal_measurement((owner, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, &m(&[0x5A_u8; 48]))
            .await
            .expect("sealing succeeds");
        assert!(store
            .open_measurement((other, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(sealed), MEASUREMENT_FORMAT_FULL)
            .await
            .is_err());
    }

    /// A format no build has ever written is an error, not a guess. The schema
    /// has a CHECK that makes it unreachable through normal writes; this is the
    /// second line, and the one that holds if the CHECK is ever dropped or the
    /// meanings are ever extended without this reader being taught them.
    #[tokio::test]
    async fn an_unknown_format_fails_the_read() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        for format in [0_i16, 4, -1] {
            assert!(
                store
                    .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(vec![0u8; 32]), format)
                    .await
                    .is_err(),
                "measurement_format {format} was read rather than refused"
            );
        }
    }

    /// NULL and empty are "unavailable" in every form - the meaning
    /// [`EnclaveRecord::mrenclave`] has always documented, preserved.
    #[tokio::test]
    async fn an_absent_column_is_all_zeros_in_either_form() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let zeros = m(&[0u8; 32]);
        for format in [
            MEASUREMENT_FORMAT_PLAINTEXT,
            MEASUREMENT_FORMAT_ENCRYPTED,
            MEASUREMENT_FORMAT_FULL,
        ] {
            assert_eq!(
                store.open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, None, format).await.unwrap(),
                zeros
            );
        }
        for format in [MEASUREMENT_FORMAT_ENCRYPTED, MEASUREMENT_FORMAT_FULL] {
            assert_eq!(
                store
                    .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(Vec::new()), format)
                    .await
                    .unwrap(),
                zeros
            );
        }
    }

    /// The format this build writes is one it can read. Trivial, and it is the
    /// assertion that fails if someone bumps `CURRENT` without teaching
    /// `open_measurement` the new value.
    #[tokio::test]
    async fn the_format_written_is_a_format_that_can_be_read() {
        let store = a_store();
        let tenant = Uuid::new_v4();
        let sealed = store
            .seal_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, &m(&[0x01_u8; 48]))
            .await
            .expect("sealing succeeds");
        assert!(store
            .open_measurement((tenant, ENCLAVE, column_binding::ENCLAVES_MRENCLAVE), REGION, Some(sealed), MEASUREMENT_FORMAT_CURRENT)
            .await
            .is_ok());
    }
}

// =============================================================================
// Grants, without a database
// =============================================================================

/// The privileges this crate's new statements need, read from the schema.
///
/// A test run as the superuser cannot see a missing grant: on 2026-09-27 two
/// signature writes became upserts on append-only tables, every test stayed
/// green, and every signature was refused live. So what each statement needs
/// is asserted against the GRANT line itself.
#[cfg(test)]
mod grants {
    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// The privileges enrollment-svc's role holds on `table`.
    fn held(table: &str) -> std::collections::BTreeSet<String> {
        occam_shared::schema_fixture::granted(SCHEMA, "occam_enrollment", table)
    }

    /// Whether the migration's CREATE TABLE `table` declares `line`, a
    /// column line as pg_dump writes it.
    fn declares(table: &str, line: &str) -> bool {
        occam_shared::schema_fixture::create_table(SCHEMA, table).lines().any(|l| l == line)
    }

    /// The supersession sweep reads `agent_certificates` and `enclaves` and
    /// revokes with an UPDATE (2026-10-05): all in enrollment-svc's grants;
    /// the column it waits on is declared in the CREATE TABLE.
    #[test]
    fn the_supersession_sweep_is_granted_and_its_column_exists() {
        for needed in ["SELECT", "UPDATE"] {
            assert!(held("agent_certificates").contains(needed), "{needed}");
            assert!(held("enclaves").contains(needed), "{needed}");
        }
        assert!(
            declares("agent_certificates", "    first_presented_at timestamp with time zone,"),
            "agent_certificates.first_presented_at must be a column of the CREATE TABLE"
        );
    }

    /// The recording fence of a tenant CA rotation (2026-10-06): the agent
    /// certificate INSERT takes the CA row `FOR SHARE` - which PostgreSQL
    /// grants only to a role holding UPDATE on `pki_certificates` - keeps it
    /// only while it is live, and writes `issuer_ca_id`, a column the CREATE
    /// TABLE declares.
    #[test]
    fn the_recording_fence_is_granted_and_its_column_exists() {
        assert!(held("pki_certificates").contains("UPDATE"));
        assert!(held("agent_certificates").contains("INSERT"));
        let sql = super::AGENT_CERTIFICATE_INSERT
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            sql.starts_with(
                "WITH issuer AS ( SELECT id FROM pki_certificates WHERE id = $11 AND superseded_at IS NULL FOR SHARE)"
            ),
            "{sql}"
        );
        // S-CREDREVOKE (2026-12-12): the credential carried to a renewal,
        // and a certificate of a revoked credential not recorded.
        assert!(sql.contains(", issuer_ca_id) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, COALESCE($10, (SELECT "), "{sql}");
        assert!(
            sql.contains(", admitting AS ( SELECT id FROM enrolment_credentials WHERE id = $10 AND revoked_at IS NULL FOR SHARE)"),
            "{sql}"
        );
        assert!(sql.ends_with(", issuer.id FROM issuer WHERE $10::uuid IS NULL OR EXISTS (SELECT 1 FROM admitting)"), "{sql}");
        assert!(held("enrolment_credentials").contains("SELECT"), "the credential's row read FOR SHARE");
        assert!(
            declares("agent_certificates", "    issuer_ca_id uuid,"),
            "agent_certificates.issuer_ca_id must be a column of the CREATE TABLE"
        );
    }

    /// The re-seal job's UPDATE of `enclaves` (known gap 06).
    #[test]
    fn enrollment_svc_may_update_enclaves() {
        assert!(held("enclaves").contains("UPDATE"));
    }

    #[test]
    fn node_revocations_and_bootstrap_tokens_are_granted() {
        use occam_shared::schema_fixture::set;
        // SELECT for `outstanding_node_revocation`, INSERT for the trigger
        // an enclave's revocation fires; the reinstatement is api-gw's.
        assert_eq!(held("node_revocations"), set(&["SELECT", "INSERT"]));
        // `spend_bootstrap_token` is `INSERT … ON CONFLICT DO NOTHING`: no
        // UPDATE needed, and none granted.
        assert_eq!(held("bootstrap_tokens_spent"), set(&["SELECT", "INSERT"]));
        // The nonce spend is `INSERT … ON CONFLICT DO NOTHING` too; DELETE is
        // for the retention sweep of expired rows (2026-09-29). No UPDATE.
        assert_eq!(held("enrolment_nonces_spent"), set(&["SELECT", "INSERT", "DELETE"]));
        assert!(
            super::ENROLMENT_NONCE_SPEND.contains("ON CONFLICT (nonce) DO NOTHING"),
            "an upsert needs UPDATE, which enrollment-svc's role does not hold"
        );
    }
}

/// The signed reading of a certificate TTL (2026-10-05). No database: the
/// decision is taken from what `load_verified` answered.
#[cfg(test)]
mod signed_cert_ttl_tests {
    use super::*;
    use occam_shared::policy_set::SignablePolicy;
    use occam_shared::policy_set_store::{LoadError, VerifiedSet};

    fn m(byte: u8) -> Measurement {
        Measurement::from_bytes(&[byte; 48]).expect("48 bytes")
    }

    fn policy(name: &str, listed: Measurement, cert_ttl_secs: u32, retired: bool) -> SignablePolicy {
        SignablePolicy {
            name: name.to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![listed],
            mrsigner: Vec::new(),
            min_isvsvn: 0,
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            require_measured_root: false,
            retired,
            attestation_ttl_secs: 3600,
            cert_ttl_secs,
            gpu: None,
            k8s_allowlist: Vec::new(),
            tcb_posture: occam_shared::tcb_posture_requirement::TcbPostureRequirement::None,
        }
    }

    fn set(policies: Vec<SignablePolicy>) -> Result<VerifiedSet, LoadError> {
        let set = VerifiedSet {
            policies: policies.into_iter().map(|p| (Uuid::new_v4(), p)).collect(),
            epoch: 7,
            public_key: vec![0x04; 65],
        };
        // A `LoadError` only to have the shape `load_verified` answers.
        if set.policies.is_empty() {
            return Err(LoadError::NotSigned { epoch: set.epoch });
        }
        Ok(set)
    }

    /// The signed policy that lists the measurement gives its TTL - the
    /// value that was inert until 2026-10-05.
    ///
    /// To watch it fail: answer `SignedCertTtl::Unsigned` from the `Ok(set)`
    /// arm of `signed_cert_ttl`, which is what reading only the bound policy
    /// amounted to.
    #[test]
    fn a_signed_policy_gives_the_ttl_of_the_policy_the_measurement_selects() {
        let loaded = set(vec![policy("other", m(2), 7200, false), policy("prod", m(1), 18_000, false)]);
        assert_eq!(signed_cert_ttl(&loaded, &m(1)), Ok(SignedCertTtl::Signed(18_000)));
        assert_eq!(signed_cert_ttl(&loaded, &m(2)), Ok(SignedCertTtl::Signed(7200)));
    }

    #[test]
    fn a_tenant_without_a_key_keeps_the_unsigned_rule() {
        assert_eq!(signed_cert_ttl(&Err(LoadError::NoKey), &m(1)), Ok(SignedCertTtl::Unsigned));
    }

    /// No signed policy governs: the deployment default, with the reason -
    /// never the unverified column, and never a refusal of the certificate
    /// (the attestation refuses).
    #[test]
    fn an_ungoverned_measurement_falls_back_with_the_reason() {
        let loaded = set(vec![policy("prod", m(1), 18_000, false)]);
        assert!(matches!(signed_cert_ttl(&loaded, &m(9)), Ok(SignedCertTtl::Ungoverned(_))));

        let retired = set(vec![policy("old", m(1), 18_000, true)]);
        assert!(matches!(signed_cert_ttl(&retired, &m(1)), Ok(SignedCertTtl::Ungoverned(_))));

        let ambiguous = set(vec![policy("a", m(1), 18_000, false), policy("b", m(1), 7200, false)]);
        assert!(matches!(signed_cert_ttl(&ambiguous, &m(1)), Ok(SignedCertTtl::Ungoverned(_))));

        let unsigned = Err(LoadError::NotSigned { epoch: 3 });
        assert!(matches!(signed_cert_ttl(&unsigned, &m(1)), Ok(SignedCertTtl::Ungoverned(r)) if r.contains("epoch 3")));
    }

    /// Policies that cannot be read refuse the certificate (503, retried):
    /// a TTL nobody chose is not issued in their place.
    #[test]
    fn unreadable_policies_refuse() {
        let loaded = Err(LoadError::Storage("OKMS is unavailable, retry later: x".to_owned()));
        assert!(signed_cert_ttl(&loaded, &m(1)).is_err());
    }
}

/// The supersession listing's SQL, read as text (2026-10-05): what it waits
/// on and what it leaves alone.
#[cfg(test)]
mod presented_successors_sql {
    use super::PRESENTED_SUCCESSORS;

    /// A certificate is superseded only by one the agent has presented.
    ///
    /// To watch it fail: replace `n.first_presented_at IS NOT NULL` by `TRUE`
    /// in the statement - the renewal-time revocation of 2026-09-24 in SQL.
    /// A text check: the behaviour is held by the ignored `pg_integration`
    /// tests `a_successor_is_listed_only_once_presented` and
    /// `a_lost_renewal_is_revoked_with_the_held_one_once_the_next_is_presented`.
    #[test]
    fn the_listing_waits_for_a_presented_certificate() {
        assert!(
            PRESENTED_SUCCESSORS.contains("WHERE n.first_presented_at IS NOT NULL AND n.not_after > $1 AND EXISTS"),
            "{PRESENTED_SUCCESSORS}"
        );
    }

    #[test]
    fn the_listing_uses_the_revocations_own_predicate() {
        for clause in [
            "o.enclave_id = n.enclave_id",
            "o.revoked_at IS NULL",
            "o.serial <> n.serial",
            "o.issued_at <= n.issued_at",
            "o.not_after > $1",
            "n.not_after > $1",
            "ORDER BY n.enclave_id, n.issued_at DESC",
            "LIMIT $2",
        ] {
            assert!(PRESENTED_SUCCESSORS.contains(clause), "{clause} in {PRESENTED_SUCCESSORS}");
        }
        assert!(!PRESENTED_SUCCESSORS.contains("UPDATE"), "the listing changes nothing");
    }

    /// The never-presented count reads the newest certificate only, waits
    /// for an attestation past the grace, and changes nothing.
    #[test]
    fn the_unpresented_count_reads_the_newest_certificate_after_an_attestation() {
        use super::UNPRESENTED_RENEWALS;
        for clause in [
            "DISTINCT ON (c.enclave_id)",
            "ORDER BY c.enclave_id, c.issued_at DESC",
            "c.not_after > $1",
            "n.first_presented_at IS NULL AND n.revoked_at IS NULL",
            "e.status <> 'revoked'",
            "e.last_attestation_at > n.issued_at + ($2::double precision * INTERVAL '1 second')",
        ] {
            assert!(UNPRESENTED_RENEWALS.contains(clause), "{clause} in {UNPRESENTED_RENEWALS}");
        }
        assert!(!UNPRESENTED_RENEWALS.contains("UPDATE"));
        assert!(super::SUPERSESSION_LOCK.contains("pg_try_advisory_xact_lock"), "transaction-scoped, never blocking");
    }
}

/// The credential statements need only what the schema grants `occam`
/// (2026-10-05), read from the GRANT lines - not assumed: an upsert on a
/// table granted SELECT and INSERT refused every policy signature live on
/// 2026-09-27 while every test, run as the superuser, was green.
#[cfg(test)]
mod credential_grants {
    use super::*;

    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// The columns a statement's `SET` assigns.
    fn assigned(statement: &str) -> Vec<String> {
        let set = statement
            .split(" SET ")
            .nth(1)
            .and_then(|rest| rest.split(" WHERE ").next())
            .expect("an UPDATE … SET … WHERE");
        set.split(',')
            .map(|a| a.split('=').next().unwrap_or_default().trim().to_owned())
            .collect()
    }

    #[test]
    fn the_credential_statements_need_only_what_the_schema_grants() {
        use occam_shared::schema_fixture::{granted, grantees, set};
        assert_eq!(granted(SCHEMA, "occam_enrollment", "enrolment_credential_nodes"), set(&["SELECT", "INSERT"]));
        assert_eq!(
            granted(SCHEMA, "occam_enrollment", "enrolment_credentials"),
            set(&["SELECT", "UPDATE(last_used_at)", "UPDATE(nodes_admitted)"]),
            "the grant changed: read it again"
        );
        // The expiry is read as the shared module says, never rounded, and
        // the row is the one api-gw reads.
        assert!(
            ENROLMENT_CREDENTIAL_SELECT
                .contains(occam_shared::enrolment_credential::EXPIRES_AT_UNIX_SQL),
            "the expiry is read another way than the one the tenant signed"
        );
        assert_eq!(
            ENROLMENT_CREDENTIAL_SELECT,
            format!("{} WHERE id = $1", occam_shared::enrolment_credential::STORED_SELECT)
        );
        assert!(!CREDENTIAL_NODE_INSERT.contains("DO UPDATE"), "an upsert needs UPDATE, not granted");
        assert!(CREDENTIAL_NODE_INSERT.contains("ON CONFLICT (credential_id, node_id) DO NOTHING"));
        for statement in [CREDENTIAL_COUNT_NEW_NODE, CREDENTIAL_TOUCH_KNOWN_NODE] {
            for column in assigned(statement) {
                assert!(
                    ["nodes_admitted", "last_used_at"].contains(&column.as_str()),
                    "{column} is assigned and enrollment-svc's role holds no UPDATE on it"
                );
            }
        }
        // No DELETE on either: a credential stays, revoked, as the record of
        // what it admitted, and an admitted node is never un-admitted.
        for table in ["enrolment_credentials", "enrolment_credential_nodes"] {
            for role in grantees(SCHEMA, table) {
                assert!(!granted(SCHEMA, &role, table).contains("DELETE"), "{role} may delete from {table}");
            }
        }
    }

    /// The count is conditional on the bound, the revocation and the expiry,
    /// in the statement itself: a refusal decided in Rust after a read would
    /// let two replicas both see a free slot.
    #[test]
    fn the_count_is_conditional_in_the_statement() {
        for clause in [
            "revoked_at IS NULL",
            "expires_at > NOW()",
            "(max_nodes IS NULL OR nodes_admitted < max_nodes)",
        ] {
            assert!(CREDENTIAL_COUNT_NEW_NODE.contains(clause), "{clause}");
        }
    }
}

/// S-DBROLES (2026-11-13): enrollment-svc's own database role,
/// `occam_enrollment`, runs the service's stores on the reference schema
/// replayed in a scratch database, the revocation triggers included, and is
/// refused the tables it is not granted.
#[cfg(test)]
mod db_role_tests {
    use std::sync::Arc;

    use chrono::Utc;
    use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{is_permission_denied, test_url, ScratchDb};
    use occam_shared::types::{EnclaveStatus, TeeType};
    use occam_shared::Measurement;
    use uuid::Uuid;

    use super::{PgEnclaveStore, PgMrenclaveRegistry, PgTenantStore};
    use crate::enrollment::{AgentCertificateRecord, EnclaveRecord, EnclaveStore, TenantRecord, TenantStore};
    use crate::mrenclave_registry::MrenclaveRegistry;
    use crate::pki::{CaStore, PgCaStore};

    /// As `occam_enrollment`: a tenant created and read (`tenants`,
    /// `kms_keys`), a bootstrap token spent, its credential requirement read;
    /// a whitelist entry added, read and removed (gate 1's key in
    /// `whitelist_mac_keys`); an enclave inserted, read, renewed, its
    /// certificate recorded under a live CA and the older ones superseded
    /// (`agent_certificates`, `pki_certificates`), an enrolment nonce spent,
    /// the tenant CA read; then the enclave revoked by the stale sweep's own
    /// statement, which fires the two triggers into `revocation_list` and
    /// `node_revocations` with this role's rights, and the node's revocation
    /// read back; the spent nonces swept. Then refused: other services'
    /// tables, and the columns of a credential only api-gw revokes.
    ///
    /// To watch it fail: drop a privilege of `occam_enrollment` from the
    /// schema's service-roles block.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    #[allow(clippy::too_many_lines, reason = "one role, every table it touches, in order")]
    async fn pg_integration_enrollment_svc_runs_as_its_own_role() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let pool = db.pool_as(Service::EnrollmentSvc).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());

        let tenants = PgTenantStore::new(pool.clone());
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord { id: tenant_id, name: format!("t-{}", tenant_id.simple()), region: "GRA".to_owned() })
            .await
            .expect("a tenant created as occam_enrollment");
        assert!(tenants.find_by_id(tenant_id).await.expect("read").is_some());
        assert!(tenants.spend_bootstrap_token("jti-1", Utc::now() + chrono::Duration::hours(1)).await.expect("spent"));
        assert!(!tenants.spend_bootstrap_token("jti-1", Utc::now() + chrono::Duration::hours(1)).await.expect("again"));
        let _ = tenants.enrolment_credential_required(tenant_id).await.expect("the requirement read");
        tenants.register_kms_key("T_ROLE_TEST_PKI", "EC", tenant_id, "GRA").await.expect("inventory");

        let registry = PgMrenclaveRegistry::new(pool.clone(), Arc::clone(&kms));
        let m = Measurement::from([0xAA_u8; 48]);
        registry.add(tenant_id, m.clone()).await.expect("a whitelist entry added as occam_enrollment");
        assert!(registry.is_whitelisted(tenant_id, &m).await, "read back");
        assert_eq!(registry.list(tenant_id).await.expect("list").len(), 1);
        registry.remove(tenant_id, &m).await.expect("removed");

        // The live CA an agent certificate's recording requires, written as
        // the superuser (its insertion is the PKI's, run below by `get`).
        let ca_id = Uuid::new_v4();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO pki_certificates (id, kind, region, tenant_id, key_ref, subject_dn, key_id, cert_der, \
             not_before, not_after, epoch) VALUES ($1, 'tenant_ca', 'GRA', $2, $3, $4, $5, $6, $7, $8, 1)",
        )
        .bind(ca_id)
        .bind(tenant_id)
        .bind(occam_shared::types::KeyRef::pki_ca_at(tenant_id, "GRA", 1).as_str().to_owned())
        .bind(occam_shared::ca_rotation::tenant_ca_subject_dn(tenant_id, 1))
        .bind(vec![0x01_u8; 20])
        .bind(vec![0x30_u8, 0x00])
        .bind(now)
        .bind(now + chrono::Duration::days(1825))
        .execute(&db.admin)
        .await
        .expect("a tenant CA");
        let cas = PgCaStore::new(pool.clone());
        assert!(cas.get("GRA", Some(tenant_id)).await.expect("the CA read").is_some());
        let _ = cas.latest_epoch("GRA", tenant_id).await.expect("the epoch read");

        let enclaves = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), Arc::clone(&kms));
        let enclave = EnclaveRecord {
            enclave_id: Uuid::new_v4(),
            tenant_id,
            node_id: "node-role".to_owned(),
            tee_type: TeeType::SevSnp,
            status: EnclaveStatus::Enrolled,
            enrolled_at: now,
            cert_expires_at: now + chrono::Duration::hours(4),
            mrenclave: Measurement::from([0xAA_u8; 48]),
            mrsigner: Measurement::from([0xBB_u8; 48]),
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
        };
        enclaves.insert(&enclave).await.expect("an enclave inserted as occam_enrollment");
        assert!(enclaves.find_by_id(enclave.enclave_id).await.expect("read").is_some());
        assert!(enclaves.find_by_node(tenant_id, "node-role").await.expect("read").is_some());
        enclaves.renew_cert(enclave.enclave_id, now + chrono::Duration::hours(8), None, None, None).await.expect("renewed");
        let _ = enclaves.policy_cert_ttl(tenant_id, Some(enclave.enclave_id), &enclave.mrenclave).await.expect("ttl");
        for serial in [1_u8, 2] {
            enclaves
                .record_agent_certificate(&AgentCertificateRecord {
                    serial: vec![serial],
                    enclave_id: enclave.enclave_id,
                    tenant_id,
                    region: "GRA".to_owned(),
                    subject_dn: format!("CN={}", enclave.enclave_id),
                    not_before: now,
                    not_after: now + chrono::Duration::hours(4),
                    issued_via: crate::enrollment::IssuedVia::Credential,
                    enrolment_credential_id: None,
                    issuer_ca_id: ca_id,
                })
                .await
                .expect("a certificate recorded as occam_enrollment");
        }
        assert_eq!(enclaves.revoke_superseded_certificates(enclave.enclave_id, &[2]).await.expect("superseded"), 1);
        let nonce = [7_u8; occam_shared::enrolment_nonce::NONCE_LEN];
        assert!(enclaves.spend_enrolment_nonce(&nonce, now - chrono::Duration::hours(1)).await.expect("spent"));
        assert!(enclaves.enrolment_credential(Uuid::new_v4()).await.expect("a credential read").is_none());

        // The stale sweep's revocation: its UPDATE fires both triggers.
        let revoked = occam_shared::enclave_revocation::revoke(
            &pool,
            &occam_shared::enclave_revocation::EnclaveRevocation {
                enclave_id: enclave.enclave_id,
                owner: tenant_id,
                reason: occam_shared::types::RevocationReason::StaleHeartbeat,
                grounds: occam_shared::enclave_revocation::Grounds::Requested,
                revoked_by: "role-test",
                region: "GRA",
            },
        )
        .await
        .expect("a revocation as occam_enrollment, its triggers included");
        assert!(revoked.is_some(), "nothing revoked");
        assert!(enclaves.outstanding_node_revocation(tenant_id, "node-role").await.expect("read").is_some());
        let listed: i64 = sqlx::query_scalar("SELECT count(*) FROM revocation_list WHERE enclave_id = $1")
            .bind(enclave.enclave_id)
            .fetch_one(&db.admin)
            .await
            .expect("count");
        assert_eq!(listed, 1, "the trigger did not write revocation_list");
        let _ = crate::retention::sweep_spent_nonces(&pool, Utc::now()).await.expect("the sweep of spent nonces");

        for refused in [
            "SELECT 1 FROM audit_log LIMIT 1".to_owned(),
            "SELECT 1 FROM released_secrets LIMIT 1".to_owned(),
            "SELECT 1 FROM pck_cache LIMIT 1".to_owned(),
            "DELETE FROM revocation_list".to_owned(),
            "UPDATE enrolment_credentials SET revoked_at = NOW()".to_owned(),
            format!("DELETE FROM enclaves WHERE id = '{}'", enclave.enclave_id),
        ] {
            let r = sqlx::query(sqlx::AssertSqlSafe(&*refused)).execute(&pool).await;
            assert!(is_permission_denied(&r), "occam_enrollment ran `{refused}`: {r:?}");
        }
        pool.close().await;
        db.drop().await;
    }

    /// As `occam_enrollment`: a tenant created, its live CA (written as the
    /// superuser, as the role test above does) and a store.
    async fn tenant_with_a_ca(db: &ScratchDb, pool: &sqlx::PgPool) -> (Uuid, Uuid) {
        let tenant_id = Uuid::new_v4();
        PgTenantStore::new(pool.clone())
            .create(&TenantRecord { id: tenant_id, name: format!("t-{}", tenant_id.simple()), region: "GRA".to_owned() })
            .await
            .expect("a tenant created as occam_enrollment");
        let ca_id = Uuid::new_v4();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO pki_certificates (id, kind, region, tenant_id, key_ref, subject_dn, key_id, cert_der, \
             not_before, not_after, epoch) VALUES ($1, 'tenant_ca', 'GRA', $2, $3, $4, $5, $6, $7, $8, 1)",
        )
        .bind(ca_id)
        .bind(tenant_id)
        .bind(occam_shared::types::KeyRef::pki_ca_at(tenant_id, "GRA", 1).as_str().to_owned())
        .bind(occam_shared::ca_rotation::tenant_ca_subject_dn(tenant_id, 1))
        .bind(vec![0x01_u8; 20])
        .bind(vec![0x30_u8, 0x00])
        .bind(now)
        .bind(now + chrono::Duration::days(1825))
        .execute(&db.admin)
        .await
        .expect("a tenant CA");
        (tenant_id, ca_id)
    }

    /// An enclave record of `node`, as step 5 builds one.
    fn an_enclave(tenant_id: Uuid, node: &str) -> EnclaveRecord {
        let now = Utc::now();
        EnclaveRecord {
            enclave_id: Uuid::new_v4(),
            tenant_id,
            node_id: node.to_owned(),
            tee_type: TeeType::SevSnp,
            status: EnclaveStatus::Enrolled,
            enrolled_at: now,
            cert_expires_at: now + chrono::Duration::hours(4),
            mrenclave: Measurement::from([0xAA_u8; 48]),
            mrsigner: Measurement::from([0xBB_u8; 48]),
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
        }
    }

    /// A certificate of `enclave`: admitted by `credential`, or a renewal
    /// over mTLS when none.
    fn a_certificate(serial: u8, enclave: &EnclaveRecord, ca_id: Uuid, credential: Option<Uuid>) -> AgentCertificateRecord {
        let now = Utc::now();
        AgentCertificateRecord {
            serial: vec![0x5C, serial],
            enclave_id: enclave.enclave_id,
            tenant_id: enclave.tenant_id,
            region: "GRA".to_owned(),
            subject_dn: format!("CN={}", enclave.enclave_id),
            not_before: now,
            not_after: now + chrono::Duration::hours(4),
            issued_via: if credential.is_some() {
                crate::enrollment::IssuedVia::Credential
            } else {
                crate::enrollment::IssuedVia::RenewalMtls
            },
            enrolment_credential_id: credential,
            issuer_ca_id: ca_id,
        }
    }

    /// S-CREDREVOKE (2026-12-12), as `occam_enrollment`: a renewal carries
    /// the credential that admitted the enclave, so api-gw's `revoke_enclaves`
    /// read (`agent_certificates.enrolment_credential_id`, the statement
    /// below is its text) still finds the enclave once the retention sweep
    /// has deleted the first certificate; and once the credential is revoked
    /// a certificate it admitted is not recorded (refused as the credential
    /// refused), while a renewal of the enclave still is.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-CREDREVOKE:`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_a_credentials_enclaves_are_found_after_retention_and_none_recorded_once_revoked() {
        const ADMITTED: &str = "SELECT DISTINCT enclave_id FROM agent_certificates WHERE enrolment_credential_id = $1";
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let pool = db.pool_as(Service::EnrollmentSvc).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let (tenant_id, ca_id) = tenant_with_a_ca(&db, &pool).await;
        let credential = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enrolment_credentials (id, tenant_id, public_key, expires_at, tenant_signature, created_by) \
             VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4, 'test')",
        )
        .bind(credential)
        .bind(tenant_id)
        .bind(vec![0x04_u8; 65])
        .bind(vec![0x01_u8; 64])
        .execute(&db.admin)
        .await
        .expect("a credential");
        let enclaves = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), Arc::clone(&kms));
        let enclave = an_enclave(tenant_id, "node-cred");
        enclaves.insert(&enclave).await.expect("an enclave");

        enclaves
            .record_agent_certificate(&a_certificate(1, &enclave, ca_id, Some(credential)))
            .await
            .expect("the first certificate, the credential's");
        enclaves
            .record_agent_certificate(&a_certificate(2, &enclave, ca_id, None))
            .await
            .expect("a renewal");
        let carried: Option<Uuid> =
            sqlx::query_scalar("SELECT enrolment_credential_id FROM agent_certificates WHERE serial = $1")
                .bind(vec![0x5C_u8, 2])
                .fetch_one(&db.admin)
                .await
                .expect("the renewal's row");
        assert_eq!(carried, Some(credential), "a renewal lost the credential that admitted its enclave");
        // The retention sweep deletes the first certificate's row.
        sqlx::query("DELETE FROM agent_certificates WHERE serial = $1")
            .bind(vec![0x5C_u8, 1])
            .execute(&db.admin)
            .await
            .expect("the first row swept");
        let admitted: Vec<Uuid> =
            sqlx::query_scalar(ADMITTED).bind(credential).fetch_all(&db.admin).await.expect("api-gw's read");
        assert_eq!(admitted, vec![enclave.enclave_id], "revoke_enclaves would revoke nothing");

        // The tenant revokes the credential (api-gw's CREDENTIAL_REVOKE_UPDATE).
        sqlx::query("UPDATE enrolment_credentials SET revoked_at = NOW(), revoked_by = 'test' WHERE id = $1")
            .bind(credential)
            .execute(&db.admin)
            .await
            .expect("the credential revoked");
        let refused = enclaves
            .record_agent_certificate(&a_certificate(3, &enclave, ca_id, Some(credential)))
            .await;
        assert!(
            matches!(refused, Err(occam_shared::errors::EnrollmentError::CredentialRefused { cause: "revoked" })),
            "a certificate of a revoked credential: {refused:?}"
        );
        let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_certificates WHERE serial = $1")
            .bind(vec![0x5C_u8, 3])
            .fetch_one(&db.admin)
            .await
            .expect("count");
        assert_eq!(recorded, 0, "a certificate recorded after its credential's revocation");
        enclaves
            .record_agent_certificate(&a_certificate(4, &enclave, ca_id, None))
            .await
            .expect("a renewal of an enclave whose credential was revoked alone goes on");
        pool.close().await;
        db.drop().await;
    }

    /// R-AGENTRECOVER (2026-12-21), as `occam_enrollment`: the recovery's
    /// read (`RECOVERY_CERTIFICATE`) names a certificate's enclave, tenant
    /// and CA, says it the newest of its enclave until a later one is
    /// presented (recorded alone, its answer may be lost: 2026-12-22) and
    /// revoked once revoked, and finds nothing for a serial
    /// never recorded; a certificate issued by a recovery is recorded
    /// `issued_via = 'recovery'`, which `v0005.sql`'s CHECK admits.
    ///
    /// To watch it fail: drop `NOT` from the newest test in
    /// `RECOVERY_CERTIFICATE`, or `'recovery'` from `v0005.sql`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_r_agentrecover_the_recovery_reads_the_newest_unrevoked_certificate() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let pool = db.pool_as(Service::EnrollmentSvc).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let (tenant_id, ca_id) = tenant_with_a_ca(&db, &pool).await;
        let enclaves = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), Arc::clone(&kms));
        let enclave = an_enclave(tenant_id, "node-recover");
        enclaves.insert(&enclave).await.expect("an enclave");
        enclaves
            .record_agent_certificate(&a_certificate(1, &enclave, ca_id, None))
            .await
            .expect("a first certificate");
        let first = enclaves.recovery_certificate(&[0x5C, 1]).await.expect("read").expect("found");
        assert_eq!(
            first,
            crate::enrollment::RecoveryCertificate {
                enclave_id: enclave.enclave_id,
                tenant_id,
                issuer_ca_id: Some(ca_id),
                revoked: false,
                newest: true,
            }
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let mut recovered = a_certificate(2, &enclave, ca_id, None);
        recovered.issued_via = crate::enrollment::IssuedVia::Recovery;
        enclaves
            .record_agent_certificate(&recovered)
            .await
            .expect("a certificate issued by a recovery, admitted by the CHECK");
        let via: Option<String> = sqlx::query_scalar("SELECT issued_via FROM agent_certificates WHERE serial = $1")
            .bind(vec![0x5C_u8, 2])
            .fetch_one(&db.admin)
            .await
            .expect("the recovery's row");
        assert_eq!(via.as_deref(), Some("recovery"));
        let first = enclaves.recovery_certificate(&[0x5C, 1]).await.expect("read").expect("found");
        assert!(first.newest, "a certificate never presented supersedes the one held");
        sqlx::query("UPDATE agent_certificates SET first_presented_at = NOW() WHERE serial = $1")
            .bind(vec![0x5C_u8, 2])
            .execute(&db.admin)
            .await
            .expect("presented");
        let first = enclaves.recovery_certificate(&[0x5C, 1]).await.expect("read").expect("found");
        assert!(!first.newest, "a superseded certificate read as the newest");
        assert!(enclaves.recovery_certificate(&[0x5C, 2]).await.expect("read").expect("found").newest);
        sqlx::query("UPDATE agent_certificates SET revoked_at = NOW(), revoke_reason = 'superseded', revoked_by = 'test' WHERE serial = $1")
            .bind(vec![0x5C_u8, 2])
            .execute(&db.admin)
            .await
            .expect("revoked");
        assert!(enclaves.recovery_certificate(&[0x5C, 2]).await.expect("read").expect("found").revoked);
        assert_eq!(enclaves.recovery_certificate(&[0x5C, 9]).await.expect("read"), None);
        pool.close().await;
        db.drop().await;
    }

    /// S-LOW1212 (2026-12-12), as `occam_enrollment`: a node whose enclave
    /// was revoked after step 2b read `node_revocations` is not enrolled
    /// again as a new enclave at the insert, which answers as step 2b would,
    /// naming the revoked enclave; once an administrator reinstates the node
    /// it is.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_a_node_revoked_meanwhile_is_not_inserted_as_a_new_enclave() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let pool = db.pool_as(Service::EnrollmentSvc).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let (tenant_id, _) = tenant_with_a_ca(&db, &pool).await;
        let enclaves = PgEnclaveStore::new(pool.clone(), "GRA".to_owned(), Arc::clone(&kms));
        let first = an_enclave(tenant_id, "node-race");
        enclaves.insert(&first).await.expect("the node's enclave");
        let revoked = occam_shared::enclave_revocation::revoke(
            &pool,
            &occam_shared::enclave_revocation::EnclaveRevocation {
                enclave_id: first.enclave_id,
                owner: tenant_id,
                reason: occam_shared::types::RevocationReason::AdminRevoked,
                grounds: occam_shared::enclave_revocation::Grounds::Requested,
                revoked_by: "race-test",
                region: "GRA",
            },
        )
        .await
        .expect("the revocation");
        assert!(revoked.is_some());
        assert!(enclaves.find_by_node(tenant_id, "node-race").await.expect("read").is_none(), "step 4 finds nothing");

        let second = an_enclave(tenant_id, "node-race");
        let refused = enclaves.insert(&second).await;
        assert!(
            matches!(refused, Err(occam_shared::errors::EnrollmentError::EnclaveRevoked { enclave_id }) if enclave_id == first.enclave_id),
            "a revoked node enrolled as a new enclave: {refused:?}"
        );
        assert!(enclaves.find_by_id(second.enclave_id).await.expect("read").is_none(), "the row was written");
        // Another node of the tenant is not refused.
        enclaves.insert(&an_enclave(tenant_id, "node-other")).await.expect("another node");

        sqlx::query(
            "UPDATE node_revocations SET reinstated_at = NOW(), reinstated_by = 'test' \
             WHERE tenant_id = $1 AND node_id = 'node-race' AND reinstated_at IS NULL",
        )
        .bind(tenant_id)
        .execute(&db.admin)
        .await
        .expect("the reinstatement");
        enclaves.insert(&an_enclave(tenant_id, "node-race")).await.expect("a reinstated node enrols");
        pool.close().await;
        db.drop().await;
    }
}
