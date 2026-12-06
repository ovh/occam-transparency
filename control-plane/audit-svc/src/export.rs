//! Audit log export to S3-compatible storage and Syslog.
//!
//! Export jobs are asynchronous: the caller starts a job via
//! [`ExportManager::start_export`] and polls its status via
//! [`ExportManager::get_job_status`]. The actual export runs in a
//! background Tokio task.
//!
//! # Where a job's state lives (API-1, review of 2026-12-05)
//!
//! In the database, table `audit_export_jobs`, written by the replica that
//! runs the job and read by any replica ([`PgJobs`]). Until then the states
//! were a `HashMap` in the memory of the replica that started the job, while
//! the chart runs two audit-svc replicas: one poll in two reached the other
//! replica and was answered 404, for a job running or finished there, and
//! every restart (every deploy) forgot every job. The export itself still
//! runs on the replica that was asked, in a background task: a job whose
//! replica stopped before finishing it is answered `failed` once it is older
//! than [`STALE_AFTER_SECS`], with a reason saying so, never `running` for
//! ever.
//!
//! # How many are kept
//!
//! The newest [`KEPT_JOBS`] of each tenant. Every start first deletes the
//! tenant's older jobs that are over (completed, failed, or stale), so that
//! the table does not grow by one row per request for ever: nothing else
//! bounds what one tenant stores here. A job being run is never deleted,
//! whatever its rank. A job deleted so is answered 404, like an id nobody
//! recorded. Not bounded: the jobs one tenant has running at once.
//!
//! SECURITY:
//! - Exported entries retain their encrypted details (ciphertext).
//! - HMAC chain is included so the recipient can verify integrity.
//! - No plaintext secrets leave the service boundary via export.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::errors::AuditError;

use crate::audit_log::Entry;

// =============================================================================
// Export Types
// =============================================================================

/// Destination for an audit export.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Destination {
    /// S3-compatible object storage.
    S3 {
        /// Bucket name.
        bucket: String,
        /// Object key prefix.
        prefix: String,
        /// S3 endpoint URL (for non-AWS S3-compatible services).
        endpoint: Option<String>,
        /// AWS region or equivalent.
        region: String,
    },
    /// Syslog server (RFC 5424).
    Syslog {
        /// Syslog server hostname or IP.
        host: String,
        /// Syslog server port.
        port: u16,
        /// Use TLS for the syslog connection.
        use_tls: bool,
        /// Syslog facility (default: local0).
        facility: Option<String>,
    },
}

/// Request to start an export job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRequest {
    /// Tenant whose audit log to export.
    pub tenant_id: Uuid,
    /// Destination for the export.
    pub destination: Destination,
    /// Export entries after this timestamp (optional).
    pub after: Option<DateTime<Utc>>,
    /// Export entries before this timestamp (optional).
    pub before: Option<DateTime<Utc>>,
}

/// Status of an export job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Job is queued and waiting to start.
    Pending,
    /// Job is currently running.
    Running,
    /// Job completed successfully.
    Completed,
    /// Job failed.
    Failed,
}

impl Status {
    /// The value stored in `audit_export_jobs.status` (its CHECK lists the
    /// same four), which is also the JSON value.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    /// The status a stored value names.
    #[must_use]
    pub fn from_stored(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Full status report for an export job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatus {
    /// Unique job identifier.
    pub job_id: Uuid,
    /// Tenant that requested the export.
    pub tenant_id: Uuid,
    /// Current status.
    pub status: Status,
    /// Number of entries exported so far.
    pub entries_exported: u64,
    /// Total number of entries to export (known once scanning completes).
    pub total_entries: Option<u64>,
    /// Destination for the export.
    pub destination: Destination,
    /// Timestamp when the job was created.
    pub created_at: DateTime<Utc>,
    /// Timestamp when the job completed (or failed).
    pub completed_at: Option<DateTime<Utc>>,
    /// Error message if the job failed.
    pub error: Option<String>,
}

// =============================================================================
// Export Manager
// =============================================================================

/// Trait for audit log engines that can export raw entries.
#[async_trait::async_trait]
pub trait AuditExporter: Send + Sync + 'static {
    /// Get raw (encrypted) entries for a tenant.
    ///
    /// # Errors
    ///
    /// When the entries cannot be read. An error, never an empty list: until
    /// 2026-10-05 the PostgreSQL engine answered a failed query with no
    /// entries, and the job then reported a tenant with nothing to export
    /// (audit of 2026-10-03).
    async fn get_raw_entries(&self, tenant_id: Uuid) -> Result<Vec<Entry>, AuditError>;
}

/// How long a job may stay `pending` or `running` before it is answered
/// `failed`: the replica running it stopped (a restart, a deploy) and nothing
/// else will finish it. An export reads the tenant's entries and writes them
/// once; an hour is far above what one takes.
pub const STALE_AFTER_SECS: i64 = 3600;

/// The reason a stale job is failed with.
pub const STALE_REASON: &str = "the audit-svc replica running this export stopped before it finished \
     (a restart or a deploy); start the export again";

/// Where export job states are kept, and read by every replica.
#[async_trait::async_trait]
pub trait JobStore: Send + Sync + 'static {
    /// Records a new job.
    async fn insert(&self, job: &JobStatus) -> Result<(), AuditError>;
    /// The job is running.
    async fn set_running(&self, job_id: Uuid) -> Result<(), AuditError>;
    /// The number of entries the job will export.
    async fn set_total(&self, job_id: Uuid, total: u64) -> Result<(), AuditError>;
    /// The job's outcome: the entries exported, or why it failed.
    async fn finish(&self, job_id: Uuid, outcome: Result<u64, String>) -> Result<(), AuditError>;
    /// The job, `None` when no replica ever recorded it. A job left
    /// `pending` or `running` for more than [`STALE_AFTER_SECS`] is answered
    /// `failed` with [`STALE_REASON`].
    async fn get(&self, job_id: Uuid) -> Result<Option<JobStatus>, AuditError>;
}

/// How many jobs of one tenant are kept: the newest ones. Far above what a
/// tenant polls (an export is asked for, polled to its end, and its id is
/// of no use afterwards).
pub const KEPT_JOBS: i64 = 200;

/// The job store of production: table `audit_export_jobs`, granted to
/// `occam_audit` (SELECT, INSERT, UPDATE, DELETE) in the schema's
/// service-roles block.
pub struct PgJobs {
    pool: sqlx::PgPool,
}

impl PgJobs {
    /// The store over `pool`.
    #[must_use]
    pub const fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

fn db_error(e: sqlx::Error) -> AuditError {
    AuditError::DatabaseError(Box::new(e))
}

/// Inserts a job. The destination is stored as the JSON the API took (no
/// credential travels in it: a bucket, a prefix, an endpoint, a region, or
/// a syslog host and port).
pub const INSERT_JOB_SQL: &str = "INSERT INTO audit_export_jobs \
     (job_id, tenant_id, status, entries_exported, destination, created_at) \
     VALUES ($1, $2, $3, $4, $5, $6)";

/// Deletes the tenant's jobs that are over (completed, failed, or left
/// `pending` or `running` past [`STALE_AFTER_SECS`], `$2`) and are not among
/// its newest [`KEPT_JOBS`] (`$3`). Run before each insert.
pub const PRUNE_JOBS_SQL: &str = "DELETE FROM audit_export_jobs \
     WHERE tenant_id = $1 \
       AND (status IN ('completed', 'failed') OR created_at < NOW() - ($2::bigint * INTERVAL '1 second')) \
       AND job_id NOT IN (SELECT job_id FROM audit_export_jobs WHERE tenant_id = $1 \
                          ORDER BY created_at DESC, job_id LIMIT $3)";

/// A job's columns, in the order [`JobRow`] reads them.
pub const SELECT_JOB_SQL: &str = "SELECT job_id, tenant_id, status, entries_exported, total_entries, \
     destination, created_at, completed_at, error FROM audit_export_jobs WHERE job_id = $1";

/// Fails a job left `pending` or `running` past [`STALE_AFTER_SECS`].
pub const FAIL_STALE_JOB_SQL: &str = "UPDATE audit_export_jobs \
     SET status = 'failed', completed_at = NOW(), error = $3 \
     WHERE job_id = $1 AND status IN ('pending', 'running') \
       AND created_at < NOW() - ($2::bigint * INTERVAL '1 second')";

type JobRow = (
    Uuid,
    Uuid,
    String,
    i64,
    Option<i64>,
    serde_json::Value,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<String>,
);

#[allow(clippy::cast_sign_loss, clippy::cast_possible_wrap)]
#[async_trait::async_trait]
impl JobStore for PgJobs {
    async fn insert(&self, job: &JobStatus) -> Result<(), AuditError> {
        let destination = serde_json::to_value(&job.destination).map_err(|e| AuditError::ExportFailed {
            reason: format!("the destination could not be recorded: {e}"),
        })?;
        // The tenant's old jobs first, and no new job when that fails: a
        // start that only inserted would store a row per request for ever.
        sqlx::query(PRUNE_JOBS_SQL)
            .bind(job.tenant_id)
            .bind(STALE_AFTER_SECS)
            .bind(KEPT_JOBS)
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        sqlx::query(INSERT_JOB_SQL)
            .bind(job.job_id)
            .bind(job.tenant_id)
            .bind(job.status.as_str())
            .bind(job.entries_exported as i64)
            .bind(destination)
            .bind(job.created_at)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    async fn set_running(&self, job_id: Uuid) -> Result<(), AuditError> {
        sqlx::query("UPDATE audit_export_jobs SET status = 'running' WHERE job_id = $1 AND status = 'pending'")
            .bind(job_id)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    async fn set_total(&self, job_id: Uuid, total: u64) -> Result<(), AuditError> {
        sqlx::query("UPDATE audit_export_jobs SET total_entries = $2 WHERE job_id = $1")
            .bind(job_id)
            .bind(total as i64)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    async fn finish(&self, job_id: Uuid, outcome: Result<u64, String>) -> Result<(), AuditError> {
        let (status, exported, error) = match outcome {
            Ok(count) => (Status::Completed, Some(count as i64), None),
            Err(reason) => (Status::Failed, None, Some(reason)),
        };
        sqlx::query(
            "UPDATE audit_export_jobs SET status = $2, \
             entries_exported = COALESCE($3, entries_exported), completed_at = NOW(), error = $4 \
             WHERE job_id = $1",
        )
        .bind(job_id)
        .bind(status.as_str())
        .bind(exported)
        .bind(error)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(db_error)
    }

    async fn get(&self, job_id: Uuid) -> Result<Option<JobStatus>, AuditError> {
        sqlx::query(FAIL_STALE_JOB_SQL)
            .bind(job_id)
            .bind(STALE_AFTER_SECS)
            .bind(STALE_REASON)
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        let row: Option<JobRow> = sqlx::query_as(SELECT_JOB_SQL)
            .bind(job_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_error)?;
        row.map(job_of_row).transpose()
    }
}

/// A stored row as the API answers it. A row this build cannot read (a
/// status or destination it does not know) is an error, never a guess.
#[allow(clippy::cast_sign_loss)]
fn job_of_row(row: JobRow) -> Result<JobStatus, AuditError> {
    let (job_id, tenant_id, status, exported, total, destination, created_at, completed_at, error) = row;
    let status = Status::from_stored(&status).ok_or_else(|| AuditError::ExportFailed {
        reason: format!("export job {job_id} has an unknown status {status:?}"),
    })?;
    let destination = serde_json::from_value(destination).map_err(|e| AuditError::ExportFailed {
        reason: format!("export job {job_id} has an unreadable destination: {e}"),
    })?;
    Ok(JobStatus {
        job_id,
        tenant_id,
        status,
        entries_exported: exported.max(0) as u64,
        total_entries: total.map(|t| t.max(0) as u64),
        destination,
        created_at,
        completed_at,
        error,
    })
}

/// A job store in memory, for the tests of this module and of `main`.
#[cfg(test)]
#[derive(Default)]
pub struct MemoryJobs {
    jobs: tokio::sync::Mutex<std::collections::HashMap<Uuid, JobStatus>>,
}

#[cfg(test)]
#[async_trait::async_trait]
impl JobStore for MemoryJobs {
    /// As [`PgJobs`]: the tenant's jobs that are over, the newest
    /// [`KEPT_JOBS`] excepted, go first (no stale bound here: a test's job
    /// is seconds old).
    async fn insert(&self, job: &JobStatus) -> Result<(), AuditError> {
        let mut jobs = self.jobs.lock().await;
        let mut theirs: Vec<(DateTime<Utc>, Uuid, bool)> = jobs
            .values()
            .filter(|j| j.tenant_id == job.tenant_id)
            .map(|j| (j.created_at, j.job_id, matches!(j.status, Status::Completed | Status::Failed)))
            .collect();
        theirs.sort_unstable();
        theirs.reverse();
        let kept = usize::try_from(KEPT_JOBS).expect("a small constant");
        for (_, id, over) in theirs.into_iter().skip(kept) {
            if over {
                jobs.remove(&id);
            }
        }
        jobs.insert(job.job_id, job.clone());
        drop(jobs);
        Ok(())
    }

    async fn set_running(&self, job_id: Uuid) -> Result<(), AuditError> {
        if let Some(job) = self.jobs.lock().await.get_mut(&job_id) {
            job.status = Status::Running;
        }
        Ok(())
    }

    async fn set_total(&self, job_id: Uuid, total: u64) -> Result<(), AuditError> {
        if let Some(job) = self.jobs.lock().await.get_mut(&job_id) {
            job.total_entries = Some(total);
        }
        Ok(())
    }

    async fn finish(&self, job_id: Uuid, outcome: Result<u64, String>) -> Result<(), AuditError> {
        if let Some(job) = self.jobs.lock().await.get_mut(&job_id) {
            job.completed_at = Some(Utc::now());
            match outcome {
                Ok(count) => {
                    job.status = Status::Completed;
                    job.entries_exported = count;
                }
                Err(reason) => {
                    job.status = Status::Failed;
                    job.error = Some(reason);
                }
            }
        }
        Ok(())
    }

    async fn get(&self, job_id: Uuid) -> Result<Option<JobStatus>, AuditError> {
        Ok(self.jobs.lock().await.get(&job_id).cloned())
    }
}

/// Manages asynchronous export jobs for the audit log.
///
/// Each export runs as a background Tokio task on the replica that was
/// asked; its state is kept in a [`JobStore`] every replica reads.
pub struct ExportManager<E: AuditExporter> {
    /// Reference to the audit log engine.
    audit_engine: Arc<E>,
    /// Where the job states are kept.
    jobs: Arc<dyn JobStore>,
}

impl<E: AuditExporter> ExportManager<E> {
    /// Creates a new export manager.
    #[must_use]
    pub fn new(audit_engine: Arc<E>, jobs: Arc<dyn JobStore>) -> Self {
        Self { audit_engine, jobs }
    }

    /// Starts an asynchronous export job and returns the job ID.
    ///
    /// The job is recorded before its task starts, so that any replica
    /// answers for it from the moment its id is handed out.
    ///
    /// # Errors
    ///
    /// When the job cannot be recorded (nothing is started then).
    pub async fn start_export(&self, request: ExportRequest) -> Result<Uuid, AuditError> {
        let job_id = Uuid::new_v4();
        let now = Utc::now();

        let initial_status = JobStatus {
            job_id,
            tenant_id: request.tenant_id,
            status: Status::Pending,
            entries_exported: 0,
            total_entries: None,
            destination: request.destination.clone(),
            created_at: now,
            completed_at: None,
            error: None,
        };
        self.jobs.insert(&initial_status).await?;

        tracing::info!(
            job_id = %job_id,
            tenant_id = %request.tenant_id,
            "Starting audit export job"
        );

        // Spawn background task.
        let jobs = Arc::clone(&self.jobs);
        let engine = Arc::clone(&self.audit_engine);
        let tenant_id = request.tenant_id;
        let destination = request.destination;
        let after = request.after;
        let before = request.before;

        tokio::spawn(async move {
            run_export_task(
                job_id,
                tenant_id,
                &destination,
                after,
                before,
                &*engine,
                &*jobs,
            )
            .await;
        });

        Ok(job_id)
    }

    /// Returns the status of an export job, `None` for an id no replica
    /// recorded.
    ///
    /// # Errors
    ///
    /// When the store cannot be read: never told as "not found".
    pub async fn get_job_status(&self, job_id: Uuid) -> Result<Option<JobStatus>, AuditError> {
        self.jobs.get(job_id).await
    }
}

/// Logs a job state that could not be written; the job goes on, and a job
/// left `running` by it is answered `failed` once stale.
fn log_store_failure(job_id: Uuid, step: &str, result: Result<(), AuditError>) {
    if let Err(e) = result {
        tracing::error!(job_id = %job_id, step, error = %e, "the export job's state could not be written");
    }
}

/// Background task that performs the actual export.
#[allow(clippy::cast_possible_truncation)]
async fn run_export_task<E: AuditExporter>(
    job_id: Uuid,
    tenant_id: Uuid,
    destination: &Destination,
    after: Option<DateTime<Utc>>,
    before: Option<DateTime<Utc>>,
    engine: &E,
    jobs: &dyn JobStore,
) {
    log_store_failure(job_id, "running", jobs.set_running(job_id).await);

    // Fetch entries. A read that failed fails the job, with the reason.
    let entries = match engine.get_raw_entries(tenant_id).await {
        Ok(entries) => entries,
        Err(e) => {
            let reason = format!("the audit entries could not be read: {e}");
            tracing::error!(job_id = %job_id, tenant_id = %tenant_id, error = %reason, "Audit export failed");
            log_store_failure(job_id, "failed", jobs.finish(job_id, Err(reason)).await);
            return;
        }
    };
    let filtered: Vec<&Entry> = entries
        .iter()
        .filter(|e| after.is_none_or(|a| e.timestamp > a))
        .filter(|e| before.is_none_or(|b| e.timestamp < b))
        .collect();

    let total = filtered.len() as u64;

    log_store_failure(job_id, "total", jobs.set_total(job_id, total).await);

    // Perform the export.
    let result = execute_export(destination, &filtered).await;

    // Update final status.
    match &result {
        Ok(count) => tracing::info!(
            job_id = %job_id,
            tenant_id = %tenant_id,
            entries = count,
            "Audit export completed"
        ),
        Err(reason) => tracing::error!(
            job_id = %job_id,
            tenant_id = %tenant_id,
            error = %reason,
            "Audit export failed"
        ),
    }
    log_store_failure(job_id, "finish", jobs.finish(job_id, result).await);
}

// =============================================================================
// Export Execution (stub implementations)
// =============================================================================

/// Executes the export to the specified destination.
///
/// SECURITY: Only encrypted entries (ciphertext details) are exported.
/// The HMAC chain is preserved so the recipient can verify integrity.
///
/// In production, this would use the AWS SDK for S3 or a syslog crate.
/// The current implementation is a structured stub that serializes
/// entries for validation and testing.
async fn execute_export(destination: &Destination, entries: &[&Entry]) -> Result<u64, String> {
    match destination {
        Destination::S3 {
            bucket,
            prefix,
            endpoint,
            region,
        } => export_to_s3(bucket, prefix, endpoint.as_deref(), region, entries).await,
        Destination::Syslog {
            host,
            port,
            use_tls,
            facility,
        } => export_to_syslog(host, *port, *use_tls, facility.as_deref(), entries).await,
    }
}

/// Export entries to S3-compatible storage as NDJSON.
///
/// Each entry is serialized as a single JSON line. The object key includes
/// the tenant ID and timestamp range for easy retrieval.
///
/// SECURITY: Details remain encrypted (ciphertext). The S3 bucket should
/// have server-side encryption enabled and restricted access policies.
#[allow(clippy::cast_possible_truncation, clippy::unused_async)]
async fn export_to_s3(
    bucket: &str,
    prefix: &str,
    endpoint: Option<&str>,
    region: &str,
    entries: &[&Entry],
) -> Result<u64, String> {
    // Serialize entries to NDJSON (newline-delimited JSON).
    let mut ndjson = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| format!("Failed to serialize audit entry seq {}: {e}", entry.seq))?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }

    let count = entries.len() as u64;

    // SECURITY: this function used to end with `Ok(count)` here, having
    // serialised the entries and uploaded nothing. The job was then marked
    // `completed` with an entry count, so an operator reading the API - or
    // an auditor asking for evidence of retention - was told the export had
    // happened. Reporting success for work not done is worse than not
    // offering the feature.
    tracing::error!(
        bucket = bucket,
        prefix = prefix,
        endpoint = ?endpoint,
        region = region,
        entries = count,
        bytes = ndjson.len(),
        "S3 export requested but not implemented - refusing to report success"
    );
    Err(format!(
        "S3 export is not implemented: {count} entries were serialised to NDJSON ({} bytes) and discarded. No object store client exists in this service yet. Do not rely on this endpoint for retention.",
        ndjson.len()
    ))
}

/// Export entries to a Syslog server in RFC 5424 format.
///
/// Each audit entry is formatted as a structured syslog message with
/// the audit sequence, action, actor, and tenant ID as structured data.
///
/// SECURITY: Details are NOT included in syslog messages (they are
/// encrypted ciphertext and would not be useful). Only metadata
/// (seq, action, actor, `tenant_id`) is sent.
#[allow(clippy::cast_possible_truncation, clippy::unused_async)]
async fn export_to_syslog(
    host: &str,
    port: u16,
    use_tls: bool,
    facility: Option<&str>,
    entries: &[&Entry],
) -> Result<u64, String> {
    let facility = facility.unwrap_or("local0");
    let count = entries.len() as u64;

    // Build syslog messages (RFC 5424 structured data).
    for entry in entries {
        let _msg = format!(
            "<{facility}> occam-audit-svc: \
             [audit seq=\"{}\" action=\"{}\" actor=\"{}\" actor_id=\"{}\" \
             tenant_id=\"{}\" enclave_id=\"{}\"]",
            entry.seq,
            entry.action,
            entry.actor,
            entry.actor_id,
            entry.tenant_id,
            entry
                .enclave_id
                .map_or_else(|| "-".to_string(), |id| id.to_string()),
        );

        // In production: send via TCP/TLS to syslog server.
        tracing::debug!(
            host = host,
            port = port,
            use_tls = use_tls,
            seq = entry.seq,
            "Syslog export: formatted message (send stub)"
        );
    }

    // SECURITY: same as the S3 path. The messages above are formatted into
    // a discarded local and no socket is ever opened, so returning Ok()
    // told the operator that the audit trail had been shipped.
    tracing::error!(
        host = host,
        port = port,
        use_tls = use_tls,
        facility = facility,
        entries = count,
        "Syslog export requested but not implemented - refusing to report success"
    );
    Err(format!(
        "Syslog export is not implemented: {count} messages were formatted and discarded. No TCP or TLS transport exists in this service yet. Do not rely on this endpoint for retention."
    ))
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_log::{AuditLogEngine, CreateAuditEntryRequest};
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::types::{ActorType, AuditAction};

    fn test_engine() -> Arc<AuditLogEngine<MockKmsClient>> {
        Arc::new(AuditLogEngine::new(Arc::new(MockKmsClient::new())))
    }

    fn sample_request(tenant_id: Uuid) -> CreateAuditEntryRequest {
        CreateAuditEntryRequest {
            tenant_id,
            actor: ActorType::System,
            actor_id: "export-test".to_string(),
            action: AuditAction::AttestationCompleted,
            enclave_id: Some(Uuid::new_v4()),
            details_plaintext: br#"{"test":"export"}"#.to_vec(),
        }
    }

    #[tokio::test]
    async fn test_start_export_returns_job_id() {
        let engine = test_engine();
        let manager = ExportManager::new(engine, Arc::new(MemoryJobs::default()));
        let tenant_id = Uuid::new_v4();

        let request = ExportRequest {
            tenant_id,
            destination: Destination::S3 {
                bucket: "test-bucket".to_string(),
                prefix: "audit/".to_string(),
                endpoint: None,
                region: "eu-west-1".to_string(),
            },
            after: None,
            before: None,
        };

        let job_id = manager.start_export(request).await.unwrap();
        assert_ne!(job_id, Uuid::nil());
    }

    #[tokio::test]
    async fn test_export_completes_successfully() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        // Create some entries.
        for _ in 0..3 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        let manager = ExportManager::new(engine, Arc::new(MemoryJobs::default()));
        let request = ExportRequest {
            tenant_id,
            destination: Destination::S3 {
                bucket: "test-bucket".to_string(),
                prefix: "audit/".to_string(),
                endpoint: None,
                region: "eu-west-1".to_string(),
            },
            after: None,
            before: None,
        };

        let job_id = manager.start_export(request).await.unwrap();

        // Give the background task time to complete.
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // The S3 destination is not implemented and now says so instead of
        // reporting a completed upload. Asserting the refusal is the point:
        // this test previously certified that a no-op had exported three
        // entries.
        let status = manager.get_job_status(job_id).await.unwrap().expect("the job is recorded");
        assert_eq!(status.status, Status::Failed);
        let error = status.error.expect("a failed job must carry a reason");
        assert!(
            error.contains("not implemented"),
            "the error should say what is missing, got: {error}"
        );
    }

    #[tokio::test]
    async fn test_export_syslog_destination() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();

        let manager = ExportManager::new(engine, Arc::new(MemoryJobs::default()));
        let request = ExportRequest {
            tenant_id,
            destination: Destination::Syslog {
                host: "syslog.example.com".to_string(),
                port: 514,
                use_tls: true,
                facility: Some("local7".to_string()),
            },
            after: None,
            before: None,
        };

        let job_id = manager.start_export(request).await.unwrap();

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Same as the S3 case: no syslog transport exists, so the job
        // fails rather than claiming to have shipped the entry.
        let status = manager.get_job_status(job_id).await.unwrap().expect("the job is recorded");
        assert_eq!(status.status, Status::Failed);
        let error = status.error.expect("a failed job must carry a reason");
        assert!(
            error.contains("not implemented"),
            "the error should say what is missing, got: {error}"
        );
    }

    /// An engine whose read fails, as the database does when it is down.
    struct UnreadableLog;

    #[async_trait::async_trait]
    impl AuditExporter for UnreadableLog {
        async fn get_raw_entries(&self, _tenant_id: Uuid) -> Result<Vec<Entry>, AuditError> {
            Err(AuditError::ExportFailed {
                reason: "connection refused".to_string(),
            })
        }
    }

    /// A read that failed fails the job with its reason, and reports no
    /// total: it is not a tenant with nothing to export (audit of
    /// 2026-10-03; the engine answered an empty list until 2026-10-05).
    #[tokio::test]
    async fn an_unreadable_log_fails_the_export_rather_than_exporting_nothing() {
        let manager = ExportManager::new(Arc::new(UnreadableLog), Arc::new(MemoryJobs::default()));
        let request = ExportRequest {
            tenant_id: Uuid::new_v4(),
            destination: Destination::Syslog {
                host: "syslog.example.com".to_string(),
                port: 514,
                use_tls: true,
                facility: None,
            },
            after: None,
            before: None,
        };
        let job_id = manager.start_export(request).await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        let status = manager.get_job_status(job_id).await.unwrap().expect("the job is recorded");
        assert_eq!(status.status, Status::Failed);
        assert_eq!(status.total_entries, None, "a failed read counted entries");
        let error = status.error.expect("a failed job carries its reason");
        assert!(error.contains("could not be read"), "{error}");
        assert!(error.contains("connection refused"), "{error}");
    }

    /// API-1: a job started by one replica is answered by another that
    /// shares its store, as the two audit-svc replicas share the database.
    /// To watch it fail: give the second manager a store of its own.
    #[tokio::test]
    async fn a_job_started_on_one_replica_is_answered_by_the_other() {
        let store: Arc<dyn JobStore> = Arc::new(MemoryJobs::default());
        let first = ExportManager::new(test_engine(), Arc::clone(&store));
        let second = ExportManager::new(test_engine(), Arc::clone(&store));
        let request = ExportRequest {
            tenant_id: Uuid::new_v4(),
            destination: Destination::Syslog {
                host: "syslog.example.com".to_string(),
                port: 514,
                use_tls: true,
                facility: None,
            },
            after: None,
            before: None,
        };
        let job_id = first.start_export(request).await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        let status = second
            .get_job_status(job_id)
            .await
            .unwrap()
            .expect("the other replica does not know the job");
        assert_eq!(status.job_id, job_id);
        assert_eq!(status.status, Status::Failed, "{status:?}");
    }

    /// The pruning statement deletes only one tenant's jobs, only those
    /// that are over, never one of its newest, and runs before the insert:
    /// read from the text, the statement itself being run by
    /// `pg_integration_export_jobs_are_read_by_every_replica`. To watch it
    /// fail: remove the `PRUNE_JOBS_SQL` query from `PgJobs::insert`.
    #[test]
    fn a_start_prunes_the_tenant_s_old_jobs_first() {
        assert!(PRUNE_JOBS_SQL.starts_with("DELETE FROM audit_export_jobs WHERE tenant_id = $1 AND ("), "{PRUNE_JOBS_SQL}");
        assert!(PRUNE_JOBS_SQL.contains("status IN ('completed', 'failed') OR created_at <"), "a running job deleted");
        assert!(PRUNE_JOBS_SQL.contains("ORDER BY created_at DESC, job_id LIMIT $3"), "not the newest kept");
        assert_eq!(PRUNE_JOBS_SQL.matches("tenant_id = $1").count(), 2, "another tenant's jobs ranked or deleted");
        let file = include_str!("export.rs");
        let start = file.find("impl JobStore for PgJobs").expect("the store");
        let body = &file[start..start + file[start..].find("async fn set_running").expect("the next method")];
        let prune = body.find("sqlx::query(PRUNE_JOBS_SQL)").expect("a start that prunes nothing");
        let insert = body.find("sqlx::query(INSERT_JOB_SQL)").expect("the insert");
        assert!(prune < insert, "the job is recorded before the old ones go");
        assert!(body[prune..insert].contains(".bind(KEPT_JOBS)") && body[prune..insert].contains("map_err(db_error)?"));
        assert_eq!(KEPT_JOBS, 200);
    }

    /// The store of the tests keeps what the real one keeps: past
    /// [`KEPT_JOBS`], a tenant's oldest finished job is gone and answered as
    /// unknown, a job still running stays, another tenant's is untouched.
    #[tokio::test]
    async fn the_oldest_finished_jobs_of_a_tenant_are_not_kept() {
        let store = MemoryJobs::default();
        let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
        let job = |tenant_id: Uuid, age: i64| JobStatus {
            job_id: Uuid::new_v4(),
            tenant_id,
            status: Status::Pending,
            entries_exported: 0,
            total_entries: None,
            destination: Destination::Syslog {
                host: "syslog.example.com".to_string(),
                port: 514,
                use_tls: true,
                facility: None,
            },
            created_at: Utc::now() - chrono::Duration::seconds(age),
            completed_at: None,
            error: None,
        };
        let (oldest, running, theirs) = (job(tenant, 10_000), job(tenant, 9_000), job(other, 10_000));
        for j in [&oldest, &running, &theirs] {
            store.insert(j).await.unwrap();
        }
        store.finish(oldest.job_id, Ok(0)).await.unwrap();
        store.finish(theirs.job_id, Ok(0)).await.unwrap();
        for n in 0..KEPT_JOBS {
            let newer = job(tenant, 1_000 - n);
            store.insert(&newer).await.unwrap();
            store.finish(newer.job_id, Ok(0)).await.unwrap();
        }
        store.insert(&job(tenant, 0)).await.unwrap();
        assert!(store.get(oldest.job_id).await.unwrap().is_none(), "a finished job past the newest ones is kept");
        assert!(store.get(running.job_id).await.unwrap().is_some(), "a job being run was deleted");
        assert!(store.get(theirs.job_id).await.unwrap().is_some(), "another tenant's job was deleted");
    }

    /// The stored status is the JSON one, both ways, so that the CHECK of
    /// `audit_export_jobs` and the API's values are one list.
    #[test]
    fn the_stored_status_is_the_json_status() {
        for status in [Status::Pending, Status::Running, Status::Completed, Status::Failed] {
            let json = serde_json::to_value(&status).unwrap();
            assert_eq!(json, status.as_str());
            assert_eq!(Status::from_stored(status.as_str()), Some(status));
        }
        assert_eq!(Status::from_stored("done"), None);
    }

    #[tokio::test]
    async fn test_get_nonexistent_job_returns_error() {
        let engine = test_engine();
        let manager = ExportManager::new(engine, Arc::new(MemoryJobs::default()));

        let result = manager.get_job_status(Uuid::new_v4()).await;
        assert!(matches!(result, Ok(None)), "{result:?}");
    }

    #[tokio::test]
    async fn test_export_empty_log() {
        let engine = test_engine();
        let manager = ExportManager::new(engine, Arc::new(MemoryJobs::default()));
        let tenant_id = Uuid::new_v4();

        let request = ExportRequest {
            tenant_id,
            destination: Destination::S3 {
                bucket: "test-bucket".to_string(),
                prefix: "audit/".to_string(),
                endpoint: None,
                region: "eu-west-1".to_string(),
            },
            after: None,
            before: None,
        };

        let job_id = manager.start_export(request).await.unwrap();

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // An empty export fails too. Arguably it could succeed - there is
        // nothing to upload, so nothing was lost - but the destination is
        // still not implemented, and a `Completed` job is exactly the
        // signal an operator would read as "the export works".
        let status = manager.get_job_status(job_id).await.unwrap().expect("the job is recorded");
        assert_eq!(status.status, Status::Failed);
        assert!(status.error.is_some());
    }
}
