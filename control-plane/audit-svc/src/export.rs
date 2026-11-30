//! Audit log export to S3-compatible storage and Syslog.
//!
//! Export jobs are asynchronous: the caller starts a job via
//! [`ExportManager::start_export`] and polls its status via
//! [`ExportManager::get_job_status`]. The actual export runs in a
//! background Tokio task.
//!
//! SECURITY:
//! - Exported entries retain their encrypted details (ciphertext).
//! - HMAC chain is included so the recipient can verify integrity.
//! - No plaintext secrets leave the service boundary via export.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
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

/// Manages asynchronous export jobs for the audit log.
///
/// Each export runs as a background Tokio task. The manager tracks job
/// statuses in memory (in production, this would be persisted to the
/// database for resilience across restarts).
pub struct ExportManager<E: AuditExporter> {
    /// Reference to the audit log engine.
    audit_engine: Arc<E>,
    /// In-memory job status map.
    jobs: Arc<Mutex<HashMap<Uuid, JobStatus>>>,
}

impl<E: AuditExporter> ExportManager<E> {
    /// Creates a new export manager.
    #[must_use]
    pub fn new(audit_engine: Arc<E>) -> Self {
        Self {
            audit_engine,
            jobs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Starts an asynchronous export job and returns the job ID.
    ///
    /// The actual export runs in a background Tokio task.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::ExportFailed`] if the job cannot be started.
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

        {
            let mut jobs = self.jobs.lock().await;
            jobs.insert(job_id, initial_status);
        }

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
                &jobs,
            )
            .await;
        });

        Ok(job_id)
    }

    /// Returns the status of an export job.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::ExportFailed`] if the job ID is not found.
    pub async fn get_job_status(&self, job_id: Uuid) -> Result<JobStatus, AuditError> {
        let jobs = self.jobs.lock().await;
        jobs.get(&job_id)
            .cloned()
            .ok_or_else(|| AuditError::ExportFailed {
                reason: format!("Export job {job_id} not found"),
            })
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
    jobs: &Mutex<HashMap<Uuid, JobStatus>>,
) {
    // Mark as running.
    {
        let mut jobs_guard = jobs.lock().await;
        if let Some(job) = jobs_guard.get_mut(&job_id) {
            job.status = Status::Running;
        }
    }

    // Fetch entries. A read that failed fails the job, with the reason.
    let entries = match engine.get_raw_entries(tenant_id).await {
        Ok(entries) => entries,
        Err(e) => {
            let reason = format!("the audit entries could not be read: {e}");
            tracing::error!(job_id = %job_id, tenant_id = %tenant_id, error = %reason, "Audit export failed");
            let mut jobs_guard = jobs.lock().await;
            if let Some(job) = jobs_guard.get_mut(&job_id) {
                job.status = Status::Failed;
                job.completed_at = Some(Utc::now());
                job.error = Some(reason);
            }
            drop(jobs_guard);
            return;
        }
    };
    let filtered: Vec<&Entry> = entries
        .iter()
        .filter(|e| after.is_none_or(|a| e.timestamp > a))
        .filter(|e| before.is_none_or(|b| e.timestamp < b))
        .collect();

    let total = filtered.len() as u64;

    // Update total.
    {
        let mut jobs_guard = jobs.lock().await;
        if let Some(job) = jobs_guard.get_mut(&job_id) {
            job.total_entries = Some(total);
        }
    }

    // Perform the export.
    let result = execute_export(destination, &filtered).await;

    // Update final status.
    let mut jobs_guard = jobs.lock().await;
    if let Some(job) = jobs_guard.get_mut(&job_id) {
        match result {
            Ok(count) => {
                job.status = Status::Completed;
                job.entries_exported = count;
                job.completed_at = Some(Utc::now());
                tracing::info!(
                    job_id = %job_id,
                    tenant_id = %tenant_id,
                    entries = count,
                    "Audit export completed"
                );
            }
            Err(reason) => {
                job.status = Status::Failed;
                job.completed_at = Some(Utc::now());
                job.error = Some(reason.clone());
                tracing::error!(
                    job_id = %job_id,
                    tenant_id = %tenant_id,
                    error = %reason,
                    "Audit export failed"
                );
            }
        }
    }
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
        let manager = ExportManager::new(engine);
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

        let manager = ExportManager::new(engine);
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
        let status = manager.get_job_status(job_id).await.unwrap();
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

        let manager = ExportManager::new(engine);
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
        let status = manager.get_job_status(job_id).await.unwrap();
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
        let manager = ExportManager::new(Arc::new(UnreadableLog));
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

        let status = manager.get_job_status(job_id).await.unwrap();
        assert_eq!(status.status, Status::Failed);
        assert_eq!(status.total_entries, None, "a failed read counted entries");
        let error = status.error.expect("a failed job carries its reason");
        assert!(error.contains("could not be read"), "{error}");
        assert!(error.contains("connection refused"), "{error}");
    }

    #[tokio::test]
    async fn test_get_nonexistent_job_returns_error() {
        let engine = test_engine();
        let manager = ExportManager::new(engine);

        let result = manager.get_job_status(Uuid::new_v4()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_export_empty_log() {
        let engine = test_engine();
        let manager = ExportManager::new(engine);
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
        let status = manager.get_job_status(job_id).await.unwrap();
        assert_eq!(status.status, Status::Failed);
        assert!(status.error.is_some());
    }
}
