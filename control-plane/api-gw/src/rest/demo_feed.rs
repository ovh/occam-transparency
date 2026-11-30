//! The public demo's read-only feed (DEMO-5, 2026-10-14).
//!
//! ```text
//! GET /demo/v1/feed - the demo tenant's live enclaves, their newest
//!                     attestation records, their refusals by code, and the
//!                     tenant's newest attestation, enrolment, revocation and
//!                     release audit entries, its newest secret
//!                     releases apart, and its newest release receipts
//!                     with the evidence of the keys that signed them;
//!                     and, for each enclave it lists, that enclave's
//!                     newest release receipts and `secret.released`
//!                     entries, by enclave id.
//!                     No credential.
//! ```
//!
//! # One tenant, fixed by configuration
//!
//! The tenant is `OCCAM_DEMO_TENANT_ID`, read once at startup
//! ([`install_from_env`]) and never from the request: the route takes no
//! query, no path parameter and no header, so no value a caller sends can
//! name another tenant (DEMO-FEED-02). Every statement below carries
//! `tenant_id = $1` itself, the enclaves' and the records' and the audit
//! log's, not only the first. Absent, the route answers 404 and reads
//! nothing. In the decision-plane guests the value is part of the measured
//! `/etc/occam/decision-plane.env`
//! (`deployment/snp/build-decision-plane-initrd.sh --demo-tenant`, else
//! `OCCAM_DEMO_TENANT_ID` of `deployment/.env`), so whoever pins the guests'
//! measurement pins which tenant this route shows; the credentials disk may
//! not set it (`/etc/occam/credential-names`). The system tenant and the nil
//! UUID are refused at startup: the system tenant's audit entries are the
//! operator's.
//!
//! # What it never returns (DEMO-FEED-03)
//!
//! No `node_id` (`N_<hostname>_<hash>`), no hostname, no address, no region,
//! no actor of an audit entry (an agent's actor is its `node_id`), no
//! `fail_reason` sentence (only its code, `occam_shared::fail_code`), no
//! sealed audit detail, and no Attestation Result. The statements select none
//! of those columns, which a test reads. A result's measurement is read from
//! the newest result the enclave was issued (`cpu_claims.measurement`) and
//! returned alone; the token itself is not. Returning it would be what
//! `GET /api/v1/attestations/{id}/jwt` does, and that read is an audited
//! action ("the read is the action": `AttestationJwtAccessed`). Whether the
//! page receives the result itself through this feed (DEMO-FEED-01 says it
//! should) is a decision left to the user: it would need an audit entry per
//! cache refill, or the relay of DEMO-6 alone.
//!
//! # The release receipts (DEMO-RECEIPT, 2026-10-17)
//!
//! `receipts` lists the tenant's [`RECEIPTS`] newest release receipts
//! (`occam_shared::release_receipt`), each a compact JWS the decision plane
//! signed with its result key when it released a secret, `receipts_by_enclave`
//! the [`RECEIPTS_PER_ENCLAVE`] newest of each enclave the feed lists (keyed by
//! enclave id, DEMO-PICK), and `signers` the evidence document of every `kid`
//! either names, read from
//! `decision_plane_signers` (the report, the JWK, the VCEK and its chain),
//! each JWK admitted only if its `kid` is its own thumbprint
//! (`result_signer::admit_stored_jwk`). A receipt is not a result: it carries
//! no audience, no lifetime and nothing a caller could present (api-gw refuses
//! its `typ` as a result), and nothing secret (the secret's name only as a
//! SHA-256 commitment). The evidence is served whatever its age, unlike
//! `/.well-known/signer-evidence` (ten minutes): a receipt signed by a guest
//! that has since stopped is verified with that guest's report, which still
//! verifies to AMD's root and names the measurement the guest ran. So a
//! receipt signed before the last deploy names the decision plane of before,
//! whose measurement is not the one a visitor's link pins (the demo VMs are
//! restarted at each deploy, `tools/demo-cvms.py repin`, so that their newest
//! receipts are the current plane's). `clean-zombies.py --delete-signer-rows`
//! deletes the evidence rows of guests unseen for an hour, and with them what
//! verifies their receipts.
//!
//! # Per enclave (DEMO-PICK, 2026-10-18)
//!
//! The demo tenant runs other VMs beside its two demo VMs (the nodes of a
//! demo cluster), each releasing its own secrets at each boot. The tenant's
//! ten newest receipts and ten newest `secret.released` entries are then the
//! other VMs', and the page could no longer find the demo VMs'. So the feed
//! also serves, for each enclave it lists, that enclave's newest receipts
//! (`receipts_by_enclave`) and `secret.released` entries
//! (`releases_by_enclave`), [`RECEIPTS_PER_ENCLAVE`] and
//! [`RELEASES_PER_ENCLAVE`] at most, read through the listed ids as the
//! records are ([`RECORDS_SQL`]), each statement still scoped by
//! `tenant_id = $1`. The page reads its demo VM's from them; `receipts` and
//! `releases` are kept, unchanged, for every other reader. An enclave the
//! feed no longer lists (revoked, or silent for [`LIVE_WINDOW_SECS`]) has
//! none listed, and only [`MAX_ENCLAVES`] enclaves are listed, the most
//! recently heard from first: the guarantee holds while the demo tenant runs
//! fewer live enclaves than that, its demo VMs included.
//!
//! # Why a read here is not audited
//!
//! The listings this feed takes its rows from are not audited actions:
//! `GET /api/v1/enclaves`, `GET /api/v1/attestations` and `GET /api/v1/audit`
//! store no entry, while the reads that hand out something a caller can use -
//! a result (`attestation.jwt_accessed`), an export of the log
//! (`audit.export_requested`), a secret (`secret.released`) - do. This route
//! hands out neither a result nor a detail, and it writes nothing, so it is a
//! listing. Audited, every anonymous request would write an entry, and the
//! log would grow with the traffic of a public page.
//!
//! # Cost
//!
//! The answer is kept 10 s per replica ([`CACHE_FOR`]); one refill at a time
//! (the cache's lock is held across the read). A failed read is a 503
//! (`rest::read_unavailable`), never an empty list (F-EMPTYLIST), and is not
//! kept. The route sits behind `middleware::rate_limit` like `/api/v1`
//! (DEMO-FEED-05). It is mounted at the root only, not again under the
//! issuer's path: the other public routes are mounted there because tokens
//! and the discovery document build their URLs from the issuer
//! (`https://<domain>/api/...`), and nothing builds this one from it - the
//! page is served at `/demo` and reads `/demo/v1/feed` on its own origin.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use occam_shared::fail_code;
use occam_shared::{AuditAction, EnclaveStatus, OccamErrorCode};

use crate::AppState;

/// The route.
pub const PATH: &str = "/demo/v1/feed";

/// The variable naming the demo tenant.
pub const TENANT_ENV: &str = "OCCAM_DEMO_TENANT_ID";

/// How long an answer is served again without a read (DEMO-FEED-04).
pub const CACHE_FOR: Duration = Duration::from_secs(10);

/// An enclave is live when it is not revoked and was heard from - an
/// attestation, or its enrolment - within this many seconds.
pub const LIVE_WINDOW_SECS: i64 = 3600;

/// The most enclaves one answer lists, the most recently heard from first.
pub const MAX_ENCLAVES: i64 = 32;

/// The newest attestation records listed per enclave.
pub const RECORDS_PER_ENCLAVE: i64 = 10;

/// The newest audit entries listed.
pub const AUDIT_ENTRIES: i64 = 50;

/// The newest `secret.released` entries listed apart, in `releases`.
///
/// Apart because a cVM's disk keys are released once, at its boot, while its
/// agent writes an `attestation.completed` every minute: within the 50 of
/// `audit`, two demo VMs push a boot's releases out in under half an hour,
/// and the page could no longer show what opened the disk (2026-10-14).
pub const RELEASE_ENTRIES: i64 = 10;

/// The newest release receipts listed, in `receipts` (DEMO-RECEIPT).
pub const RECEIPTS: i64 = 10;

/// The newest release receipts listed per enclave, in
/// `receipts_by_enclave` (DEMO-PICK, 2026-10-18).
///
/// Four: a boot releases two secrets (`<image>-root`, `<image>-data`), three
/// with `<image>-data-next` or a node's `<image>-k8s-join`, and each boot is a
/// new enclave (`deployment/image/image-init.sh` draws a new
/// `OCCAM_NODE_ID` at each boot, its block `instance-node-id`), so four hold
/// one boot's receipts and one secret released again within it. At most
/// [`MAX_ENCLAVES`] x 4 = 128.
pub const RECEIPTS_PER_ENCLAVE: i64 = 4;

/// The newest `secret.released` entries listed per enclave, in
/// `releases_by_enclave` (DEMO-PICK, 2026-10-18): one boot's, as
/// [`RECEIPTS_PER_ENCLAVE`].
pub const RELEASES_PER_ENCLAVE: i64 = 4;

/// The audit actions the feed lists, and nothing else.
pub const AUDIT_ACTIONS: [AuditAction; 6] = [
    AuditAction::AttestationCompleted,
    AuditAction::AttestationFailed,
    AuditAction::EnrollmentCompleted,
    AuditAction::EnrollmentRejected,
    AuditAction::EnclaveRevoked,
    AuditAction::SecretReleased,
];

/// The tenant read at startup, `None` when the feed is off.
static INSTALLED: OnceLock<Option<Uuid>> = OnceLock::new();

/// Read `OCCAM_DEMO_TENANT_ID` once, before the router is built.
///
/// # Errors
///
/// A value that is not a UUID, the nil UUID or the system tenant: the
/// process does not start, rather than serve another tenant than the one
/// measured or serve nothing in silence.
pub fn install_from_env() -> anyhow::Result<Option<Uuid>> {
    let tenant = parse_tenant(std::env::var(TENANT_ENV).ok().as_deref())?;
    let _ = INSTALLED.set(tenant);
    Ok(tenant)
}

/// The tenant [`install_from_env`] read, `None` before it ran or when unset.
pub fn installed_tenant() -> Option<Uuid> {
    INSTALLED.get().copied().flatten()
}

/// The value of `OCCAM_DEMO_TENANT_ID`, checked. Empty is unset.
///
/// # Errors
///
/// See [`install_from_env`].
pub fn parse_tenant(raw: Option<&str>) -> anyhow::Result<Option<Uuid>> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let tenant = Uuid::parse_str(text)
        .map_err(|e| anyhow::anyhow!("{TENANT_ENV}={text} is not a UUID: {e}"))?;
    if tenant.is_nil() || tenant == occam_shared::SYSTEM_TENANT_ID {
        anyhow::bail!(
            "{TENANT_ENV}={tenant} names the system tenant (or none): the demo feed shows one customer tenant"
        );
    }
    Ok(Some(tenant))
}

/// The feed's configuration and its cache, one per router.
#[derive(Debug)]
pub struct Feed {
    tenant: Option<Uuid>,
    cache: tokio::sync::Mutex<Option<Cached>>,
}

/// An answer, and when it was read.
#[derive(Debug, Clone)]
struct Cached {
    read_at: Instant,
    body: Bytes,
}

impl Feed {
    /// A feed of `tenant`, or none.
    #[must_use]
    pub const fn new(tenant: Option<Uuid>) -> Self {
        Self { tenant, cache: tokio::sync::Mutex::const_new(None) }
    }
}

/// The route, for `tenant`, behind the rate limiter.
pub fn routes(tenant: Option<Uuid>) -> Router<AppState> {
    Router::new()
        // The literal, not `PATH`: tools/check-status-drift.py reads routes
        // by their literal path. The tests ask for `PATH` through this router.
        .route("/demo/v1/feed", get(feed))
        .layer(Extension(Arc::new(Feed::new(tenant))))
        .layer(axum::middleware::from_fn_with_state(
            crate::middleware::rate_limit::LimitClass::PublicPage,
            crate::middleware::rate_limit::by_address,
        ))
}

// =============================================================================
// The answer
// =============================================================================

/// `GET /demo/v1/feed`'s body.
#[derive(Debug, Serialize)]
pub struct DemoFeed {
    /// The demo tenant: the `tenant_id` of every result it is issued.
    pub tenant_id: Uuid,
    /// When the database was read.
    pub generated_at: DateTime<Utc>,
    /// How long this answer is served again (10).
    pub cache_secs: u64,
    /// What "live" means here, in seconds.
    pub live_window_secs: i64,
    /// The live enclaves, the most recently heard from first.
    pub enclaves: Vec<FeedEnclave>,
    /// The tenant's newest entries of [`AUDIT_ACTIONS`], newest first.
    pub audit: Vec<FeedAuditEntry>,
    /// The tenant's [`RELEASE_ENTRIES`] newest `secret.released` entries,
    /// newest first, whatever [`AUDIT_ENTRIES`] left in `audit`. Which secret
    /// was released is in the entry's sealed details, never read here.
    pub releases: Vec<FeedAuditEntry>,
    /// The tenant's [`RECEIPTS`] newest release receipts, newest first
    /// (DEMO-RECEIPT).
    pub receipts: Vec<FeedReceipt>,
    /// For each enclave of `enclaves`, by its id, its [`RECEIPTS_PER_ENCLAVE`]
    /// newest release receipts, newest first; an enclave with none has an
    /// empty list (DEMO-PICK).
    pub receipts_by_enclave: BTreeMap<Uuid, Vec<FeedReceipt>>,
    /// For each enclave of `enclaves`, by its id, its [`RELEASES_PER_ENCLAVE`]
    /// newest `secret.released` entries, newest first; an enclave with none
    /// has an empty list (DEMO-PICK).
    pub releases_by_enclave: BTreeMap<Uuid, Vec<FeedAuditEntry>>,
    /// The evidence document of every `kid` a listed receipt names, in
    /// `receipts` or in `receipts_by_enclave`, by `kid`:
    /// what `/.well-known/signer-evidence?kid=` serves, whatever the guest's
    /// age. A `kid` whose stored JWK is not the key it names is left out.
    pub signers: BTreeMap<String, serde_json::Value>,
}

/// One release receipt.
#[derive(Debug, Serialize)]
pub struct FeedReceipt {
    /// Its `iat`.
    pub at: DateTime<Utc>,
    /// The enclave the secret went to.
    pub enclave_id: Uuid,
    /// The result key that signed it, a key of `signers` when its evidence is
    /// stored.
    pub kid: String,
    /// The compact JWS, `typ` `occam-release-receipt+jwt`.
    pub receipt: String,
}

/// One live enclave.
#[derive(Debug, Serialize)]
pub struct FeedEnclave {
    /// The enclave's id, the `enclave_id` and `sub` of its results: random,
    /// derived from no name or address.
    pub enclave_id: Uuid,
    /// Its TEE type, hyphenated (`SEV-SNP`, `TDX`).
    pub tee_type: String,
    /// `enrolled`, `verified` or `stale`.
    pub status: EnclaveStatus,
    /// When it enrolled.
    pub enrolled_at: DateTime<Utc>,
    /// Its last attestation, passed or refused.
    pub last_attestation_at: Option<DateTime<Utc>>,
    /// The TCB status recorded for its last attestation.
    pub tcb_status: Option<String>,
    /// The measurement of the newest result it was issued, hex, as the
    /// result's `cpu_claims.measurement`; `None` before any.
    pub measurement: Option<String>,
    /// Its refusals over its whole history, counted by `fail_code`.
    pub refusals: BTreeMap<&'static str, i64>,
    /// Its newest attestation records, newest first.
    pub attestations: Vec<FeedAttestation>,
}

/// One attestation record.
#[derive(Debug, Serialize)]
pub struct FeedAttestation {
    /// When it was recorded.
    pub attested_at: DateTime<Utc>,
    /// `pass` or `fail`.
    pub outcome: &'static str,
    /// The refusal's code, `None` when it passed.
    pub fail_code: Option<&'static str>,
    /// The policy's verdict, `pass` or `fail`, `None` when no policy was
    /// evaluated.
    pub policy_result: Option<&'static str>,
    /// The `jti` of the result issued, to look up at
    /// `/.well-known/revocations/{jti}`; `None` when none was issued.
    pub jti: Option<Uuid>,
}

/// One audit entry: its action and time, never its details or its actor.
#[derive(Debug, Serialize)]
pub struct FeedAuditEntry {
    /// One of [`AUDIT_ACTIONS`], as stored (`attestation.completed`, ...).
    pub action: String,
    /// When it was stored.
    pub at: DateTime<Utc>,
    /// The enclave it concerns, when it names one.
    pub enclave_id: Option<Uuid>,
    /// What the action says of its outcome: [`outcome_of_action`].
    pub outcome: &'static str,
}

/// The outcome an audited action states: `succeeded` (an attestation that
/// passed, an enrolment admitted, a secret released), `refused` (an
/// attestation or an enrolment refused), `revoked`. `None` for an action the
/// feed does not list.
#[must_use]
pub fn outcome_of_action(action: &str) -> Option<&'static str> {
    AUDIT_ACTIONS
        .iter()
        .find(|a| a.to_string() == action)
        .map(|a| match a {
            AuditAction::AttestationFailed | AuditAction::EnrollmentRejected => "refused",
            AuditAction::EnclaveRevoked => "revoked",
            _ => "succeeded",
        })
}

// =============================================================================
// The reads
// =============================================================================

/// The live enclaves. `$1` the tenant, `$2` the window, `$3` the cap.
pub const ENCLAVES_SQL: &str = "SELECT e.id, e.tee_type, e.status, e.created_at, \
     e.last_attestation_at, ar.tcb_status \
     FROM enclaves e \
     LEFT JOIN attestation_records ar \
       ON ar.id = e.last_attestation_id AND ar.tenant_id = e.tenant_id \
     WHERE e.tenant_id = $1 AND e.status <> 'revoked' \
       AND COALESCE(e.last_attestation_at, e.created_at) > NOW() - $2::bigint * INTERVAL '1 second' \
     ORDER BY COALESCE(e.last_attestation_at, e.created_at) DESC, e.id \
     LIMIT $3";

/// The newest records of each enclave. `$1` the tenant, `$2` the enclaves,
/// `$3` the count. `fail_reason` is read to be classified and never returned.
pub const RECORDS_SQL: &str = "SELECT r.enclave_id, r.attested_at, r.passed, r.fail_reason, \
     r.policy_pass, r.jwt_jti \
     FROM unnest($2::uuid[]) AS l(id) \
     CROSS JOIN LATERAL ( \
       SELECT ar.enclave_id, ar.attested_at, (ar.result = 'pass') AS passed, ar.fail_reason, \
              (ar.policy_result->>'pass')::boolean AS policy_pass, ar.jwt_jti \
         FROM attestation_records ar \
        WHERE ar.enclave_id = l.id AND ar.tenant_id = $1 \
        ORDER BY ar.attested_at DESC, ar.id DESC \
        LIMIT $3) r";

/// The newest result of each enclave, read for its measurement. `$1` the
/// tenant, `$2` the enclaves.
pub const NEWEST_RESULT_SQL: &str = "SELECT r.enclave_id, r.jwt \
     FROM unnest($2::uuid[]) AS l(id) \
     CROSS JOIN LATERAL ( \
       SELECT ar.enclave_id, ar.jwt FROM attestation_records ar \
        WHERE ar.enclave_id = l.id AND ar.tenant_id = $1 AND ar.jwt IS NOT NULL \
        ORDER BY ar.attested_at DESC, ar.id DESC \
        LIMIT 1) r";

/// The refusals of each enclave by reason, classified in Rust by
/// `fail_code::of_record`. `$1` the tenant, `$2` the enclaves.
pub const REFUSALS_SQL: &str = "SELECT ar.enclave_id, ar.fail_reason, COUNT(*) \
     FROM attestation_records ar \
     WHERE ar.tenant_id = $1 AND ar.enclave_id = ANY($2) AND ar.result = 'fail' \
     GROUP BY ar.enclave_id, ar.fail_reason";

/// The newest audit entries of the listed actions. `$1` the tenant, `$2` the
/// actions, `$3` the count. Neither `details_enc` nor `actor_id` is read.
pub const AUDIT_SQL: &str = "SELECT a.timestamp, a.action, a.enclave_id \
     FROM audit_log a \
     WHERE a.tenant_id = $1 AND a.action = ANY($2) \
     ORDER BY a.timestamp DESC, a.seq DESC \
     LIMIT $3";

/// The newest entries of one action. `$1` the tenant, `$2` the action, `$3`
/// the count. Neither `details_enc` nor `actor_id` is read.
pub const RELEASES_SQL: &str = "SELECT a.timestamp, a.action, a.enclave_id \
     FROM audit_log a \
     WHERE a.tenant_id = $1 AND a.action = $2 \
     ORDER BY a.timestamp DESC, a.seq DESC \
     LIMIT $3";

/// The newest release receipts (DEMO-RECEIPT). `$1` the tenant, `$2` the
/// count.
pub const RECEIPTS_SQL: &str = "SELECT r.issued_at, r.enclave_id, r.kid, r.receipt \
     FROM release_receipts r \
     WHERE r.tenant_id = $1 \
     ORDER BY r.issued_at DESC, r.id DESC \
     LIMIT $2";

/// The newest release receipts of each listed enclave (DEMO-PICK). `$1` the
/// tenant, `$2` the enclaves the feed lists, `$3` the count per enclave.
pub const RECEIPTS_BY_ENCLAVE_SQL: &str = "SELECT r.issued_at, r.enclave_id, r.kid, r.receipt \
     FROM unnest($2::uuid[]) AS l(id) \
     CROSS JOIN LATERAL ( \
       SELECT rr.issued_at, rr.enclave_id, rr.kid, rr.receipt, rr.id FROM release_receipts rr \
        WHERE rr.enclave_id = l.id AND rr.tenant_id = $1 \
        ORDER BY rr.issued_at DESC, rr.id DESC \
        LIMIT $3) r \
     ORDER BY r.issued_at DESC, r.id DESC";

/// The newest `secret.released` entries of each listed enclave (DEMO-PICK).
/// `$1` the tenant, `$2` the enclaves, `$3` the action, `$4` the count per
/// enclave. Neither `details_enc` nor `actor_id` is read.
pub const RELEASES_BY_ENCLAVE_SQL: &str = "SELECT r.timestamp, r.action, r.enclave_id \
     FROM unnest($2::uuid[]) AS l(id) \
     CROSS JOIN LATERAL ( \
       SELECT a.timestamp, a.action, a.enclave_id, a.seq FROM audit_log a \
        WHERE a.enclave_id = l.id AND a.tenant_id = $1 AND a.action = $3 \
        ORDER BY a.timestamp DESC, a.seq DESC \
        LIMIT $4) r \
     ORDER BY r.timestamp DESC, r.seq DESC";

/// The evidence of the keys that signed the receipts [`RECEIPTS_SQL`] and
/// [`RECEIPTS_BY_ENCLAVE_SQL`] list, by the same two selections, whatever the
/// guest's age: a receipt outlives the guest that signed it. `$1` the tenant,
/// `$2` the count, `$3` the enclaves, `$4` the count per enclave.
pub const RECEIPT_SIGNERS_SQL: &str = "SELECT s.kid, s.evidence::text \
     FROM decision_plane_signers s \
     WHERE s.kid IN ( \
       SELECT r.kid FROM release_receipts r \
        WHERE r.tenant_id = $1 \
        ORDER BY r.issued_at DESC, r.id DESC \
        LIMIT $2) \
     OR s.kid IN ( \
       SELECT p.kid FROM unnest($3::uuid[]) AS l(id) \
       CROSS JOIN LATERAL ( \
         SELECT rr.kid, rr.issued_at, rr.id FROM release_receipts rr \
          WHERE rr.enclave_id = l.id AND rr.tenant_id = $1 \
          ORDER BY rr.issued_at DESC, rr.id DESC \
          LIMIT $4) p)";

/// Every statement of the feed, for the tests that read them.
pub const STATEMENTS: [&str; 10] = [
    ENCLAVES_SQL,
    RECORDS_SQL,
    NEWEST_RESULT_SQL,
    REFUSALS_SQL,
    AUDIT_SQL,
    RELEASES_SQL,
    RECEIPTS_SQL,
    RECEIPTS_BY_ENCLAVE_SQL,
    RELEASES_BY_ENCLAVE_SQL,
    RECEIPT_SIGNERS_SQL,
];

type EnclaveRow = (Uuid, String, String, DateTime<Utc>, Option<DateTime<Utc>>, Option<String>);
type RecordRow = (Uuid, DateTime<Utc>, bool, Option<String>, Option<bool>, Option<Uuid>);

/// The feed of `tenant`, read on one connection.
///
/// # Errors
///
/// The first statement that fails.
pub async fn read_feed(conn: &mut sqlx::PgConnection, tenant: Uuid) -> Result<DemoFeed, sqlx::Error> {
    let generated_at = Utc::now();
    let rows: Vec<EnclaveRow> = sqlx::query_as(ENCLAVES_SQL)
        .bind(tenant)
        .bind(LIVE_WINDOW_SECS)
        .bind(MAX_ENCLAVES)
        .fetch_all(&mut *conn)
        .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();

    let records: Vec<RecordRow> = sqlx::query_as(RECORDS_SQL)
        .bind(tenant)
        .bind(&ids)
        .bind(RECORDS_PER_ENCLAVE)
        .fetch_all(&mut *conn)
        .await?;
    let newest: Vec<(Uuid, String)> = sqlx::query_as(NEWEST_RESULT_SQL)
        .bind(tenant)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
    let refusals: Vec<(Uuid, Option<String>, i64)> = sqlx::query_as(REFUSALS_SQL)
        .bind(tenant)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
    let actions: Vec<String> = AUDIT_ACTIONS.iter().map(ToString::to_string).collect();
    let audit: Vec<(DateTime<Utc>, String, Option<Uuid>)> = sqlx::query_as(AUDIT_SQL)
        .bind(tenant)
        .bind(&actions)
        .bind(AUDIT_ENTRIES)
        .fetch_all(&mut *conn)
        .await?;
    let releases: Vec<(DateTime<Utc>, String, Option<Uuid>)> = sqlx::query_as(RELEASES_SQL)
        .bind(tenant)
        .bind(AuditAction::SecretReleased.to_string())
        .bind(RELEASE_ENTRIES)
        .fetch_all(&mut *conn)
        .await?;
    let receipts: Vec<(DateTime<Utc>, Uuid, String, String)> = sqlx::query_as(RECEIPTS_SQL)
        .bind(tenant)
        .bind(RECEIPTS)
        .fetch_all(&mut *conn)
        .await?;
    let (receipts_by_enclave, releases_by_enclave, signers) = read_per_enclave(conn, tenant, &ids).await?;

    let enclaves = rows
        .into_iter()
        .map(|(id, tee_type, status, created_at, last_attestation_at, tcb_status)| FeedEnclave {
            enclave_id: id,
            tee_type: crate::rest::wire_tee_type(&tee_type),
            status: crate::rest::enclaves::parse_enclave_status(&status),
            enrolled_at: created_at,
            last_attestation_at,
            tcb_status,
            measurement: newest
                .iter()
                .find(|(e, _)| *e == id)
                .and_then(|(_, jwt)| measurement_of_result(jwt)),
            refusals: count_refusals(refusals.iter().filter(|(e, _, _)| *e == id).map(|(_, r, n)| (r.as_deref(), *n))),
            attestations: records
                .iter()
                .filter(|r| r.0 == id)
                .map(|(_, attested_at, passed, reason, policy_pass, jti)| FeedAttestation {
                    attested_at: *attested_at,
                    outcome: if *passed { "pass" } else { "fail" },
                    fail_code: fail_code::of_record(*passed, reason.as_deref()).map(fail_code::FailCode::as_str),
                    policy_result: policy_pass.map(|p| if p { "pass" } else { "fail" }),
                    jti: *jti,
                })
                .collect(),
        })
        .collect();
    let audit = audit_entries(audit);
    let releases = audit_entries(releases);
    let receipts = receipts
        .into_iter()
        .map(|(at, enclave_id, kid, receipt)| FeedReceipt { at, enclave_id, kid, receipt })
        .collect();
    Ok(DemoFeed {
        tenant_id: tenant,
        generated_at,
        cache_secs: CACHE_FOR.as_secs(),
        live_window_secs: LIVE_WINDOW_SECS,
        enclaves,
        audit,
        releases,
        receipts,
        receipts_by_enclave,
        releases_by_enclave,
        signers,
    })
}

/// The per-enclave lists of [`DemoFeed`] (DEMO-PICK) and its signers, those
/// of the tenant's newest receipts and of the per-enclave ones: each listed
/// enclave's receipts and `secret.released` entries, by enclave id, and the
/// admitted evidence of every `kid` either receipt list names.
async fn read_per_enclave(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    ids: &[Uuid],
) -> Result<(BTreeMap<Uuid, Vec<FeedReceipt>>, BTreeMap<Uuid, Vec<FeedAuditEntry>>, BTreeMap<String, serde_json::Value>), sqlx::Error> {
    let receipts_of: Vec<(DateTime<Utc>, Uuid, String, String)> = sqlx::query_as(RECEIPTS_BY_ENCLAVE_SQL)
        .bind(tenant)
        .bind(ids)
        .bind(RECEIPTS_PER_ENCLAVE)
        .fetch_all(&mut *conn)
        .await?;
    let releases_of: Vec<(DateTime<Utc>, String, Option<Uuid>)> = sqlx::query_as(RELEASES_BY_ENCLAVE_SQL)
        .bind(tenant)
        .bind(ids)
        .bind(AuditAction::SecretReleased.to_string())
        .bind(RELEASES_PER_ENCLAVE)
        .fetch_all(&mut *conn)
        .await?;
    let signer_rows: Vec<(String, String)> = sqlx::query_as(RECEIPT_SIGNERS_SQL)
        .bind(tenant)
        .bind(RECEIPTS)
        .bind(ids)
        .bind(RECEIPTS_PER_ENCLAVE)
        .fetch_all(&mut *conn)
        .await?;
    let (receipts_by_enclave, releases_by_enclave) = by_enclave(ids, receipts_of, releases_of);
    Ok((receipts_by_enclave, releases_by_enclave, admitted_signers(signer_rows)))
}

/// The per-enclave lists of [`DemoFeed`], keyed by the listed ids: every id
/// of `ids` a key, its rows in the order read (newest first), a row of an id
/// not listed, or of an action the feed does not list, dropped.
#[must_use]
pub fn by_enclave(
    ids: &[Uuid],
    receipts: Vec<(DateTime<Utc>, Uuid, String, String)>,
    releases: Vec<(DateTime<Utc>, String, Option<Uuid>)>,
) -> (BTreeMap<Uuid, Vec<FeedReceipt>>, BTreeMap<Uuid, Vec<FeedAuditEntry>>) {
    let mut receipts_by: BTreeMap<Uuid, Vec<FeedReceipt>> = ids.iter().map(|id| (*id, Vec::new())).collect();
    let mut releases_by: BTreeMap<Uuid, Vec<FeedAuditEntry>> = ids.iter().map(|id| (*id, Vec::new())).collect();
    for (at, enclave_id, kid, receipt) in receipts {
        if let Some(list) = receipts_by.get_mut(&enclave_id) {
            list.push(FeedReceipt { at, enclave_id, kid, receipt });
        }
    }
    for entry in audit_entries(releases) {
        if let Some(list) = entry.enclave_id.and_then(|id| releases_by.get_mut(&id)) {
            list.push(entry);
        }
    }
    (receipts_by, releases_by)
}

/// The evidence documents by `kid`, each kept only when its JWK is the key
/// its `kid` names (`result_signer::admit_stored_jwk`, the rule of the
/// JWKS); a row that is not JSON, has no JWK or another key is left out with
/// a warning.
#[must_use]
pub fn admitted_signers(rows: Vec<(String, String)>) -> BTreeMap<String, serde_json::Value> {
    let mut signers = BTreeMap::new();
    for (kid, text) in rows {
        let doc: Option<serde_json::Value> = serde_json::from_str(&text).ok();
        let admitted = doc
            .as_ref()
            .and_then(|d| d.get("jwk").cloned())
            .and_then(|v| serde_json::from_value::<crate::jwks::Jwk>(v).ok())
            .and_then(|j| crate::result_signer::admit_stored_jwk(&kid, j))
            .is_some();
        if let (Some(doc), true) = (doc, admitted) {
            signers.insert(kid, doc);
        } else {
            tracing::warn!(%kid, "demo feed: a signer's stored evidence is not the key its kid names; left out");
        }
    }
    signers
}

/// Audit rows as the feed returns them, an action it does not list dropped.
fn audit_entries(rows: Vec<(DateTime<Utc>, String, Option<Uuid>)>) -> Vec<FeedAuditEntry> {
    rows.into_iter()
        .filter_map(|(at, action, enclave_id)| {
            outcome_of_action(&action).map(|outcome| FeedAuditEntry { action, at, enclave_id, outcome })
        })
        .collect()
}

/// Refusals by code: each recorded reason classified by
/// `occam_shared::fail_code::of_record`, the one reading of a reason, and
/// the counts of one code added.
#[must_use]
pub fn count_refusals<'a>(by_reason: impl Iterator<Item = (Option<&'a str>, i64)>) -> BTreeMap<&'static str, i64> {
    let mut counts = BTreeMap::new();
    for (reason, n) in by_reason {
        let code = fail_code::of_record(false, reason).unwrap_or(fail_code::FailCode::Unclassified);
        *counts.entry(code.as_str()).or_insert(0) += n;
    }
    counts
}

/// `cpu_claims.measurement` of a result this service signed, read from its
/// payload. Its signature is not checked here: the token was read from this
/// service's own table, and only the measurement leaves.
#[must_use]
pub fn measurement_of_result(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = occam_shared::crypto::base64url_decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims["cpu_claims"]["measurement"]
        .as_str()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
}

// =============================================================================
// The handler
// =============================================================================

/// `GET /demo/v1/feed`.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the cache's lock is held across the read on purpose: one refill at \
              a time, the requests that arrive meanwhile served what it read"
)]
async fn feed(State(state): State<AppState>, Extension(feed): Extension<Arc<Feed>>) -> Response {
    let Some(tenant) = feed.tenant else {
        return public(crate::rest::error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "No demo feed is configured on this service",
        ));
    };
    let mut cache = feed.cache.lock().await;
    if let Some(body) = fresh(cache.as_ref(), Instant::now()) {
        return answer(StatusCode::OK, body);
    }
    let read = async {
        let mut conn = state.db.acquire().await?;
        read_feed(&mut conn, tenant).await
    }
    .await;
    match read {
        Ok(answer_body) => match serde_json::to_vec(&answer_body) {
            Ok(bytes) => {
                let body = Bytes::from(bytes);
                *cache = Some(Cached { read_at: Instant::now(), body: body.clone() });
                answer(StatusCode::OK, body)
            }
            Err(e) => public(crate::rest::read_unavailable("demo feed", &e)),
        },
        Err(e) => public(crate::rest::read_unavailable("demo feed", &e)),
    }
}

/// The cached body, while it is younger than [`CACHE_FOR`].
fn fresh(cached: Option<&Cached>, now: Instant) -> Option<Bytes> {
    cached
        .filter(|c| now.saturating_duration_since(c.read_at) < CACHE_FOR)
        .map(|c| c.body.clone())
}

/// The body, the CORS pair of the public GETs and the cache's age. The
/// status is the caller's, so that the handler names its 200
/// (tools/check-status-drift.py reads it there).
fn answer(status: StatusCode, body: Bytes) -> Response {
    (
        status,
        crate::jwks::public_cors(),
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=10"),
        ],
        body,
    )
        .into_response()
}

/// `response` with the CORS pair, so that a page reads a refusal too.
fn public(mut response: Response) -> Response {
    for (name, value) in crate::jwks::public_cors() {
        response.headers_mut().insert(name, header::HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn state_refusing_database() -> AppState {
        let mut state = crate::rest::tests::test_state();
        state.db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_secs(10))
            .connect_lazy("postgres://occam@127.0.0.1:9/unused")
            .expect("a lazy pool does not connect");
        state
    }

    async fn get_feed(router: Router) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = router
            .oneshot(Request::builder().uri(PATH).body(Body::empty()).expect("request builds"))
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("a body");
        (status, headers, bytes.to_vec())
    }

    /// DEMO-5: without a demo tenant the route answers 404, with the CORS
    /// pair, and reads nothing - the database here refuses every connection,
    /// so a read would have been a 503.
    #[tokio::test]
    async fn without_a_demo_tenant_the_feed_is_a_404_that_reads_nothing() {
        let router = routes(None).with_state(state_refusing_database());
        let (status, headers, bytes) = get_feed(router).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).map(header::HeaderValue::as_bytes), Some(&b"*"[..]));
        let error: occam_shared::ErrorResponse = serde_json::from_slice(&bytes).expect("an error");
        assert_eq!(error.error_code, OccamErrorCode::ResourceNotFound);
    }

    /// DEMO-FEED-04: a failed read is a 503 `OCCAM_ERR_012`, never an empty
    /// list, and it is not kept: the next request reads again (and fails).
    #[tokio::test]
    async fn a_failed_read_is_a_503_and_is_not_cached() {
        let feed = Arc::new(Feed::new(Some(Uuid::from_u128(0xdead))));
        for _ in 0..2 {
            let router = Router::new()
                .route(PATH, get(super::feed))
                .layer(Extension(Arc::clone(&feed)))
                .with_state(state_refusing_database());
            let (status, headers, bytes) = get_feed(router).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_some());
            let error: occam_shared::ErrorResponse = serde_json::from_slice(&bytes).expect("an error");
            assert_eq!(error.error_code, OccamErrorCode::KmsUnavailable);
            assert!(feed.cache.try_lock().expect("unlocked").is_none(), "a failure was cached");
        }
    }

    /// DEMO-FEED-04: an answer is served again for 10 s, then read again.
    #[test]
    fn an_answer_is_served_again_for_ten_seconds_and_not_after() {
        let read_at = Instant::now();
        let cached = Cached { read_at, body: Bytes::from_static(b"{}") };
        assert!(fresh(Some(&cached), read_at).is_some());
        assert!(fresh(Some(&cached), read_at + Duration::from_millis(9_999)).is_some());
        assert!(fresh(Some(&cached), read_at + CACHE_FOR).is_none());
        assert!(fresh(None, read_at).is_none());
        assert_eq!(CACHE_FOR, Duration::from_secs(10));
    }

    /// DEMO-FEED-07: the 200 carries the CORS pair of the public GETs and a
    /// JSON content type.
    #[test]
    fn the_answer_carries_the_public_cors_pair() {
        let response = answer(StatusCode::OK, Bytes::from_static(b"{}"));
        assert_eq!(response.status(), StatusCode::OK);
        for (name, value) in crate::jwks::public_cors() {
            assert_eq!(response.headers().get(&name).map(header::HeaderValue::as_bytes), Some(value.as_bytes()), "{name}");
        }
        assert_eq!(response.headers().get(header::CONTENT_TYPE).map(header::HeaderValue::as_bytes), Some(&b"application/json"[..]));
    }

    /// DEMO-FEED-02: every statement is scoped to the tenant by itself.
    #[test]
    fn every_statement_names_the_tenant() {
        for sql in STATEMENTS {
            assert!(sql.contains("tenant_id = $1"), "{sql}");
        }
    }

    /// DEMO-FEED-03: no statement reads a node id, an actor, a region, a
    /// sealed detail or a refusal's sentence it would return, and the answer
    /// has no key for one.
    #[test]
    fn no_node_id_hostname_address_or_detail_is_read_or_returned() {
        for sql in STATEMENTS {
            for column in ["node_id", "actor_id", "region", "details_enc", "hostname", "address", "quote_raw"] {
                assert!(!sql.contains(column), "{column} in {sql}");
            }
        }
        let sample = DemoFeed {
            tenant_id: Uuid::from_u128(1),
            generated_at: Utc::now(),
            cache_secs: 10,
            live_window_secs: LIVE_WINDOW_SECS,
            enclaves: vec![FeedEnclave {
                enclave_id: Uuid::from_u128(2),
                tee_type: "SEV-SNP".to_owned(),
                status: EnclaveStatus::Verified,
                enrolled_at: Utc::now(),
                last_attestation_at: Some(Utc::now()),
                tcb_status: Some("NotPublished".to_owned()),
                measurement: Some("ab".repeat(48)),
                refusals: count_refusals([(Some("MRENCLAVE not in whitelist"), 2)].into_iter()),
                attestations: vec![FeedAttestation {
                    attested_at: Utc::now(),
                    outcome: "fail",
                    fail_code: Some("measurement_not_whitelisted"),
                    policy_result: Some("fail"),
                    jti: Some(Uuid::from_u128(3)),
                }],
            }],
            audit: vec![FeedAuditEntry {
                action: "attestation.failed".to_owned(),
                at: Utc::now(),
                enclave_id: Some(Uuid::from_u128(2)),
                outcome: "refused",
            }],
            releases: vec![FeedAuditEntry {
                action: "secret.released".to_owned(),
                at: Utc::now(),
                enclave_id: Some(Uuid::from_u128(2)),
                outcome: "succeeded",
            }],
            receipts: vec![FeedReceipt {
                at: Utc::now(),
                enclave_id: Uuid::from_u128(2),
                kid: signer_kid(),
                receipt: "eyJh.eyJp.c2ln".to_owned(),
            }],
            receipts_by_enclave: BTreeMap::new(),
            releases_by_enclave: BTreeMap::new(),
            signers: admitted_signers(vec![(signer_kid(), signer_evidence().to_string())]),
        };
        assert_eq!(sample.signers.len(), 1, "the sample's signer is admitted");
        let text = serde_json::to_string(&sample).expect("serialises");
        for key in ["node_id", "hostname", "address", "region", "actor", "fail_reason", "details", "jwt\""] {
            assert!(!text.contains(key), "{key} in {text}");
        }
    }

    /// A key of `result_signer_binding.json` (`vector` its name, `scalar
    /// 0x2a` the result key of the receipts' fixture) as a JWK with its `kid`.
    pub fn jwk_of(vector: &str) -> serde_json::Value {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../../../shared/tests/fixtures/result_signer_binding.json")).expect("JSON");
        let v = f["accepted"].as_array().expect("vectors").iter().find(|v| v["name"] == vector).expect("the vector");
        let mut jwk = v["jwk"].clone();
        jwk["kid"] = v["kid"].clone();
        jwk["alg"] = "ES256".into();
        jwk["use"] = "sig".into();
        jwk
    }

    /// The `kid` of [`jwk_of`].
    pub fn kid_of(vector: &str) -> String {
        jwk_of(vector)["kid"].as_str().expect("a kid").to_owned()
    }

    /// An evidence document as `decision_plane_signers` stores it for the key
    /// `vector`, its report a placeholder named `report` (the feed never
    /// reads it).
    pub fn evidence_of(vector: &str, report: &str) -> serde_json::Value {
        serde_json::json!({
            "binding": "occam/result-signer/v1", "tee_type": "SEV_SNP", "kid": kid_of(vector),
            "jwk": jwk_of(vector), "report": report, "generated_at": "2026-10-17T00:00:00Z",
            "vcek": "-----BEGIN CERTIFICATE-----", "cert_chain": "-----BEGIN CERTIFICATE-----",
        })
    }

    fn signer_kid() -> String {
        kid_of("scalar 0x2a")
    }

    fn signer_evidence() -> serde_json::Value {
        evidence_of("scalar 0x2a", "AAAA")
    }

    /// DEMO-RECEIPT: the receipts are read by their own statement, the
    /// tenant's, newest first, ten at most.
    #[test]
    fn the_receipts_are_read_apart_ten_at_most() {
        assert_eq!(RECEIPTS, 10);
        assert!(RECEIPTS_SQL.contains("FROM release_receipts r"), "{RECEIPTS_SQL}");
        assert!(RECEIPTS_SQL.contains("WHERE r.tenant_id = $1"), "{RECEIPTS_SQL}");
        assert!(RECEIPTS_SQL.contains("ORDER BY r.issued_at DESC"), "{RECEIPTS_SQL}");
        assert!(RECEIPTS_SQL.contains("LIMIT $2"), "{RECEIPTS_SQL}");
        assert!(STATEMENTS.contains(&RECEIPTS_SQL));
    }

    /// DEMO-RECEIPT: the signers are those of the listed receipts, the
    /// tenant's, whatever their age, and a stored document whose JWK is not
    /// the key its `kid` names is left out.
    #[test]
    fn the_signers_are_those_of_the_listed_receipts() {
        assert!(RECEIPT_SIGNERS_SQL.contains("FROM decision_plane_signers s"), "{RECEIPT_SIGNERS_SQL}");
        assert!(RECEIPT_SIGNERS_SQL.contains("WHERE s.kid IN ("), "{RECEIPT_SIGNERS_SQL}");
        assert!(RECEIPT_SIGNERS_SQL.contains("WHERE r.tenant_id = $1"), "{RECEIPT_SIGNERS_SQL}");
        assert!(RECEIPT_SIGNERS_SQL.contains("LIMIT $2)"), "{RECEIPT_SIGNERS_SQL}");
        // DEMO-PICK: and those of the receipts listed per enclave, by the
        // same selection as RECEIPTS_BY_ENCLAVE_SQL.
        for said in [
            "OR s.kid IN (",
            "FROM unnest($3::uuid[]) AS l(id)",
            "WHERE rr.enclave_id = l.id AND rr.tenant_id = $1",
            "ORDER BY rr.issued_at DESC, rr.id DESC",
            "LIMIT $4) p)",
        ] {
            assert!(RECEIPT_SIGNERS_SQL.contains(said), "{said:?} missing: {RECEIPT_SIGNERS_SQL}");
        }
        assert!(!RECEIPT_SIGNERS_SQL.contains("last_seen_at"), "a receipt outlives its guest: {RECEIPT_SIGNERS_SQL}");
        assert!(STATEMENTS.contains(&RECEIPT_SIGNERS_SQL));

        let kid = signer_kid();
        let good = admitted_signers(vec![(kid.clone(), signer_evidence().to_string())]);
        assert_eq!(good.get(&kid), Some(&signer_evidence()));
        let mut other = signer_evidence();
        other["jwk"]["x"] = other["jwk"]["y"].clone();
        let other_kid = "A".repeat(43);
        let refused = admitted_signers(vec![
            (kid.clone(), other.to_string()),
            (other_kid, signer_evidence().to_string()),
            (kid.clone(), "not json".to_owned()),
            (kid, serde_json::json!({"report": "AAAA"}).to_string()),
        ]);
        assert!(refused.is_empty(), "{refused:?}");
    }

    /// DEMO-PICK: each listed enclave's receipts and `secret.released`
    /// entries are read through the listed ids, the tenant's, newest first,
    /// four per enclave at most, and keyed by enclave id: other VMs of the
    /// demo tenant never push a demo VM's out of the feed.
    #[test]
    fn the_receipts_and_releases_are_read_per_listed_enclave_four_at_most() {
        assert_eq!((RECEIPTS_PER_ENCLAVE, RELEASES_PER_ENCLAVE), (4, 4));
        assert_eq!(MAX_ENCLAVES * RECEIPTS_PER_ENCLAVE, 128);
        for said in [
            "FROM unnest($2::uuid[]) AS l(id)",
            "CROSS JOIN LATERAL (",
            "FROM release_receipts rr",
            "WHERE rr.enclave_id = l.id AND rr.tenant_id = $1",
            "ORDER BY rr.issued_at DESC, rr.id DESC",
            "LIMIT $3) r",
            "ORDER BY r.issued_at DESC, r.id DESC",
        ] {
            assert!(RECEIPTS_BY_ENCLAVE_SQL.contains(said), "{said:?} missing: {RECEIPTS_BY_ENCLAVE_SQL}");
        }
        for said in [
            "FROM unnest($2::uuid[]) AS l(id)",
            "CROSS JOIN LATERAL (",
            "FROM audit_log a",
            "WHERE a.enclave_id = l.id AND a.tenant_id = $1 AND a.action = $3",
            "ORDER BY a.timestamp DESC, a.seq DESC",
            "LIMIT $4) r",
            "ORDER BY r.timestamp DESC, r.seq DESC",
        ] {
            assert!(RELEASES_BY_ENCLAVE_SQL.contains(said), "{said:?} missing: {RELEASES_BY_ENCLAVE_SQL}");
        }
        assert!(STATEMENTS.contains(&RECEIPTS_BY_ENCLAVE_SQL) && STATEMENTS.contains(&RELEASES_BY_ENCLAVE_SQL));

        // Keyed by the listed ids, each in the order read, an id not listed
        // dropped, an entry of another action dropped.
        let (a, b, gone) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(9));
        let t = |m: i64| Utc::now() - chrono::Duration::minutes(m);
        let receipts = vec![
            (t(1), b, "kb".to_owned(), "b.1".to_owned()),
            (t(2), gone, "kg".to_owned(), "g.1".to_owned()),
            (t(3), b, "kb".to_owned(), "b.2".to_owned()),
        ];
        let releases = vec![
            (t(1), "secret.released".to_owned(), Some(b)),
            (t(2), "secret.released".to_owned(), Some(gone)),
            (t(3), "not.listed".to_owned(), Some(b)),
            (t(4), "secret.released".to_owned(), None),
        ];
        let (rb, lb) = by_enclave(&[a, b], receipts, releases);
        assert_eq!(rb.keys().copied().collect::<Vec<_>>(), vec![a, b]);
        assert!(rb[&a].is_empty());
        assert_eq!(rb[&b].iter().map(|r| r.receipt.as_str()).collect::<Vec<_>>(), ["b.1", "b.2"]);
        assert_eq!(lb.keys().copied().collect::<Vec<_>>(), vec![a, b]);
        assert!(lb[&a].is_empty());
        assert_eq!(lb[&b].len(), 1);
        assert_eq!((lb[&b][0].action.as_str(), lb[&b][0].outcome), ("secret.released", "succeeded"));
        let text = serde_json::to_string(&rb).expect("serialises");
        assert!(text.starts_with(&format!("{{\"{a}\":[]")), "keyed by the enclave id: {text}");
    }

    /// The releases are read apart, by their own statement bound to
    /// `secret.released`, newest first, ten at most.
    #[test]
    fn the_releases_are_read_apart_ten_at_most() {
        assert_eq!(AuditAction::SecretReleased.to_string(), "secret.released");
        assert_eq!(RELEASE_ENTRIES, 10);
        assert!(RELEASES_SQL.contains("a.action = $2"), "{RELEASES_SQL}");
        assert!(RELEASES_SQL.contains("ORDER BY a.timestamp DESC"), "{RELEASES_SQL}");
        assert!(RELEASES_SQL.contains("LIMIT $3"), "{RELEASES_SQL}");
        assert!(STATEMENTS.contains(&RELEASES_SQL));
    }

    /// The six actions, spelled as stored, and nothing else listed.
    #[test]
    fn the_audit_actions_are_the_six_and_their_outcomes() {
        let spelled: Vec<String> = AUDIT_ACTIONS.iter().map(ToString::to_string).collect();
        assert_eq!(
            spelled,
            [
                "attestation.completed",
                "attestation.failed",
                "enrollment.completed",
                "enrollment.rejected",
                "enclave.revoked",
                "secret.released"
            ]
        );
        assert_eq!(outcome_of_action("attestation.completed"), Some("succeeded"));
        assert_eq!(outcome_of_action("attestation.failed"), Some("refused"));
        assert_eq!(outcome_of_action("enrollment.completed"), Some("succeeded"));
        assert_eq!(outcome_of_action("enrollment.rejected"), Some("refused"));
        assert_eq!(outcome_of_action("enclave.revoked"), Some("revoked"));
        assert_eq!(outcome_of_action("secret.released"), Some("succeeded"));
        assert_eq!(outcome_of_action("secret.stored"), None);
        assert_eq!(outcome_of_action("attestation.jwt_accessed"), None);
    }

    /// Refusals are counted by `fail_code::of_record`'s code, reasons of one
    /// code added, a reason no rule names or none at all `unclassified`.
    #[test]
    fn refusals_are_counted_by_the_shared_code() {
        let counts = count_refusals(
            [
                (Some("MRENCLAVE not in whitelist"), 2),
                (Some("MRENCLAVE not in whitelist (another tail)"), 3),
                (None, 1),
                (Some("a sentence no rule names"), 4),
            ]
            .into_iter(),
        );
        let whitelist = fail_code::classify("MRENCLAVE not in whitelist").as_str();
        assert_eq!(counts.get(whitelist), Some(&5));
        assert_eq!(counts.get("unclassified"), Some(&5));
        assert_eq!(counts.len(), 2);
    }

    /// The measurement of a result, from its payload; nothing from a token
    /// that is not one, or whose measurement is not hex.
    #[test]
    fn the_measurement_is_read_from_the_newest_result() {
        let token = |claims: &serde_json::Value| {
            format!(
                "e30.{}.c2ln",
                occam_shared::crypto::base64url_encode(claims.to_string().as_bytes())
            )
        };
        let m = "0a".repeat(48);
        assert_eq!(
            measurement_of_result(&token(&serde_json::json!({"cpu_claims": {"measurement": m}}))),
            Some(m)
        );
        assert_eq!(measurement_of_result(&token(&serde_json::json!({"cpu_claims": {"measurement": ""}}))), None);
        assert_eq!(measurement_of_result(&token(&serde_json::json!({"cpu_claims": {"measurement": "<b>"}}))), None);
        assert_eq!(measurement_of_result("not a token"), None);
    }

    /// The tenant: a UUID, never the system tenant or the nil one; empty is
    /// unset.
    #[test]
    fn the_demo_tenant_is_a_customer_uuid_or_nothing() {
        assert_eq!(parse_tenant(None).expect("unset"), None);
        assert_eq!(parse_tenant(Some("  ")).expect("empty"), None);
        let t = Uuid::from_u128(0x1234_5678_9abc);
        assert_eq!(parse_tenant(Some(&t.to_string())).expect("a uuid"), Some(t));
        assert!(parse_tenant(Some("occam-demo")).is_err());
        assert!(parse_tenant(Some(&Uuid::nil().to_string())).is_err());
        assert!(parse_tenant(Some(&occam_shared::SYSTEM_TENANT_ID.to_string())).is_err());
    }

    /// DEMO-FEED-05: the route is behind the rate limiter in the whole
    /// router: from one address, 200 requests in a window are answered, the
    /// 201st is 429. An address of its own (TEST-NET-2), so that no other
    /// test shares its bucket.
    #[tokio::test]
    async fn the_201st_request_of_a_window_is_a_429() {
        let router = crate::build_router(crate::rest::tests::test_state());
        let peer = std::net::SocketAddr::from(([198, 51, 100, 205], 40000));
        let mut statuses = Vec::new();
        for _ in 0..201 {
            let mut request = Request::builder().uri(PATH).body(Body::empty()).expect("request builds");
            request.extensions_mut().insert(axum::extract::ConnectInfo(peer));
            let response = router.clone().oneshot(request).await.expect("the router answers");
            statuses.push(response.status());
        }
        assert!(statuses[..200].iter().all(|s| *s == StatusCode::NOT_FOUND), "{statuses:?}");
        assert_eq!(statuses[200], StatusCode::TOO_MANY_REQUESTS);
    }
}

/// The database round trip (DEMO-FEED-02), on scratch tables holding the
/// columns the statements read. Run on the server:
///
/// ```text
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@<pod IP>:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored demo_feed::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    async fn run(conn: &mut sqlx::PgConnection, statement: &str) {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }

    /// Two tenants, each with a live enclave, records and audit entries:
    /// the feed of one never shows the other's enclave, record or entry,
    /// and shows its own.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn another_tenant_never_appears_in_the_feed() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_demo_it_{}", Uuid::new_v4().simple());
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        run(
            &mut conn,
            "CREATE TABLE enclaves (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, node_id TEXT NOT NULL, \
             tee_type TEXT NOT NULL, status TEXT NOT NULL, last_attestation_at TIMESTAMPTZ, \
             last_attestation_id UUID, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        )
        .await;
        run(
            &mut conn,
            "CREATE TABLE attestation_records (id UUID PRIMARY KEY, enclave_id UUID NOT NULL, \
             tenant_id UUID NOT NULL, result TEXT NOT NULL, tcb_status TEXT NOT NULL, fail_reason TEXT, \
             jwt TEXT, jwt_jti UUID, policy_result JSONB, attested_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        )
        .await;
        run(
            &mut conn,
            "CREATE TABLE audit_log (seq BIGSERIAL PRIMARY KEY, tenant_id UUID NOT NULL, \
             timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(), actor_id TEXT NOT NULL, action TEXT NOT NULL, \
             enclave_id UUID)",
        )
        .await;
        run(
            &mut conn,
            "CREATE TABLE release_receipts (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, enclave_id UUID NOT NULL, \
             result_jti UUID NOT NULL, kid TEXT NOT NULL, issued_at TIMESTAMPTZ NOT NULL, receipt TEXT NOT NULL)",
        )
        .await;
        run(
            &mut conn,
            "CREATE TABLE decision_plane_signers (kid TEXT PRIMARY KEY, evidence JSONB NOT NULL, measurement TEXT, \
             created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        )
        .await;
        let outcome = exercise(&mut conn).await;
        run(&mut conn, "RESET search_path").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        outcome.expect("the feed showed its tenant and only its tenant");
    }

    /// DEMO-RECEIPT: a receipt per tenant, each signed by a kid of its own,
    /// and both signers' evidence, the demo's last seen two days ago (still
    /// served); and one of the other tenant against the demo's enclave id,
    /// the newest, signed by the other kid, with a `secret.released` entry of
    /// the other tenant against it too: the scoping of the per-enclave
    /// statements is their `tenant_id = $1`, not the ids (DEMO-PICK).
    /// Returns the two kids.
    async fn receipts_of_both(
        conn: &mut sqlx::PgConnection,
        (demo, mine): (Uuid, Uuid),
        (other, theirs): (Uuid, Uuid),
    ) -> Result<(String, String), String> {
        // Each tenant's signer a genuine evidence document, so that one
        // leaked across tenants would be admitted, not dropped for its shape.
        let (my_kid, their_kid) = (super::tests::kid_of("scalar 0x2a"), super::tests::kid_of("scalar 0x07"));
        for (tenant, enclave, kid, receipt, at) in [
            (demo, mine, &my_kid, "my.receipt.sig", "NOW()"),
            (other, theirs, &their_kid, "their.receipt.sig", "NOW()"),
            (other, mine, &their_kid, "their.receipt.sig.on-mine", "NOW() + INTERVAL '1 minute'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO release_receipts (id, tenant_id, enclave_id, result_jti, kid, issued_at, receipt) \
                 VALUES ($1, $2, $3, $4, $5, {at}, $6)"
            )))
            .bind(Uuid::new_v4())
            .bind(tenant)
            .bind(enclave)
            .bind(Uuid::new_v4())
            .bind(kid)
            .bind(receipt)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("receipt: {e}"))?;
        }
        sqlx::query(
            "INSERT INTO audit_log (tenant_id, actor_id, action, enclave_id, timestamp) \
             VALUES ($1, 'N_other-host_2', 'secret.released', $2, NOW() + INTERVAL '1 minute')",
        )
        .bind(other)
        .bind(mine)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("audit: {e}"))?;
        let mine_doc = super::tests::evidence_of("scalar 0x2a", "my-report");
        let theirs_doc = super::tests::evidence_of("scalar 0x07", "their-report");
        for (kid, doc) in [(&my_kid, mine_doc), (&their_kid, theirs_doc)] {
            sqlx::query(
                "INSERT INTO decision_plane_signers (kid, evidence, last_seen_at) \
                 VALUES ($1, $2::text::jsonb, NOW() - INTERVAL '2 days')",
            )
            .bind(kid)
            .bind(doc.to_string())
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("signer: {e}"))?;
        }
        Ok((my_kid, their_kid))
    }

    async fn exercise(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        let (demo, other) = (Uuid::new_v4(), Uuid::new_v4());
        let (mine, theirs) = (Uuid::new_v4(), Uuid::new_v4());
        let (my_jti, their_jti) = (Uuid::new_v4(), Uuid::new_v4());
        for (tenant, enclave, jti, node) in [(demo, mine, my_jti, "N_demo-host_1"), (other, theirs, their_jti, "N_other-host_2")] {
            let record = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, tee_type, status, last_attestation_at, last_attestation_id) \
                 VALUES ($1, $2, $3, 'SEV_SNP', 'verified', NOW(), $4)",
            )
            .bind(enclave)
            .bind(tenant)
            .bind(node)
            .bind(record)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("enclave: {e}"))?;
            let claims = serde_json::json!({"cpu_claims": {"measurement": "ab".repeat(48)}});
            let jwt = format!("e30.{}.c2ln", occam_shared::crypto::base64url_encode(claims.to_string().as_bytes()));
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, jwt, jwt_jti, policy_result) \
                 VALUES ($1, $2, $3, 'pass', 'NotPublished', $4, $5, '{\"pass\": true}')",
            )
            .bind(record)
            .bind(enclave)
            .bind(tenant)
            .bind(&jwt)
            .bind(jti)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("record: {e}"))?;
            // A refusal recorded under the other tenant against the demo's
            // enclave id too: the scoping is the statements', not the ids'.
            for (t, e) in [(tenant, enclave), (other, mine)] {
                sqlx::query(
                    "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, fail_reason) \
                     VALUES ($1, $2, $3, 'fail', 'NotPublished', 'MRENCLAVE not in whitelist')",
                )
                .bind(Uuid::new_v4())
                .bind(e)
                .bind(t)
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("refusal: {e}"))?;
            }
            for action in ["attestation.completed", "secret.released"] {
                sqlx::query("INSERT INTO audit_log (tenant_id, actor_id, action, enclave_id) VALUES ($1, $2, $3, $4)")
                    .bind(tenant)
                    .bind(node)
                    .bind(action)
                    .bind(enclave)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| format!("audit: {e}"))?;
            }
        }
        let (my_kid, their_kid) = receipts_of_both(conn, (demo, mine), (other, theirs)).await?;
        let feed = read_feed(conn, demo).await.map_err(|e| format!("read: {e}"))?;
        let text = serde_json::to_string(&feed).map_err(|e| e.to_string())?;
        for leak in [
            other.to_string(),
            theirs.to_string(),
            their_jti.to_string(),
            "N_other-host_2".to_owned(),
            "N_demo-host_1".to_owned(),
            their_kid.clone(),
            "their.receipt.sig".to_owned(),
            "their-report".to_owned(),
        ] {
            if text.contains(&leak) {
                return Err(format!("{leak} appears in the demo feed: {text}"));
            }
        }
        let [enclave] = feed.enclaves.as_slice() else {
            return Err(format!("one enclave expected: {text}"));
        };
        if enclave.enclave_id != mine || enclave.attestations.len() != 2 || enclave.measurement.is_none() {
            return Err(format!("the demo's own enclave, two records and a measurement expected: {text}"));
        }
        if enclave.refusals.values().sum::<i64>() != 1 {
            return Err(format!("one refusal of the demo tenant expected: {text}"));
        }
        if !enclave.attestations.iter().any(|a| a.jti == Some(my_jti)) {
            return Err(format!("the demo's jti expected: {text}"));
        }
        if feed.audit.len() != 2 || feed.audit.iter().any(|a| a.enclave_id != Some(mine)) {
            return Err(format!("the demo's two audit entries expected: {text}"));
        }
        if feed.releases.len() != 1 || feed.releases[0].enclave_id != Some(mine) || feed.releases[0].action != "secret.released" {
            return Err(format!("the demo's one release expected: {text}"));
        }
        if feed.receipts.len() != 1 || feed.receipts[0].receipt != "my.receipt.sig" || feed.receipts[0].kid != my_kid {
            return Err(format!("the demo's one receipt expected: {text}"));
        }
        if feed.signers.len() != 1 || !feed.signers.contains_key(&my_kid) {
            return Err(format!("the evidence of the demo's signer, two days old, expected: {text}"));
        }
        demo_enclave_lists(&feed, &text, mine)?;
        receipts_per_listed_enclave(conn, demo, mine, &my_kid).await
    }

    /// DEMO-PICK: the demo enclave's per-enclave lists, keyed by its id: its
    /// one receipt and its one release, the other tenant's on its id left
    /// out.
    fn demo_enclave_lists(feed: &DemoFeed, text: &str, mine: Uuid) -> Result<(), String> {
        let by_mine: Vec<&str> =
            feed.receipts_by_enclave.get(&mine).map(|l| l.iter().map(|r| r.receipt.as_str()).collect()).unwrap_or_default();
        if feed.receipts_by_enclave.len() != 1 || by_mine != ["my.receipt.sig"] {
            return Err(format!("the demo enclave's one receipt, keyed by its id, expected: {text}"));
        }
        let rel_mine = feed.releases_by_enclave.get(&mine).map_or(0, Vec::len);
        if feed.releases_by_enclave.len() != 1 || rel_mine != 1 {
            return Err(format!("the demo enclave's one release, keyed by its id, expected: {text}"));
        }
        Ok(())
    }

    /// DEMO-PICK: under the demo tenant, the listed enclave A (`mine`) holds
    /// its receipt and one older, and its release; a second live enclave B
    /// twelve newer receipts and twelve newer releases; a revoked enclave and
    /// one silent past the window the newest of all, each with a signer of
    /// its own whose evidence is stored. The feed keeps the tenant's ten
    /// newest in `receipts` and `releases` (B's), lists B's four newest and
    /// A's two in `receipts_by_enclave`, B's four newest and A's one in
    /// `releases_by_enclave`, A's signer among the signers (read through the
    /// per-enclave selection alone), and no list for the revoked or silent
    /// enclave: other VMs of the demo tenant never push a demo VM's receipts
    /// or releases out of the feed.
    async fn receipts_per_listed_enclave(conn: &mut sqlx::PgConnection, demo: Uuid, mine: Uuid, my_kid: &str) -> Result<(), String> {
        let (b, revoked, silent) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for (enclave, status, heard) in [
            (b, "verified", "NOW()"),
            (revoked, "revoked", "NOW()"),
            (silent, "verified", "NOW() - INTERVAL '2 days'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO enclaves (id, tenant_id, node_id, tee_type, status, last_attestation_at, created_at) \
                 VALUES ($1, $2, 'N_other-vm', 'SEV_SNP', $3, {heard}, {heard})"
            )))
            .bind(enclave)
            .bind(demo)
            .bind(status)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("enclave: {e}"))?;
        }
        let gone_kid = super::tests::kid_of("scalar 0x07");
        insert_receipts_and_releases(conn, demo, mine, my_kid, (b, revoked, silent), &gone_kid).await?;
        let feed = read_feed(conn, demo).await.map_err(|e| format!("read: {e}"))?;
        let text = serde_json::to_string(&feed).map_err(|e| e.to_string())?;
        if feed.enclaves.iter().any(|e| e.enclave_id == revoked || e.enclave_id == silent) || feed.enclaves.len() != 2 {
            return Err(format!("A and B listed alone: {text}"));
        }
        check_per_enclave(&feed, &text, (mine, b), my_kid, &gone_kid)
    }

    /// The rows of [`receipts_per_listed_enclave`]: for each, a receipt and a
    /// `secret.released` entry of the demo tenant at the same time.
    async fn insert_receipts_and_releases(
        conn: &mut sqlx::PgConnection,
        demo: Uuid,
        mine: Uuid,
        my_kid: &str,
        (b, revoked, silent): (Uuid, Uuid, Uuid),
        gone_kid: &str,
    ) -> Result<(), String> {
        let mut rows: Vec<(Uuid, String, String, String)> =
            vec![(mine, my_kid.to_owned(), "my.older.receipt".to_owned(), "NOW() - INTERVAL '1 hour'".to_owned())];
        for i in 0..12 {
            rows.push((b, "kid-b".to_owned(), format!("b.receipt.{i:02}"), format!("NOW() + INTERVAL '{} minutes'", 10 + i)));
        }
        for (enclave, name) in [(revoked, "revoked"), (silent, "silent")] {
            for i in 0..4 {
                rows.push((enclave, gone_kid.to_owned(), format!("{name}.receipt.{i}"), format!("NOW() + INTERVAL '{} days'", 1 + i)));
            }
        }
        for (enclave, kid, receipt, at) in &rows {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO release_receipts (id, tenant_id, enclave_id, result_jti, kid, issued_at, receipt) \
                 VALUES ($1, $2, $3, $4, $5, {at}, $6)"
            )))
            .bind(Uuid::new_v4())
            .bind(demo)
            .bind(enclave)
            .bind(Uuid::new_v4())
            .bind(kid)
            .bind(receipt)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("receipt: {e}"))?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO audit_log (tenant_id, actor_id, action, enclave_id, timestamp) \
                 VALUES ($1, 'N_other-vm', 'secret.released', $2, {at})"
            )))
            .bind(demo)
            .bind(enclave)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("audit: {e}"))?;
        }
        Ok(())
    }

    /// What [`receipts_per_listed_enclave`] requires of the feed.
    fn check_per_enclave(feed: &DemoFeed, text: &str, (mine, b): (Uuid, Uuid), my_kid: &str, gone_kid: &str) -> Result<(), String> {
        // The tenant's ten newest: the revoked and silent enclaves' eight,
        // then B's two newest; A's not among them.
        if feed.receipts.len() != 10 || feed.receipts.iter().any(|r| r.enclave_id == mine) {
            return Err(format!("the tenant's ten newest receipts, none of A, expected in receipts: {text}"));
        }
        let of = |id: &Uuid| -> Vec<&str> {
            feed.receipts_by_enclave.get(id).map(|l| l.iter().map(|r| r.receipt.as_str()).collect()).unwrap_or_default()
        };
        if of(&b) != ["b.receipt.11", "b.receipt.10", "b.receipt.09", "b.receipt.08"]
            || of(&mine) != ["my.receipt.sig", "my.older.receipt"]
            || feed.receipts_by_enclave.len() != 2
        {
            return Err(format!("B's four newest and A's two expected in receipts_by_enclave: {text}"));
        }
        let rel = |id: &Uuid| feed.releases_by_enclave.get(id).map_or(0, Vec::len);
        if rel(&b) != 4 || rel(&mine) != 2 || feed.releases_by_enclave.len() != 2 {
            return Err(format!("B's four newest and A's two releases expected in releases_by_enclave: {text}"));
        }
        if feed.releases.len() != 10 || feed.releases.iter().any(|r| r.enclave_id == Some(mine)) {
            return Err(format!("the tenant's ten newest releases, none of A, expected in releases: {text}"));
        }
        if !feed.signers.contains_key(my_kid) {
            return Err(format!("A's signer expected among the signers: {text}"));
        }
        if !feed.signers.contains_key(gone_kid) {
            return Err(format!("the signer of the tenant's ten newest receipts expected among the signers: {text}"));
        }
        Ok(())
    }
}
