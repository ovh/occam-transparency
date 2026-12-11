//! Gate 2 - the whitelist the client signs, and oCCAM cannot widen.
//!
//! ```text
//! GET  /whitelist/signature           - the state, and whether it holds
//! PUT  /whitelist/key                 - register or rotate the tenant key
//! POST /whitelist/signature           - submit a signed set
//! PUT  /whitelist/signature/required  - demand it, or stop demanding
//! ```
//!
//! # What this answers
//!
//! Gate 1 ([`occam_shared::whitelist_integrity`]) MACs each whitelist row under
//! a key **oCCAM holds**, so it stops anyone who reaches PostgreSQL and does
//! not stop oCCAM. A competitor who declines to operate an attestation service
//! at all points at exactly that gap: a hosted verifier asks you to trust the
//! host.
//!
//! Gate 2 closes it. The tenant signs the **set** of approved measurements with
//! a P-256 key that never leaves their machine, `tools/sign-whitelist.py` is
//! the client half, and an enrolment verifies the signature over the rows
//! actually in the table. A measurement oCCAM adds is not in the signed set, so
//! it does not enrol.
//!
//! # Three things that have to be right or the property is theatre
//!
//! **Rotation is signed by the outgoing key.** Without it oCCAM replaces
//! `tenants.whitelist_pubkey` with a key it holds and signs whatever it likes,
//! and nothing fails. The first registration signs nothing - initial trust is
//! the channel's, an authenticated admin - and what is gained from then on is
//! *continuity*.
//!
//! **The epoch is strictly increasing and inside the signature.** Otherwise an
//! older signed set, one that carried a measurement since withdrawn, replays.
//!
//! **Requiring the signature is refused while no signature matches the current
//! set.** Turning it on first would refuse every enrolment for that tenant, so
//! the order is: register the key, submit a signature, then demand it. The
//! route enforces that order rather than documenting it.
//!
//! # The recorded floor (2026-10-07, written, not built)
//!
//! The epoch alone stops a replay only while nobody writes it back:
//! `tenants.whitelist_epoch` is the application's to write. A submission now
//! stores its signature, puts its epoch in force and records it in
//! `whitelist_epoch_floor` in one transaction,
//! `occam_shared::whitelist_gate_two::put_in_force`, which moves the epoch
//! only forward; this module writes none of the three itself. An epoch not
//! above both the epoch in force and the floor is refused, naming the floor.
//! The state is read through `whitelist_gate_two::read_tenant`, the read
//! enrolment's gate 2 makes, and `signature_matches_current_set` is `false`
//! while the epoch in force is below the floor, as every enrolment then is
//! refused.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::policy_set_store::PutInForce;
use occam_shared::whitelist_gate_two::{put_in_force, EpochInForce, ReadError};
use occam_shared::whitelist_integrity::{set_message, verify_key_rotation, verify_set_signature};
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::error_response;
use crate::AppState;

/// A rendered refusal, boxed.
///
/// `axum::response::Response` is 128 bytes, and `clippy::result_large_err`
/// refuses to let every success in this module carry a failure's worth of
/// stack. The same shape `mrenclaves.rs` and `secrets.rs` already use.
type Refusal = Box<axum::response::Response>;

/// A SEC1 uncompressed P-256 point: `0x04 ‖ X ‖ Y`.
const PUBKEY_LEN: usize = 65;

/// Enough for a DER ECDSA P-256 signature, which is at most 72 bytes.
const MAX_SIG_LEN: usize = 80;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/whitelist/signature",
            get(get_state).post(submit_signature),
        )
        .route("/whitelist/key", put(set_key))
        .route("/whitelist/signature/required", put(set_required))
}

/// The state of gate 2 for one tenant.
#[derive(Debug, Serialize)]
pub struct WhitelistSignatureState {
    pub tenant_id: Uuid,
    /// The tenant's public key, SEC1 uncompressed, lowercase hex. `null` until
    /// one is registered.
    pub public_key: Option<String>,
    /// Increments on every rotation. Part of what a rotation signs.
    pub key_epoch: i64,
    /// The epoch of the signature currently in force, 0 when there is none.
    pub set_epoch: i64,
    /// Measurements on the whitelist right now.
    pub measurement_count: i64,
    /// Whether an enrolment must satisfy gate 2 for this tenant.
    pub require_signed_whitelist: bool,
    /// **The field to read.** Whether the stored signature verifies against the
    /// rows in the table *as they are now*.
    ///
    /// A signature that was valid when submitted stops matching the moment a
    /// measurement is added or withdrawn, and an operator needs to know that
    /// before demanding it - not from a refused enrolment afterwards.
    pub signature_matches_current_set: bool,
}

fn tenant_of(
    identity: Option<&AuthIdentity>,
    own: Uuid,
    requested: Option<Uuid>,
) -> Result<Uuid, Refusal> {
    crate::rest::scope::creation_tenant(identity, own, requested).map_err(|message| {
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            message,
        ))
    })
}

/// Lowercase hex to bytes, length-bounded.
fn from_hex(input: &str, max: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = input.trim();
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return Err(format!("{field} must be a non-empty even number of hex characters"));
    }
    if s.len() / 2 > max {
        return Err(format!("{field} is at most {max} octets, got {}", s.len() / 2));
    }
    // Before slicing: a multi-byte character panicked the handler.
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} is not hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("{field} is not hex")))
        .collect()
}

/// Everything gate 2 needs about a tenant, in one read.
struct Stored {
    public_key: Option<Vec<u8>>,
    key_epoch: i64,
    set_epoch: i64,
    /// The floor recorded beside `set_epoch` (2026-10-07).
    floor: Option<i64>,
    require: bool,
}

impl Stored {
    /// The epoch in force with its floor, as gate 2 judges them.
    const fn in_force(&self) -> EpochInForce {
        EpochInForce {
            epoch: self.set_epoch,
            floor: self.floor,
        }
    }
}

/// The tenant's gate 2, through `whitelist_gate_two::read_tenant` - the read
/// enrolment's gate 2 makes, the key and its epoch from the signed chain
/// (audit H2) and the floor read with the epoch in force (2026-10-07). This
/// module held its own `SELECT` of the epoch until then; a floor read on one
/// side only would have let a submission put in force an epoch every
/// enrolment then refused.
///
/// A key chain that does not hold is a 409, as it was; one that could not be
/// read is the 503 of every other failed read (2026-10-07: it was the 409).
async fn load(state: &AppState, tenant_id: Uuid) -> Result<Stored, Refusal> {
    let gate = occam_shared::whitelist_gate_two::read_tenant(&state.db, tenant_id)
        .await
        .map_err(|e| Box::new(load_refusal(&e)))?;
    let Some(gate) = gate else {
        return Err(Box::new(error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ValidationFailed,
            "No such tenant",
        )));
    };
    Ok(Stored {
        public_key: gate.public_key,
        key_epoch: gate.key_epoch,
        set_epoch: gate.epoch,
        floor: gate.floor,
        require: gate.required,
    })
}

/// The answer to a gate 2 read that failed: 409 for a key chain that was
/// read and does not hold, 503 for every read that did not complete.
/// Unboxed (`clippy::unnecessary_box_returns`): its one caller boxes it.
fn load_refusal(e: &ReadError) -> axum::response::Response {
    match e {
        ReadError::KeyChain(chain) if !chain.is_transient() => error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &format!("The tenant's whitelist key does not hold: {chain}"),
        ),
        _ => {
            tracing::error!(error = %e, "whitelist signature state read failed");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Could not read the tenant",
            )
        }
    }
}

/// Every approved measurement for a tenant, as gate 2 signs them: each at its
/// full length, 32 or 48 bytes, which `set_message` (v2, 2026-09-28) encodes
/// with its length.
///
/// The read is [`occam_shared::whitelist_gate_two::read_set`] since
/// 2026-09-28, the one enrolment and the hardening report use; the refusals
/// are this route's.
async fn measurements(
    state: &AppState,
    tenant_id: Uuid,
) -> Result<Vec<occam_shared::Measurement>, Refusal> {
    let set = occam_shared::whitelist_gate_two::read_set(&state.db, tenant_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "whitelist read failed");
            Box::new(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Could not read the whitelist",
            ))
        })?;

    // A row that is neither 32 nor 48 bytes cannot exist - the schema's
    // length CHECK refuses it - so one here means the constraint was removed.
    // Dropping it silently would sign a set that is not the set.
    set.ok_or_else(|| {
        tracing::error!("a whitelist row is neither 32 nor 48 bytes; the length CHECK is gone");
        Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::ValidationFailed,
            "A whitelist row is malformed",
        ))
    })
}

/// Whether the signature on record verifies against the rows as they are now.
///
/// Through [`occam_shared::whitelist_gate_two::verify_signed_set`] since
/// 2026-09-28 - the reads enrolment's gate 2 makes, so "matches" here and
/// "admitted" there cannot disagree. Every failure, a failed read included,
/// is `false`, as it was; and since 2026-10-07 an epoch in force below the
/// recorded floor, which every enrolment refuses as a rollback.
async fn signature_holds(state: &AppState, tenant_id: Uuid, stored: &Stored) -> bool {
    use occam_shared::whitelist_gate_two::{verify_signed_set, SetVerdict};

    let Some(pubkey) = stored.public_key.as_ref() else {
        return false;
    };
    if stored.set_epoch == 0 {
        return false;
    }
    match verify_signed_set(&state.db, tenant_id, pubkey, stored.in_force()).await {
        Ok(verdict) => {
            if verdict == SetVerdict::MalformedRow {
                tracing::error!("a whitelist row is neither 32 nor 48 bytes; the length CHECK is gone");
            }
            if let SetVerdict::Rollback { floor, epoch } = verdict {
                tracing::error!(
                    tenant_id = %tenant_id,
                    reason = %occam_shared::whitelist_gate_two::rollback_reason(floor, epoch),
                    "gate 2: the whitelist epoch in force is below its recorded floor"
                );
            }
            verdict.holds()
        }
        Err(e) => {
            tracing::error!(error = %e, "whitelist signature state read failed");
            false
        }
    }
}

async fn get_state(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    axum::extract::Query(q): axum::extract::Query<TenantQuery>,
) -> impl IntoResponse {
    let tenant_id = match tenant_of(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        q.tenant_id,
    ) {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let stored = match load(&state, tenant_id).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    // A failed read is its 503, never a count of zero (F-EMPTYLIST).
    let set = match measurements(&state, tenant_id).await {
        Ok(set) => set,
        Err(r) => return *r,
    };
    let holds = signature_holds(&state, tenant_id, &stored).await;

    (
        StatusCode::OK,
        Json(WhitelistSignatureState {
            tenant_id,
            public_key: stored.public_key.as_deref().map(super::mrenclaves::to_hex),
            key_epoch: stored.key_epoch,
            set_epoch: stored.set_epoch,
            measurement_count: i64::try_from(set.len()).unwrap_or(i64::MAX),
            require_signed_whitelist: stored.require,
            signature_matches_current_set: holds,
        }),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct TenantQuery {
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
}

/// Body of `PUT /whitelist/key`.
#[derive(Debug, Deserialize)]
pub struct SetKeyRequest {
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    /// SEC1 uncompressed P-256 point, 65 octets, hex.
    pub public_key: String,
    /// Strictly greater than the stored key epoch.
    pub key_epoch: i64,
    /// Required when a key is already registered: a signature by the
    /// **outgoing** key over `key_rotation_signing_input`.
    #[serde(default)]
    pub rotation_signature: Option<String>,
}

/// The incoming key, checked as a point before anything is decided about it.
///
/// A point that is not on the curve, installed, is a key under which nothing
/// can ever verify - a permanent refusal, correctly signed. Refused here rather
/// than discovered at the next enrolment.
fn incoming_key(hex: &str) -> Result<Vec<u8>, Refusal> {
    let bad = |m: String| {
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            &m,
        ))
    };
    let key = from_hex(hex, PUBKEY_LEN, "public_key").map_err(bad)?;
    if key.len() != PUBKEY_LEN || key[0] != 0x04 {
        return Err(bad(format!(
            "public_key must be an uncompressed SEC1 point: {PUBKEY_LEN} octets starting 0x04"
        )));
    }
    Ok(key)
}

/// Continuity: the outgoing key must authorise the incoming one.
///
/// **The branch the whole of gate 2 rests on.** Without it oCCAM replaces
/// `tenants.whitelist_pubkey` with a key it holds, signs any whitelist it
/// likes, and nothing fails anywhere. Extracted so it reads as the one thing
/// it is, rather than as a block inside a handler.
fn authorise_rotation(
    stored: &Stored,
    incoming: &[u8],
    tenant_id: Uuid,
    key_epoch: i64,
    rotation_signature: Option<&String>,
) -> Result<(), Refusal> {
    let Some(outgoing) = stored.public_key.as_ref() else {
        // No key yet, so nothing can have authorised this one. Initial trust
        // is the channel's - an authenticated admin - and what is gained from
        // here on is that oCCAM can no longer change it alone.
        return Ok(());
    };

    let Some(sig_hex) = rotation_signature else {
        return Err(Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "This tenant already has a whitelist key, so the new one must be authorised by the \
             outgoing key: pass rotation_signature. Without it oCCAM could replace the key and \
             sign any whitelist, which is the whole point of gate 2. Nobody can replace a lost \
             key, the operator included: the recovery is a new tenant.",
        )));
    };

    let sig = from_hex(sig_hex, MAX_SIG_LEN, "rotation_signature").map_err(|m| {
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            &m,
        ))
    })?;

    verify_key_rotation(outgoing, incoming, tenant_id, key_epoch, &sig).map_err(|e| {
        tracing::warn!(tenant_id = %tenant_id, error = %e, "whitelist key rotation refused");
        Box::new(error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::ValidationFailed,
            "The rotation is not signed by the outgoing key",
        ))
    })
}

/// Record the key, then store it - and never store it unrecorded.
///
/// The entry is written **before** the UPDATE (2026-09-28: an audit entry is
/// mandatory); until then it followed the write and a failure to store it was
/// ignored. A refused entry answers `OCCAM_ERR_016` and the key is not
/// changed.
///
/// The `warn!` is deliberate for something that succeeded: this is the moment
/// gate 2 becomes opposable to oCCAM, and an operator reading the log later
/// should find it without filtering for it.
async fn persist_key(
    state: &AppState,
    tenant_id: Uuid,
    actor: AuditActor,
    incoming: &[u8],
    key_epoch: i64,
    first: bool,
    rotation_signature: Option<&String>,
) -> Result<(), Refusal> {
    // Already checked by authorise_rotation; decoded again to store it.
    let rotation_signature = match (first, rotation_signature) {
        (true, _) => None,
        (false, Some(hex)) => Some(from_hex(hex, MAX_SIG_LEN, "rotation_signature").map_err(|m| {
            Box::new(error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &m))
        })?),
        (false, None) => {
            return Err(Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                "rotation_signature is required to replace a key: sign the rotation with the \
                 outgoing key. Nobody can replace a lost key, the operator included: the \
                 recovery is a new tenant.",
            )))
        }
    };
    state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: actor.kind,
            actor_id: actor.id,
            action: AuditAction::WhitelistKeyRegistered,
            enclave_id: None,
            details_plaintext: format!(
                "key_epoch:{key_epoch} first:{first} pubkey:{}",
                super::mrenclaves::to_hex(incoming)
            )
            .into_bytes(),
        })
        .await
        .map_err(|_| Box::new(crate::rest::audit_unavailable()))?;

    // The link first, in the INSERT-only chain every reader verifies (audit
    // H2, 2026-10-03), then the cache column, in one transaction: a reader
    // refuses a column the chain does not end with.
    let failed = |e: sqlx::Error| {
        tracing::error!(error = %e, "whitelist key write failed");
        Box::new(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Could not store the key",
        ))
    };
    let mut tx = state.db.begin().await.map_err(failed)?;
    sqlx::query(WHITELIST_KEY_INSERT)
        .bind(tenant_id)
        .bind(key_epoch)
        .bind(incoming)
        .bind(rotation_signature.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    sqlx::query("UPDATE tenants SET whitelist_pubkey = $1, whitelist_key_epoch = $2 WHERE id = $3")
        .bind(incoming)
        .bind(key_epoch)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    tx.commit().await.map_err(failed)?;

    tracing::warn!(
        tenant_id = %tenant_id,
        key_epoch,
        first_registration = first,
        "whitelist signing key registered - from now on oCCAM cannot change it alone"
    );
    Ok(())
}

async fn set_key(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Json(body): Json<SetKeyRequest>,
) -> impl IntoResponse {
    let tenant_id = match tenant_of(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        body.tenant_id,
    ) {
        Ok(t) => t,
        Err(r) => return *r,
    };

    let incoming = match incoming_key(&body.public_key) {
        Ok(k) => k,
        Err(r) => return *r,
    };
    let stored = match load(&state, tenant_id).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if body.key_epoch <= stored.key_epoch {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            &format!(
                "key_epoch must be greater than {}; a rotation that does not advance it replays",
                stored.key_epoch
            ),
        );
    }
    if let Err(r) = authorise_rotation(
        &stored,
        &incoming,
        tenant_id,
        body.key_epoch,
        body.rotation_signature.as_ref(),
    ) {
        return *r;
    }

    let first = stored.public_key.is_none();
    if let Err(r) = persist_key(
        &state,
        tenant_id,
        crate::middleware::auth::audit_actor(
            identity.as_ref().map(|e| &e.0),
            tenant_ctx.tenant_id,
        ),
        &incoming,
        body.key_epoch,
        first,
        body.rotation_signature.as_ref(),
    )
    .await
    {
        return *r;
    }

    // The enrolment credentials the new key does not sign (review of
    // 2026-10-05): each is refused at its node's next enrolment until the
    // tenant re-signs it, so the answer says how many. The key is stored
    // whatever this count reads; an unreadable count is `null`, logged.
    let to_resign = super::enrolment_credentials::not_signed_under(&state, tenant_id, &incoming)
        .await
        .map_err(|e| tracing::warn!(tenant_id = %tenant_id, error = %e, "credentials to re-sign not counted"))
        .ok();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "key_epoch": body.key_epoch,
            "first_registration": first,
            "enrolment_credentials_to_resign": to_resign,
        })),
    )
        .into_response()
}

/// Body of `POST /whitelist/signature`.
#[derive(Debug, Deserialize)]
pub struct SubmitSignatureRequest {
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    /// Strictly greater than the stored set epoch.
    pub epoch: i64,
    /// ECDSA P-256 over `set_signing_input`, raw `r‖s` or DER, hex.
    pub signature: String,
}

/// Why a submitted epoch may not be put in force, or `None` when it may.
///
/// It must be above the epoch in force, so an older signed set cannot
/// replay, and above the floor recorded for the tenant (2026-10-07): an
/// epoch in force below the floor means an older signed whitelist was put
/// back, and a set put in force at or below the floor would be refused at
/// every enrolment as a rollback. The refusal names the floor, so the tenant
/// signs above it.
fn epoch_refusal(submitted: i64, in_force: EpochInForce) -> Option<String> {
    let above = in_force.bar();
    if submitted > above {
        return None;
    }
    if above > in_force.epoch {
        let next = above.saturating_add(1);
        return Some(format!(
            "epoch must be greater than {above}: the epoch in force, {}, is below {above}, the highest epoch already put in force for this tenant, so an older signed whitelist was put back. Check the measurements against the set you signed, then sign it at {next} or above.",
            in_force.epoch
        ));
    }
    Some(format!(
        "epoch must be greater than {}; an older signed set would otherwise replay, including a measurement since withdrawn",
        in_force.epoch
    ))
}

/// The 409 of a submission another one went ahead of: when its transaction
/// came to put the epoch in force, the epoch in force or the recorded floor
/// was no longer below it, and it stored nothing. One text for the two ways
/// that is met: `put_in_force` answering [`PutInForce::Overtaken`], and the
/// signature's INSERT meeting the row of a submission at the same epoch that
/// committed first ([`conflict`]).
fn overtaken(epoch: i64) -> String {
    format!(
        "Epoch {epoch} is no longer above the epoch in force and every epoch already put in force for this tenant: another submission went first, and this one stored nothing. Read GET /whitelist/signature: if signature_matches_current_set is true, the whitelist as it now stands is in force; otherwise sign it again above the epoch it reports."
    )
}

/// The 409 of a signature already stored at the submitted epoch, from the
/// state read once the INSERT met it (`None` when it could not be read): the
/// submission was overtaken when its epoch is no longer above the epoch in
/// force and the floor ([`epoch_refusal`], the pre-check's own comparison);
/// otherwise the row was never put in force - a build before 2026-09-27
/// could leave one - and the tenant signs past it.
fn conflict(epoch: i64, after: Option<&Stored>) -> String {
    match after {
        Some(state) if epoch_refusal(epoch, state.in_force()).is_some() => overtaken(epoch),
        Some(_) => format!(
            "A signature at epoch {epoch} is already stored and was never put in force. Sign the whitelist again at epoch {}.",
            epoch.saturating_add(1)
        ),
        None => format!(
            "A signature at epoch {epoch} is already stored, and this submission stored nothing. Read GET /whitelist/signature, then sign again above the epoch it reports."
        ),
    }
}

/// Record the signature, then store it and advance the epoch.
///
/// The entry comes first and nothing is stored without it (2026-09-28: an
/// audit entry is mandatory); until then it followed the transaction,
/// fire-and-forget. Written first, it describes the submission: one then
/// refused 409 or 503 leaves an entry for a set not put in force.
///
/// **One transaction** (since 2026-09-27): the signature, the epoch and -
/// since 2026-10-07 - its floor, or none of them, through
/// `occam_shared::whitelist_gate_two::put_in_force`, which moves the epoch
/// only forward. A slower submission that read the same epoch in force is
/// answered 409 and stores nothing; a row at the same epoch is answered from
/// the state read afterwards ([`conflict`]), never replaced: the table is
/// append-only by grant.
async fn persist_signature(
    state: &AppState,
    tenant_id: Uuid,
    actor: AuditActor,
    epoch: i64,
    signature: &[u8],
    count: i32,
) -> Result<(), Refusal> {
    let unavailable = |what: &'static str| {
        Box::new(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            what,
        ))
    };

    state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: actor.kind,
            actor_id: actor.id,
            action: AuditAction::WhitelistSetSigned,
            enclave_id: None,
            details_plaintext: format!("epoch:{epoch} measurements:{count}").into_bytes(),
        })
        .await
        .map_err(|_| Box::new(crate::rest::audit_unavailable()))?;

    // One transaction: see `policy_signature.rs`, which had the same defect -
    // a different signature at the same epoch answered 200 and dropped,
    // every enrolment then refused (2026-09-27).
    let conflicting = |message: String| {
        Box::new(error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, &message))
    };
    match put_in_force(&state.db, tenant_id, epoch, signature, count).await {
        Ok(PutInForce::InForce) => Ok(()),
        Ok(PutInForce::Overtaken) => Err(conflicting(overtaken(epoch))),
        Err(e) if super::policies::is_unique_violation(&e) => {
            let after = load(state, tenant_id).await.ok();
            Err(conflicting(conflict(epoch, after.as_ref())))
        }
        Err(e) => {
            tracing::error!(error = %e, "whitelist signature not stored");
            Err(unavailable("Could not store the signature; submit it again"))
        }
    }
}

async fn submit_signature(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Json(body): Json<SubmitSignatureRequest>,
) -> impl IntoResponse {
    let tenant_id = match tenant_of(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        body.tenant_id,
    ) {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let bad = |m: String| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &m);

    let stored = match load(&state, tenant_id).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let Some(pubkey) = stored.public_key.as_ref() else {
        return bad(
            "This tenant has no whitelist signing key. Register one with \
             PUT /whitelist/key first."
                .to_owned(),
        );
    };
    if let Some(refusal) = epoch_refusal(body.epoch, stored.in_force()) {
        return bad(refusal);
    }

    let sig = match from_hex(&body.signature, MAX_SIG_LEN, "signature") {
        Ok(s) => s,
        Err(m) => return bad(m),
    };
    let set = match measurements(&state, tenant_id).await {
        Ok(s) => s,
        Err(r) => return *r,
    };

    // Verified against the rows in the table, never against a count the caller
    // supplies: a signature checked against what the client says it signed
    // would check nothing.
    if let Err(e) = verify_set_signature(pubkey, &set_message(tenant_id, body.epoch, &set), &sig) {
        tracing::warn!(tenant_id = %tenant_id, error = %e, "whitelist set signature refused");
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::ValidationFailed,
            "The signature does not verify over the whitelist as it now stands. If a measurement \
             was added or withdrawn since it was produced, sign the current set.",
        );
    }

    let count = i32::try_from(set.len()).unwrap_or(i32::MAX);
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    if let Err(r) = persist_signature(&state, tenant_id, actor, body.epoch, &sig, count).await {
        return *r;
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "epoch": body.epoch,
            "measurement_count": count,
        })),
    )
        .into_response()
}

/// Whether `PUT /whitelist/signature/required` may set `asked` when the
/// tenant's requirement is `required` and a key is (or is not) registered.
/// Only switching it off under a registered key is refused.
const fn may_set_required(required: bool, has_key: bool, asked: bool) -> bool {
    asked || !(required && has_key)
}

/// Body of `PUT /whitelist/signature/required`.
#[derive(Debug, Deserialize)]
pub struct SetRequiredRequest {
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    pub required: bool,
}

async fn set_required(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Json(body): Json<SetRequiredRequest>,
) -> impl IntoResponse {
    let tenant_id = match tenant_of(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        body.tenant_id,
    ) {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let stored = match load(&state, tenant_id).await {
        Ok(s) => s,
        Err(r) => return *r,
    };

    // Once the tenant's key is registered and gate 2 is required, it stays
    // required. Switching it off is exactly what the operator gate 2 resists
    // would do before adding a measurement the tenant never signed; until
    // 2026-09-27 an administrator could. A tenant that wants to approve more
    // signs a set that says so.
    if !may_set_required(stored.require, stored.public_key.is_some(), body.required) {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "Gate 2 stays required for a tenant whose whitelist key is registered: switching it \
             off would let this service approve a measurement the tenant never signed. Sign the \
             set you want instead.",
        );
    }

    // Refused rather than documented. Turning this on with no matching
    // signature refuses every enrolment for the tenant, and the operator would
    // find out from an agent that stopped enrolling.
    if body.required && !signature_holds(&state, tenant_id, &stored).await {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "No signature on record matches the whitelist as it now stands, so requiring one \
             would refuse every enrolment for this tenant. Submit a signature over the current \
             set first: GET /whitelist/signature shows where you are.",
        );
    }

    // The entry before the UPDATE, and no UPDATE without it (2026-09-28).
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
            actor_id: crate::middleware::auth::audit_actor_id(
                identity.as_ref().map(|e| &e.0),
                tenant_ctx.tenant_id,
            ),
            action: AuditAction::WhitelistSignatureRequirement,
            enclave_id: None,
            details_plaintext: format!("required:{}", body.required).into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    if let Err(e) = sqlx::query("UPDATE tenants SET require_signed_whitelist = $1 WHERE id = $2")
        .bind(body.required)
        .bind(tenant_id)
        .execute(&state.db)
        .await
    {
        tracing::error!(error = %e, "whitelist requirement write failed");
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Could not store the setting",
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "require_signed_whitelist": body.required,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod whitelist_hex_tests {
    /// 64 bytes with a two-byte character at an odd offset: the length check
    /// passes, and slicing by byte index used to panic.
    #[test]
    fn a_multibyte_character_is_refused_not_panicked_on() {
        assert!(super::from_hex(&format!("a\u{e9}{}", "a".repeat(61)), 64, "signature").is_err());
    }
}

/// The link a registration adds. INSERT only: `whitelist_keys` is
/// append-only by grant, and a link is never rewritten (audit H2).
const WHITELIST_KEY_INSERT: &str =
    "INSERT INTO whitelist_keys (tenant_id, key_epoch, pubkey, rotation_signature) VALUES ($1, $2, $3, $4)";

#[cfg(test)]
mod key_chain_insert_tests {
    /// Append-only by grant, like the two signature tables: an upsert would
    /// need UPDATE, which the role does not have, and a link must never be
    /// rewritten anyway.
    #[test]
    fn a_whitelist_key_is_inserted_never_upserted() {
        assert!(!super::WHITELIST_KEY_INSERT.contains("ON CONFLICT"));
        let schema = occam_shared::schema_fixture::SCHEMA;
        for role in occam_shared::schema_fixture::grantees(schema, "whitelist_keys") {
            let held = occam_shared::schema_fixture::granted(schema, &role, "whitelist_keys");
            assert!(!held.iter().any(|p| p.starts_with("UPDATE") || p == "DELETE"), "{role}: {held:?}");
        }
        assert!(occam_shared::schema_fixture::granted(schema, "occam_api_gw", "whitelist_keys").contains("INSERT"));
    }
}

/// The recorded floor at the two routes (2026-10-07): which epochs `POST`
/// refuses, what a signature met at its epoch is told, and that `POST`
/// writes only through the one transaction that records it. The
/// signature's INSERT and its test moved with that transaction to
/// `occam_shared::whitelist_gate_two`
/// (`a_whitelist_signature_is_inserted_never_upserted_or_dropped`).
#[cfg(test)]
mod floor_tests {
    use super::{conflict, epoch_refusal, overtaken, Stored};
    use occam_shared::whitelist_gate_two::EpochInForce;

    const fn at(epoch: i64, floor: Option<i64>) -> EpochInForce {
        EpochInForce { epoch, floor }
    }

    /// An epoch is put in force only above the epoch in force and the
    /// recorded floor. Below the floor the refusal names it and the epoch to
    /// sign at; an epoch in force above its floor - put there by a build
    /// before the floor existed - is the bar as before.
    ///
    /// To watch it fail: compare with the epoch in force alone in
    /// `epoch_refusal`.
    #[test]
    fn a_whitelist_epoch_not_above_the_floor_is_refused_naming_it() {
        assert_eq!(epoch_refusal(8, at(7, Some(7))), None);
        assert_eq!(epoch_refusal(8, at(7, None)), None);
        assert_eq!(epoch_refusal(6, at(5, Some(3))), None);
        let replay = epoch_refusal(7, at(7, Some(7))).expect("the epoch in force again");
        assert!(replay.starts_with("epoch must be greater than 7; an older signed set would otherwise replay"), "{replay}");
        let rolled = epoch_refusal(6, at(5, Some(9))).expect("an epoch below the floor");
        assert!(rolled.starts_with("epoch must be greater than 9:"), "{rolled}");
        assert!(rolled.contains("the epoch in force, 5, is below 9"), "{rolled}");
        assert!(rolled.contains("sign it at 10 or above"), "{rolled}");
        assert!(epoch_refusal(9, at(5, Some(9))).is_some(), "the floor itself is not above the floor");
        assert_eq!(epoch_refusal(10, at(5, Some(9))), None);
    }

    /// The state of a tenant whose epoch in force is `epoch`, with `floor`.
    const fn stored(epoch: i64, floor: Option<i64>) -> Stored {
        Stored { public_key: None, key_epoch: 1, set_epoch: epoch, floor, require: true }
    }

    /// A signature met at its own epoch was overtaken when that epoch, or a
    /// later one, is in force or recorded since; only a row at an epoch still
    /// above both was never put in force, and a state that could not be read
    /// claims neither.
    ///
    /// To watch it fail: decide "overtaken" in `conflict` on an epoch in
    /// force above the submitted one alone.
    #[test]
    fn a_whitelist_signature_met_at_its_own_epoch_is_told_it_was_overtaken() {
        assert_eq!(conflict(8, Some(&stored(8, Some(8)))), overtaken(8), "the same-epoch race");
        assert_eq!(conflict(8, Some(&stored(8, None))), overtaken(8), "the race, by a build with no floor");
        assert_eq!(conflict(8, Some(&stored(9, Some(9)))), overtaken(8), "a later epoch went first");
        assert_eq!(conflict(8, Some(&stored(7, Some(8)))), overtaken(8), "the floor went first");
        let stray = conflict(8, Some(&stored(7, Some(7))));
        assert!(stray.starts_with("A signature at epoch 8 is already stored and was never put in force."), "{stray}");
        assert!(stray.ends_with("Sign the whitelist again at epoch 9."), "{stray}");
        let unread = conflict(8, None);
        assert!(!unread.contains("never put in force"), "{unread}");
    }

    /// A key chain that could not be read is the 503 of every other failed
    /// read, and one read whole that does not hold the 409 it always was,
    /// naming the chain's reason (2026-10-07: until then both were the 409).
    ///
    /// To watch it fail: drop the `is_transient` guard from `load_refusal`.
    #[test]
    fn a_key_chain_that_could_not_be_read_is_a_503_and_one_that_does_not_hold_a_409() {
        use occam_shared::whitelist_gate_two::ReadError;
        use occam_shared::whitelist_key_chain::{ChainError, KeyReadError};
        let unread = super::load_refusal(&ReadError::KeyChain(KeyReadError::Query(sqlx::Error::PoolTimedOut)));
        assert_eq!(unread.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let tenant = super::load_refusal(&ReadError::Tenant(sqlx::Error::PoolTimedOut));
        assert_eq!(tenant.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let broken = super::load_refusal(&ReadError::KeyChain(KeyReadError::Chain(ChainError::ColumnDiffers)));
        assert_eq!(broken.status(), axum::http::StatusCode::CONFLICT);
    }

    /// The submission writes only through `put_in_force` - the signature,
    /// the epoch and its floor in one transaction - and only after its audit
    /// entry; and the state is read through `read_tenant`, the read that
    /// carries the floor. A statement of this module's own beside them would
    /// put an epoch in force without its floor, or move it back. The handler
    /// meets no database in this crate's tests, so its text is held; the
    /// transaction itself runs under the grants in
    /// `occam_shared::whitelist_gate_two`'s `pg_integration`.
    ///
    /// To watch it fail: write the epoch in force from `persist_signature`
    /// itself.
    #[test]
    fn the_whitelist_submission_writes_only_through_put_in_force_after_its_entry() {
        let source = include_str!("whitelist_signature.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]").next().expect("the file has code");
        let body = production
            .split("\nasync fn persist_signature(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("persist_signature is in the file");
        let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("persist_signature has no {what}"));
        let audited = at(".require(AuditEntry {");
        let stored = at("put_in_force(&state.db, tenant_id, epoch, signature, count)");
        assert!(audited < stored, "the epoch is put in force before the audit entry");
        assert!(!body.contains("sqlx::query"), "persist_signature writes a statement of its own");
        assert!(!body.contains(".begin()"), "persist_signature opens a transaction of its own");
        assert!(!production.contains("UPDATE tenants SET whitelist_epoch"), "the module moves the epoch itself");
        assert!(production.contains("occam_shared::whitelist_gate_two::read_tenant(&state.db, tenant_id)"));
        assert!(!production.contains("FROM tenants WHERE id"), "the module reads the epoch in force itself");
    }
}

#[cfg(test)]
mod gate_two_toggle_tests {
    use super::may_set_required;

    #[test]
    fn gate_two_cannot_be_switched_off_under_a_registered_key() {
        assert!(!may_set_required(true, true, false));
        assert!(may_set_required(true, true, true));
        assert!(may_set_required(false, true, true));
        assert!(may_set_required(false, true, false));
        assert!(may_set_required(true, false, false));
    }
}
