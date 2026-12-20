//! Core audit log: immutable, HMAC-chained, encrypted entries.
//!
//! Each [`Entry`] forms a tamper-evident chain where every entry's HMAC
//! covers the previous entry's HMAC, creating a hash chain similar to a
//! blockchain. Sensitive details are AES-256-GCM encrypted before storage:
//! since 2026-09-29 locally, under the tenant's audit data key, which OKMS
//! wraps (`details_format = 2`, [`crate::details_envelope`]); before that by
//! one OKMS `encrypt` per entry (`details_format = 1`).
//!
//! SECURITY:
//! - Append-only: the rule `no_update_audit` rewrites an UPDATE to nothing,
//!   and since the schema of 2026-10-05 (written, not yet deployed) the
//!   application role deletes only through `audit_log_purge()`, a whole
//!   tenant's entries at a time, purge records kept. A database superuser
//!   can still remove the newest entries; `verify` detects it only for a
//!   caller that kept an earlier [`ChainHead`] off this database and
//!   presents it (`expected_head`). Until 2026-10-05 the `occam` role itself
//!   held DELETE, nothing named a head, and this line said "no UPDATE or
//!   DELETE" (audit of 2026-10-03).
//! - MAC chain integrity is verifiable at any time - and since 2026-09-19 it
//!   genuinely is: the MAC is `HMAC-SHA256` computed here, under a per-tenant
//!   key OKMS wraps, and not `KMS.encrypt(SHA256(...))`, which returned a
//!   different value every time it was asked the same question. See
//!   [`occam_shared::audit_mac`].
//! - Sensitive details are always encrypted before INSERT.
//! - No sensitive data in plain columns.
//! - The chain key is per-tenant and wrapped under `T_<tid8>_HMAC`; the
//!   database holds only the wrapped form.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use occam_shared::audit_mac::{AuditChainKey, MacScheme, GENESIS_MAC};
use occam_shared::errors::AuditError;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{ActorType, AuditAction, KeyRef};

use crate::details_envelope::{
    self, AuditDataKey, Binding, DetailsFormat, LegacyDetails, Stored,
};

// =============================================================================
// Audit Entry
// =============================================================================

/// A single immutable audit log entry forming part of an HMAC chain.
///
/// SECURITY: The `details` field is always AES-256-GCM encrypted via KMS
/// before storage. The `hmac` field covers all preceding fields plus the
/// previous entry's HMAC to form a tamper-evident chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// Monotonically increasing sequence number (per-tenant).
    pub seq: u64,
    /// Timestamp of entry creation (UTC).
    pub timestamp: DateTime<Utc>,
    /// Tenant that owns this audit entry.
    pub tenant_id: Uuid,
    /// Type of actor that triggered the action.
    pub actor: ActorType,
    /// Opaque identifier of the actor (user ID, agent enclave ID, "system").
    pub actor_id: String,
    /// The audited action.
    pub action: AuditAction,
    /// Related enclave, if applicable.
    pub enclave_id: Option<Uuid>,
    /// Encrypted details: an envelope under the tenant's audit data key
    /// (format 2), or an OKMS JWE (format 1).
    pub details: Vec<u8>,
    /// HMAC of the previous entry in the chain (genesis entry uses `vec![0; 32]`).
    pub prev_hmac: Vec<u8>,
    /// HMAC of this entry computed over all fields including `prev_hmac`.
    pub hmac: Vec<u8>,
    /// Which scheme produced `hmac` - `audit_log.mac_scheme`.
    ///
    /// Carried through export as well as verification: a trail shipped to an
    /// auditor's S3 bucket without this field would give them 32-byte values
    /// and JWE tokens in one column and no way to tell which is which, and
    /// only one of the two can be recomputed.
    pub mac_scheme: i16,
    /// How `details` is sealed - `audit_log.details_format`
    /// ([`DetailsFormat`]). Carried through export for the same reason as
    /// `mac_scheme`: a format-2 blob opens only with the tenant's data key, a
    /// format-1 one only through OKMS.
    pub details_format: i16,
    /// The data key's epoch for a format-2 entry, `None` for format 1.
    pub details_key_epoch: Option<i32>,
}

/// Request to create a new audit entry (received from other CP services).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAuditEntryRequest {
    /// Tenant that owns this audit entry.
    pub tenant_id: Uuid,
    /// Type of actor that triggered the action.
    pub actor: ActorType,
    /// Opaque identifier of the actor.
    pub actor_id: String,
    /// The audited action.
    pub action: AuditAction,
    /// Related enclave, if applicable.
    pub enclave_id: Option<Uuid>,
    /// Plaintext details (will be encrypted before storage).
    ///
    /// SECURITY: This field is transient and MUST NOT be persisted in plaintext.
    pub details_plaintext: Vec<u8>,
}

/// Response after creating an audit entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAuditEntryResponse {
    /// Sequence number assigned to the new entry.
    pub seq: u64,
    /// Timestamp of the entry.
    pub timestamp: DateTime<Utc>,
    /// HMAC of the newly created entry.
    pub hmac: Vec<u8>,
}

/// Decrypted view of an audit entry returned to authorized users.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryView {
    /// Monotonically increasing sequence number.
    pub seq: u64,
    /// Timestamp of entry creation (UTC).
    pub timestamp: DateTime<Utc>,
    /// Tenant that owns this audit entry.
    pub tenant_id: Uuid,
    /// Type of actor that triggered the action.
    pub actor: ActorType,
    /// Opaque identifier of the actor.
    pub actor_id: String,
    /// The audited action.
    pub action: AuditAction,
    /// Related enclave, if applicable.
    pub enclave_id: Option<Uuid>,
    /// Decrypted details (JSON), or the legacy marker when
    /// `details_withheld` - see [`listed_details`].
    pub details: serde_json::Value,
    /// Whether `details` is [`details_envelope::LEGACY_DETAILS_MARKER`] in
    /// place of the entry's details.
    ///
    /// A format-1 row a listing asked not to open
    /// ([`details_envelope::LegacyDetails::Withhold`], since 2026-10-06).
    /// Absent from the JSON when false, so every other answer keeps its
    /// shape; api-gw counts the rows of an export by it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub details_withheld: bool,
    /// HMAC of this entry.
    pub hmac: Vec<u8>,
}

/// The `details` and `details_withheld` of a listed entry.
///
/// `opened` is the entry's plaintext, or `None` for a row the listing
/// withheld ([`details_envelope::withholds`]). Opened details are JSON when
/// they parse as JSON and base64url text otherwise, as listings have always
/// written them; a withheld row's are [`details_envelope::LEGACY_DETAILS_MARKER`],
/// as a JSON string. Both engines build their views through it.
#[must_use]
pub fn listed_details(opened: Option<&[u8]>) -> (serde_json::Value, bool) {
    opened.map_or_else(
        || {
            let marker = details_envelope::LEGACY_DETAILS_MARKER.to_owned();
            (serde_json::Value::String(marker), true)
        },
        |plaintext| {
            let details = serde_json::from_slice(plaintext).unwrap_or_else(|_| {
                serde_json::Value::String(occam_shared::crypto::base64url_encode(plaintext))
            });
            (details, false)
        },
    )
}

/// The `details` and `details_withheld` of an entry whose tenant is deleted
/// and whose encryption key is destroyed in OKMS
/// ([`crate::destroyed_keys`], 2026-10-14): [`crate::destroyed_keys::KEY_DESTROYED_MARKER`]
/// as a JSON string, withheld, so that api-gw counts it with the details
/// A-CSV withholds.
#[must_use]
pub fn listed_key_destroyed() -> (serde_json::Value, bool) {
    let marker = crate::destroyed_keys::KEY_DESTROYED_MARKER.to_owned();
    (serde_json::Value::String(marker), true)
}

/// What a chain verification found.
///
/// Three outcomes, not two. "I recomputed every MAC and they matched" and
/// "I could not recompute these" are different answers, and collapsing them
/// into one boolean is how an unverifiable trail comes to be reported as a
/// verified one - see [`ChainVerdict`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerificationResult {
    /// Whether every entry in range was recomputed and matched.
    ///
    /// `false` covers both a detected break and an entry that could not be
    /// checked at all. `broken_at_seq` and `verdict` say which - a caller
    /// that branches on this field alone gets the fail-closed reading, which
    /// is the correct one to get by accident.
    pub valid: bool,
    /// Entries whose MAC was recomputed and matched.
    ///
    /// Excludes entries that could not be checked. It used to be derived
    /// from `seq - 1`, which is not a count of anything once a chain has
    /// gaps.
    pub entries_verified: u64,
    /// Entries whose MAC could not be recomputed, and so were not verified.
    ///
    /// Non-zero means the trail predates the 2026-09-19 MAC scheme, or was
    /// written by a build this one does not know. Those entries are neither
    /// proven intact nor proven tampered.
    pub entries_unverifiable: u64,
    /// Sequence number of the first broken entry, if any.
    ///
    /// `None` with `valid: false` means nothing was found broken - only
    /// unverifiable. That distinction is the whole reason this field is an
    /// `Option` rather than a sentinel.
    pub broken_at_seq: Option<u64>,
    /// The entry the walk started from, when the caller asked for one
    /// (`from_seq`). Its link to what came before is **not** checked: the
    /// verdict says the chain is intact from this entry on, and nothing about
    /// the entries before it. `None`: walked from the start of the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_at_seq: Option<u64>,
    /// The tenant's newest entry when the walk ran - what to keep off this
    /// database and present later as `expected_head` ([`ChainHead`]).
    /// `None` for a tenant with no entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<ChainHead>,
    /// What became of the head the caller presented, when it presented one.
    /// `missing` and `differs` make the verdict `broken`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_head: Option<ExpectedHead>,
    /// Whether the walk reached the end of the range asked for (the chain's
    /// end, or `to_seq`) - S-AUDWALK, 2026-11-10. `false`: it stopped after
    /// one page of at most 10,000 entries, `valid` is `false` whatever the
    /// page's verdict, and the next page starts at `next_from_seq` with
    /// `expected_prev_hmac` = `last_hmac`. Until then a chain longer than
    /// that was refused whole, so only its newest 10,000 entries (with
    /// `from_seq`) could ever be checked.
    #[serde(default = "complete_by_default")]
    pub complete: bool,
    /// The `seq` the next page starts at, when `complete` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_from_seq: Option<u64>,
    /// The last entry the walk read without finding a break: its `seq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    /// That entry's stored MAC, base64url without padding: what the next
    /// page is anchored on (`expected_prev_hmac`). `None` on a break.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hmac: Option<String>,
    /// The verdict, for a caller that wants the three-way answer.
    pub verdict: ChainVerdict,
    /// Human-readable message.
    pub message: String,
}

/// An answer read without `complete` is a whole walk: every engine before
/// S-AUDWALK refused a chain it could not walk to the end.
const fn complete_by_default() -> bool {
    true
}

/// The range one verification walks (S-AUDWALK, 2026-11-10).
///
/// `from_seq` alone: the first entry's `prev_hmac` is taken as given and the
/// answer says so (`anchored_at_seq`). With `expected_prev_hmac` (the
/// previous page's `last_hmac`), the first entry must link to it, as every
/// later entry links to the one before: a page chained onto the previous
/// one's last MAC is verified as if the walk had never stopped. `to_seq`
/// bounds the walk; at most one page is walked either way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalkRange {
    /// The first entry walked, `None` for the start of the chain.
    pub from_seq: Option<u64>,
    /// The last entry walked, `None` for the end of the chain.
    pub to_seq: Option<u64>,
    /// The MAC the first entry's `prev_hmac` must equal.
    pub expected_prev_hmac: Option<Vec<u8>>,
}

impl WalkRange {
    /// Why the range cannot be walked, or `None`: `expected_prev_hmac`
    /// needs `from_seq` (the start of a chain links to genesis), and
    /// `to_seq` may not precede `from_seq`.
    #[must_use]
    pub fn problem(&self) -> Option<&'static str> {
        if self.expected_prev_hmac.is_some() && self.from_seq.is_none() {
            return Some("expected_prev_hmac needs from_seq: a walk from the start links to genesis");
        }
        if self.expected_prev_hmac.as_ref().is_some_and(Vec::is_empty) {
            return Some("expected_prev_hmac is empty");
        }
        if let (Some(from), Some(to)) = (self.from_seq, self.to_seq) {
            if to < from {
                return Some("to_seq precedes from_seq");
            }
        }
        None
    }
}

/// The three answers a chain verification can give.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainVerdict {
    /// Every entry was recomputed and matched. The trail is intact.
    Intact,
    /// An entry did not match, or did not link to its predecessor. Something
    /// edited the table.
    Broken,
    /// Nothing was found broken, but some entries could not be checked.
    ///
    /// Not a pass. The entries carry a MAC this build cannot recompute -
    /// a JWE token from the pre-2026-09-19 scheme, or a scheme number from a
    /// future one - so the honest report is "cannot verify", and saying so is
    /// the point of this variant existing.
    Unverifiable,
}

/// The newest entry of a tenant's chain: its `seq` and its MAC, base64url
/// without padding.
///
/// What a caller records OFF this database to detect, later, that entries
/// were removed from the end of the chain (2026-10-05, audit of 2026-10-03).
/// A chain shows an entry edited or removed from the middle - each MAC covers
/// its predecessor's - and cannot show one removed from the end: nothing
/// follows the newest entry to break. The MAC is computed under the tenant's
/// chain key, which only this service can unwrap through OKMS, so a head
/// cannot be made up to match a row somebody wrote; presented again
/// (`expected_head` on `POST /api/v1/audit/verify`), it is either still
/// there, removed by a recorded purge, or gone - whoever removed it, the
/// database's superuser included, who bypasses every grant.
///
/// What it does NOT show: entries written after the head was taken and then
/// removed, as long as the kept entry itself stays. A head covers removals
/// back to it, so the window is "since the previous head kept": a caller
/// keeps the new head at every check and presents the previous one. And a
/// head on a `mac_scheme = 1` entry is judged on byte equality of its stored
/// MAC alone ([`judge_expected_head`] with `recomputes = None`), which anyone
/// who can `SELECT` the table can read: a legacy row deleted and re-inserted
/// with the same MAC passes. Such a head needs `verify_legacy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    /// The entry's sequence number.
    pub seq: u64,
    /// The entry's MAC (`audit_log.hmac`), base64url without padding.
    pub hmac: String,
}

impl ChainHead {
    /// The head naming the entry `seq` with MAC `mac`.
    #[must_use]
    pub fn of(seq: u64, mac: &[u8]) -> Self {
        Self {
            seq,
            hmac: occam_shared::crypto::base64url_encode(mac),
        }
    }

    /// The MAC's bytes.
    ///
    /// # Errors
    ///
    /// The reason, when `hmac` is not base64url or is empty.
    pub fn mac(&self) -> Result<Vec<u8>, String> {
        let mac = occam_shared::crypto::base64url_decode(&self.hmac)
            .map_err(|e| format!("expected_head.hmac is not base64url: {e}"))?;
        if mac.is_empty() {
            return Err("expected_head.hmac is empty".to_owned());
        }
        Ok(mac)
    }
}

/// What became of a head the caller kept ([`ChainHead`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedHead {
    /// The entry is there, with the MAC the caller kept, and its MAC
    /// recomputes - or it predates the recomputable scheme, and then only
    /// the stored bytes were compared (see [`ChainHead`]).
    Matched,
    /// The entry is gone, and a purge record written with the tenant's chain
    /// key follows it: an administrator's purge removed it. Not a break.
    Purged,
    /// The entry is gone and no purge was recorded after it: entries were
    /// removed from the end of the chain. A break.
    Missing,
    /// An entry has that `seq` and another MAC, or a MAC that no longer
    /// recomputes: it was rewritten. A break.
    Differs,
}

/// The verdict on a kept head, from what the database holds at its `seq`.
///
/// `stored`: the row's MAC and whether it recomputes (`None`: a scheme this
/// build cannot recompute). `purged_after`: a genuine purge record follows
/// `seq`. One function, so the engine and its tests read one rule.
#[must_use]
pub fn judge_expected_head(
    kept_mac: &[u8],
    stored: Option<(&[u8], Option<bool>)>,
    purged_after: bool,
) -> ExpectedHead {
    match stored {
        Some((mac, recomputes)) if mac == kept_mac && recomputes != Some(false) => {
            ExpectedHead::Matched
        }
        Some(_) => ExpectedHead::Differs,
        None if purged_after => ExpectedHead::Purged,
        None => ExpectedHead::Missing,
    }
}

/// `result` with the verdict on the head the caller kept at `seq`.
///
/// A missing or rewritten head turns any verdict into a break at `seq`
/// (unless the walk already broke earlier, which stays the first break);
/// a purged one only says so in the message.
#[must_use]
pub fn apply_expected_head(
    mut result: ChainVerificationResult,
    seq: u64,
    found: ExpectedHead,
) -> ChainVerificationResult {
    result.expected_head = Some(found);
    let note = match found {
        ExpectedHead::Matched => return result,
        ExpectedHead::Purged => {
            format!("the entry {seq} you kept as the head was removed by a purge recorded after it")
        }
        ExpectedHead::Missing => format!(
            "the entry {seq} you kept as the head is gone and no purge was recorded after it: \
             entries were removed from the end of the chain"
        ),
        ExpectedHead::Differs => format!(
            "the entry {seq} you kept as the head no longer carries the MAC you kept: it was rewritten"
        ),
    };
    if found != ExpectedHead::Purged {
        result.valid = false;
        result.verdict = ChainVerdict::Broken;
        result.broken_at_seq = Some(result.broken_at_seq.map_or(seq, |b| b.min(seq)));
    }
    result.message = format!("{}; {note}", result.message);
    result
}

/// Query parameters for listing audit entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListQuery {
    /// Tenant to query, or `None` for every tenant.
    ///
    /// `None` exists for the admin fleet view: the dashboard's audit
    /// page showed nothing whatever because it was scoped to the
    /// caller's own tenant, and an admin token carries the system
    /// tenant, which has no entries. Every row is still decrypted with
    /// its **own** tenant's key - see `list_entries`.
    pub tenant_id: Option<Uuid>,
    /// Offset for pagination.
    pub offset: Option<u64>,
    /// Limit for pagination (max 1000).
    pub limit: Option<u64>,
    /// Filter by action type.
    pub action: Option<AuditAction>,
    /// Filter by actor type.
    pub actor: Option<ActorType>,
    /// Filter by enclave ID.
    pub enclave_id: Option<Uuid>,
    /// Filter entries after this timestamp.
    pub after: Option<DateTime<Utc>>,
    /// Filter entries before this timestamp.
    pub before: Option<DateTime<Utc>>,
    /// Only the entries whose `seq` is below this one: the cursor of a walk
    /// newest first, which reads one page of the index whatever the depth,
    /// where `offset` reads and drops every entry above it. api-gw's
    /// `export.csv` walks this way since 2026-12-20: by `offset`, with the
    /// count of every page, an export of a tenant holding a million
    /// attestation entries outlived the SDK's 30 s.
    #[serde(default)]
    pub before_seq: Option<u64>,
    /// Whether format-1 rows are opened through OKMS or listed with the
    /// legacy marker ([`LegacyDetails`]). Not a filter: the same rows are
    /// listed either way, and `total` counts them all.
    #[serde(default)]
    pub legacy_details: LegacyDetails,
}

// =============================================================================
// HMAC Computation
// =============================================================================

/// Builds the canonical byte buffer for HMAC computation over an audit entry.
///
/// The buffer contains: `seq || timestamp || tenant_id || actor || action
/// || enclave_id || details_enc || prev_hmac`, all in a deterministic
/// binary format.
///
/// SECURITY: The ordering and encoding MUST remain stable across versions.
/// Any change would break chain verification for existing entries.
// Eight arguments against clippy's seven. They are the eight fields the HMAC
// commits to, in a fixed order that must not change: a params struct would
// let a caller reorder its initialisers and silently produce a different
// message for the same entry.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_hmac_message(
    seq: u64,
    timestamp: &DateTime<Utc>,
    tenant_id: Uuid,
    actor: &ActorType,
    action: &AuditAction,
    enclave_id: Option<Uuid>,
    details_enc: &[u8],
    prev_hmac: &[u8],
) -> Vec<u8> {
    hmac_message(seq, timestamp, tenant_id, actor, None, action, enclave_id, details_enc, prev_hmac)
}

/// The message of [`MacScheme::HmacSha256ActorId`] (S-AUDACTOR, 2026-11-10):
/// [`build_hmac_message`]'s, with `u32_be(len) ‖ actor_id` right after the
/// actor type. Schemes 1 and 2 did not cover `actor_id`, so a database writer
/// could change who an entry names without breaking the chain.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_hmac_message_v3(
    seq: u64,
    timestamp: &DateTime<Utc>,
    tenant_id: Uuid,
    actor: &ActorType,
    actor_id: &str,
    action: &AuditAction,
    enclave_id: Option<Uuid>,
    details_enc: &[u8],
    prev_hmac: &[u8],
) -> Vec<u8> {
    hmac_message(seq, timestamp, tenant_id, actor, Some(actor_id), action, enclave_id, details_enc, prev_hmac)
}

/// The message a stored entry's MAC covers under `scheme`: the one choice
/// between the two layouts, for the writers and the verifiers alike.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn hmac_message_for(
    scheme: MacScheme,
    seq: u64,
    timestamp: &DateTime<Utc>,
    tenant_id: Uuid,
    actor: &ActorType,
    actor_id: &str,
    action: &AuditAction,
    enclave_id: Option<Uuid>,
    details_enc: &[u8],
    prev_hmac: &[u8],
) -> Vec<u8> {
    let actor_id = scheme.covers_actor_id().then_some(actor_id);
    hmac_message(seq, timestamp, tenant_id, actor, actor_id, action, enclave_id, details_enc, prev_hmac)
}

/// The stored spellings of an actor type and an action read back, or `None`
/// when either is not one this build knows (S-AUDACTOR): such a row's MAC is
/// never recomputed over a stand-in value, it fails verification.
#[must_use]
pub fn parse_actor_and_action(actor_type: &str, action: &str) -> Option<(ActorType, AuditAction)> {
    let actor = serde_json::from_value(serde_json::Value::String(actor_type.to_owned())).ok()?;
    let action = serde_json::from_value(serde_json::Value::String(action.to_owned())).ok()?;
    Some((actor, action))
}

#[allow(clippy::too_many_arguments)]
fn hmac_message(
    seq: u64,
    timestamp: &DateTime<Utc>,
    tenant_id: Uuid,
    actor: &ActorType,
    actor_id: Option<&str>,
    action: &AuditAction,
    enclave_id: Option<Uuid>,
    details_enc: &[u8],
    prev_hmac: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);

    // seq: 8 bytes big-endian
    buf.extend_from_slice(&seq.to_be_bytes());

    // timestamp: ISO 8601 string bytes (deterministic via chrono)
    let ts_str = timestamp.to_rfc3339();
    let ts_bytes = ts_str.as_bytes();
    buf.extend_from_slice(&u32_len(ts_bytes.len()).to_be_bytes());
    buf.extend_from_slice(ts_bytes);

    // tenant_id: 16 bytes
    buf.extend_from_slice(tenant_id.as_bytes());

    // actor: string representation
    let actor_str = actor.to_string();
    let actor_bytes = actor_str.as_bytes();
    buf.extend_from_slice(&u32_len(actor_bytes.len()).to_be_bytes());
    buf.extend_from_slice(actor_bytes);

    // actor_id: length-prefixed, scheme 3 only (S-AUDACTOR).
    if let Some(actor_id) = actor_id {
        buf.extend_from_slice(&u32_len(actor_id.len()).to_be_bytes());
        buf.extend_from_slice(actor_id.as_bytes());
    }

    // action: string representation
    let action_str = action.to_string();
    let action_bytes = action_str.as_bytes();
    buf.extend_from_slice(&u32_len(action_bytes.len()).to_be_bytes());
    buf.extend_from_slice(action_bytes);

    // enclave_id: 1 byte presence flag + optional 16 bytes
    match enclave_id {
        Some(id) => {
            buf.push(1);
            buf.extend_from_slice(id.as_bytes());
        }
        None => {
            buf.push(0);
        }
    }

    // details_enc: length-prefixed ciphertext
    buf.extend_from_slice(&u32_len(details_enc.len()).to_be_bytes());
    buf.extend_from_slice(details_enc);

    // prev_hmac: 32 bytes
    buf.extend_from_slice(prev_hmac);

    buf
}

/// Logs why an entry's details could not be opened, and says so.
fn details_refused<E: std::error::Error + Send + Sync + 'static>(entry: &Entry, e: E) -> AuditError {
    tracing::error!(tenant_id = %entry.tenant_id, seq = entry.seq, error = %e, "Failed to decrypt audit entry details");
    AuditError::EncryptionFailed(Box::new(e))
}

/// Safely converts a `usize` length to `u32` for canonical encoding.
///
/// # Panics
///
/// Panics if the length exceeds `u32::MAX`. In practice, audit entry
/// fields are always well under this limit.
fn u32_len(len: usize) -> u32 {
    u32::try_from(len).expect("Field length exceeds u32::MAX")
}

// =============================================================================
// Audit Log Engine
// =============================================================================

/// The core audit log engine that creates HMAC-chained, encrypted entries.
///
/// This struct manages the append-only audit log for a multi-tenant system.
/// Each tenant has an independent HMAC chain. The engine delegates all
/// cryptographic operations (HMAC, AES-256-GCM encryption/decryption)
/// to the KMS via the [`KmsClient`] trait.
///
/// SECURITY:
/// - All details are encrypted via KMS before any persistence.
/// - HMAC chaining ensures tamper evidence.
/// - The engine holds a mutex per operation to guarantee monotone sequencing.
pub struct AuditLogEngine<K: KmsClient> {
    /// KMS client for cryptographic operations.
    kms: Arc<K>,
    /// Mutex guarding entry creation to ensure strict sequencing.
    ///
    /// In production this would be replaced by database-level serialization
    /// (e.g., `SELECT ... FOR UPDATE` on the tenant's last entry).
    write_lock: Mutex<()>,
    /// In-memory store for entries (replaced by PostgreSQL in production).
    store: Mutex<Vec<Entry>>,
    /// Per-tenant chain keys, generated on first use and never persisted.
    ///
    /// The persistent engine wraps these with OKMS and stores them in
    /// `audit_chain_keys`; this one has nowhere to put them, which is
    /// consistent with having nowhere to put the entries either. A key here
    /// dies with the process, exactly as the entries it MACs do.
    chain_keys: Mutex<std::collections::HashMap<Uuid, Arc<AuditChainKey>>>,
    /// Per-tenant audit data keys, generated on first use and never
    /// persisted, for the same reason as `chain_keys`.
    data_keys: Mutex<std::collections::HashMap<(Uuid, u32), Arc<AuditDataKey>>>,
}

impl<K: KmsClient> AuditLogEngine<K> {
    /// Creates a new audit log engine backed by the given KMS client.
    #[must_use]
    pub fn new(kms: Arc<K>) -> Self {
        Self {
            kms,
            write_lock: Mutex::new(()),
            store: Mutex::new(Vec::new()),
            chain_keys: Mutex::new(std::collections::HashMap::new()),
            data_keys: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The data key for a tenant and a key epoch, generated on first use.
    ///
    /// # Errors
    ///
    /// [`AuditError::EncryptionFailed`] if the system has no entropy.
    async fn data_key(&self, tenant_id: Uuid, key_epoch: u32) -> Result<Arc<AuditDataKey>, AuditError> {
        let mut keys = self.data_keys.lock().await;
        if let Some(key) = keys.get(&(tenant_id, key_epoch)) {
            return Ok(Arc::clone(key));
        }
        let key = Arc::new(
            AuditDataKey::generate().map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?,
        );
        keys.insert((tenant_id, key_epoch), Arc::clone(&key));
        drop(keys);
        Ok(key)
    }

    /// An entry's details in the clear, whichever format they are in - the
    /// same [`details_envelope::classify`] the persistent engine reads rows
    /// with.
    async fn open_details(&self, entry: &Entry) -> Result<occam_shared::types::SecretBytes, AuditError> {
        match details_envelope::classify(entry.details_format, entry.details_key_epoch, &entry.details)
            .map_err(|e| details_refused(entry, e))?
        {
            Stored::DataKey { key_epoch, blob } => {
                let key = self.data_key(entry.tenant_id, key_epoch).await?;
                let binding = Binding { tenant_id: entry.tenant_id, key_epoch, seq: entry.seq };
                details_envelope::open(&key, &binding, blob).map_err(|e| details_refused(entry, e))
            }
            Stored::Okms(blob) => self
                .kms
                .decrypt(&KeyRef::tenant_encryption(entry.tenant_id), blob)
                .await
                .map_err(|e| details_refused(entry, e)),
        }
    }

    /// The chain key for a tenant, generated on first use.
    ///
    /// # Errors
    ///
    /// [`AuditError::EncryptionFailed`] if the system has no entropy.
    async fn chain_key(&self, tenant_id: Uuid) -> Result<Arc<AuditChainKey>, AuditError> {
        let mut keys = self.chain_keys.lock().await;
        if let Some(key) = keys.get(&tenant_id) {
            return Ok(Arc::clone(key));
        }
        let key = Arc::new(
            AuditChainKey::generate().map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?,
        );
        keys.insert(tenant_id, Arc::clone(&key));
        drop(keys);
        Ok(key)
    }

    /// Creates a new audit entry, encrypts its details, computes the HMAC
    /// chain, and appends it to the log.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::EncryptionFailed`] if KMS encryption fails.
    /// Returns [`AuditError::EncryptionFailed`] if HMAC computation fails.
    pub async fn create_entry(
        &self,
        request: &CreateAuditEntryRequest,
    ) -> Result<CreateAuditEntryResponse, AuditError> {
        let _guard = self.write_lock.lock().await;

        // 1. Determine seq and prev_hmac from the last entry for this tenant.
        let store = self.store.lock().await;
        let last_entry = store
            .iter()
            .rev()
            .find(|e| e.tenant_id == request.tenant_id);

        let seq = last_entry.map_or(1, |e| e.seq + 1);
        let prev_hmac = last_entry.map_or_else(|| GENESIS_MAC.to_vec(), |e| e.hmac.clone());
        drop(store);

        // 2. Seal the details under the tenant's data key, bound to the seq -
        // the format `PgAuditLogEngine` writes, through the same module. No
        // KMS call: this engine's keys, like its entries, live in memory.
        // The key epoch the seq falls in (S-AUDKEYROT), as the persistent
        // engine chooses it.
        let key_epoch = details_envelope::key_epoch_for_seq(seq).ok_or_else(|| {
            AuditError::EncryptionFailed(Box::new(std::io::Error::other("no key epoch for this seq")))
        })?;
        let binding = Binding {
            tenant_id: request.tenant_id,
            key_epoch,
            seq,
        };
        let details_enc = details_envelope::seal(
            &*self.data_key(request.tenant_id, key_epoch).await?,
            &binding,
            &request.details_plaintext,
        )
        .map_err(|e| {
            tracing::error!(tenant_id = %request.tenant_id, "Failed to seal audit details");
            AuditError::EncryptionFailed(Box::new(e))
        })?;

        // 3. Build the canonical message and MAC it locally.
        //
        // The message format is unchanged - `build_hmac_message` still writes
        // the same bytes it always did - because only the MAC function moved.
        // Changing both at once would make an old entry unverifiable for two
        // reasons rather than one, and there would be no way to tell them
        // apart afterwards.
        // Since S-AUDACTOR (2026-11-10) the message covers `actor_id` too
        // (scheme 3, `MacScheme::CURRENT`).
        let timestamp = Utc::now();
        let hmac_msg = build_hmac_message_v3(
            seq,
            &timestamp,
            request.tenant_id,
            &request.actor,
            &request.actor_id,
            &request.action,
            request.enclave_id,
            &details_enc,
            &prev_hmac,
        );

        let hmac_vec = self
            .chain_key(request.tenant_id)
            .await?
            .mac_with(MacScheme::CURRENT, &hmac_msg)
            .ok_or_else(|| AuditError::EncryptionFailed(Box::new(std::io::Error::other("the current MAC scheme is not recomputable"))))?
            .to_vec();

        // 4. Assemble the entry.
        let entry = Entry {
            seq,
            timestamp,
            tenant_id: request.tenant_id,
            actor: request.actor.clone(),
            actor_id: request.actor_id.clone(),
            action: request.action.clone(),
            enclave_id: request.enclave_id,
            details: details_enc,
            prev_hmac,
            hmac: hmac_vec,
            mac_scheme: MacScheme::CURRENT.as_i16(),
            details_format: DetailsFormat::DataKey.as_i16(),
            details_key_epoch: Some(i32::try_from(key_epoch).unwrap_or(i32::MAX)),
        };

        tracing::info!(
            tenant_id = %entry.tenant_id,
            seq = entry.seq,
            action = %entry.action,
            actor = %entry.actor,
            "Audit entry created"
        );

        let response = CreateAuditEntryResponse {
            seq: entry.seq,
            timestamp: entry.timestamp,
            hmac: entry.hmac.clone(),
        };

        // 5. Append to store.
        self.store.lock().await.push(entry);

        Ok(response)
    }

    /// Lists audit entries for a tenant, decrypting details on-the-fly.
    ///
    /// SECURITY: with `query.tenant_id` set, only that tenant's entries are
    /// returned. `None` is the admin fleet view and returns every tenant's
    /// entries; the caller is responsible for having established that the
    /// caller is an administrator (`rest::scope::listing_scope` in api-gw is
    /// the only place allowed to decide it). Each entry is decrypted with
    /// its own tenant's key: a format-1 entry costs one KMS call, a format-2
    /// one none - and a format-1 entry of a query that withholds them
    /// (`legacy_details`, [`details_envelope::withholds`]) none either: it is
    /// listed with the marker, unopened.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] if decryption fails.
    #[allow(clippy::cast_possible_truncation)]
    pub async fn list_entries(&self, query: &ListQuery) -> Result<Vec<EntryView>, AuditError> {
        let store = self.store.lock().await;

        // No single key here: with `tenant_id: None` the entries span
        // every tenant, and each one is encrypted under its own. The key
        // is therefore derived per entry below, exactly as `pg_engine`
        // does it. Hoisting it back out of the loop would decrypt one
        // tenant's rows with another tenant's key.

        let limit = query.limit.unwrap_or(100).min(1000) as usize;
        let offset = query.offset.unwrap_or(0) as usize;

        // Cloned out so the store lock is released before the KMS round
        // trips below: holding it across them would stall every writer for
        // the length of a page of decryptions.
        let filtered: Vec<Entry> = store
            .iter()
            .filter(|e| query.tenant_id.is_none_or(|t| e.tenant_id == t))
            .filter(|e| {
                query
                    .action
                    .as_ref()
                    .is_none_or(|action| e.action == *action)
            })
            .filter(|e| query.actor.as_ref().is_none_or(|actor| e.actor == *actor))
            .filter(|e| {
                query
                    .enclave_id
                    .is_none_or(|eid| e.enclave_id == Some(eid))
            })
            .filter(|e| query.after.is_none_or(|after| e.timestamp > after))
            .filter(|e| query.before.is_none_or(|before| e.timestamp < before))
            .filter(|e| query.before_seq.is_none_or(|b| e.seq < b))
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();
        drop(store);

        let mut views = Vec::with_capacity(filtered.len());

        for entry in &filtered {
            // A format-1 entry the listing asked to withhold is not opened:
            // no KMS call, the marker for details (`listed_details`).
            let withheld = details_envelope::withholds(
                query.legacy_details,
                entry.details_format,
                entry.details_key_epoch,
                &entry.details,
            );
            let opened = if withheld { None } else { Some(self.open_details(entry).await?) };
            let (details, details_withheld) =
                listed_details(opened.as_ref().map(occam_shared::types::SecretBytes::as_bytes));

            views.push(EntryView {
                seq: entry.seq,
                timestamp: entry.timestamp,
                tenant_id: entry.tenant_id,
                actor: entry.actor.clone(),
                actor_id: entry.actor_id.clone(),
                action: entry.action.clone(),
                enclave_id: entry.enclave_id,
                details,
                details_withheld,
                hmac: entry.hmac.clone(),
            });
        }

        Ok(views)
    }

    /// Verifies the MAC chain for an entire tenant's audit log.
    ///
    /// Walks the entries in sequence order and, for each:
    /// 1. checks `entry.prev_hmac` against the previous entry's `entry.hmac`;
    /// 2. recomputes the MAC locally and compares it in constant time.
    ///
    /// No KMS call happens in the loop - the chain key is derived once - so
    /// the cost is linear in local hashing, not in HTTPS round trips.
    ///
    /// # Errors
    ///
    /// [`AuditError::EncryptionFailed`] if no chain key can be obtained.
    /// A tenant with no entries has an intact chain.
    ///
    /// Lifted out of `verify_chain` on 2026-09-19, which was three lines over
    /// the hundred-line limit. Worth its own name anyway: "no entries" and
    /// "every entry checked out" are the same verdict and different facts, and
    /// an operator reading `entries_verified: 0` should be able to tell which
    /// one they are looking at from the message.
    /// The result of a walk that stopped at `seq`, the first entry whose
    /// link or MAC did not hold.
    fn broken_chain(seq: u64, verified: u64, unverifiable: u64, why: &str) -> ChainVerificationResult {
        ChainVerificationResult {
            anchored_at_seq: None,
            head: None,
            expected_head: None,
            complete: true,
            next_from_seq: None,
            last_seq: None,
            last_hmac: None,
            valid: false,
            entries_verified: verified,
            entries_unverifiable: unverifiable,
            broken_at_seq: Some(seq),
            verdict: ChainVerdict::Broken,
            message: format!("chain broken at seq {seq}: {why}"),
        }
    }

    fn empty_chain_is_intact() -> ChainVerificationResult {
        ChainVerificationResult {
            anchored_at_seq: None,
            head: None,
            expected_head: None,
            complete: true,
            next_from_seq: None,
            last_seq: None,
            last_hmac: None,
            valid: true,
            entries_verified: 0,
            entries_unverifiable: 0,
            broken_at_seq: None,
            verdict: ChainVerdict::Intact,
            message: "No entries for this tenant".to_string(),
        }
    }

    pub async fn verify_chain(
        &self,
        tenant_id: Uuid,
    ) -> Result<ChainVerificationResult, AuditError> {
        let store = self.store.lock().await;
        let entries: Vec<Entry> = store
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect();
        drop(store);

        if entries.is_empty() {
            return Ok(Self::empty_chain_is_intact());
        }

        let key = self.chain_key(tenant_id).await?;
        let mut expected_prev_hmac: Vec<u8> = GENESIS_MAC.to_vec();
        let mut verified: u64 = 0;
        let mut unverifiable: u64 = 0;

        for entry in &entries {
            if entry.prev_hmac != expected_prev_hmac {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    seq = entry.seq,
                    "audit chain broken: prev_hmac does not match the previous entry"
                );
                return Ok(Self::broken_chain(
                    entry.seq,
                    verified,
                    unverifiable,
                    "prev_hmac does not match previous entry",
                ));
            }

            // An entry MACed under a scheme this build cannot recompute is
            // counted as unverifiable and NOT as verified. Reporting it as
            // verified would be the silent pass this whole change exists to
            // remove.
            if let Some(scheme) = MacScheme::from_i16(entry.mac_scheme).filter(|s| s.is_recomputable()) {
                let hmac_msg = hmac_message_for(
                    scheme,
                    entry.seq,
                    &entry.timestamp,
                    entry.tenant_id,
                    &entry.actor,
                    &entry.actor_id,
                    &entry.action,
                    entry.enclave_id,
                    &entry.details,
                    &entry.prev_hmac,
                );
                if key.matches_with(scheme, &hmac_msg, &entry.hmac) {
                    verified += 1;
                } else {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        seq = entry.seq,
                        "audit chain broken: recomputed MAC does not match the stored one"
                    );
                    return Ok(Self::broken_chain(
                        entry.seq,
                        verified,
                        unverifiable,
                        "recomputed MAC does not match (entry edited)",
                    ));
                }
            } else {
                unverifiable += 1;
            }

            expected_prev_hmac.clone_from(&entry.hmac);
        }

        let verdict = if unverifiable == 0 {
            ChainVerdict::Intact
        } else {
            ChainVerdict::Unverifiable
        };
        tracing::info!(
            tenant_id = %tenant_id,
            entries_verified = verified,
            entries_unverifiable = unverifiable,
            "audit chain walked"
        );

        let last = entries.last();
        Ok(ChainVerificationResult {
            anchored_at_seq: None,
            head: None,
            expected_head: None,
            complete: true,
            next_from_seq: None,
            last_seq: last.map(|e| e.seq),
            last_hmac: last.map(|e| occam_shared::crypto::base64url_encode(&e.hmac)),
            valid: unverifiable == 0,
            entries_verified: verified,
            entries_unverifiable: unverifiable,
            broken_at_seq: None,
            verdict,
            message: if unverifiable == 0 {
                format!("all {verified} entries recomputed and matched")
            } else {
                format!(
                    "{verified} entries recomputed and matched; {unverifiable} could not be verified - MACed before the scheme changed on 2026-09-19, so their MAC is a KMS ciphertext and not a function of the entry"
                )
            },
        })
    }

    /// Returns the raw (encrypted) entries for a tenant, used by the export
    /// module to stream entries to external storage.
    ///
    /// SECURITY: Entries are returned with encrypted details. The export
    /// destination receives ciphertext only.
    pub async fn get_raw_entries(&self, tenant_id: Uuid) -> Vec<Entry> {
        let store = self.store.lock().await;
        store
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect()
    }
}

#[async_trait::async_trait]
impl<K: KmsClient + 'static> crate::export::AuditExporter for AuditLogEngine<K> {
    async fn get_raw_entries(&self, tenant_id: Uuid) -> Result<Vec<Entry>, AuditError> {
        Ok(self.get_raw_entries(tenant_id).await)
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::MockKmsClient;

    /// Helper to create a test engine with the mock KMS.
    fn test_engine() -> AuditLogEngine<MockKmsClient> {
        AuditLogEngine::new(Arc::new(MockKmsClient::new()))
    }

    /// Helper to create a basic audit entry request.
    fn sample_request(tenant_id: Uuid) -> CreateAuditEntryRequest {
        CreateAuditEntryRequest {
            tenant_id,
            actor: ActorType::System,
            actor_id: "test-system".to_string(),
            action: AuditAction::AttestationCompleted,
            enclave_id: Some(Uuid::new_v4()),
            details_plaintext: br#"{"mrenclave":"abc123","result":"pass"}"#.to_vec(),
        }
    }

    // =========================================================================
    // HMAC chain computation tests
    // =========================================================================

    #[test]
    fn test_build_hmac_message_deterministic() {
        let timestamp = Utc::now();
        let tenant_id = Uuid::nil();
        let actor = ActorType::Admin;
        let action = AuditAction::PolicyCreated;
        let enclave_id = Some(Uuid::nil());
        let details = b"encrypted_data";
        let prev_hmac = vec![0u8; 32];

        let msg1 = build_hmac_message(
            1, &timestamp, tenant_id, &actor, &action, enclave_id, details, &prev_hmac,
        );
        let msg2 = build_hmac_message(
            1, &timestamp, tenant_id, &actor, &action, enclave_id, details, &prev_hmac,
        );

        assert_eq!(msg1, msg2, "HMAC message must be deterministic");
    }

    #[test]
    fn test_build_hmac_message_changes_with_seq() {
        let timestamp = Utc::now();
        let tenant_id = Uuid::nil();
        let actor = ActorType::System;
        let action = AuditAction::AttestationCompleted;
        let prev_hmac = vec![0u8; 32];

        let msg1 = build_hmac_message(
            1, &timestamp, tenant_id, &actor, &action, None, b"data", &prev_hmac,
        );
        let msg2 = build_hmac_message(
            2, &timestamp, tenant_id, &actor, &action, None, b"data", &prev_hmac,
        );

        assert_ne!(msg1, msg2, "Different seq must produce different messages");
    }

    #[test]
    fn test_build_hmac_message_changes_with_prev_hmac() {
        let timestamp = Utc::now();
        let tenant_id = Uuid::nil();
        let actor = ActorType::Agent;
        let action = AuditAction::EnrollmentCompleted;

        let prev1 = vec![0u8; 32];
        let prev2 = vec![0xFFu8; 32];

        let msg1 = build_hmac_message(
            1, &timestamp, tenant_id, &actor, &action, None, b"data", &prev1,
        );
        let msg2 = build_hmac_message(
            1, &timestamp, tenant_id, &actor, &action, None, b"data", &prev2,
        );

        assert_ne!(
            msg1, msg2,
            "Different prev_hmac must produce different messages"
        );
    }

    #[test]
    fn test_build_hmac_message_includes_enclave_id_presence() {
        let timestamp = Utc::now();
        let tenant_id = Uuid::nil();
        let actor = ActorType::System;
        let action = AuditAction::AttestationCompleted;
        let prev_hmac = vec![0u8; 32];

        let msg_with = build_hmac_message(
            1,
            &timestamp,
            tenant_id,
            &actor,
            &action,
            Some(Uuid::nil()),
            b"data",
            &prev_hmac,
        );
        let msg_without = build_hmac_message(
            1, &timestamp, tenant_id, &actor, &action, None, b"data", &prev_hmac,
        );

        assert_ne!(
            msg_with, msg_without,
            "Presence of enclave_id must change the message"
        );
    }

    // =========================================================================
    // Chain creation tests
    // =========================================================================

    #[tokio::test]
    async fn test_create_single_entry() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        let req = sample_request(tenant_id);

        let resp = engine.create_entry(&req).await.unwrap();
        assert_eq!(resp.seq, 1, "First entry must have seq=1");
        assert!(!resp.hmac.iter().all(|b| *b == 0), "HMAC must not be zero");
    }

    #[tokio::test]
    async fn test_create_chain_links_correctly() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        let resp1 = engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();
        let resp2 = engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();
        let resp3 = engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();

        assert_eq!(resp1.seq, 1);
        assert_eq!(resp2.seq, 2);
        assert_eq!(resp3.seq, 3);

        // Verify internal chain linkage.
        let entries = engine.get_raw_entries(tenant_id).await;
        assert_eq!(entries.len(), 3);

        // First entry's prev_hmac must be zero.
        assert_eq!(entries[0].prev_hmac, vec![0u8; 32]);
        // Second entry's prev_hmac must match first entry's hmac.
        assert_eq!(entries[1].prev_hmac, entries[0].hmac);
        // Third entry's prev_hmac must match second entry's hmac.
        assert_eq!(entries[2].prev_hmac, entries[1].hmac);
    }

    #[tokio::test]
    async fn test_first_entry_prev_hmac_is_zero() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();

        let entries = engine.get_raw_entries(tenant_id).await;
        assert_eq!(
            entries[0].prev_hmac,
            vec![0u8; 32],
            "Genesis entry prev_hmac must be all zeros"
        );
    }

    #[tokio::test]
    async fn test_tenants_have_independent_chains() {
        let engine = test_engine();
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();

        engine.create_entry(&sample_request(t1)).await.unwrap();
        engine.create_entry(&sample_request(t1)).await.unwrap();
        engine.create_entry(&sample_request(t2)).await.unwrap();

        let t1_entries = engine.get_raw_entries(t1).await;
        let t2_entries = engine.get_raw_entries(t2).await;

        assert_eq!(t1_entries.len(), 2);
        assert_eq!(t2_entries.len(), 1);

        // Tenant 2 first entry must have seq=1 and prev_hmac=vec![0;32].
        assert_eq!(t2_entries[0].seq, 1);
        assert_eq!(t2_entries[0].prev_hmac, vec![0u8; 32]);
    }

    // =========================================================================
    // Chain verification tests
    // =========================================================================

    #[tokio::test]
    async fn test_verify_empty_chain() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert!(result.valid);
        assert_eq!(result.entries_verified, 0);
    }

    #[tokio::test]
    async fn test_verify_valid_chain() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        for _ in 0..5 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert!(result.valid, "Valid chain must pass verification");
        assert_eq!(result.entries_verified, 5);
        assert!(result.broken_at_seq.is_none());
    }

    /// Every MAC written is 32 bytes and marked as the current scheme.
    ///
    /// The scheme this replaces produced a JWE token of several hundred bytes,
    /// a different one each time. Asserting the width here is what would have
    /// caught that: nothing else ever looked at the length of the column it
    /// was filling.
    #[tokio::test]
    async fn every_entry_is_marked_and_thirty_two_bytes_wide() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        for _ in 0..3 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }
        for entry in engine.get_raw_entries(tenant_id).await {
            assert_eq!(entry.hmac.len(), 32, "a chain link must be a fixed width");
            assert_eq!(entry.mac_scheme, MacScheme::HmacSha256ActorId.as_i16());
        }
    }

    /// The property the old scheme lacked: the MAC is a function of the entry.
    ///
    /// Recomputing it from the stored fields, with nothing but the chain key,
    /// must reproduce the stored bytes. `KMS.encrypt(SHA256(m))` could not do
    /// this - it answered differently every call - which is why the chain
    /// could only ever be decrypted, one entry and one HTTPS round trip at a
    /// time.
    #[tokio::test]
    async fn a_stored_mac_can_be_recomputed_from_the_entry() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();

        let entry = engine.get_raw_entries(tenant_id).await.remove(0);
        let key = engine.chain_key(tenant_id).await.unwrap();
        let message = build_hmac_message_v3(
            entry.seq,
            &entry.timestamp,
            entry.tenant_id,
            &entry.actor,
            &entry.actor_id,
            &entry.action,
            entry.enclave_id,
            &entry.details,
            &entry.prev_hmac,
        );
        let v3 = MacScheme::HmacSha256ActorId;
        assert_eq!(key.mac_with(v3, &message).unwrap().to_vec(), entry.hmac);
        assert_eq!(
            key.mac_with(v3, &message),
            key.mac_with(v3, &message),
            "a second computation must agree with the first"
        );
    }

    /// S-AUDACTOR (2026-11-10): a new entry's MAC covers `actor_id`, so an
    /// entry whose actor id was rewritten is a break, and a scheme-2 entry
    /// (written before, `actor_id` not covered) still verifies.
    #[tokio::test]
    async fn a_rewritten_actor_id_breaks_the_chain() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        for _ in 0..2 {
            engine.create_entry(&sample_request(tenant_id)).await.unwrap();
        }
        {
            let mut store = engine.store.lock().await;
            let idx = store
                .iter()
                .position(|e| e.tenant_id == tenant_id && e.seq == 2)
                .expect("seq 2 exists");
            // Same length as "test-system": only the bytes of actor_id
            // differ, so the chain breaks on them and not on a length prefix.
            store[idx].actor_id = "test-sys-xx".to_owned();
        }
        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert_eq!(result.verdict, ChainVerdict::Broken, "{}", result.message);
        assert_eq!(result.broken_at_seq, Some(2));
    }

    /// The scheme-2 message is unchanged byte for byte, and the scheme-3 one
    /// is it with `u32_be(len) ‖ actor_id` after the actor type.
    #[test]
    fn the_scheme_three_message_adds_the_actor_id_after_the_actor_type() {
        let ts = DateTime::parse_from_rfc3339("2026-11-10T00:00:00+00:00").unwrap().with_timezone(&Utc);
        let tenant = Uuid::nil();
        let (actor, action) = (ActorType::Admin, AuditAction::PolicyCreated);
        let v2 = build_hmac_message(7, &ts, tenant, &actor, &action, None, b"d", &[0u8; 32]);
        let v3 = build_hmac_message_v3(7, &ts, tenant, &actor, "op", &action, None, b"d", &[0u8; 32]);
        // seq 8 bytes, timestamp len 4 + 25, tenant 16, actor len 4 + 5.
        let after_actor = 8 + 4 + 25 + 16 + 4 + 5;
        assert_eq!(&v3[..after_actor], &v2[..after_actor]);
        assert_eq!(&v3[after_actor..after_actor + 6], &[0, 0, 0, 2, b'o', b'p']);
        assert_eq!(&v3[after_actor + 6..], &v2[after_actor..]);
        assert_eq!(
            hmac_message_for(MacScheme::HmacSha256, 7, &ts, tenant, &actor, "op", &action, None, b"d", &[0u8; 32]),
            v2,
            "scheme 2 must not read actor_id"
        );
        assert_eq!(
            hmac_message_for(MacScheme::HmacSha256ActorId, 7, &ts, tenant, &actor, "op", &action, None, b"d", &[0u8; 32]),
            v3
        );
    }

    /// An actor type or an action this build cannot read is never replaced
    /// by a stand-in value.
    #[test]
    fn an_unreadable_actor_type_or_action_parses_to_nothing() {
        assert!(parse_actor_and_action("admin", "policy.created").is_some());
        assert!(parse_actor_and_action("root", "policy.created").is_none());
        assert!(parse_actor_and_action("admin", "policy.exploded").is_none());
    }

    /// An entry MACed under the old scheme is reported as unverifiable, not as
    /// verified.
    ///
    /// This is the assertion the task turns on. A silent pass here would mean
    /// an operator being told a trail was checked when half of it was not.
    #[tokio::test]
    async fn a_legacy_entry_is_unverifiable_and_never_silently_verified() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        for _ in 0..3 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        // Mark the second entry as written under the pre-2026-09-19 scheme,
        // leaving its bytes alone: this is a row that is *not* tampered with
        // and still cannot be recomputed.
        {
            let mut store = engine.store.lock().await;
            let idx = store
                .iter()
                .position(|e| e.tenant_id == tenant_id && e.seq == 2)
                .expect("seq 2 exists");
            store[idx].mac_scheme = MacScheme::KmsJweDigest.as_i16();
        }

        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert_eq!(result.verdict, ChainVerdict::Unverifiable);
        assert!(!result.valid, "unverifiable must not read as verified");
        assert_eq!(result.entries_verified, 2);
        assert_eq!(result.entries_unverifiable, 1);
        assert!(
            result.broken_at_seq.is_none(),
            "nothing was found broken - that is what separates this from tampering"
        );
        assert!(
            result.message.contains("could not be"),
            "the message must say so in words: {}",
            result.message
        );
    }

    /// A scheme number from a future build is unverifiable, not assumed good.
    #[tokio::test]
    async fn an_unknown_scheme_is_unverifiable() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        engine
            .create_entry(&sample_request(tenant_id))
            .await
            .unwrap();
        {
            let mut store = engine.store.lock().await;
            let idx = store
                .iter()
                .position(|e| e.tenant_id == tenant_id)
                .expect("the entry exists");
            store[idx].mac_scheme = 99;
        }
        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert_eq!(result.verdict, ChainVerdict::Unverifiable);
        assert_eq!(result.entries_verified, 0);
        assert_eq!(result.entries_unverifiable, 1);
    }

    /// Tampering is still reported as tampering, not as unverifiable.
    ///
    /// The two verdicts must not collapse into each other in either
    /// direction: a broken chain that reported "cannot verify" would be just
    /// as useless as an unverifiable one that reported "intact".
    #[tokio::test]
    async fn a_broken_chain_is_broken_and_not_merely_unverifiable() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        for _ in 0..2 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }
        {
            let mut store = engine.store.lock().await;
            let idx = store
                .iter()
                .position(|e| e.tenant_id == tenant_id && e.seq == 2)
                .expect("seq 2 exists");
            store[idx].details = b"edited after the fact".to_vec();
        }
        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert_eq!(result.verdict, ChainVerdict::Broken);
        assert_eq!(result.broken_at_seq, Some(2));
        assert_eq!(result.entries_unverifiable, 0);
    }

    /// Two tenants' chains are MACed under different keys.
    ///
    /// Otherwise an entry could be lifted from one tenant's trail into
    /// another's and verify there.
    #[tokio::test]
    async fn one_tenant_s_key_does_not_mac_another_s_entries() {
        let engine = test_engine();
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();
        engine.create_entry(&sample_request(t1)).await.unwrap();

        let entry = engine.get_raw_entries(t1).await.remove(0);
        let message = build_hmac_message_v3(
            entry.seq,
            &entry.timestamp,
            entry.tenant_id,
            &entry.actor,
            &entry.actor_id,
            &entry.action,
            entry.enclave_id,
            &entry.details,
            &entry.prev_hmac,
        );
        let other = engine.chain_key(t2).await.unwrap();
        assert!(!other.matches_with(MacScheme::HmacSha256ActorId, &message, &entry.hmac));
        let own = engine.chain_key(t1).await.unwrap();
        assert!(own.matches_with(MacScheme::HmacSha256ActorId, &message, &entry.hmac));
    }

    #[tokio::test]
    async fn test_detect_tampered_hmac() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        for _ in 0..3 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        // Tamper with the second entry's HMAC.
        {
            let mut store = engine.store.lock().await;
            let tenant_entries: Vec<usize> = store
                .iter()
                .enumerate()
                .filter(|(_, e)| e.tenant_id == tenant_id)
                .map(|(i, _)| i)
                .collect();
            let idx = tenant_entries[1]; // second entry
            if let Some(b) = store[idx].hmac.first_mut() {
                *b ^= 0xFF;
            } // flip bits
        }

        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert!(!result.valid, "Tampered chain must fail verification");
        assert_eq!(
            result.broken_at_seq,
            Some(2),
            "Tampering at seq 2 must be detected"
        );
    }

    #[tokio::test]
    async fn test_detect_tampered_details() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        for _ in 0..3 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        // Tamper with the first entry's encrypted details.
        {
            let mut store = engine.store.lock().await;
            let tenant_entries: Vec<usize> = store
                .iter()
                .enumerate()
                .filter(|(_, e)| e.tenant_id == tenant_id)
                .map(|(i, _)| i)
                .collect();
            let idx = tenant_entries[0];
            store[idx].details = b"tampered_ciphertext".to_vec();
        }

        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert!(
            !result.valid,
            "Tampered details must break HMAC verification"
        );
        assert_eq!(result.broken_at_seq, Some(1));
    }

    #[tokio::test]
    async fn test_detect_broken_prev_hmac_linkage() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        for _ in 0..3 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        // Break the prev_hmac linkage on the third entry.
        {
            let mut store = engine.store.lock().await;
            let tenant_entries: Vec<usize> = store
                .iter()
                .enumerate()
                .filter(|(_, e)| e.tenant_id == tenant_id)
                .map(|(i, _)| i)
                .collect();
            let idx = tenant_entries[2];
            store[idx].prev_hmac = vec![0xAA; 32]; // wrong prev_hmac
        }

        let result = engine.verify_chain(tenant_id).await.unwrap();
        assert!(!result.valid);
        assert_eq!(
            result.broken_at_seq,
            Some(3),
            "Broken linkage at entry 3 must be detected"
        );
    }

    // =========================================================================
    // Encryption/decryption roundtrip tests
    // =========================================================================

    #[tokio::test]
    async fn test_encryption_decryption_roundtrip() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        let details = br#"{"mrenclave":"deadbeef","reason":"attestation passed"}"#;
        let mut req = sample_request(tenant_id);
        req.details_plaintext = details.to_vec();

        engine.create_entry(&req).await.unwrap();

        // The stored entry should have encrypted details (not plaintext).
        let raw_entries = engine.get_raw_entries(tenant_id).await;
        assert_ne!(
            raw_entries[0].details.as_slice(),
            details.as_slice(),
            "Stored details must be encrypted, not plaintext"
        );

        // But listing should decrypt them.
        let query = ListQuery {
            tenant_id: Some(tenant_id),
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Open,
        };
        let views = engine.list_entries(&query).await.unwrap();
        assert_eq!(views.len(), 1);

        // The decrypted details should parse as the original JSON.
        let original: serde_json::Value = serde_json::from_slice(details).unwrap();
        assert_eq!(
            views[0].details, original,
            "Decrypted details must match original plaintext"
        );
    }

    #[tokio::test]
    async fn test_list_entries_pagination() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();

        for _ in 0..10 {
            engine
                .create_entry(&sample_request(tenant_id))
                .await
                .unwrap();
        }

        let query = ListQuery {
            tenant_id: Some(tenant_id),
            offset: Some(2),
            limit: Some(3),
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Open,
        };
        let views = engine.list_entries(&query).await.unwrap();
        assert_eq!(views.len(), 3);
        assert_eq!(views[0].seq, 3); // offset=2 skips seq 1, 2
        assert_eq!(views[2].seq, 5);
    }

    #[tokio::test]
    async fn test_details_never_stored_plaintext() {
        // Deliberately NOT `test_engine()`. That builds the engine on
        // MockKmsClient, whose `encrypt` returns `b"mock_enc_" ||
        // plaintext` - so this test asserted a confidentiality property
        // against a double that copies the secret into storage, and could
        // never pass. It had never run: the crate did not compile.
        let engine = AuditLogEngine::new(Arc::new(
            occam_shared::kms_client::EncryptingMockKmsClient::new(),
        ));
        let tenant_id = Uuid::new_v4();
        let secret = b"super_secret_mrenclave_value";

        let mut req = sample_request(tenant_id);
        req.details_plaintext = secret.to_vec();
        engine.create_entry(&req).await.unwrap();

        let raw = engine.get_raw_entries(tenant_id).await;
        // The raw details must not contain the plaintext substring.
        let stored = String::from_utf8_lossy(&raw[0].details);
        assert!(
            !stored.contains("super_secret_mrenclave_value"),
            "Plaintext secret must not appear in stored details"
        );
    }

    /// Pushes a format-1 entry - details sealed by the KMS, as every entry was
    /// before 2026-09-29 - onto the tenant's chain, MACed and linked exactly
    /// as `create_entry` links.
    async fn push_format_one<K: KmsClient>(engine: &AuditLogEngine<K>, tenant_id: Uuid, details: &[u8]) {
        let sealed = engine
            .kms
            .encrypt(&KeyRef::tenant_encryption(tenant_id), details)
            .await
            .unwrap();
        push_sealed(engine, tenant_id, sealed).await;
    }

    /// Pushes a format-1 entry whose stored blob is `sealed`, as given -
    /// one the KMS may not be able to open - MACed and linked exactly as
    /// `create_entry` links.
    async fn push_sealed<K: KmsClient>(engine: &AuditLogEngine<K>, tenant_id: Uuid, sealed: Vec<u8>) {
        let key = engine.chain_key(tenant_id).await.unwrap();
        let mut store = engine.store.lock().await;
        let last = store.iter().rev().find(|e| e.tenant_id == tenant_id);
        let seq = last.map_or(1, |e| e.seq + 1);
        let prev_hmac = last.map_or_else(|| GENESIS_MAC.to_vec(), |e| e.hmac.clone());
        let timestamp = Utc::now();
        let (actor, action) = (ActorType::System, AuditAction::AttestationCompleted);
        let message =
            build_hmac_message(seq, &timestamp, tenant_id, &actor, &action, None, &sealed, &prev_hmac);
        store.push(Entry {
            seq,
            timestamp,
            tenant_id,
            actor,
            actor_id: "before-2026-09-29".to_string(),
            action,
            enclave_id: None,
            details: sealed,
            prev_hmac,
            hmac: key.mac(&message).to_vec(),
            mac_scheme: MacScheme::HmacSha256.as_i16(),
            details_format: DetailsFormat::OkmsJwe.as_i16(),
            details_key_epoch: None,
        });
    }

    fn whole_tenant(tenant_id: Uuid) -> ListQuery {
        ListQuery {
            tenant_id: Some(tenant_id),
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Open,
        }
    }

    /// One tenant's trail holding rows of both formats - the state of every
    /// live deployment once this ships, since old rows are never re-sealed -
    /// lists every entry's details and verifies intact. The chain MACs the
    /// stored blob whatever format it is in.
    #[tokio::test]
    async fn format_one_and_format_two_entries_list_and_verify_together() {
        let engine = AuditLogEngine::new(Arc::new(
            occam_shared::kms_client::EncryptingMockKmsClient::new(),
        ));
        let tenant_id = Uuid::new_v4();
        push_format_one(&engine, tenant_id, br#"{"n":1}"#).await;
        push_format_one(&engine, tenant_id, br#"{"n":2}"#).await;
        for n in 3..=4 {
            let mut req = sample_request(tenant_id);
            req.details_plaintext = format!(r#"{{"n":{n}}}"#).into_bytes();
            engine.create_entry(&req).await.unwrap();
        }

        let raw = engine.get_raw_entries(tenant_id).await;
        let formats: Vec<i16> = raw.iter().map(|e| e.details_format).collect();
        assert_eq!(formats, vec![1, 1, 2, 2]);
        assert_eq!(raw[3].details_key_epoch, Some(1));
        assert!(details_envelope::is_envelope(&raw[3].details));

        let views = engine.list_entries(&whole_tenant(tenant_id)).await.unwrap();
        let ns: Vec<i64> = views.iter().map(|v| v.details["n"].as_i64().unwrap()).collect();
        assert_eq!(ns, vec![1, 2, 3, 4]);

        let verdict = engine.verify_chain(tenant_id).await.unwrap();
        assert_eq!(verdict.verdict, ChainVerdict::Intact, "{}", verdict.message);
        assert_eq!(verdict.entries_verified, 4);
    }

    /// The format and epoch columns are outside the MAC, so an edit to them
    /// does not break the chain - and must make the row unreadable rather
    /// than misread: sent to the KMS as a JWE, or opened under another epoch.
    #[tokio::test]
    async fn an_edited_format_or_epoch_column_is_refused_not_misread() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        engine.create_entry(&sample_request(tenant_id)).await.unwrap();
        for (format, epoch) in [(1, None), (2, Some(2)), (2, None), (7, Some(1))] {
            {
                let mut store = engine.store.lock().await;
                let idx = store.iter().position(|e| e.tenant_id == tenant_id).unwrap();
                store[idx].details_format = format;
                store[idx].details_key_epoch = epoch;
            }
            assert!(
                engine.list_entries(&whole_tenant(tenant_id)).await.is_err(),
                "format {format}, epoch {epoch:?} was read"
            );
            assert_eq!(engine.verify_chain(tenant_id).await.unwrap().verdict, ChainVerdict::Intact);
        }
    }

    /// A format-2 blob moved onto another row of the same tenant - whose MAC
    /// it would then have to match anyway - does not even open there: the AAD
    /// binds it to its seq.
    #[tokio::test]
    async fn a_details_blob_moved_to_another_row_does_not_open() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        engine.create_entry(&sample_request(tenant_id)).await.unwrap();
        engine.create_entry(&sample_request(tenant_id)).await.unwrap();
        {
            let mut store = engine.store.lock().await;
            let first = store[0].details.clone();
            store[1].details = first;
        }
        assert!(engine.list_entries(&whole_tenant(tenant_id)).await.is_err());
        assert_eq!(engine.verify_chain(tenant_id).await.unwrap().broken_at_seq, Some(2));
    }

    /// A blob of the kind OKMS sealed before 2026-09-29 that the test KMS
    /// cannot open: a listing that sends it to the KMS fails.
    const OKMS_BLOB_NOBODY_OPENS: &[u8] = b"eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..iv.ciphertext.tag";

    /// The export's listing (`legacy_details=withhold`, A-CSV, 2026-10-06):
    /// a format-1 entry is listed with its columns and the marker and never
    /// reaches the KMS - the same entries opened fail the listing, so they
    /// were not skipped by accident - a format-2 entry is opened as before,
    /// and the chain still verifies over the blobs as stored.
    #[tokio::test]
    async fn a_withholding_listing_leaves_format_one_sealed_and_the_chain_intact() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        push_sealed(&engine, tenant_id, OKMS_BLOB_NOBODY_OPENS.to_vec()).await;
        push_format_one(&engine, tenant_id, br#"{"n":2}"#).await;
        engine.create_entry(&sample_request(tenant_id)).await.unwrap();

        assert!(
            engine.list_entries(&whole_tenant(tenant_id)).await.is_err(),
            "opened, the entry the KMS cannot open fails the listing"
        );
        let withholding = ListQuery {
            legacy_details: LegacyDetails::Withhold,
            ..whole_tenant(tenant_id)
        };
        let views = engine
            .list_entries(&withholding)
            .await
            .expect("nothing withheld reaches the KMS");
        let shown: Vec<(u64, bool)> = views.iter().map(|v| (v.seq, v.details_withheld)).collect();
        assert_eq!(shown, vec![(1, true), (2, true), (3, false)]);
        let marker = serde_json::Value::String(details_envelope::LEGACY_DETAILS_MARKER.to_owned());
        for old in &views[..2] {
            assert_eq!(old.details, marker);
            assert_eq!(old.actor_id, "before-2026-09-29", "the columns are listed as stored");
        }
        assert_eq!(views[2].details["result"], "pass", "a format-2 entry is opened as before");

        let verdict = engine.verify_chain(tenant_id).await.unwrap();
        assert_eq!(verdict.verdict, ChainVerdict::Intact, "{}", verdict.message);
        assert_eq!(verdict.entries_verified, 3);
        let stored = engine.get_raw_entries(tenant_id).await;
        assert_eq!(stored[0].details, OKMS_BLOB_NOBODY_OPENS, "nothing was rewritten");
    }

    /// Withholding never turns a refusal into a marker: a format-2 entry
    /// whose columns were edited to read as format 1 is refused, as it is by
    /// a listing that opens (`details_envelope::withholds` asks `classify`).
    #[tokio::test]
    async fn a_withholding_listing_still_refuses_an_edited_format_column() {
        let engine = test_engine();
        let tenant_id = Uuid::new_v4();
        engine.create_entry(&sample_request(tenant_id)).await.unwrap();
        {
            let mut store = engine.store.lock().await;
            let idx = store.iter().position(|e| e.tenant_id == tenant_id).unwrap();
            store[idx].details_format = DetailsFormat::OkmsJwe.as_i16();
            store[idx].details_key_epoch = None;
        }
        let withholding = ListQuery {
            legacy_details: LegacyDetails::Withhold,
            ..whole_tenant(tenant_id)
        };
        assert!(engine.list_entries(&withholding).await.is_err());
    }

    /// The three shapes of a listed entry's details, and the one flag: only
    /// an entry left unopened is withheld, even when a stored plaintext
    /// reads exactly like the marker.
    #[test]
    fn listed_details_flags_only_an_entry_left_unopened() {
        assert_eq!(
            listed_details(Some(br#"{"n":1}"#.as_slice())),
            (serde_json::json!({"n": 1}), false)
        );
        let text = b"csv rows:3 truncated:false";
        assert_eq!(
            listed_details(Some(text.as_slice())),
            (serde_json::Value::String(occam_shared::crypto::base64url_encode(text)), false)
        );
        let marker = serde_json::Value::String(details_envelope::LEGACY_DETAILS_MARKER.to_owned());
        assert_eq!(listed_details(None), (marker.clone(), true));
        let lookalike = serde_json::to_vec(&marker).unwrap();
        assert_eq!(listed_details(Some(lookalike.as_slice())), (marker, false));
    }

    /// A fleet listing must decrypt each entry with its **own** tenant's key.
    ///
    /// `ListQuery::tenant_id: None` is the admin fleet view. `list_entries`
    /// used to derive one `KeyRef` before the loop, from the query's single
    /// tenant - correct while a listing could only ever cover one tenant, and
    /// wrong the moment it could cover several. Hoisting that key back out of
    /// the loop decrypts tenant B's rows with tenant A's key.
    ///
    /// Deliberately NOT `test_engine()`: `MockKmsClient` ignores its
    /// `key_ref` entirely, so every key decrypts every ciphertext and this
    /// test would pass against the bug it exists to catch.
    /// `EncryptingMockKmsClient` derives its AES key from the ref's name, so
    /// the wrong key fails - which is the only reason this assertion means
    /// anything.
    #[tokio::test]
    async fn a_fleet_listing_decrypts_each_entry_with_its_own_tenant_key() {
        let engine = AuditLogEngine::new(Arc::new(
            occam_shared::kms_client::EncryptingMockKmsClient::new(),
        ));
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();

        for (tenant, marker) in [(tenant_a, "alpha"), (tenant_b, "bravo")] {
            let mut req = sample_request(tenant);
            req.details_plaintext = format!(r#"{{"marker":"{marker}"}}"#).into_bytes();
            engine.create_entry(&req).await.unwrap();
        }

        let fleet = ListQuery {
            tenant_id: None,
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Open,
        };
        let views = engine
            .list_entries(&fleet)
            .await
            .expect("a fleet listing must not fail to decrypt a second tenant");

        assert_eq!(views.len(), 2, "an admin listing covers every tenant");

        for (tenant, marker) in [(tenant_a, "alpha"), (tenant_b, "bravo")] {
            let view = views
                .iter()
                .find(|v| v.tenant_id == tenant)
                .expect("each tenant's entry is present");
            assert_eq!(
                view.details["marker"], marker,
                "entry for {tenant} decrypted to the wrong tenant's content"
            );
        }

        // And the narrow case still narrows: an admin naming one tenant, or
        // any non-admin, must not see the other's entry.
        let narrowed = ListQuery {
            tenant_id: Some(tenant_a),
            ..fleet
        };
        let views = engine.list_entries(&narrowed).await.unwrap();
        assert_eq!(views.len(), 1, "naming a tenant must exclude the others");
        assert_eq!(views[0].tenant_id, tenant_a);
    }
}

#[cfg(test)]
mod head_tests {
    use super::{
        apply_expected_head, judge_expected_head, ChainHead, ChainVerdict,
        ChainVerificationResult, ExpectedHead,
    };

    fn intact() -> ChainVerificationResult {
        ChainVerificationResult {
            valid: true,
            entries_verified: 3,
            entries_unverifiable: 0,
            broken_at_seq: None,
            anchored_at_seq: None,
            head: None,
            expected_head: None,
            complete: true,
            next_from_seq: None,
            last_seq: Some(3),
            last_hmac: None,
            verdict: ChainVerdict::Intact,
            message: "all 3 entries recomputed and matched".to_owned(),
        }
    }

    /// The four answers, and the one that matters most: a kept head that is
    /// gone with no purge after it is a removal from the end of the chain.
    #[test]
    fn a_kept_head_is_matched_purged_missing_or_rewritten() {
        let kept = [7u8; 32];
        let other = [8u8; 32];
        assert_eq!(judge_expected_head(&kept, Some((&kept, Some(true))), false), ExpectedHead::Matched);
        assert_eq!(judge_expected_head(&kept, Some((&kept, None)), false), ExpectedHead::Matched);
        assert_eq!(judge_expected_head(&kept, Some((&kept, Some(false))), false), ExpectedHead::Differs);
        assert_eq!(judge_expected_head(&kept, Some((&other, Some(true))), true), ExpectedHead::Differs);
        assert_eq!(judge_expected_head(&kept, None, true), ExpectedHead::Purged);
        assert_eq!(judge_expected_head(&kept, None, false), ExpectedHead::Missing);
    }

    /// An intact walk over a truncated chain becomes a break at the kept
    /// head's seq; a purge only says so; a match changes nothing.
    #[test]
    fn a_missing_head_turns_an_intact_walk_into_a_break() {
        let truncated = apply_expected_head(intact(), 42, ExpectedHead::Missing);
        assert!(!truncated.valid);
        assert_eq!(truncated.verdict, ChainVerdict::Broken);
        assert_eq!(truncated.broken_at_seq, Some(42));
        assert_eq!(truncated.expected_head, Some(ExpectedHead::Missing));
        assert!(truncated.message.contains("removed from the end of the chain"), "{}", truncated.message);

        let rewritten = apply_expected_head(intact(), 42, ExpectedHead::Differs);
        assert_eq!((rewritten.valid, rewritten.verdict), (false, ChainVerdict::Broken));

        let purged = apply_expected_head(intact(), 42, ExpectedHead::Purged);
        assert_eq!((purged.valid, purged.verdict, purged.broken_at_seq), (true, ChainVerdict::Intact, None));
        assert!(purged.message.contains("purge"), "{}", purged.message);

        let matched = apply_expected_head(intact(), 42, ExpectedHead::Matched);
        assert_eq!((matched.valid, matched.verdict), (true, ChainVerdict::Intact));
        assert_eq!(matched.message, intact().message);

        let mut earlier = intact();
        earlier.valid = false;
        earlier.verdict = ChainVerdict::Broken;
        earlier.broken_at_seq = Some(10);
        assert_eq!(apply_expected_head(earlier, 42, ExpectedHead::Missing).broken_at_seq, Some(10));
    }

    /// A head goes out and comes back as the same bytes; a damaged one is a
    /// refusal, not an empty MAC compared against a row.
    #[test]
    fn a_head_round_trips_and_a_damaged_one_is_refused() {
        let head = ChainHead::of(9, &[1, 2, 3, 250]);
        assert_eq!(head.mac().unwrap(), vec![1, 2, 3, 250]);
        let wire = serde_json::to_value(&head).unwrap();
        assert_eq!(wire, serde_json::json!({"seq": 9, "hmac": head.hmac}));
        assert!(ChainHead { seq: 9, hmac: "!!".to_owned() }.mac().is_err());
        assert!(ChainHead { seq: 9, hmac: String::new() }.mac().is_err());
    }
}
