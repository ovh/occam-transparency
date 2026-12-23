//! Policies the tenant signs - phase 3, piece A, of `attested-decision-plane.md`.
//!
//! # What this closes
//!
//! A policy row, and the `enclaves.policy_id` that binds it, are written in
//! PostgreSQL, which the operator can write. Measured on 2026-09-23: an
//! attestation through the decision-plane guest passed with
//! `policy_result = no-policy`, because the enclave was bound to nothing. The
//! operator can also lower a TCB floor, drop a forbidden measurement or clear
//! `require_split_secret`, and a correct guest applies the rule faithfully.
//!
//! From here the tenant signs its policies, and the guest applies only what
//! was signed.
//!
//! # A set, selected by measurement
//!
//! The tenant signs every policy it has, at one epoch, in one document - not
//! one policy at a time. That is what makes the *binding* signable: the policy
//! that governs an enclave is the one whose MRENCLAVE whitelist contains the
//! enclave's measurement, read from the verified quote, so no enclave id -
//! minted at enrolment, after the tenant signed - has to be in the document.
//! `enclaves.policy_id` stops deciding anything.
//!
//! # Built by the tenant, verified by the service
//!
//! The service never hands the tenant bytes to sign. If it did, an operator
//! could slip a changed policy into them and have it signed unread. The tenant
//! builds the signing input from **its own definition** of its policies - a
//! file it owns - with `tools/sign-whitelist.py sign-policies`, a deliberately
//! independent implementation of this format. The service recomputes the same
//! bytes from the rows it holds, and a row the operator changed no longer
//! verifies. Hence the identity of a policy in the document is its **name**,
//! unique per tenant, and never the UUID the service assigned.
//!
//! # The format
//!
//! Binary, length-prefixed, sorted - the gate 2 pattern
//! (`whitelist_integrity::set_message`) and not canonical JSON, whose escaping
//! and number forms are a classic place for two implementations to disagree.
//!
//! ```text
//! str      = len (u32 BE) ‖ UTF-8 bytes
//! strs     = count (u32 BE) ‖ str…            sorted, deduplicated
//! digest   = len (u8: 0x20 | 0x30) ‖ 32 or 48 bytes     Measurement::encode_into
//! digests  = count (u32 BE) ‖ digest…         sorted by encoding, deduplicated
//! bool     = 0x00 | 0x01
//! opt str  = 0x00 | 0x01 ‖ str
//!
//! policy   = str name ‖ strs tee_types ‖ digests mrenclave ‖ digests mrsigner
//!          ‖ u16 BE min_isvsvn ‖ str tcb_policy ‖ bool require_split_secret
//!          ‖ u32 BE attestation_ttl_secs ‖ u32 BE cert_ttl_secs
//!          ‖ 0x00                                         no GPU policy
//!          | 0x01 ‖ strs models ‖ bool cc_mode ‖ opt str min_driver
//!                 ‖ strs firmwares ‖ strs isolation ‖ bool co_attestation
//!                 ‖ bool spdm
//!          ‖ trailer…                                     tagged, optional
//!
//! trailer  = 0xFE ‖ u8 id [‖ u8 value]                     ascending id, each once
//!            id 0x01  require_measured_root - present iff it is true
//!            id 0x02  retired               - present iff the policy is retired
//!            id 0x03  gpu dev mode allowed  - present iff a GPU part exists and
//!                                             gpu_dev_mode_refused is false
//!            id 0x04  gpu_min_count ‖ u8    - present iff a GPU part exists and
//!                                             the count is not 0
//!            id 0x05  gpu constrained only  - present iff a GPU part exists and
//!                                             gpu_constrained is true while
//!                                             gpu_required is false
//!            id 0x06  k8s allowlist ‖ u32 BE len ‖ len bytes
//!                                           - present iff k8s_allowlist is not
//!                                             empty (lot K8S-5b, Q-K-04: a
//!                                             contract change, accepted on
//!                                             2026-10-16)
//!            id 0x07  tcb posture required ‖ u8 mode ‖ u32 BE n
//!                     ‖ n × (u16 BE len ‖ id)
//!                                           - present iff the requirement is
//!                                             not `none` (TCB-POSTURE P8): mode
//!                                             0x01 `current` (n = 0), 0x02
//!                                             named advisories (n >= 1, sorted
//!                                             by their bytes, deduplicated),
//!                                             0x03 `report` (P8b: n >= 0, the
//!                                             ids as under 0x02)
//!
//! set      = tenant_id (16) ‖ epoch (i64 BE) ‖ count (u32 BE) ‖ policy…
//!                                                         sorted by name
//! signed   = "occam/policy-set/ecdsa-p256/v2\0" ‖ set      ECDSA P-256, SHA-256
//! pdigest  = SHA-256("occam/policy/sha256/v2\0" ‖ policy)  one policy, for the result
//! ```
//!
//! # v2: measurements at their full length (2026-09-28)
//!
//! Until 2026-09-28 (v1) a digest was 32 bytes with no length, and a SEV-SNP
//! or TDX measurement - 48 bytes - was carried as its first 32. v2 writes each
//! digest as `len ‖ bytes` and sorts by that encoding (length first, the
//! order of [`Measurement`]), under new domain tags for both the set and the
//! per-policy digest, so no v1 message can pass for a v2 one. Every stored
//! policy-set signature and every pinned `policy.digest` changed that day: a
//! tenant signs again. See `docs/architecture/measurement-length.md`. Not
//! built since 2026-09-28.
//!
//! Strings are the values stored in the database and written in the tenant's
//! file: TEE types as the API names them (`SEV_SNP`), the TCB policy in lower
//! case (`standard`).
//!
//! # Tagged trailers, and why they are written only when set
//!
//! A field added after policies were signed must not change the bytes of any
//! policy that does not use it, or every stored signature stops verifying the
//! day the service is upgraded. So a later field is a **trailer**, written
//! after the GPU part and only when it differs from its default:
//! `require_measured_root` (2026-09-25) is `0xFE 0x01` when `true` and nothing
//! when `false`, and a policy without it encodes exactly as before. So is
//! retirement (2026-10-05): `0xFE 0x02` for a retired policy, nothing for any
//! other - no stored digest moved the day it arrived.
//!
//! # The GPU trailers (lot B300-07/08, D4)
//!
//! Three fields of a GPU part arrived after GPU policies could be signed, so
//! they are trailers too, written only with a GPU part and only off their
//! default: `0xFE 0x03` when a GPU in `devtools` mode is admitted
//! (`gpu_dev_mode_refused` false, AI-POL-03), `0xFE 0x04` followed by one
//! byte when a minimum GPU count is set (AI-POL-06), `0xFE 0x05` when the
//! constraints apply without `gpu_required` (`gpu_constrained`, AI-POL-01).
//! A GPU part is present when `gpu_required` or `gpu_constrained` is set
//! (`policy_rules::gpu_constraints_apply`), and its `0x01` byte says nothing
//! of which: `0x05` does. [`SignableGpu`]'s fields are named so that their
//! derived `Default` is the value that writes no trailer, and no stored digest
//! moved. `0x04`'s value has a fixed length, so the encoding stays injective.
//!
//! # The Kubernetes allowlist trailer (lot K8S-5b)
//!
//! A confidential Kubernetes node admits only the containers its allowlist
//! describes (`occam-k8s-allowlist/v1`, read by the node's NRI plugin,
//! `data-plane/occam-nri`). In v1 the allowlist lives in the node's measured
//! root; since lot K8S-5b the tenant can sign one into the policy that governs
//! the node's image, and the node's agent hands it to the plugin once the
//! signature verifies under the key the node pins (Q-K-04, the user's
//! decision of 2026-10-16, a contract change). It is the trailer `0xFE 0x06`,
//! followed by its length as a u32 BE and its bytes.
//!
//! - **Variable length**: its length is known before its bytes, so the
//!   encoding stays injective; the byte after it is the `0xFE` of the posture
//!   trailer (`0x07`, since TCB-POSTURE P8) or the first byte of the next
//!   policy's name length (see below).
//! - **Opaque to the service**: the bytes are the tenant's canonical JSON as it
//!   sent them and as they are stored, never parsed into a value and written
//!   again here. The canonical form is the client's (`occam.tenant_signing`):
//!   this format refuses canonical JSON as a place for two implementations to
//!   disagree, so the service signs and verifies bytes. What the bytes mean is
//!   the plugin's to read ([`crate::k8s_allowlist`] holds only their shape).
//! - **Written only when not empty**, so every stored digest and signature of
//!   a policy without one is unchanged: no stored digest moved the day it
//!   arrived.
//!
//! # The TCB posture trailer (TCB-POSTURE P8)
//!
//! A policy may require the platform's firmware posture
//! (`cpu_claims.tcb_posture`) to be `current`, or each of a list of named
//! advisories to be `met` ([`crate::tcb_posture_requirement`], the spec's
//! section 4.2), or ask for the same judgement to be reported and never
//! enforced (`report`, the mode byte `0x03`, P8b). A contract change, the
//! user's decision of 2026-12-01, for the three modes together. It is the trailer
//! `0xFE 0x07`, after every other, `0x06` included: a mode byte, then a count
//! (u32 BE) and each id as `u16 BE len ‖ bytes`, sorted by their bytes and
//! deduplicated. The ids' lengths are known before their bytes and the count
//! before the ids, so the encoding stays injective; after an allowlist
//! (`0x06`, whose length the parser knows) the next byte is `0xFE 0x07`, or
//! the next policy's name length, never `0xFE` (see below). Written only when
//! the requirement is not `none`: no stored digest moved the day it arrived.
//!
//! # Retirement is signed (2026-10-05)
//!
//! A policy cannot be deleted once anything references it (enclaves,
//! attestation records, secrets), so a tenant retires it instead:
//! `policies.retired_at`, set by `POST /policies/{id}/retire`, one-way. The
//! flag - not the time, which the tenant does not know - is part of what the
//! tenant signs. Without that, the operator could retire a policy silently,
//! or clear `retired_at` and bring back into force a policy the tenant had
//! ended: either change makes the stored set differ from the signed one, and
//! the signature refuses it. A retired policy is never [`select`]ed; when it
//! is the only policy listing a measurement, the selection fails with
//! [`SelectError::Retired`], so the refusal says why. The verdict for the
//! paths that do not select (`enclaves.policy_id`, a stored secret's policy)
//! is [`crate::policy_retirement`]. Not built since 2026-10-05.
//!
//! The encoding stays injective. Within one policy the trailer follows a part
//! whose length the parser already knows. Between policies of a set, the byte
//! after a policy is either `0xFE` or the first byte of the next policy's name
//! length, a u32 BE; `0xFE` there would mean a name of at least 0xFE000000
//! bytes - four gibibytes, beyond PostgreSQL's 1 GiB limit for a `TEXT` value,
//! so no stored policy can have one.
//!
//! # What this does not close - and the result says it
//!
//! The epoch and the tenant's key are stored in PostgreSQL. The operator can
//! write the epoch back to an older signed set, and can register a key of its
//! own for a tenant that has none.
//!
//! The first is refused. [`EpochFloor`] refuses it while a process runs.
//! Since 2026-10-06 (written, not built) it is refused across a restart too:
//! the floor is recorded in `policy_set_epoch_floor`, a table the
//! application's database role may only append to, and
//! [`crate::policy_set_store`] reads it with the epoch in force at every load
//! ([`check_floor`]). The database superuser can still lower that floor, and
//! so can a backup restored from before the newer epoch.
//!
//! Since the core security audit of 2026-12-12 (written, not built) the
//! in-memory floor also remembers which set it accepted at its epoch
//! ([`set_digest`], [`EpochFloor::admit_set`]) and refuses another set signed
//! at the same epoch (S-FLOOREQ), and a tenant with a floor whose key is gone
//! is refused rather than read as unsigned ([`EpochFloor::refuse_keyless`],
//! and the recorded floor at load: S-KCHAINERASE).
//!
//! Both gaps stay visible to a Relying Party that pins the key thumbprint and
//! a minimum epoch, which is why they travel in the result.

use std::collections::HashMap;
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::measurement::Measurement;
use crate::tcb_posture_requirement::TcbPostureRequirement;

/// Domain of the signed set. Never shared with another signature. v2 since
/// 2026-09-28: digests are length-prefixed.
pub const DOMAIN_SET: &[u8] = b"occam/policy-set/ecdsa-p256/v2\0";

/// Domain of one policy's digest, which the result carries. v2 since
/// 2026-09-28, with the set.
pub const DOMAIN_POLICY: &[u8] = b"occam/policy/sha256/v2\0";

/// A policy as the tenant signs it: primitives only, in the stored spellings.
///
/// `Default` is derived since lot B300-07/08, as CLAUDE.md asked of that lot:
/// a test may build a policy from it, and every field's default is the value
/// an empty policy would be read with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignablePolicy {
    /// Unique per tenant; the identity of the policy in the signed document.
    pub name: String,
    /// TEE types, as the API names them (`SEV_SNP`, `TDX`, …).
    pub tee_types: Vec<String>,
    /// MRENCLAVE whitelist, 32- or 48-byte measurements. Also the selector:
    /// see [`select`].
    pub mrenclave: Vec<Measurement>,
    /// MRSIGNER whitelist, 32- or 48-byte digests.
    pub mrsigner: Vec<Measurement>,
    /// Minimum ISV SVN, 0 when unset.
    pub min_isvsvn: u16,
    /// `strict`, `standard` or `permissive`.
    pub tcb_policy: String,
    /// Refuse to store a whole secret under this policy.
    pub require_split_secret: bool,
    /// Pass only a measurement whose whitelist row records a dm-verity root
    /// hash covered by gate 1. Encoded as a trailer, and only when `true`:
    /// see the module documentation.
    pub require_measured_root: bool,
    /// The policy is retired (`policies.retired_at` is set): it decides and
    /// releases nothing, and is never selected. Encoded as a trailer, only
    /// when `true`, like `require_measured_root`.
    pub retired: bool,
    /// Lifetime of an Attestation Result.
    pub attestation_ttl_secs: u32,
    /// Lifetime of an agent certificate.
    pub cert_ttl_secs: u32,
    /// The GPU part, when the policy has one: `gpu_required` or
    /// `gpu_constrained` (`policy_rules::gpu_constraints_apply`).
    pub gpu: Option<SignableGpu>,
    /// The Kubernetes allowlist the tenant signs into this policy (lot K8S-5b):
    /// the canonical `occam-k8s-allowlist/v1` bytes as stored, which a node's
    /// NRI plugin loads. Empty is none, and writes no trailer. Encoded as the
    /// trailer `0xFE 0x06`, after every earlier one.
    pub k8s_allowlist: Vec<u8>,
    /// What the policy requires of the result's TCB posture (TCB-POSTURE
    /// P8). [`TcbPostureRequirement::None`] by default, which writes no
    /// trailer. Encoded as the trailer `0xFE 0x07`, after every other.
    pub tcb_posture: TcbPostureRequirement,
}

/// The GPU part of a [`SignablePolicy`].
///
/// `Default` is derived since lot B300-07/08, and the three fields that lot
/// added are named so that the derived default is the one that writes no
/// trailer: `dev_mode_allowed`, `min_count` and `constrained_only`, rather
/// than the columns' `gpu_dev_mode_refused` (default `true`) and
/// `gpu_constrained`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignableGpu {
    /// Allowed GPU models, as stored.
    pub allowed_models: Vec<String>,
    /// Confidential-computing mode required.
    pub cc_mode_required: bool,
    /// Minimum driver version, if any.
    pub min_driver_version: Option<String>,
    /// Allowed firmware versions.
    pub allowed_firmware_versions: Vec<String>,
    /// Allowed isolation kinds, as stored.
    pub isolation_modes: Vec<String>,
    /// CPU+GPU co-attestation required.
    pub co_attestation_required: bool,
    /// SPDM required.
    pub spdm_required: bool,
    /// A GPU in `devtools` mode is admitted: `gpu_dev_mode_refused` is false.
    /// The trailer `0xFE 0x03` when `true` (lot B300-07/08).
    pub dev_mode_allowed: bool,
    /// `gpu_min_count`: the trailer `0xFE 0x04 ‖ u8` when not `0`.
    pub min_count: u8,
    /// The constraints apply without requiring a GPU: `gpu_constrained` is
    /// set and `gpu_required` is not. The trailer `0xFE 0x05` when `true`.
    pub constrained_only: bool,
}

/// Why a policy set is not usable. Every variant says what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySetError {
    /// Two policies with one name: the document would be ambiguous.
    DuplicateName(String),
    /// A string longer than a u32 can say. Never in practice; refused anyway.
    TooLong,
    /// The tenant's public key is not an uncompressed SEC1 P-256 point.
    BadPublicKey,
    /// The signature is neither raw r‖s nor DER.
    BadSignatureEncoding,
    /// The signature does not verify over the policies as stored.
    SignatureMismatch,
    /// An epoch older than one already accepted for this tenant.
    Rollback {
        /// The floor: the highest epoch already accepted for this tenant, by
        /// this process ([`EpochFloor`]) or recorded in
        /// `policy_set_epoch_floor` (2026-10-06).
        seen: i64,
        /// The epoch it was offered.
        offered: i64,
    },
    /// A second, different set signed at an epoch this process already
    /// accepted for the tenant (S-FLOOREQ, the core security audit of
    /// 2026-12-12): the stored set and its signature were swapped for
    /// another one the tenant signed at the same epoch, one never put in
    /// force. Only [`EpochFloor::admit_set`] answers it.
    EpochReused {
        /// The epoch both sets name.
        epoch: i64,
    },
    /// The tenant has no policy key any more, and a signed set of its was
    /// accepted at `floor` (S-KCHAINERASE, the core security audit of
    /// 2026-12-12): its key chain was erased from the database, which no
    /// service role can do. A tenant that signed is never read as one that
    /// signs nothing. Answered by [`EpochFloor::refuse_keyless`] and by the
    /// load against the recorded floor
    /// (`policy_set_store`'s `to_verify`).
    KeyGone {
        /// The floor held for the tenant: the highest epoch accepted.
        floor: i64,
    },
}

impl std::fmt::Display for PolicySetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateName(n) => write!(f, "two policies are named {n:?}; a signed set needs unique names"),
            Self::TooLong => f.write_str("a policy field is too long to encode"),
            Self::BadPublicKey => f.write_str("the tenant's key is not an uncompressed SEC1 P-256 point"),
            Self::BadSignatureEncoding => f.write_str("the policy-set signature is neither raw r||s nor DER"),
            Self::SignatureMismatch => f.write_str(
                "the policy-set signature does not verify over the policies as stored: \
                 a policy was changed since the tenant signed, or the set was never signed",
            ),
            Self::Rollback { seen, offered } => write!(
                f,
                "policy-set epoch {offered} is older than epoch {seen}, already accepted \
                 for this tenant: an older signed set is being replayed"
            ),
            Self::EpochReused { epoch } => write!(
                f,
                "policy-set epoch {epoch} was already accepted for this tenant over another \
                 signed set: a second set signed at the same epoch is being substituted"
            ),
            Self::KeyGone { floor } => write!(
                f,
                "policy-set epoch {floor} was accepted for this tenant under its policy key, \
                 and that key is gone from the database: a tenant that signed is never read \
                 as one that signs nothing"
            ),
        }
    }
}

impl std::error::Error for PolicySetError {}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), PolicySetError> {
    let len = u32::try_from(s.len()).map_err(|_| PolicySetError::TooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_strs(out: &mut Vec<u8>, v: &[String]) -> Result<(), PolicySetError> {
    let mut v: Vec<&str> = v.iter().map(String::as_str).collect();
    v.sort_unstable();
    v.dedup();
    let n = u32::try_from(v.len()).map_err(|_| PolicySetError::TooLong)?;
    out.extend_from_slice(&n.to_be_bytes());
    for s in v {
        put_str(out, s)?;
    }
    Ok(())
}

/// `count ‖ (len ‖ digest)…`, sorted by encoding ([`Measurement`]'s `Ord`)
/// and deduplicated.
fn put_digests(out: &mut Vec<u8>, v: &[Measurement]) -> Result<(), PolicySetError> {
    let mut v: Vec<&Measurement> = v.iter().collect();
    v.sort_unstable();
    v.dedup();
    let n = u32::try_from(v.len()).map_err(|_| PolicySetError::TooLong)?;
    out.extend_from_slice(&n.to_be_bytes());
    for d in v {
        d.encode_into(out);
    }
    Ok(())
}

fn put_bool(out: &mut Vec<u8>, b: bool) {
    out.push(u8::from(b));
}

/// The byte that opens a trailer. See the module documentation for why it
/// cannot be the first byte of a following policy.
pub const TRAILER: u8 = 0xFE;

/// Trailer id of `require_measured_root`, written only when it is `true`.
pub const TRAILER_REQUIRE_MEASURED_ROOT: u8 = 0x01;

/// Trailer id of retirement, written only for a retired policy (2026-10-05).
pub const TRAILER_RETIRED: u8 = 0x02;

/// Trailer id of a GPU part that admits `devtools` mode, written only then
/// (lot B300-07/08).
pub const TRAILER_GPU_DEV_MODE_ALLOWED: u8 = 0x03;

/// Trailer id of a GPU part's minimum count, followed by the count as one
/// byte, written only when it is not `0` (lot B300-07/08).
pub const TRAILER_GPU_MIN_COUNT: u8 = 0x04;

/// Trailer id of a GPU part whose constraints apply without requiring a GPU,
/// written only then (lot B300-07/08).
pub const TRAILER_GPU_CONSTRAINED: u8 = 0x05;

/// Trailer id of the Kubernetes allowlist, followed by its length (u32 BE)
/// and its bytes, written only when it is not empty (lot K8S-5b).
pub const TRAILER_K8S_ALLOWLIST: u8 = 0x06;

/// Trailer id of the TCB posture requirement (TCB-POSTURE P8).
///
/// Followed by its mode, a count (u32 BE) and each advisory id
/// (`u16 BE len ‖ bytes`), written only when the requirement is not `none`.
/// The last id: nothing follows it inside a policy.
pub const TRAILER_TCB_POSTURE: u8 = 0x07;

/// The mode byte of the posture trailer for `current`.
pub const TCB_POSTURE_MODE_CURRENT: u8 = 0x01;

/// The mode byte of the posture trailer for named advisories.
pub const TCB_POSTURE_MODE_ADVISORIES: u8 = 0x02;

/// The mode byte of the posture trailer for `report` (TCB-POSTURE P8b): the
/// judgement of `current` (n = 0) or of the advisories named, recorded and
/// never refusing.
pub const TCB_POSTURE_MODE_REPORT: u8 = 0x03;

/// One policy, encoded as the format above says.
///
/// # Errors
///
/// [`PolicySetError::TooLong`] only.
pub fn encode_policy(p: &SignablePolicy) -> Result<Vec<u8>, PolicySetError> {
    let mut out = Vec::new();
    put_str(&mut out, &p.name)?;
    put_strs(&mut out, &p.tee_types)?;
    put_digests(&mut out, &p.mrenclave)?;
    put_digests(&mut out, &p.mrsigner)?;
    out.extend_from_slice(&p.min_isvsvn.to_be_bytes());
    put_str(&mut out, &p.tcb_policy)?;
    put_bool(&mut out, p.require_split_secret);
    out.extend_from_slice(&p.attestation_ttl_secs.to_be_bytes());
    out.extend_from_slice(&p.cert_ttl_secs.to_be_bytes());
    match &p.gpu {
        None => out.push(0),
        Some(g) => {
            out.push(1);
            put_strs(&mut out, &g.allowed_models)?;
            put_bool(&mut out, g.cc_mode_required);
            match &g.min_driver_version {
                None => out.push(0),
                Some(v) => {
                    out.push(1);
                    put_str(&mut out, v)?;
                }
            }
            put_strs(&mut out, &g.allowed_firmware_versions)?;
            put_strs(&mut out, &g.isolation_modes)?;
            put_bool(&mut out, g.co_attestation_required);
            put_bool(&mut out, g.spdm_required);
        }
    }
    // Trailers, in ascending id, each only when it is not its default. A
    // policy that sets none encodes exactly as it did before trailers existed.
    if p.require_measured_root {
        out.push(TRAILER);
        out.push(TRAILER_REQUIRE_MEASURED_ROOT);
    }
    if p.retired {
        out.push(TRAILER);
        out.push(TRAILER_RETIRED);
    }
    if let Some(g) = &p.gpu {
        if g.dev_mode_allowed {
            out.push(TRAILER);
            out.push(TRAILER_GPU_DEV_MODE_ALLOWED);
        }
        if g.min_count != 0 {
            out.push(TRAILER);
            out.push(TRAILER_GPU_MIN_COUNT);
            out.push(g.min_count);
        }
        if g.constrained_only {
            out.push(TRAILER);
            out.push(TRAILER_GPU_CONSTRAINED);
        }
    }
    if !p.k8s_allowlist.is_empty() {
        let len = u32::try_from(p.k8s_allowlist.len()).map_err(|_| PolicySetError::TooLong)?;
        out.push(TRAILER);
        out.push(TRAILER_K8S_ALLOWLIST);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&p.k8s_allowlist);
    }
    let mode = match &p.tcb_posture {
        TcbPostureRequirement::None => None,
        TcbPostureRequirement::Current => Some(TCB_POSTURE_MODE_CURRENT),
        TcbPostureRequirement::Advisories(_) => Some(TCB_POSTURE_MODE_ADVISORIES),
        TcbPostureRequirement::Report(_) => Some(TCB_POSTURE_MODE_REPORT),
    };
    if let Some(mode) = mode {
        let mut ids: Vec<&str> = p.tcb_posture.advisories().iter().map(String::as_str).collect();
        ids.sort_unstable();
        ids.dedup();
        let n = u32::try_from(ids.len()).map_err(|_| PolicySetError::TooLong)?;
        out.push(TRAILER);
        out.push(TRAILER_TCB_POSTURE);
        out.push(mode);
        out.extend_from_slice(&n.to_be_bytes());
        for id in ids {
            let len = u16::try_from(id.len()).map_err(|_| PolicySetError::TooLong)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(id.as_bytes());
        }
    }
    Ok(out)
}

/// SHA-256 of one policy, domain-separated. What the result names.
///
/// # Errors
///
/// [`PolicySetError::TooLong`] only.
pub fn policy_digest(p: &SignablePolicy) -> Result<[u8; 32], PolicySetError> {
    let mut h = Sha256::new();
    h.update(DOMAIN_POLICY);
    h.update(encode_policy(p)?);
    Ok(h.finalize().into())
}

/// The set, without its domain: what `verify_set` checks a signature over.
///
/// # Errors
///
/// [`PolicySetError::DuplicateName`] or [`PolicySetError::TooLong`].
pub fn set_message(
    tenant_id: Uuid,
    epoch: i64,
    policies: &[SignablePolicy],
) -> Result<Vec<u8>, PolicySetError> {
    let mut sorted: Vec<&SignablePolicy> = policies.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    for w in sorted.windows(2) {
        if w[0].name == w[1].name {
            return Err(PolicySetError::DuplicateName(w[0].name.clone()));
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(tenant_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    let n = u32::try_from(sorted.len()).map_err(|_| PolicySetError::TooLong)?;
    out.extend_from_slice(&n.to_be_bytes());
    for p in sorted {
        out.extend_from_slice(&encode_policy(p)?);
    }
    Ok(out)
}

/// `DOMAIN_SET ‖ set_message`: the exact bytes the tenant signs.
///
/// # Errors
///
/// As [`set_message`].
pub fn set_signing_input(
    tenant_id: Uuid,
    epoch: i64,
    policies: &[SignablePolicy],
) -> Result<Vec<u8>, PolicySetError> {
    let mut out = DOMAIN_SET.to_vec();
    out.extend(set_message(tenant_id, epoch, policies)?);
    Ok(out)
}

/// Verify the tenant's signature over the policies as stored.
///
/// `public_key` is the uncompressed SEC1 point gate 2 registers; the signature
/// is raw r‖s or DER, as gate 2 accepts, because client tooling does not agree
/// on one.
///
/// # Errors
///
/// [`PolicySetError`] naming what failed.
pub fn verify_set(
    public_key: &[u8],
    tenant_id: Uuid,
    epoch: i64,
    policies: &[SignablePolicy],
    signature: &[u8],
) -> Result<(), PolicySetError> {
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};

    let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| PolicySetError::BadPublicKey)?;
    let sig = Signature::from_slice(signature)
        .or_else(|_| Signature::from_der(signature))
        .map_err(|_| PolicySetError::BadSignatureEncoding)?;
    let input = set_signing_input(tenant_id, epoch, policies)?;
    key.verify(&input, &sig)
        .map_err(|_| PolicySetError::SignatureMismatch)
}

/// SHA-256 of [`set_signing_input`]: which set the tenant signed at an epoch.
///
/// What [`EpochFloor::admit_set`] remembers with the epoch (S-FLOOREQ, the
/// core security audit of 2026-12-12), so that a second, different set signed
/// at the same epoch is refused. Not a wire format: nothing outside a
/// process's memory holds it. The tenant's key is not in the input, so a set
/// is the same set whatever key verified it.
///
/// # Errors
///
/// As [`set_message`].
pub fn set_digest(
    tenant_id: Uuid,
    epoch: i64,
    policies: &[SignablePolicy],
) -> Result<[u8; 32], PolicySetError> {
    Ok(Sha256::digest(set_signing_input(tenant_id, epoch, policies)?).into())
}

/// Why no single policy governs a measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectError {
    /// No signed policy lists this measurement: the enclave is refused.
    Uncovered,
    /// More than one does. Refused rather than choosing, because the choice
    /// would be the service's and not the tenant's.
    Ambiguous(Vec<String>),
    /// Only retired policies list it (2026-10-05): the tenant ended them, and
    /// they decide nothing. The names are those policies'.
    Retired(Vec<String>),
}

impl std::fmt::Display for SelectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Uncovered => f.write_str("no policy the tenant signed lists this measurement"),
            Self::Ambiguous(names) => write!(
                f,
                "several signed policies list this measurement ({}); the tenant must make exactly one do",
                names.join(", ")
            ),
            // Starts with `policy_retirement::REFUSAL_PREFIX`, like every
            // other refusal under a retired policy (review of 2026-10-05).
            Self::Retired(names) => write!(
                f,
                "{}: only retired policies list this measurement ({}); a retired policy \
                 admits nothing, and the tenant creates another one to admit it",
                crate::policy_retirement::REFUSAL_PREFIX,
                names.join(", ")
            ),
        }
    }
}

impl std::error::Error for SelectError {}

/// The one policy whose MRENCLAVE whitelist lists `measurement`.
///
/// Exact match: length and every byte. A 32-byte entry never selects for a
/// 48-byte measurement, and no prefix comparison exists (2026-09-28).
///
/// A policy with an empty MRENCLAVE whitelist governs nothing: it cannot be
/// selected, because selecting it would mean "any measurement", which is the
/// `no-policy` this module exists to end.
///
/// A retired policy is never selected (2026-10-05): a measurement listed by a
/// retired policy and by one in force is governed by the one in force, and a
/// measurement only retired policies list is [`SelectError::Retired`].
///
/// # Errors
///
/// [`SelectError`] when none, or more than one, does.
pub fn select<'a>(
    policies: &'a [SignablePolicy],
    measurement: &Measurement,
) -> Result<&'a SignablePolicy, SelectError> {
    let (retired, hits): (Vec<&SignablePolicy>, Vec<&SignablePolicy>) = policies
        .iter()
        .filter(|p| p.mrenclave.contains(measurement))
        .partition(|p| p.retired);
    match hits.as_slice() {
        [] if !retired.is_empty() => Err(SelectError::Retired(
            retired.iter().map(|p| p.name.clone()).collect(),
        )),
        [] => Err(SelectError::Uncovered),
        [one] => Ok(one),
        many => Err(SelectError::Ambiguous(
            many.iter().map(|p| p.name.clone()).collect(),
        )),
    }
}

/// The rollback rule, whoever holds the floor: an epoch below it is refused.
///
/// One comparison for [`EpochFloor`], a process's memory, and for the floor
/// [`crate::policy_set_store`] reads from `policy_set_epoch_floor` with the
/// epoch in force (2026-10-06), so the two cannot disagree on an equal epoch.
///
/// # Errors
///
/// [`PolicySetError::Rollback`], naming both epochs.
pub const fn check_floor(floor: i64, epoch: i64) -> Result<(), PolicySetError> {
    if epoch < floor {
        return Err(PolicySetError::Rollback { seen: floor, offered: epoch });
    }
    Ok(())
}

/// The highest policy-set epoch accepted per tenant, in this process.
///
/// It refuses an older signed set, replayed by rewriting the epoch in
/// PostgreSQL, once a newer one has been seen. A process starts with it empty -
/// every decision-plane guest at every `after-deploy` - and until
/// 2026-10-06 that was the whole floor, so a rollback written while nothing
/// ran was accepted after the restart. Now policy-engine and api-gw's release
/// [`raise`](Self::raise) theirs at start to the floors recorded in
/// `policy_set_epoch_floor` ([`crate::policy_set_store::seed_epoch_floor`]),
/// and every load checks the recorded floor too. What neither sees - a
/// recorded floor the database superuser lowered, a backup restored from
/// before the newer epoch - the result's `set_epoch` lets a Relying Party
/// catch.
///
/// Since the core security audit of 2026-12-12 it also remembers, with the
/// epoch, which set was accepted at it ([`set_digest`], through
/// [`admit_set`](Self::admit_set)), and refuses a different set at the same
/// epoch (S-FLOOREQ): every legitimate set is put in force at an epoch above
/// the one before (`policy_set_store::put_in_force`, one signature row per
/// epoch), so two sets at one epoch is a substitution. And a tenant it holds
/// a floor for is a tenant that signed: [`refuse_keyless`](Self::refuse_keyless)
/// refuses to read it as one that signs nothing once its key is gone
/// (S-KCHAINERASE). The set is not recorded in the database: a floor seeded
/// at start ([`raise`](Self::raise)) knows no set until one is admitted at it.
/// Across a restart the database refuses the second set: one signature per
/// tenant and epoch, which no service role may update or delete. The
/// superuser can, and could rewrite a recorded digest as well, so none is
/// kept; the result's `set_epoch` and policy digest let a Relying Party catch
/// it (2026-12-23).
#[derive(Debug, Default)]
pub struct EpochFloor(Mutex<HashMap<Uuid, Floor>>);

/// One tenant's floor: the highest epoch accepted, and the set accepted at
/// it when this process verified one there.
#[derive(Debug, Clone, Copy)]
struct Floor {
    epoch: i64,
    set: Option<[u8; 32]>,
}

impl EpochFloor {
    /// The map. A poisoned lock means a panic while holding it; the map it
    /// guards is still a map of integers and digests, so taking it is safe,
    /// and refusing to would turn one panic into a permanent refusal of
    /// every attestation.
    fn seen(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Floor>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Accept `epoch` for `tenant_id` if it is not older than the floor, and
    /// raise the floor to it.
    ///
    /// For a reader that holds the epoch alone (api-gw's release). An epoch
    /// above the floor forgets the set remembered at the old one; an equal
    /// epoch keeps it.
    ///
    /// # Errors
    ///
    /// [`PolicySetError::Rollback`].
    pub fn admit(&self, tenant_id: Uuid, epoch: i64) -> Result<(), PolicySetError> {
        let mut seen = self.seen();
        let floor = seen.entry(tenant_id).or_insert(Floor { epoch, set: None });
        check_floor(floor.epoch, epoch)?;
        if epoch > floor.epoch {
            *floor = Floor { epoch, set: None };
        }
        drop(seen);
        Ok(())
    }

    /// [`admit`](Self::admit) for a reader that verified the set: `set` is
    /// its [`set_digest`]. At the epoch of the floor, a set other than the
    /// one already accepted there is refused (S-FLOOREQ, 2026-12-12); the
    /// same set again passes, as every attestation under it does.
    ///
    /// # Errors
    ///
    /// [`PolicySetError::Rollback`], or [`PolicySetError::EpochReused`].
    pub fn admit_set(&self, tenant_id: Uuid, epoch: i64, set: [u8; 32]) -> Result<(), PolicySetError> {
        let mut seen = self.seen();
        let floor = seen.entry(tenant_id).or_insert(Floor { epoch, set: None });
        check_floor(floor.epoch, epoch)?;
        if epoch == floor.epoch && floor.set.is_some_and(|accepted| accepted != set) {
            return Err(PolicySetError::EpochReused { epoch });
        }
        *floor = Floor { epoch, set: Some(set) };
        drop(seen);
        Ok(())
    }

    /// Refuse to read `tenant_id` as a tenant that signs nothing when this
    /// process holds a floor for it (S-KCHAINERASE, 2026-12-12).
    ///
    /// A floor is only ever an epoch verified under the tenant's key, or one
    /// recorded in the database after such a verification: the tenant had a
    /// key, and a key is never removed but by the tenant's purge. A load
    /// that finds no key for it is a key chain erased from the database.
    ///
    /// # Errors
    ///
    /// [`PolicySetError::KeyGone`], naming the floor.
    pub fn refuse_keyless(&self, tenant_id: Uuid) -> Result<(), PolicySetError> {
        let held = self.seen().get(&tenant_id).map(|f| f.epoch);
        held.map_or(Ok(()), |floor| Err(PolicySetError::KeyGone { floor }))
    }

    /// Raise the floor of `tenant_id` to `epoch` when it is below.
    ///
    /// It judges nothing, and never lowers a floor: what a floor recorded in
    /// the database seeds at start (2026-10-06,
    /// [`crate::policy_set_store::seed_epoch_floor`]).
    pub fn raise(&self, tenant_id: Uuid, epoch: i64) {
        let mut seen = self.seen();
        let floor = seen.entry(tenant_id).or_insert(Floor { epoch, set: None });
        if epoch > floor.epoch {
            *floor = Floor { epoch, set: None };
        }
        drop(seen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    fn m32(b: u8) -> Measurement {
        Measurement::from([b; 32])
    }

    fn m48(b: u8) -> Measurement {
        Measurement::from([b; 48])
    }

    /// A SEV-SNP policy: its measurement is 48 bytes.
    fn policy(name: &str, measurement: u8) -> SignablePolicy {
        SignablePolicy {
            name: name.to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![m48(measurement)],
            mrsigner: vec![],
            min_isvsvn: 0,
            tcb_policy: "standard".to_owned(),
            require_split_secret: false,
            require_measured_root: false,
            retired: false,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            gpu: None,
            k8s_allowlist: Vec::new(),
            tcb_posture: TcbPostureRequirement::None,
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap()
    }

    fn sec1(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    const TENANT: Uuid = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);

    /// The fixed set of the vectors: "prod" with the 48-byte `0xAB…`, and
    /// "canary" with the 48-byte `0xCD…` and a 32-byte `0xEF…`,
    /// given in that order so that sorting by encoding (length first) has to
    /// move the 32-byte entry in front.
    fn vector_set() -> [SignablePolicy; 2] {
        let mut canary = policy("canary", 0xCD);
        canary.mrenclave.push(m32(0xEF));
        [policy("prod", 0xAB), canary]
    }

    /// The signing input for a fixed set, computed on 2026-09-28 by a
    /// throwaway script using only `hashlib` and `struct`, written from the
    /// format above and sharing no code with this module nor with
    /// `occam.tenant_signing`, whose tests carry the same constant. If the
    /// two halves disagree, a tenant's signature never verifies.
    #[test]
    fn the_signing_input_matches_the_independent_python_implementation() {
        let set = vector_set();
        let hex: String = set_signing_input(TENANT, 7, &set)
            .unwrap()
            .iter()
            .fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
        assert_eq!(hex, KNOWN_SIGNING_INPUT_HEX);
    }

    #[test]
    fn a_signed_set_verifies_and_any_change_to_a_stored_policy_breaks_it() {
        let k = key();
        let set = vec![policy("prod", 0xAB), policy("canary", 0xCD)];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &set).unwrap());
        assert!(verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()).is_ok());
        assert!(verify_set(&sec1(&k), TENANT, 7, &set, sig.to_der().as_bytes()).is_ok());

        // The operator lowers the TCB floor of one policy.
        let mut changed = set.clone();
        changed[0].tcb_policy = "permissive".to_owned();
        assert_eq!(
            verify_set(&sec1(&k), TENANT, 7, &changed, &sig.to_bytes()),
            Err(PolicySetError::SignatureMismatch)
        );
        // Or drops a policy, or claims another epoch, or another tenant.
        assert!(verify_set(&sec1(&k), TENANT, 7, &set[..1], &sig.to_bytes()).is_err());
        assert!(verify_set(&sec1(&k), TENANT, 6, &set, &sig.to_bytes()).is_err());
        assert!(verify_set(&sec1(&k), Uuid::nil(), 7, &set, &sig.to_bytes()).is_err());
    }

    #[test]
    fn order_and_duplicates_in_lists_do_not_change_the_bytes() {
        let mut a = policy("p", 1);
        a.tee_types = vec!["TDX".into(), "SEV_SNP".into(), "TDX".into()];
        a.mrenclave = vec![m48(2), m32(9), m48(1), m48(2)];
        let mut b = policy("p", 1);
        b.tee_types = vec!["SEV_SNP".into(), "TDX".into()];
        b.mrenclave = vec![m32(9), m48(1), m48(2)];
        assert_eq!(encode_policy(&a).unwrap(), encode_policy(&b).unwrap());
        // And the order of policies in the set does not either.
        let s1 = set_message(TENANT, 1, &[policy("a", 1), policy("b", 2)]).unwrap();
        let s2 = set_message(TENANT, 1, &[policy("b", 2), policy("a", 1)]).unwrap();
        assert_eq!(s1, s2);
    }

    #[test]
    fn two_policies_with_one_name_are_refused() {
        assert_eq!(
            set_message(TENANT, 1, &[policy("x", 1), policy("x", 2)]),
            Err(PolicySetError::DuplicateName("x".into()))
        );
    }

    #[test]
    fn selection_is_by_measurement_and_refuses_none_or_several() {
        let set = vector_set();
        assert_eq!(select(&set, &m48(0xAB)).unwrap().name, "prod");
        assert_eq!(select(&set, &m32(0xEF)).unwrap().name, "canary");
        assert_eq!(select(&set, &m48(0x00)), Err(SelectError::Uncovered));
        // Exact match: the 32-byte prefix of prod's measurement selects nothing.
        assert_eq!(select(&set, &m32(0xAB)), Err(SelectError::Uncovered));
        let overlapping = [policy("a", 0xAB), policy("b", 0xAB)];
        assert!(matches!(select(&overlapping, &m48(0xAB)), Err(SelectError::Ambiguous(_))));
        // An empty whitelist governs nothing.
        let mut open = policy("open", 0);
        open.mrenclave.clear();
        assert_eq!(select(&[open], &m48(0x00)), Err(SelectError::Uncovered));
    }

    #[test]
    fn the_floor_refuses_an_older_epoch_and_follows_a_newer_one() {
        let f = EpochFloor::default();
        f.admit(TENANT, 7).unwrap();
        f.admit(TENANT, 7).unwrap();
        assert_eq!(f.admit(TENANT, 6), Err(PolicySetError::Rollback { seen: 7, offered: 6 }));
        f.admit(TENANT, 8).unwrap();
        assert!(f.admit(TENANT, 7).is_err());
        // Per tenant.
        f.admit(Uuid::nil(), 1).unwrap();
    }

    /// The rule both floors apply (2026-10-06): an equal or newer epoch
    /// passes, an older one is refused naming both epochs and the replay.
    #[test]
    fn the_floor_rule_refuses_an_older_epoch_and_names_the_rollback() {
        assert_eq!(check_floor(7, 7), Ok(()));
        assert_eq!(check_floor(7, 8), Ok(()));
        let refused = check_floor(7, 6).unwrap_err();
        assert_eq!(refused, PolicySetError::Rollback { seen: 7, offered: 6 });
        let reason = refused.to_string();
        assert!(reason.contains("epoch 6 is older than epoch 7"), "{reason}");
        assert!(reason.contains("an older signed set is being replayed"), "{reason}");
    }

    /// A process seeded at start with the floor the database recorded
    /// refuses an epoch it never saw itself - the rollback written while it
    /// was down - and a lower floor read later does not lower it
    /// (2026-10-06).
    #[test]
    fn a_floor_raised_at_start_refuses_what_the_process_never_saw() {
        let f = EpochFloor::default();
        f.raise(TENANT, 9);
        assert_eq!(f.admit(TENANT, 8), Err(PolicySetError::Rollback { seen: 9, offered: 8 }));
        f.raise(TENANT, 3);
        assert!(f.admit(TENANT, 8).is_err(), "a lower floor raised later lowered it");
        f.admit(TENANT, 9).unwrap();
        f.admit(TENANT, 10).unwrap();
        // Per tenant: another tenant's floor is not this one's.
        f.raise(Uuid::nil(), 20);
        f.admit(TENANT, 10).unwrap();
    }

    /// S-FLOOREQ (the core security audit of 2026-12-12): a set accepted
    /// at an epoch is the only set accepted at it. The same set again
    /// passes, as every attestation under it does; another set the tenant
    /// signed at the same epoch, never put in force, is refused; a newer
    /// epoch moves on with its own set.
    #[test]
    fn a_second_set_at_the_epoch_of_the_floor_is_refused() {
        let in_force = set_digest(TENANT, 7, &[policy("prod", 0xAB)]).unwrap();
        let mut weaker = policy("prod", 0xAB);
        weaker.tcb_policy = "permissive".to_owned();
        let dropped = set_digest(TENANT, 7, &[weaker]).unwrap();
        assert_ne!(in_force, dropped);

        let f = EpochFloor::default();
        f.admit_set(TENANT, 7, in_force).unwrap();
        f.admit_set(TENANT, 7, in_force).unwrap();
        let refused = f.admit_set(TENANT, 7, dropped).unwrap_err();
        assert_eq!(refused, PolicySetError::EpochReused { epoch: 7 });
        assert!(refused.to_string().starts_with("policy-set epoch 7 "), "{refused}");
        // Still refused after the refusal, and the set in force still passes.
        assert!(f.admit_set(TENANT, 7, dropped).is_err());
        f.admit_set(TENANT, 7, in_force).unwrap();
        // A reader of the epoch alone passes at it and changes nothing.
        f.admit(TENANT, 7).unwrap();
        assert!(f.admit_set(TENANT, 7, dropped).is_err());
        // The next epoch, with its own set; the old epoch is a rollback.
        let next = set_digest(TENANT, 8, &[policy("prod", 0xAB)]).unwrap();
        f.admit_set(TENANT, 8, next).unwrap();
        assert_eq!(f.admit_set(TENANT, 7, in_force), Err(PolicySetError::Rollback { seen: 8, offered: 7 }));
        // A floor seeded at start knows no set: the first one at it is taken.
        let g = EpochFloor::default();
        g.raise(TENANT, 7);
        g.admit_set(TENANT, 7, dropped).unwrap();
        assert!(g.admit_set(TENANT, 7, in_force).is_err());
        // Per tenant.
        g.admit_set(Uuid::nil(), 7, in_force).unwrap();
    }

    /// S-KCHAINERASE (the core security audit of 2026-12-12): a tenant this
    /// process holds a floor for, admitted or seeded, signed; it is never
    /// read as one that signs nothing. A tenant with no floor is.
    #[test]
    fn a_tenant_with_a_floor_is_never_read_as_keyless() {
        let f = EpochFloor::default();
        assert_eq!(f.refuse_keyless(TENANT), Ok(()));
        f.admit_set(TENANT, 4, [0x11; 32]).unwrap();
        let refused = f.refuse_keyless(TENANT).unwrap_err();
        assert_eq!(refused, PolicySetError::KeyGone { floor: 4 });
        assert!(refused.to_string().starts_with("policy-set epoch 4 "), "{refused}");
        f.raise(Uuid::nil(), 2);
        assert_eq!(f.refuse_keyless(Uuid::nil()), Err(PolicySetError::KeyGone { floor: 2 }));
        let other = Uuid::from_u128(3);
        assert_eq!(f.refuse_keyless(other), Ok(()));
    }

    #[test]
    fn a_gpu_part_changes_the_digest() {
        let plain = policy("p", 1);
        let mut gpu = plain.clone();
        gpu.gpu = Some(SignableGpu {
            allowed_models: vec!["B300".into()],
            cc_mode_required: true,
            ..SignableGpu::default()
        });
        assert_ne!(policy_digest(&plain).unwrap(), policy_digest(&gpu).unwrap());
    }

    /// `require_measured_root = false` changes no byte: the policy encodes
    /// exactly as it would without the field, and its digest and the set's
    /// signing input are the independently computed v2 vectors for the
    /// policy without it. The v1 constants pinned before 2026-09-28 are gone
    /// by decision (`docs/architecture/measurement-length.md`); what this
    /// test still holds is that a trailer at its default writes nothing.
    #[test]
    fn a_policy_without_a_measured_root_encodes_exactly_as_before() {
        let prod = policy("prod", 0xAB);
        assert!(!prod.require_measured_root);
        let mut explicit = prod.clone();
        explicit.require_measured_root = false;
        assert_eq!(encode_policy(&explicit).unwrap(), encode_policy(&prod).unwrap());
        assert!(!encode_policy(&prod).unwrap().ends_with(&[TRAILER, TRAILER_REQUIRE_MEASURED_ROOT]));
        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_HEX);
        assert_eq!(hex(&set_signing_input(TENANT, 7, &vector_set()).unwrap()), KNOWN_SIGNING_INPUT_HEX);
    }

    /// `true` appends the trailer `0xFE 0x01` to that policy and to nothing
    /// else. The vectors were computed outside both implementations, as
    /// above.
    #[test]
    fn a_measured_root_is_a_trailer_the_independent_python_implementation_agrees_on() {
        let mut prod = policy("prod", 0xAB);
        prod.require_measured_root = true;
        let plain = encode_policy(&policy("prod", 0xAB)).unwrap();
        let flagged = encode_policy(&prod).unwrap();
        assert_eq!(&flagged[..plain.len()], &plain[..], "the trailer is appended, nothing moves");
        assert_eq!(&flagged[plain.len()..], &[TRAILER, TRAILER_REQUIRE_MEASURED_ROOT]);

        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_MEASURED_ROOT_HEX);
        let [_, canary] = vector_set();
        let set = [prod, canary];
        assert_eq!(
            hex(&set_signing_input(TENANT, 7, &set).unwrap()),
            KNOWN_SIGNING_INPUT_MEASURED_ROOT_HEX
        );
    }

    /// Setting or clearing the flag in the database breaks the signature,
    /// like any other change to a signed policy.
    #[test]
    fn flipping_require_measured_root_breaks_the_signature() {
        let k = key();
        let set = vec![policy("prod", 0xAB)];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &set).unwrap());
        let mut flipped = set;
        flipped[0].require_measured_root = true;
        assert_eq!(
            verify_set(&sec1(&k), TENANT, 7, &flipped, &sig.to_bytes()),
            Err(PolicySetError::SignatureMismatch)
        );
    }

    /// Retirement is the trailer `0xFE 0x02`, appended after any other, to
    /// that policy only. The vectors were computed on 2026-10-05 by a
    /// throwaway `hashlib`/`struct` script written from the format above,
    /// sharing no code with this module nor with `occam.tenant_signing`,
    /// whose tests carry the same constants (the script reproduced
    /// `KNOWN_DIGEST_PROD_HEX` first).
    #[test]
    fn a_retired_policy_is_a_trailer_the_independent_python_implementation_agrees_on() {
        let mut prod = policy("prod", 0xAB);
        prod.retired = true;
        let plain = encode_policy(&policy("prod", 0xAB)).unwrap();
        let retired = encode_policy(&prod).unwrap();
        assert_eq!(&retired[..plain.len()], &plain[..], "the trailer is appended, nothing moves");
        assert_eq!(&retired[plain.len()..], &[TRAILER, TRAILER_RETIRED]);
        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_RETIRED_HEX);

        // Both trailers, in ascending id.
        let mut both = prod.clone();
        both.require_measured_root = true;
        let encoded = encode_policy(&both).unwrap();
        assert_eq!(
            &encoded[plain.len()..],
            &[TRAILER, TRAILER_REQUIRE_MEASURED_ROOT, TRAILER, TRAILER_RETIRED]
        );
        assert_eq!(hex(&policy_digest(&both).unwrap()), KNOWN_DIGEST_PROD_MEASURED_ROOT_RETIRED_HEX);

        let [_, canary] = vector_set();
        assert_eq!(
            hex(&set_signing_input(TENANT, 7, &[prod, canary]).unwrap()),
            format!("{KNOWN_SIGNING_INPUT_HEX}fe02")
        );
    }

    /// Retiring a policy, or bringing a retired one back, in the database
    /// alone breaks the tenant's signature: the operator can do neither
    /// silently.
    #[test]
    fn retiring_or_unretiring_a_policy_breaks_the_signature() {
        let k = key();
        let live = vec![policy("prod", 0xAB)];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &live).unwrap());
        let mut retired = live.clone();
        retired[0].retired = true;
        assert_eq!(
            verify_set(&sec1(&k), TENANT, 7, &retired, &sig.to_bytes()),
            Err(PolicySetError::SignatureMismatch)
        );
        let sig_retired: Signature = k.sign(&set_signing_input(TENANT, 8, &retired).unwrap());
        assert!(verify_set(&sec1(&k), TENANT, 8, &retired, &sig_retired.to_bytes()).is_ok());
        assert_eq!(
            verify_set(&sec1(&k), TENANT, 8, &live, &sig_retired.to_bytes()),
            Err(PolicySetError::SignatureMismatch)
        );
    }

    /// A retired policy is never selected: alone it is a refusal that names
    /// it; beside a policy in force that lists the same value, it gives way.
    #[test]
    fn a_retired_policy_is_never_selected() {
        let mut old = policy("prod", 0xAB);
        old.retired = true;
        assert_eq!(
            select(std::slice::from_ref(&old), &m48(0xAB)),
            Err(SelectError::Retired(vec!["prod".to_owned()]))
        );
        let set = [old, policy("snp-lab", 0xAB)];
        assert_eq!(select(&set, &m48(0xAB)).unwrap().name, "snp-lab");
        assert_eq!(select(&set, &m48(0x01)), Err(SelectError::Uncovered));
        let reason = SelectError::Retired(vec!["prod".into()]).to_string();
        assert!(reason.contains("measurement (prod)"), "{reason}");
        assert!(
            crate::policy_retirement::is_retirement_refusal(&reason),
            "the one prefix: {reason}"
        );
        assert!(!reason.contains("  "), "one clean sentence: {reason:?}");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    #[test]
    fn the_canary_digest_is_the_independently_computed_one() {
        let [_, canary] = vector_set();
        assert_eq!(hex(&policy_digest(&canary).unwrap()), KNOWN_DIGEST_CANARY_HEX);
    }

    /// The domains moved to v2 with the digest encoding, so no v1 message can
    /// pass for a v2 one.
    #[test]
    fn the_domains_are_v2() {
        assert_eq!(DOMAIN_SET, b"occam/policy-set/ecdsa-p256/v2\0");
        assert_eq!(DOMAIN_POLICY, b"occam/policy/sha256/v2\0");
    }

    /// A 32-byte prefix and the 48-byte measurement are different entries of
    /// a signed policy, so the signature over one does not cover the other.
    #[test]
    fn a_prefix_changes_the_signed_bytes() {
        let full = policy("p", 0xAB);
        let mut prefix = full.clone();
        prefix.mrenclave = vec![m32(0xAB)];
        assert_ne!(encode_policy(&full).unwrap(), encode_policy(&prefix).unwrap());
    }


    /// The policy "hgx" of tools/testdata/b300-policy-trailer-vectors.py:
    /// a composite type, eight B300 GPUs' worth of constraints, the GPU part
    /// at its defaults for the three fields lot B300-07/08 added.
    fn hgx() -> SignablePolicy {
        SignablePolicy {
            name: "hgx".to_owned(),
            tee_types: vec!["SEV_SNP_WITH_NVIDIA_GPU".to_owned()],
            mrenclave: vec![m48(0xAB)],
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            gpu: Some(SignableGpu {
                allowed_models: vec!["B300".to_owned()],
                cc_mode_required: true,
                min_driver_version: Some("595.58.03".to_owned()),
                allowed_firmware_versions: vec!["97.00.82.00.0F".to_owned()],
                isolation_modes: vec!["multi_gpu".to_owned()],
                co_attestation_required: true,
                spdm_required: true,
                ..SignableGpu::default()
            }),
            ..SignablePolicy::default()
        }
    }

    fn with_gpu(mut p: SignablePolicy, change: impl FnOnce(&mut SignableGpu)) -> SignablePolicy {
        change(p.gpu.as_mut().expect("a GPU part"));
        p
    }

    /// D4: the three GPU fields at their defaults write nothing. The bytes
    /// and the digest were computed outside both halves, by
    /// tools/testdata/b300-policy-trailer-vectors.py (which reproduces
    /// KNOWN_DIGEST_PROD_HEX and api-gw's frozen GPU digest first).
    #[test]
    fn a_gpu_part_at_its_defaults_writes_no_trailer() {
        let d = SignableGpu::default();
        assert!(!d.dev_mode_allowed);
        assert_eq!(d.min_count, 0);
        assert!(!d.constrained_only);
        assert_eq!(hex(&encode_policy(&hgx()).unwrap()), KNOWN_HGX_POLICY_HEX);
        assert_eq!(hex(&policy_digest(&hgx()).unwrap()), KNOWN_DIGEST_HGX_HEX);
        assert!(!hex(&encode_policy(&hgx()).unwrap()).contains("fe0"));
    }

    /// Each GPU trailer, alone and all five together in ascending id, is the
    /// independently computed vector; `0x04` carries its count as one byte.
    #[test]
    fn the_gpu_trailers_are_the_independent_vectors() {
        let base = encode_policy(&hgx()).unwrap();
        let cases = [
            (with_gpu(hgx(), |g| g.dev_mode_allowed = true), "fe03", KNOWN_DIGEST_HGX_DEV_MODE_ALLOWED_HEX),
            (with_gpu(hgx(), |g| g.min_count = 8), "fe0408", KNOWN_DIGEST_HGX_MIN_COUNT_8_HEX),
            (with_gpu(hgx(), |g| g.constrained_only = true), "fe05", KNOWN_DIGEST_HGX_CONSTRAINED_HEX),
        ];
        for (p, tail, digest) in &cases {
            let encoded = encode_policy(p).unwrap();
            assert_eq!(&encoded[..base.len()], &base[..], "the trailer is appended, nothing moves");
            assert_eq!(hex(&encoded[base.len()..]), *tail);
            assert_eq!(hex(&policy_digest(p).unwrap()), *digest);
        }
        let mut all = with_gpu(hgx(), |g| {
            g.dev_mode_allowed = true;
            g.min_count = 8;
            g.constrained_only = true;
        });
        all.require_measured_root = true;
        all.retired = true;
        let encoded = encode_policy(&all).unwrap();
        assert_eq!(hex(&encoded[base.len()..]), "fe01fe02fe03fe0408fe05");
        assert_eq!(hex(&policy_digest(&all).unwrap()), KNOWN_DIGEST_HGX_ALL_HEX);
        let [prod, canary] = vector_set();
        assert_eq!(
            hex(&set_signing_input(TENANT, 7, &[prod, canary, all]).unwrap()),
            KNOWN_SIGNING_INPUT_HGX_ALL_HEX
        );
        // No GPU part, no GPU trailer, whatever a caller sets elsewhere.
        assert!(!hex(&encode_policy(&policy("prod", 0xAB)).unwrap()).contains("fe0"));
    }

    /// Changing any of the three columns in the database alone breaks the
    /// tenant's signature, like any other signed field.
    #[test]
    fn flipping_a_gpu_trailer_column_breaks_the_signature() {
        let k = key();
        let set = vec![hgx()];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &set).unwrap());
        assert!(verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()).is_ok());
        let flips: [fn(&mut SignableGpu); 3] = [
            |g| g.dev_mode_allowed = true,
            |g| g.min_count = 8,
            |g| g.constrained_only = true,
        ];
        for flip in flips {
            let changed = vec![with_gpu(hgx(), flip)];
            assert_eq!(
                verify_set(&sec1(&k), TENANT, 7, &changed, &sig.to_bytes()),
                Err(PolicySetError::SignatureMismatch)
            );
        }
    }

    /// The smallest allowlist the service stores: its schema alone, 35 bytes.
    const SMALL: &[u8] = br#"{"schema":"occam-k8s-allowlist/v1"}"#;

    fn with_allowlist(mut p: SignablePolicy, allowlist: &[u8]) -> SignablePolicy {
        p.k8s_allowlist = allowlist.to_vec();
        p
    }

    /// K8S-5b: the allowlist is the trailer `0xFE 0x06 ‖ u32 BE len ‖ bytes`,
    /// appended and moving nothing before it; the digest and the signing
    /// input are the vectors of tools/testdata/k8s-allowlist-trailer-vectors.py,
    /// computed outside both halves.
    #[test]
    fn a_k8s_allowlist_is_a_variable_length_trailer_the_independent_vectors_agree_on() {
        let plain = encode_policy(&policy("prod", 0xAB)).unwrap();
        let prod = with_allowlist(policy("prod", 0xAB), SMALL);
        let encoded = encode_policy(&prod).unwrap();
        assert_eq!(&encoded[..plain.len()], &plain[..], "the trailer is appended, nothing moves");
        assert_eq!(hex(&encoded[plain.len()..]), KNOWN_PROD_K8S_TRAILER_HEX);
        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_K8S_HEX);
        let [_, canary] = vector_set();
        assert_eq!(
            hex(&set_signing_input(TENANT, 7, &[prod, canary]).unwrap()),
            KNOWN_SIGNING_INPUT_PROD_K8S_HEX
        );
    }

    /// K8S-5b: `0x06` follows every other trailer, the GPU ones included.
    #[test]
    fn the_allowlist_trailer_comes_after_every_other() {
        let mut all = with_gpu(hgx(), |g| {
            g.dev_mode_allowed = true;
            g.min_count = 8;
            g.constrained_only = true;
        });
        all.require_measured_root = true;
        all.retired = true;
        let base = encode_policy(&hgx()).unwrap();
        let all = with_allowlist(all, SMALL);
        let encoded = encode_policy(&all).unwrap();
        assert_eq!(
            hex(&encoded[base.len()..]),
            format!("fe01fe02fe03fe0408fe05{KNOWN_PROD_K8S_TRAILER_HEX}")
        );
        assert_eq!(hex(&policy_digest(&all).unwrap()), KNOWN_DIGEST_HGX_ALL_K8S_HEX);
        let mut prod = with_allowlist(policy("prod", 0xAB), SMALL);
        prod.require_measured_root = true;
        prod.retired = true;
        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_RETIRED_K8S_HEX);
    }

    /// K8S-5b: an empty allowlist writes nothing, so no stored digest moved.
    #[test]
    fn an_empty_allowlist_writes_nothing() {
        let prod = policy("prod", 0xAB);
        { let left = &prod.k8s_allowlist; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(SignablePolicy::default().k8s_allowlist, Vec::<u8>::new());
        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_HEX);
        assert_eq!(hex(&set_signing_input(TENANT, 7, &vector_set()).unwrap()), KNOWN_SIGNING_INPUT_HEX);
        assert!(!hex(&encode_policy(&prod).unwrap()).contains("fe06"));
    }

    /// K8S-5b: another allowlist of the same length, none, or the same one on
    /// another policy breaks the tenant's signature: the operator can neither
    /// change, clear nor move it.
    #[test]
    fn changing_or_clearing_the_allowlist_breaks_the_signature() {
        let k = key();
        let set = vec![with_allowlist(policy("prod", 0xAB), SMALL), policy("canary", 0xCD)];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &set).unwrap());
        assert!(verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()).is_ok());
        let other: &[u8] = br#"{"schema":"occam-k8s-allowlist/v2"}"#;
        assert_eq!(other.len(), SMALL.len());
        let changed = [
            vec![with_allowlist(policy("prod", 0xAB), other), policy("canary", 0xCD)],
            vec![policy("prod", 0xAB), policy("canary", 0xCD)],
            vec![policy("prod", 0xAB), with_allowlist(policy("canary", 0xCD), SMALL)],
        ];
        for set in changed {
            assert_eq!(
                verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()),
                Err(PolicySetError::SignatureMismatch)
            );
        }
    }

    fn with_posture(mut p: SignablePolicy, mode: &str, ids: &[&str]) -> SignablePolicy {
        let ids: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
        p.tcb_posture = TcbPostureRequirement::from_columns(mode, &ids).expect("a valid requirement");
        p
    }

    /// TCB-POSTURE P8: the requirement is the trailer
    /// `0xFE 0x07 ‖ mode ‖ u32 BE n ‖ n × (u16 BE len ‖ id)`, appended and
    /// moving nothing before it; the digests and the signing input are the
    /// vectors of tools/testdata/tcb-posture-trailer-vectors.py, computed
    /// outside both halves.
    #[test]
    fn tcb_posture_p8_the_trailer_is_the_independent_vectors() {
        let plain = encode_policy(&policy("prod", 0xAB)).unwrap();
        let current = with_posture(policy("prod", 0xAB), "current", &[]);
        let encoded = encode_policy(&current).unwrap();
        assert_eq!(&encoded[..plain.len()], &plain[..], "the trailer is appended, nothing moves");
        assert_eq!(hex(&encoded[plain.len()..]), KNOWN_POSTURE_CURRENT_TRAILER_HEX);
        assert_eq!(hex(&policy_digest(&current).unwrap()), KNOWN_DIGEST_PROD_POSTURE_CURRENT_HEX);
        // Given out of order and with one twice: sorted and deduplicated,
        // as the vectors script writes them (`from_columns` refuses a
        // duplicate, so it is built by hand here).
        let mut named = policy("prod", 0xAB);
        named.tcb_posture = TcbPostureRequirement::Advisories(vec![
            "INTEL-SA-01036".to_owned(),
            "AMD-SB-3059".to_owned(),
            "INTEL-SA-01036".to_owned(),
        ]);
        let encoded = encode_policy(&named).unwrap();
        assert_eq!(hex(&encoded[plain.len()..]), KNOWN_POSTURE_ADVISORIES_TRAILER_HEX);
        assert_eq!(hex(&policy_digest(&named).unwrap()), KNOWN_DIGEST_PROD_POSTURE_ADVISORIES_HEX);
        assert_eq!(
            policy_digest(&named).unwrap(),
            policy_digest(&with_posture(policy("prod", 0xAB), "advisories", &["AMD-SB-3059", "INTEL-SA-01036"]))
                .unwrap()
        );
        let [_, canary] = vector_set();
        assert_eq!(
            hex(&set_signing_input(TENANT, 7, &[current, canary]).unwrap()),
            KNOWN_SIGNING_INPUT_PROD_POSTURE_HEX
        );
    }

    /// TCB-POSTURE P8: `0x07` follows every other trailer, the allowlist's
    /// included.
    #[test]
    fn tcb_posture_p8_the_trailer_comes_after_every_other() {
        let mut all = with_gpu(hgx(), |g| {
            g.dev_mode_allowed = true;
            g.min_count = 8;
            g.constrained_only = true;
        });
        all.require_measured_root = true;
        all.retired = true;
        let all = with_posture(with_allowlist(all, SMALL), "advisories", &["INTEL-SA-01036", "AMD-SB-3059"]);
        let base = encode_policy(&hgx()).unwrap();
        let encoded = encode_policy(&all).unwrap();
        assert_eq!(
            hex(&encoded[base.len()..]),
            format!("fe01fe02fe03fe0408fe05{KNOWN_PROD_K8S_TRAILER_HEX}{KNOWN_POSTURE_ADVISORIES_TRAILER_HEX}")
        );
        assert_eq!(hex(&policy_digest(&all).unwrap()), KNOWN_DIGEST_HGX_ALL_K8S_POSTURE_HEX);
    }

    /// TCB-POSTURE P8: `none` writes nothing, so no stored digest moved.
    #[test]
    fn tcb_posture_p8_none_writes_nothing() {
        assert_eq!(SignablePolicy::default().tcb_posture, TcbPostureRequirement::None);
        let prod = with_posture(policy("prod", 0xAB), "none", &[]);
        assert_eq!(hex(&policy_digest(&prod).unwrap()), KNOWN_DIGEST_PROD_HEX);
        assert_eq!(hex(&set_signing_input(TENANT, 7, &vector_set()).unwrap()), KNOWN_SIGNING_INPUT_HEX);
        assert!(!hex(&encode_policy(&prod).unwrap()).contains("fe07"));
        assert_eq!(TRAILER_TCB_POSTURE, 0x07);
        assert_eq!((TCB_POSTURE_MODE_CURRENT, TCB_POSTURE_MODE_ADVISORIES), (0x01, 0x02));
    }

    /// TCB-POSTURE P8: the operator can neither clear, add, change nor move a
    /// requirement: each breaks the tenant's signature.
    #[test]
    fn tcb_posture_p8_changing_the_requirement_breaks_the_signature() {
        let k = key();
        let set = vec![with_posture(policy("prod", 0xAB), "advisories", &["AMD-SB-3059"]), policy("canary", 0xCD)];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &set).unwrap());
        assert!(verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()).is_ok());
        let changed = [
            vec![policy("prod", 0xAB), policy("canary", 0xCD)],
            vec![with_posture(policy("prod", 0xAB), "current", &[]), policy("canary", 0xCD)],
            vec![with_posture(policy("prod", 0xAB), "advisories", &["AMD-SB-3058"]), policy("canary", 0xCD)],
            vec![
                with_posture(policy("prod", 0xAB), "advisories", &["AMD-SB-3059", "AMD-SB-1"]),
                policy("canary", 0xCD),
            ],
            vec![policy("prod", 0xAB), with_posture(policy("canary", 0xCD), "advisories", &["AMD-SB-3059"])],
        ];
        for set in changed {
            assert_eq!(
                verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()),
                Err(PolicySetError::SignatureMismatch)
            );
        }
    }

    /// TCB-POSTURE P8b: `report` is the mode byte `0x03` under the same
    /// layout, with no advisory (n = 0) or the named ones sorted and
    /// deduplicated; its digests are the independent vectors, and it differs
    /// from `current` by that byte alone.
    ///
    /// To watch it fail: write `TCB_POSTURE_MODE_CURRENT` for `Report` in
    /// `encode_policy`.
    #[test]
    fn tcb_posture_p8b_report_is_the_mode_byte_0x03() {
        let plain = encode_policy(&policy("prod", 0xAB)).unwrap();
        let report = with_posture(policy("prod", 0xAB), "report", &[]);
        let encoded = encode_policy(&report).unwrap();
        assert_eq!(&encoded[..plain.len()], &plain[..], "the trailer is appended, nothing moves");
        assert_eq!(hex(&encoded[plain.len()..]), KNOWN_POSTURE_REPORT_TRAILER_HEX);
        assert_eq!(hex(&policy_digest(&report).unwrap()), KNOWN_DIGEST_PROD_POSTURE_REPORT_HEX);
        let mut named = policy("prod", 0xAB);
        named.tcb_posture = TcbPostureRequirement::Report(vec![
            "INTEL-SA-01036".to_owned(),
            "AMD-SB-3059".to_owned(),
            "INTEL-SA-01036".to_owned(),
        ]);
        let encoded = encode_policy(&named).unwrap();
        assert_eq!(hex(&encoded[plain.len()..]), KNOWN_POSTURE_REPORT_ADVISORIES_TRAILER_HEX);
        assert_eq!(hex(&policy_digest(&named).unwrap()), KNOWN_DIGEST_PROD_POSTURE_REPORT_ADVISORIES_HEX);
        assert_eq!(TCB_POSTURE_MODE_REPORT, 0x03);
        // The P8 vectors did not move.
        assert_eq!(
            hex(&policy_digest(&with_posture(policy("prod", 0xAB), "current", &[])).unwrap()),
            KNOWN_DIGEST_PROD_POSTURE_CURRENT_HEX
        );
    }

    /// TCB-POSTURE P8b: moving a policy from refusing to reporting, or back,
    /// breaks the tenant's signature, as every other change does.
    #[test]
    fn tcb_posture_p8b_switching_report_and_enforce_breaks_the_signature() {
        let k = key();
        let set = vec![with_posture(policy("prod", 0xAB), "report", &[]), policy("canary", 0xCD)];
        let sig: Signature = k.sign(&set_signing_input(TENANT, 7, &set).unwrap());
        assert!(verify_set(&sec1(&k), TENANT, 7, &set, &sig.to_bytes()).is_ok());
        for changed in [
            vec![with_posture(policy("prod", 0xAB), "current", &[]), policy("canary", 0xCD)],
            vec![with_posture(policy("prod", 0xAB), "report", &["AMD-SB-3059"]), policy("canary", 0xCD)],
            vec![policy("prod", 0xAB), policy("canary", 0xCD)],
        ] {
            assert_eq!(
                verify_set(&sec1(&k), TENANT, 7, &changed, &sig.to_bytes()),
                Err(PolicySetError::SignatureMismatch)
            );
        }
    }

    // Computed on 2026-11-30 by `python tools/testdata/tcb-posture-trailer-vectors.py`,
    // written from the format above with hashlib and struct only, sharing no
    // code with this module nor with occam.tenant_signing, whose tests carry
    // the same constants (`--check` compares all three).
    const KNOWN_POSTURE_CURRENT_TRAILER_HEX: &str = "fe070100000000";
    const KNOWN_POSTURE_ADVISORIES_TRAILER_HEX: &str = "fe070200000002000b414d442d53422d33303539000e494e54454c2d53412d3031303336";
    const KNOWN_DIGEST_PROD_POSTURE_CURRENT_HEX: &str = "47dbe1d56626752886dedc4327af90160544543fd78b2df18ad6cea01323a561";
    const KNOWN_DIGEST_PROD_POSTURE_ADVISORIES_HEX: &str = "29715b450094a96ff948e441494721989e22415d8555303f3d76220b2f4e0aa1";
    const KNOWN_DIGEST_HGX_ALL_K8S_POSTURE_HEX: &str = "55895c37d4cf97fa240a121da84f0dbca73ca589d0d49ce5f91d658d5b951712";
    const KNOWN_SIGNING_INPUT_PROD_POSTURE_HEX: &str = concat!(
        "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f7632001111111111111111111111111111111100",
        "00000000000007000000020000000663616e61727900000001000000075345565f534e500000000220efefefefefefef",
        "efefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e",
        "1000003840000000000470726f6400000001000000075345565f534e500000000130abababababababababababababab",
        "abababababababababababababababababababababababababababababababababab000000000000000000087374616e",
        "646172640000000e100000384000fe070100000000",
    );
    // P8b, computed on 2026-12-01 by the same script.
    const KNOWN_POSTURE_REPORT_TRAILER_HEX: &str = "fe070300000000";
    const KNOWN_POSTURE_REPORT_ADVISORIES_TRAILER_HEX: &str = "fe070300000002000b414d442d53422d33303539000e494e54454c2d53412d3031303336";
    const KNOWN_DIGEST_PROD_POSTURE_REPORT_HEX: &str = "90972689937d39fade8ccf0d905af3e5728969ea03756b2e4111cbb5126a6ad5";
    const KNOWN_DIGEST_PROD_POSTURE_REPORT_ADVISORIES_HEX: &str = "9ce7b1876e707f7a45007f023697ac3514738fd231768bacae0380e195411f9b";

    // Computed on 2026-10-17 by `python tools/testdata/k8s-allowlist-trailer-vectors.py`,
    // written from the format above with hashlib, struct and json only, sharing
    // no code with this module nor with occam.tenant_signing, whose tests carry
    // the same constants (`--check` compares both).
    const KNOWN_PROD_K8S_TRAILER_HEX: &str = "fe06000000237b22736368656d61223a226f6363616d2d6b38732d616c6c6f776c6973742f7631227d";
    const KNOWN_DIGEST_PROD_K8S_HEX: &str = "18e3adcb032326dfad2e24fe14b5d2664536687a9e7656a0208b0b205fee56dc";
    const KNOWN_DIGEST_PROD_RETIRED_K8S_HEX: &str = "02f9578bd8b32b3c82fd51cec52a34a2f81b783116538d1865dfa88891e2e539";
    const KNOWN_DIGEST_HGX_ALL_K8S_HEX: &str = "d51551cb2dde3b487d17a96202690f58fc2bf0552dc8f68bb1ea5c40a30e9cc7";
    const KNOWN_SIGNING_INPUT_PROD_K8S_HEX: &str = concat!(
        "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f7632001111111111111111111111111111111100",
        "00000000000007000000020000000663616e61727900000001000000075345565f534e500000000220efefefefefefef",
        "efefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e",
        "1000003840000000000470726f6400000001000000075345565f534e500000000130abababababababababababababab",
        "abababababababababababababababababababababababababababababababababab000000000000000000087374616e",
        "646172640000000e100000384000fe06000000237b22736368656d61223a226f6363616d2d6b38732d616c6c6f776c69",
        "73742f7631227d",
    );

    // Computed on 2026-10-14 by `python tools/testdata/b300-policy-trailer-vectors.py`,
    // written from the format above with hashlib and struct only, sharing no
    // code with this module nor with occam.tenant_signing, whose tests carry
    // the same constants (`--check` compares both).
    const KNOWN_HGX_POLICY_HEX: &str = concat!(
        "0000000368677800000001000000175345565f534e505f574954485f4e56494449415f4750550000000130ababababab",
        "ababababababababababababababababababababababababababababababababababababababababababab0000000000",
        "00000000087374616e646172640100000e1000003840010000000100000004423330300101000000093539352e35382e",
        "3033000000010000000e39372e30302e38322e30302e304600000001000000096d756c74695f6770750101",
    );
    const KNOWN_DIGEST_HGX_HEX: &str = "288d7ac11311d1e344ae708e36d6dc847a1dcb8bfe95621837a35de1c189c380";
    const KNOWN_DIGEST_HGX_DEV_MODE_ALLOWED_HEX: &str = "010967700b2f2a872681c574478e61e40f4e031d2df4f67320b380670b35fcc4";
    const KNOWN_DIGEST_HGX_MIN_COUNT_8_HEX: &str = "89bafbc82a475e2f1d0e579f970f553a825f331c1af54e3ec1bbf085a4424244";
    const KNOWN_DIGEST_HGX_CONSTRAINED_HEX: &str = "f0cad6abfeb3b8dd76644ed9ba8b1bf986843bfb1dc410df81b4790af3a7b1e1";
    const KNOWN_DIGEST_HGX_ALL_HEX: &str = "b5621399881f7ba76dcac0215010bd403cded895081ad59ee37f7a3be0b5e949";
    const KNOWN_SIGNING_INPUT_HGX_ALL_HEX: &str = concat!(
        "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f7632001111111111111111111111111111111100",
        "00000000000007000000030000000663616e61727900000001000000075345565f534e500000000220efefefefefefef",
        "efefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e",
        "1000003840000000000368677800000001000000175345565f534e505f574954485f4e56494449415f47505500000001",
        "30ababababababababababababababababababababababababababababababababababababababababababababababab",
        "ab000000000000000000087374616e646172640100000e10000038400100000001000000044233303001010000000935",
        "39352e35382e3033000000010000000e39372e30302e38322e30302e304600000001000000096d756c74695f67707501",
        "01fe01fe02fe03fe0408fe050000000470726f6400000001000000075345565f534e500000000130abababababababab",
        "abababababababababababababababababababababababababababababababababababababababab0000000000000000",
        "00087374616e646172640000000e100000384000",
    );

    const KNOWN_DIGEST_PROD_HEX: &str =
        "7e6610d83c67380f20bbef6ce0a1648f41ed8654cbd4ebe08f57c765dd04d717";

    const KNOWN_DIGEST_PROD_MEASURED_ROOT_HEX: &str =
        "44bf3465b0332d71039402189d5b5f58affae40227100130000def691aa53526";

    const KNOWN_DIGEST_PROD_RETIRED_HEX: &str =
        "87da1523cef9886c1e70badb3b6f54defa6d2f65bbba362e55dcdcca4f2be64e";

    const KNOWN_DIGEST_PROD_MEASURED_ROOT_RETIRED_HEX: &str =
        "8fd0be141527146ba6314f9d616435d895fd4efa29b43b869902b810234531f6";

    const KNOWN_DIGEST_CANARY_HEX: &str =
        "29c8a70936be47c79e1df4fcc534aaf806316f84075e6d6872e2b83614b7fe53";

    const KNOWN_SIGNING_INPUT_MEASURED_ROOT_HEX: &str = "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f763200111111111111111111111111111111110000000000000007000000020000000663616e61727900000001000000075345565f534e500000000220efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e1000003840000000000470726f6400000001000000075345565f534e500000000130abababababababababababababababababababababababababababababababababababababababababababababababab000000000000000000087374616e646172640000000e100000384000fe01";

    const KNOWN_SIGNING_INPUT_HEX: &str = "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f763200111111111111111111111111111111110000000000000007000000020000000663616e61727900000001000000075345565f534e500000000220efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e1000003840000000000470726f6400000001000000075345565f534e500000000130abababababababababababababababababababababababababababababababababababababababababababababababab000000000000000000087374616e646172640000000e100000384000";
}
