//! Rotating the regional PKI root (S-ROOTROT, 2026-11-12): what api-gw and
//! enrollment-svc agree on.
//!
//! Modelled on [`crate::ca_rotation`], the tenant CA rotation, and for the
//! same reason one module: the two ends are two crates, and a route, a
//! header, a field or a root's name spelled differently on each side is the
//! defect class CLAUDE.md lists under "Where two sides have to agree, there
//! is one function".
//!
//! `POST /api/v1/pki/root/rotate` and `POST /api/v1/pki/root/retire` are
//! api-gw's, for an administrator only: api-gw authenticates the caller and
//! relays the request to enrollment-svc's [`ROTATE_PATH`] or
//! [`RETIRE_PATH`], which alone holds the PKI, the caller in
//! `ca_rotation::ACTOR_TYPE_HEADER` (always `admin`) and
//! `ca_rotation::ACTOR_ID_HEADER`, under the internal token. enrollment-svc
//! stores the `pki.root_rotation` or `pki.root_retired` entry
//! ([`audit_details`], [`retire_audit_details`]) before it changes anything.
//!
//! # What a rotation does
//!
//! - A new key in OKMS under the next epoch's name
//!   (`KeyRef::pki_root_at`, `REGION_<region>_E<n>_ROOT_PKI`), and a new
//!   self-signed root whose subject names its epoch ([`root_subject_dn`]), so
//!   two roots of a region never share a name.
//! - Every live tenant CA of the region re-issued under the new root, at its
//!   epoch, with its key and its subject unchanged: the certificates it
//!   issued keep naming it as their issuer, so api-gw's admission
//!   (`ca_rotation::issuer_is`) is unchanged, and every certificate issued
//!   from then on - renewals included - chains to the new root.
//! - [`RootRotationMode::Planned`]: the old root and the tenant CAs it
//!   signed stay trusted until the last unrevoked certificate chaining to
//!   them expires (`trusted_until`), or until they are retired: `GET /api/v1/pki/ca`, `GET
//!   /api/v1/pki/root` and the ingress's `ca.crt` (deployment
//!   `deployment/control-plane/06-deploy.sh`) carry every root still trusted, so no agent loses
//!   its mTLS, and each moves to the new root at its next renewal.
//! - [`RootRotationMode::Compromise`]: the same, the old root and every CA
//!   it signed trusted until now, and every certificate of the region not
//!   yet revoked revoked at once, `revoked_by` starting with
//!   `ca_rotation::COMPROMISE_REVOKED_BY_PREFIX` so the revocation stream
//!   tells each listening agent ([`revoked_by`]).
//!
//! A request names the epoch of the root it rotates from
//! ([`RotateRequest::from_epoch`]): the same request sent again after a lost
//! answer is refused ([`epoch_refusal`]) rather than rotating twice.
//!
//! # Retiring the old root
//!
//! Never implicit. `POST /api/v1/pki/root/retire {"epoch": n}` ends the
//! trust of a root a rotation retired, and of every tenant CA it signed -
//! refused (409, [`still_in_use`]) while any unrevoked, unexpired agent
//! certificate still chains to it. The ingress's `ca.crt` drops it at the
//! next `deployment/control-plane/06-deploy.sh --agent-ca`; its key stays in OKMS until an
//! administrator deletes it (`DELETE /api/v1/kms/keys/{name}`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// enrollment-svc's root rotation route, behind the internal token.
pub const ROTATE_PATH: &str = "/admin/pki/root/rotate";

/// enrollment-svc's root retirement route, behind the internal token.
pub const RETIRE_PATH: &str = "/admin/pki/root/retire";

/// Which root rotation is asked. There is no default: a request names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootRotationMode {
    /// A new root; the old one trusted until its last certificate expires.
    Planned,
    /// A new root; the old one trusted until now, and every certificate of
    /// the region not yet revoked revoked.
    Compromise,
}

impl RootRotationMode {
    /// The wire spelling, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Compromise => "compromise",
        }
    }

    /// `pki_certificates.superseded_reason` of the root and the tenant CAs
    /// this mode retires.
    ///
    /// `root_rotation` is the reason `rotate_root_to_canonical` has written
    /// since 2026-09-22; the schema's CHECK lists both, beside the tenant CA
    /// rotation's two ([`SUPERSEDED_REASONS`]).
    #[must_use]
    pub const fn superseded_reason(self) -> &'static str {
        match self {
            Self::Planned => "root_rotation",
            Self::Compromise => "root_compromise",
        }
    }
}

/// Every `pki_certificates.superseded_reason` the schema's CHECK admits.
///
/// In the order it lists them: the two a root rotation writes, then the two
/// a tenant CA rotation writes (`ca_rotation::RotationMode::superseded_reason`).
pub const SUPERSEDED_REASONS: [&str; 4] = ["root_rotation", "root_compromise", "ca_rotation", "ca_compromise"];

/// The body of `POST /api/v1/pki/root/rotate`, relayed as it is.
///
/// Unknown fields are refused: on an operation that can revoke a whole
/// region, a misspelt field must not be read as its absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    /// The rotation asked.
    pub mode: RootRotationMode,
    /// The epoch of the root the caller rotates from, as
    /// `GET /api/v1/pki/root` names it. Required.
    ///
    /// The relay gives up after 30 s, so a 502 can hide a rotation that
    /// committed; the rotation compares this with the live root under the
    /// lock its transaction takes, and a mismatch rotates nothing: 409,
    /// naming the epoch in force ([`epoch_refusal`]).
    pub from_epoch: u32,
}

/// The body of `POST /api/v1/pki/root/retire`, relayed as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireRequest {
    /// The epoch of the retired root whose trust ends.
    pub epoch: u32,
}

/// The refusal of a root rotation asked from `asked` while the live root is
/// at `current`: what the 409 says.
///
/// The one spelling both places that refuse it use (the handler before the
/// entry, the transaction under its lock).
#[must_use]
pub fn epoch_refusal(asked: u32, current: u32) -> String {
    format!(
        "The regional root is at epoch {current}, not {asked}, so nothing was rotated. If this request repeats one \
         that failed with a 502 or a timeout, that one committed: read GET /api/v1/pki/root, and ask again with \
         from_epoch {current} only if another rotation is wanted"
    )
}

/// The refusal of a retirement while `certificates` unrevoked, unexpired
/// agent certificates still chain to the root at `epoch`: 409, nothing
/// audited or changed.
#[must_use]
pub fn still_in_use(epoch: u32, certificates: u64) -> String {
    format!(
        "{certificates} unrevoked agent certificates that have not expired still chain to the root at epoch {epoch}, \
         so it was not retired: its agents move to the new root at their next renewal. Ask again once they have, \
         or revoke them"
    )
}

/// The refusal of a retirement of a root that is not a retired one still
/// trusted: the live root, one whose trust already ended, or none.
#[must_use]
pub fn not_retirable(epoch: u32, live: bool) -> String {
    if live {
        format!(
            "The root at epoch {epoch} is the live one, so it was not retired: rotate it first \
             (POST /api/v1/pki/root/rotate)"
        )
    } else {
        format!("The root at epoch {epoch} is not trusted any more, so there was nothing to retire")
    }
}

/// The subject of the regional root at `epoch`, the one place it is spelled.
///
/// Epoch 1 is, byte for byte, the subject every root carried before a root
/// could be rotated. From epoch 2 the common name ends with ` E<epoch>`, so
/// two roots of a region never share a name: a party building a chain from a
/// tenant CA's issuer name finds one root, and an operator reading a
/// certificate tells them apart without its fingerprint.
#[must_use]
pub fn root_subject_dn(region: &str, epoch: u32) -> String {
    if epoch <= 1 {
        format!("CN=oCCAM Regional Root CA {region},O=OVHcloud,C=FR")
    } else {
        format!("CN=oCCAM Regional Root CA {region} E{epoch},O=OVHcloud,C=FR")
    }
}

/// One regional root, as a rotation answer and `GET /api/v1/pki/root` name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootEpoch {
    /// Its key generation: 1 until the region's first root rotation.
    pub epoch: u32,
    /// Its OKMS key (`KeyRef::pki_root_at`): a reference, never key material.
    pub key_ref: String,
    /// Its subject, [`root_subject_dn`].
    pub subject: String,
    /// The certificate's `notBefore`.
    pub not_before: DateTime<Utc>,
    /// The certificate's `notAfter`.
    pub not_after: DateTime<Utc>,
    /// For a retired root, until when certificates chaining to it may still
    /// be presented: the latest of its tenant CAs' horizons, or the
    /// rotation's instant when none is left, or the retirement's. `None` for
    /// the live root.
    pub trusted_until: Option<DateTime<Utc>>,
    /// The SHA-256 of the certificate, lowercase hex: what a Relying Party
    /// pins, and what `deployment/control-plane/06-deploy.sh` prints beside the ingress secret.
    pub sha256: String,
    /// The certificate, base64url DER.
    pub root_cert: String,
}

/// What a root rotation did, as enrollment-svc answers it and api-gw relays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateResponse {
    /// The region whose root rotated.
    pub region: String,
    /// The rotation done.
    pub mode: RootRotationMode,
    /// The root the rotation retired.
    pub previous: RootEpoch,
    /// The root every tenant CA is signed by from now on.
    pub current: RootEpoch,
    /// How many live tenant CAs were re-issued under the new root.
    pub tenant_cas_reissued: u64,
    /// How many agent certificates were revoked: every one of the region not
    /// yet revoked for a compromise, none for a planned rotation.
    pub certificates_revoked: u64,
    /// What the operator does next, always the same sentence
    /// ([`INGRESS_STEP`]): the ingress trusts the new root only once its
    /// secret is rewritten.
    pub next_step: String,
    /// Always `true`: the `pki.root_rotation` entry is stored first.
    pub audited: bool,
}

/// What a retirement did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetireResponse {
    /// The region.
    pub region: String,
    /// The root whose trust ended, `trusted_until` the retirement's instant.
    pub retired: RootEpoch,
    /// How many tenant CAs it signed stopped being trusted with it.
    pub tenant_cas_untrusted: u64,
    /// [`INGRESS_STEP`].
    pub next_step: String,
    /// Always `true`: the `pki.root_retired` entry is stored first.
    pub audited: bool,
}

/// The operator's next step after a rotation or a retirement: the ingress
/// reads its trusted roots from the `occam-agent-ca` secret, which nothing
/// in the cluster rewrites by itself.
pub const INGRESS_STEP: &str = "Rewrite the ingress's trusted roots now: ./deployment/control-plane/06-deploy.sh --agent-ca \
     (every root still trusted goes into occam-agent-ca's ca.crt). Until then the ingress refuses the certificates \
     issued under the new root.";

/// The details of the `pki.root_rotation` entry, stored before anything
/// changes: the request, the root it retires and the key it creates.
#[must_use]
pub fn audit_details(mode: RootRotationMode, from_key: &str, from_epoch: u32, to_key: &str, to_epoch: u32) -> String {
    format!(
        "mode={} from={from_key} from_epoch={from_epoch} to={to_key} to_epoch={to_epoch}",
        mode.as_str()
    )
}

/// The details of the `pki.root_retired` entry, stored before the trust ends.
#[must_use]
pub fn retire_audit_details(key: &str, epoch: u32) -> String {
    format!("retire={key} epoch={epoch}")
}

/// `agent_certificates.revoked_by` on a certificate a root compromise revokes.
///
/// Under `ca_rotation::COMPROMISE_REVOKED_BY_PREFIX`, so the revocation
/// stream's indexed question finds it as it finds a tenant CA compromise's,
/// then `root:` and the caller.
#[must_use]
pub fn revoked_by(actor_id: &str) -> String {
    format!("{}root:{actor_id}", crate::ca_rotation::COMPROMISE_REVOKED_BY_PREFIX)
}

/// The SHA-256 of a DER certificate, lowercase hex.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    sha2::Sha256::digest(der).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire spelling is serde's, and `as_str` says the same; each mode
    /// retires with its own reason.
    #[test]
    fn s_rootrot_a_mode_is_spelled_the_same_by_serde_and_by_as_str() {
        for mode in [RootRotationMode::Planned, RootRotationMode::Compromise] {
            let wire = serde_json::to_value(mode).expect("serialises");
            assert_eq!(wire, serde_json::Value::String(mode.as_str().to_owned()));
            let back: RootRotationMode = serde_json::from_value(wire).expect("parses");
            assert_eq!(back, mode);
        }
        assert_eq!(RootRotationMode::Planned.superseded_reason(), "root_rotation");
        assert_eq!(RootRotationMode::Compromise.superseded_reason(), "root_compromise");
        assert_eq!(&SUPERSEDED_REASONS[..2], &["root_rotation", "root_compromise"]);
        assert_eq!(
            &SUPERSEDED_REASONS[2..],
            &[
                crate::ca_rotation::RotationMode::Planned.superseded_reason(),
                crate::ca_rotation::RotationMode::Compromise.superseded_reason()
            ]
        );
    }

    /// The schema's CHECK on `superseded_reason` admits all four reasons.
    ///
    /// Both places hold them, the CREATE TABLE and the convergence block that
    /// widens a live table's: a reason the CHECK refuses would make every root rotation of
    /// that mode fail inside its transaction.
    ///
    /// To watch it fail: drop `root_compromise` from one of the two lists.
    #[test]
    fn s_rootrot_the_schema_admits_every_superseded_reason_in_both_places() {
        let schema = include_str!("../../database/occam_database.sql");
        let listed = format!("('{}')", SUPERSEDED_REASONS.join("', '"));
        assert_eq!(
            schema.matches(listed.as_str()).count(),
            2,
            "the CREATE TABLE and the convergence block must both list {listed}"
        );
    }

    /// A rotation body is the mode and the epoch rotated from, a retirement
    /// body the epoch retired; anything else, and either alone, is refused.
    #[test]
    fn s_rootrot_a_request_names_its_fields_and_nothing_else() {
        let ok: RotateRequest = serde_json::from_str(r#"{"mode":"planned","from_epoch":1}"#).expect("parses");
        assert_eq!(ok, RotateRequest { mode: RootRotationMode::Planned, from_epoch: 1 });
        for refused in [
            "{}",
            r#"{"mode":"planned"}"#,
            r#"{"from_epoch":1}"#,
            r#"{"mode":"planned","from_epoch":-1}"#,
            r#"{"mode":"later","from_epoch":1}"#,
            r#"{"mode":"planned","from_epoch":1,"region":"eu-west-gra"}"#,
        ] {
            assert!(serde_json::from_str::<RotateRequest>(refused).is_err(), "{refused} parsed");
        }
        let retire: RetireRequest = serde_json::from_str(r#"{"epoch":1}"#).expect("parses");
        assert_eq!(retire.epoch, 1);
        for refused in ["{}", r#"{"epoch":"1"}"#, r#"{"epoch":1,"force":true}"#] {
            assert!(serde_json::from_str::<RetireRequest>(refused).is_err(), "{refused} parsed");
        }
    }

    /// Epoch 1 keeps the subject every root had; the others name their
    /// epoch, so no two roots of a region share a name, and each is a name
    /// the PKI can sign.
    ///
    /// To watch it fail: drop the epoch from the `n ≥ 2` subject.
    #[test]
    fn s_rootrot_a_rotated_root_names_its_epoch_and_the_first_keeps_its_name() {
        assert_eq!(root_subject_dn("eu-west-gra", 1), "CN=oCCAM Regional Root CA eu-west-gra,O=OVHcloud,C=FR");
        assert_eq!(root_subject_dn("eu-west-gra", 2), "CN=oCCAM Regional Root CA eu-west-gra E2,O=OVHcloud,C=FR");
        let names: std::collections::HashSet<String> =
            [1, 2, 3, 10, 11].map(|e| root_subject_dn("eu-west-gra", e)).into_iter().collect();
        assert_eq!(names.len(), 5, "two epochs share a root name");
        for epoch in [1, 2, u32::MAX] {
            assert!(crate::x509::parse_dn(&root_subject_dn("eu-west-gra", epoch)).is_ok());
        }
    }

    /// The refusals say nothing changed, name the epochs and the count, and
    /// lost no line continuation.
    #[test]
    fn s_rootrot_the_refusals_name_what_is_in_force() {
        let refused = epoch_refusal(1, 2);
        assert!(refused.starts_with("The regional root is at epoch 2, not 1, so nothing was rotated."), "{refused}");
        assert!(refused.contains("from_epoch 2 only if another rotation is wanted"), "{refused}");
        let in_use = still_in_use(1, 7);
        assert!(in_use.starts_with("7 unrevoked agent certificates"), "{in_use}");
        assert!(in_use.contains("root at epoch 1, so it was not retired"), "{in_use}");
        assert!(not_retirable(2, true).contains("is the live one"));
        assert!(not_retirable(1, false).contains("not trusted any more"));
        for text in [refused, in_use, not_retirable(2, true), INGRESS_STEP.to_owned()] {
            assert!(!text.contains("  "), "a lost line continuation: {text}");
        }
    }

    /// The entries name the request and the keys; a compromise's
    /// revocations are found by the revocation stream's prefix.
    #[test]
    fn s_rootrot_the_entries_and_the_revocation_name_what_was_asked() {
        assert_eq!(
            audit_details(
                RootRotationMode::Planned,
                "REGION_eu-west-gra_ROOT_PKI",
                1,
                "REGION_eu-west-gra_E2_ROOT_PKI",
                2
            ),
            "mode=planned from=REGION_eu-west-gra_ROOT_PKI from_epoch=1 to=REGION_eu-west-gra_E2_ROOT_PKI to_epoch=2"
        );
        assert_eq!(retire_audit_details("REGION_eu-west-gra_ROOT_PKI", 1), "retire=REGION_eu-west-gra_ROOT_PKI epoch=1");
        assert_eq!(revoked_by("ops-1"), "pki-rotation:compromise:root:ops-1");
        assert!(revoked_by("ops-1").starts_with(crate::ca_rotation::COMPROMISE_REVOKED_BY_PREFIX));
    }

    /// The fingerprint is the SHA-256 of the bytes, as `openssl x509
    /// -fingerprint -sha256` prints it without the colons, lowercased.
    #[test]
    fn s_rootrot_the_fingerprint_is_the_sha256_of_the_der() {
        assert_eq!(fingerprint(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
