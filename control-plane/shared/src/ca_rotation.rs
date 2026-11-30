//! Rotating a tenant CA (2026-10-06): what api-gw and enrollment-svc agree on.
//!
//! `POST /api/v1/pki/rotate` is api-gw's: it authenticates the caller,
//! decides whose CA, and relays the request to enrollment-svc's
//! [`ROTATE_PATH`], since enrollment-svc alone holds the PKI. The relay
//! carries the tenant in [`TENANT_HEADER`] and the caller in
//! [`ACTOR_TYPE_HEADER`] and [`ACTOR_ID_HEADER`], under the internal token:
//! enrollment-svc believes them only behind that token, as it believes the
//! renewal identity api-gw relays (`enrolment_credential`). enrollment-svc
//! stores the `pki.rotation` entry ([`audit_details`]) before it creates
//! anything, and answers a [`RotateResponse`], which api-gw relays unchanged.
//!
//! One module because the two ends are two crates: a route, a header, a
//! field or a CA's name spelled differently on each side is the defect class
//! CLAUDE.md lists under "Where two sides have to agree, there is one
//! function". api-gw's `GET /api/v1/pki/ca` reads the rows the rotation
//! wrote, so it selects them with [`RotationMode::superseded_reason`] too.
//!
//! # The two modes
//!
//! - [`RotationMode::Planned`]: a new key in OKMS under the next epoch's name
//!   (`KeyRef::pki_ca_at`), a new CA certificate signed by the regional root
//!   as the first was, and every certificate issued from then on - renewals
//!   included - under it. The certificates the previous CA issued stay valid:
//!   that CA stays trusted until the last of them expires (`trusted_until`),
//!   so no agent loses its mTLS, and each moves to the new CA at its next
//!   renewal.
//! - [`RotationMode::Compromise`]: the same, and every certificate of the
//!   tenant not yet revoked is revoked at once - the previous CA's, those of
//!   any CA an earlier planned rotation retired, expired ones included, since
//!   a key that is not trusted any more could sign a copy of any of them with
//!   a later `notAfter`. Every agent of the tenant listening to its
//!   revocation stream is told within the stream's poll (api-gw
//!   `rest/revocations.rs`, by [`COMPROMISE_REVOKED_BY_PREFIX`], 2026-10-07);
//!   one that is not is refused at its next request. Each enrols again
//!   with its enrolment credential.
//!
//! A request names the epoch of the CA it rotates from
//! ([`RotateRequest::from_epoch`], 2026-10-07): the same request sent again
//! after a lost answer is refused ([`epoch_refusal`]) rather than rotating
//! a second time.
//!
//! Neither mode rotates a key in place: audit H6's refusal
//! (`KeyRef::rotation_refusal`) stands, and the previous key stays in OKMS
//! until it is deleted deliberately (`DELETE /api/v1/kms/keys/{name}`).
//!
//! An administrator rotates the CA of the tenant it names, a tenant's own
//! user or machine client its own CA - but only while fewer than
//! [`RETIRED_KEYS_A_TENANT_MAY_LEAVE`] retired keys of that CA are still in
//! OKMS ([`may_rotate`]): each rotation creates a key, and only an
//! administrator deletes one.
//!
//! # Which CA a presented certificate belongs to
//!
//! The ingress verifies an agent's chain to the regional root, and every CA
//! of every tenant is signed by that root: a leaf signed by a retired key
//! verifies there as well as one of the live CA's. What tells them apart is
//! the record. enrollment-svc writes, beside each certificate's serial, the
//! CA row that signed it (`agent_certificates.issuer_ca_id`), and api-gw
//! admits a presented certificate only when the issuer it names is that CA's
//! subject ([`recorded_issuer`], [`issuer_is`]). Each epoch has its own
//! subject ([`tenant_ca_subject_dn`]), so a leaf a compromised key signs
//! names the compromised CA - whose certificates the compromise revoked - and
//! never matches a certificate of the new one.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x509_cert::der::Encode;

use crate::types::ActorType;

/// enrollment-svc's rotation route, behind the internal token.
///
/// Never reachable from outside the cluster: api-gw's relay is its only
/// caller.
pub const ROTATE_PATH: &str = "/admin/pki/rotate";

/// The tenant whose CA rotates, as api-gw decided it.
///
/// The same header enrollment-svc's other internal routes read.
pub const TENANT_HEADER: &str = "x-tenant-id";

/// The caller's audit type ([`actor_type_header`]), as api-gw authenticated it.
pub const ACTOR_TYPE_HEADER: &str = "x-occam-actor-type";

/// The caller's audit id (a token's `sub`), as api-gw authenticated it.
pub const ACTOR_ID_HEADER: &str = "x-occam-actor-id";

/// Which rotation is asked. There is no default: a request names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationMode {
    /// A new CA; the previous one trusted until its last certificate expires.
    Planned,
    /// A new CA, and every certificate of the tenant not yet revoked revoked.
    Compromise,
}

impl RotationMode {
    /// The wire spelling, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Compromise => "compromise",
        }
    }

    /// `pki_certificates.superseded_reason` of the CA this mode retires.
    ///
    /// The schema's CHECK lists the same two, beside a root rotation's
    /// `root_rotation` and `root_compromise` (`root_rotation::SUPERSEDED_REASONS`).
    #[must_use]
    pub const fn superseded_reason(self) -> &'static str {
        match self {
            Self::Planned => "ca_rotation",
            Self::Compromise => "ca_compromise",
        }
    }
}

/// The body of `POST /api/v1/pki/rotate`, relayed as it is.
///
/// Unknown fields are refused: on an operation that can revoke a whole
/// fleet, a misspelt field must not be read as its absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    /// The rotation asked.
    pub mode: RotationMode,
    /// The epoch of the CA the caller rotates from, as `GET /api/v1/pki/ca`
    /// names it (2026-10-07). Required.
    ///
    /// api-gw's relay gives up after 30 s, so a 502 can hide a rotation that
    /// committed, and the same request sent again would have rotated a
    /// second time - a compromise revoking the certificates the first one's
    /// agents had just enrolled for. The rotation compares this with the
    /// tenant's live CA under the lock its transaction takes, and a mismatch
    /// rotates nothing: 409, naming the epoch in force ([`epoch_refusal`]).
    pub from_epoch: u32,
}

/// The refusal of a rotation asked from `asked` while the tenant's live CA
/// is at `current` (2026-10-07): what the 409 says, the one spelling both
/// places that refuse it use.
#[must_use]
pub fn epoch_refusal(asked: u32, current: u32) -> String {
    format!(
        "The tenant CA is at epoch {current}, not {asked}, so nothing was rotated. If this request repeats one that \
         failed with a 502 or a timeout, that one committed: read GET /api/v1/pki/ca, and ask again with from_epoch \
         {current} only if another rotation is wanted"
    )
}

/// One tenant CA, as a rotation answer and `GET /api/v1/pki/ca` name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaEpoch {
    /// Its key generation: 1 until the tenant's first rotation.
    ///
    /// One more at each rotation.
    pub epoch: u32,
    /// Its OKMS key (`KeyRef::pki_ca_at`): a reference, never key material.
    pub key_ref: String,
    /// Its subject, [`tenant_ca_subject_dn`]: a leaf's issuer names its epoch.
    pub subject: String,
    /// The certificate's `notBefore`.
    pub not_before: DateTime<Utc>,
    /// The certificate's `notAfter`.
    pub not_after: DateTime<Utc>,
    /// For a retired CA, until when its certificates may still be presented.
    ///
    /// The latest `notAfter` among the certificates it issued that are not
    /// revoked, or the rotation's instant when none is left; the rotation's
    /// instant for a compromise. `None` for the live CA.
    pub trusted_until: Option<DateTime<Utc>>,
    /// The certificate, base64url DER, as `GET /api/v1/pki/ca` serves it.
    pub ca_cert: String,
}

/// What a rotation did, as enrollment-svc answers it and api-gw relays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateResponse {
    /// The tenant whose CA rotated.
    pub tenant_id: Uuid,
    /// The rotation done.
    pub mode: RotationMode,
    /// The CA the rotation retired.
    pub previous: CaEpoch,
    /// The CA every certificate is issued under from now on, renewals included.
    pub current: CaEpoch,
    /// How many certificates the rotation revoked.
    ///
    /// Every certificate of the tenant not yet revoked for a compromise,
    /// expired ones included; none for a planned rotation.
    pub certificates_revoked: u64,
    /// Always `true`: the `pki.rotation` entry is stored before anything changes.
    ///
    /// Without it nothing changes (503 `OCCAM_ERR_016`).
    pub audited: bool,
}

/// The header value api-gw relays for a caller of `actor` type.
///
/// `None` for a type that may not rotate a CA: an agent (an agent
/// certificate gets no tenant context on `/api/v1` anyway) and the system.
#[must_use]
pub const fn actor_type_header(actor: &ActorType) -> Option<&'static str> {
    match actor {
        ActorType::Admin => Some("admin"),
        ActorType::User => Some("user"),
        ActorType::Client => Some("client"),
        ActorType::Agent | ActorType::System => None,
    }
}

/// The caller type enrollment-svc reads back from [`ACTOR_TYPE_HEADER`].
///
/// The inverse of [`actor_type_header`], and `None` for anything else.
#[must_use]
pub fn actor_type_from_header(value: &str) -> Option<ActorType> {
    match value {
        "admin" => Some(ActorType::Admin),
        "user" => Some(ActorType::User),
        "client" => Some(ActorType::Client),
        _ => None,
    }
}

/// How many retired CA keys of a tenant may still be in OKMS when the
/// tenant's own user or machine client asks for a rotation (2026-10-07).
///
/// Every rotation creates an OKMS key, and the key it retires stays there
/// until an administrator deletes it (`DELETE /api/v1/kms/keys/{name}`).
/// Without a bound, a tenant's script calling the route in a loop would fill
/// the deployment's OKMS - every tenant's keys share it - one key per call.
/// Two is a planned rotation followed by a compromise one. An administrator
/// is never refused: it deletes the retired keys, or rotates itself.
pub const RETIRED_KEYS_A_TENANT_MAY_LEAVE: usize = 2;

/// Whether `actor` may rotate a CA whose tenant still has
/// `retired_keys_in_okms` retired CA keys listed in the key inventory.
///
/// An administrator always; a tenant's user or client below
/// [`RETIRED_KEYS_A_TENANT_MAY_LEAVE`]; nobody else, since nobody else is
/// relayed ([`actor_type_header`]).
#[must_use]
pub const fn may_rotate(actor: &ActorType, retired_keys_in_okms: usize) -> bool {
    match actor {
        ActorType::Admin => true,
        ActorType::User | ActorType::Client => {
            retired_keys_in_okms < RETIRED_KEYS_A_TENANT_MAY_LEAVE
        }
        ActorType::Agent | ActorType::System => false,
    }
}

/// The subject of a tenant's CA at `epoch`, the one place it is spelled.
///
/// Epoch 1 is, byte for byte, the subject every tenant CA carried before a
/// CA could be rotated: a root rotation re-creates such a CA under the same
/// name, and the certificates already issued name it as their issuer. From
/// epoch 2 the common name ends with ` E<epoch>`, so the CAs of one tenant
/// never share a name: the ingress builds an agent's chain by matching the
/// leaf's issuer against a CA subject, and api-gw admits a certificate only
/// when its issuer is the subject of the CA recorded as having issued it
/// ([`issuer_is`]). A leaf signed with a retired key therefore cannot pass
/// for one of the live CA's.
///
/// At most 64 characters in the common name, X.520's bound, for every `u32`.
#[must_use]
pub fn tenant_ca_subject_dn(tenant_id: Uuid, epoch: u32) -> String {
    if epoch <= 1 {
        format!("CN=oCCAM Tenant CA {tenant_id},O=OVHcloud,C=FR")
    } else {
        format!("CN=oCCAM Tenant CA {tenant_id} E{epoch},O=OVHcloud,C=FR")
    }
}

/// The subject of the CA a recorded agent certificate was issued by.
///
/// `issuer_ca_id` is the certificate's `agent_certificates.issuer_ca_id` and
/// `issuer_subject_dn` the subject of the `pki_certificates` row it names, as
/// one LEFT JOIN reads them. A certificate recorded before 2026-10-06 names
/// no CA: it was issued under the tenant's first CA, the only one there was,
/// whose subject is epoch 1's. A certificate naming a CA row that cannot be
/// found has no answer, `None`, which api-gw refuses rather than guess.
#[must_use]
pub fn recorded_issuer(
    tenant_id: Uuid,
    issuer_ca_id: Option<Uuid>,
    issuer_subject_dn: Option<&str>,
) -> Option<String> {
    match (issuer_ca_id, issuer_subject_dn) {
        (None, _) => Some(tenant_ca_subject_dn(tenant_id, 1)),
        (Some(_), Some(subject)) => Some(subject.to_owned()),
        (Some(_), None) => None,
    }
}

/// Whether a presented certificate's issuer - its `Name`, DER - is `expected`.
///
/// `expected` is encoded with [`crate::x509::parse_dn`], the function
/// enrollment-svc encodes every issuer name it signs with, so the comparison
/// is of the bytes the PKI wrote, not of two renderings of a name. A name
/// that does not parse matches nothing.
///
/// Those bytes must therefore not drift: a certificate issued before a
/// change of encoder would stop matching and be refused until its agent
/// enrols again. The encoding of a tenant CA's subject is pinned to vectors
/// computed outside this code (the test
/// `a_tenant_ca_subject_encodes_as_the_certificates_already_issued_carry_it`).
#[must_use]
pub fn issuer_is(presented_issuer_der: &[u8], expected: &str) -> bool {
    crate::x509::parse_dn(expected)
        .ok()
        .and_then(|name| name.to_der().ok())
        .is_some_and(|der| der == presented_issuer_der)
}

/// The details of the `pki.rotation` entry, stored before anything changes.
///
/// The request, the CA it retires and the key it creates. What the rotation
/// then did (the trust horizon, the certificates revoked) is in its answer
/// and in the rows it wrote, not here: those are known only afterwards.
#[must_use]
pub fn audit_details(
    mode: RotationMode,
    from_key: &str,
    from_epoch: u32,
    to_key: &str,
    to_epoch: u32,
) -> String {
    format!(
        "mode={} from={from_key} from_epoch={from_epoch} to={to_key} to_epoch={to_epoch}",
        mode.as_str()
    )
}

/// What every `agent_certificates.revoked_by` a compromise writes starts
/// with ([`revoked_by`]).
///
/// The one spelling of three readers since 2026-10-07: api-gw's revocation
/// stream asks for the certificates of an agent's enclave a compromise
/// revoked (`rest/revocations.rs`, by `LIKE` this prefix), and the schema's
/// partial index `idx_agent_certificates_compromise` holds exactly those
/// rows. A test of each holds its literal to this constant.
pub const COMPROMISE_REVOKED_BY_PREFIX: &str = "pki-rotation:compromise:";

/// `agent_certificates.revoked_by` on a certificate a compromise revokes.
///
/// The rotation, and who asked for it.
#[must_use]
pub fn revoked_by(actor_id: &str) -> String {
    format!("{COMPROMISE_REVOKED_BY_PREFIX}{actor_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire spelling is serde's, and `as_str` says the same.
    #[test]
    fn a_mode_is_spelled_the_same_by_serde_and_by_as_str() {
        for mode in [RotationMode::Planned, RotationMode::Compromise] {
            let wire = serde_json::to_value(mode).expect("serialises");
            assert_eq!(wire, serde_json::Value::String(mode.as_str().to_owned()));
            let back: RotationMode = serde_json::from_value(wire).expect("parses");
            assert_eq!(back, mode);
        }
        assert_eq!(RotationMode::Planned.superseded_reason(), "ca_rotation");
        assert_eq!(RotationMode::Compromise.superseded_reason(), "ca_compromise");
    }

    /// The schema's CHECK on `superseded_reason` admits both spellings, in
    /// the CREATE TABLE and in the convergence block that adds it to a live
    /// table.
    ///
    /// A spelling the CHECK refuses would make every rotation of that mode
    /// fail inside its transaction, which no unit test without a database
    /// would show.
    #[test]
    fn the_schema_admits_both_superseded_reasons() {
        let schema = include_str!("../../database/occam_database.sql");
        // The root rotation's two reasons first (S-ROOTROT, 2026-11-12).
        let listed = format!(
            "('root_rotation', 'root_compromise', '{}', '{}')",
            RotationMode::Planned.superseded_reason(),
            RotationMode::Compromise.superseded_reason()
        );
        assert_eq!(
            schema.matches(listed.as_str()).count(),
            2,
            "the CREATE TABLE and the convergence block must both list {listed}"
        );
    }

    /// A body is two fields, named: the mode and the epoch rotated from
    /// (2026-10-07); anything else, and either alone, is refused.
    ///
    /// Not read as a planned rotation, nor as anything else - and not as a
    /// rotation from whatever CA is live when it arrives.
    ///
    /// To watch it fail: give `from_epoch` a serde default.
    #[test]
    fn a_request_names_its_mode_its_epoch_and_nothing_else() {
        let ok: RotateRequest = serde_json::from_str(r#"{"mode":"compromise","from_epoch":3}"#)
            .expect("a mode and an epoch parse");
        assert_eq!(ok, RotateRequest { mode: RotationMode::Compromise, from_epoch: 3 });
        assert_eq!(
            serde_json::to_value(ok).expect("serialises"),
            serde_json::json!({"mode": "compromise", "from_epoch": 3}),
            "what api-gw relays"
        );
        for refused in [
            "{}",
            r#"{"mode":"compromise"}"#,
            r#"{"from_epoch":1}"#,
            r#"{"mode":"planned","from_epoch":-1}"#,
            r#"{"mode":"planned","from_epoch":"1"}"#,
            r#"{"mode":"later","from_epoch":1}"#,
            r#"{"mode":"Planned","from_epoch":1}"#,
            r#"{"mode":"planned","from_epoch":1,"tenant_id":"00000000-0000-0000-0000-000000000001"}"#,
        ] {
            assert!(
                serde_json::from_str::<RotateRequest>(refused).is_err(),
                "{refused} was read as a rotation request"
            );
        }
    }

    /// The header round-trips for the three caller types that may rotate.
    ///
    /// Neither an agent nor the system is relayed or believed.
    #[test]
    fn only_a_person_or_a_client_is_relayed_as_the_caller() {
        for actor in [ActorType::Admin, ActorType::User, ActorType::Client] {
            let header = actor_type_header(&actor).expect("relayed");
            assert_eq!(actor_type_from_header(header), Some(actor.clone()));
            assert_eq!(header, actor.to_string().as_str(), "the header is the audit spelling");
        }
        assert_eq!(actor_type_header(&ActorType::Agent), None);
        assert_eq!(actor_type_header(&ActorType::System), None);
        for refused in ["agent", "system", "Admin", "", "admin "] {
            assert_eq!(actor_type_from_header(refused), None, "{refused:?} was believed");
        }
    }

    /// A tenant's own caller rotates while fewer than two retired CA keys
    /// of its tenant are still in OKMS (2026-10-07); an administrator
    /// whatever their number; an agent or the system never.
    #[test]
    fn a_tenant_caller_is_bounded_by_its_retired_keys_and_an_administrator_is_not() {
        assert_eq!(RETIRED_KEYS_A_TENANT_MAY_LEAVE, 2);
        for tenant_caller in [ActorType::User, ActorType::Client] {
            assert!(may_rotate(&tenant_caller, 0));
            assert!(may_rotate(&tenant_caller, 1), "a planned rotation, then a compromise");
            assert!(!may_rotate(&tenant_caller, 2), "a third key left by a tenant's caller");
            assert!(!may_rotate(&tenant_caller, 40));
        }
        for retired in [0, 2, 40] {
            assert!(may_rotate(&ActorType::Admin, retired), "an administrator refused at {retired}");
            assert!(!may_rotate(&ActorType::Agent, retired));
            assert!(!may_rotate(&ActorType::System, retired));
        }
    }

    /// Epoch 1 keeps the subject every tenant CA had; the others name
    /// their epoch, so no two CAs of a tenant share a name.
    #[test]
    fn a_rotated_tenant_ca_names_its_epoch_and_the_first_keeps_its_name() {
        let t = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        // The string `PkiManager::create_ca` wrote until 2026-10-06.
        assert_eq!(
            tenant_ca_subject_dn(t, 1),
            format!("CN=oCCAM Tenant CA {t},O=OVHcloud,C=FR")
        );
        assert_eq!(
            tenant_ca_subject_dn(t, 2),
            "CN=oCCAM Tenant CA a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d E2,O=OVHcloud,C=FR"
        );
        let names: std::collections::HashSet<String> =
            [1, 2, 3, 10, 11].map(|e| tenant_ca_subject_dn(t, e)).into_iter().collect();
        assert_eq!(names.len(), 5, "two epochs share a CA name");
        for epoch in [1, 2, 99, u32::MAX] {
            let dn = tenant_ca_subject_dn(t, epoch);
            let cn = dn
                .strip_prefix("CN=")
                .and_then(|rest| rest.split(',').next())
                .expect("a CN first");
            assert!(cn.len() <= 64, "{cn} is longer than X.520's 64 characters");
            assert!(
                crate::x509::parse_dn(&dn).is_ok(),
                "{dn} is not a name the PKI can sign"
            );
        }
    }

    /// A certificate recorded before the column existed is epoch 1's; one
    /// naming a CA the join found is that CA's; one naming a CA nobody can
    /// find has no issuer to admit it under.
    #[test]
    fn a_recorded_issuer_is_the_named_ca_or_the_first_and_never_a_guess() {
        let t = Uuid::from_u128(7);
        let ca = Uuid::from_u128(9);
        let second = tenant_ca_subject_dn(t, 2);
        assert_eq!(recorded_issuer(t, None, None), Some(tenant_ca_subject_dn(t, 1)));
        // A legacy row has no CA to join, whatever the join returned.
        assert_eq!(recorded_issuer(t, None, Some(&second)), Some(tenant_ca_subject_dn(t, 1)));
        assert_eq!(recorded_issuer(t, Some(ca), Some(&second)), Some(second));
        assert_eq!(recorded_issuer(t, Some(ca), None), None, "a missing CA row read as epoch 1");
    }

    /// The comparison is of the encoded names: the epoch, the tenant and the
    /// bytes the PKI wrote each decide it.
    #[test]
    fn an_issuer_matches_only_the_subject_it_was_encoded_from() {
        let t = Uuid::from_u128(7);
        let encoded = |dn: &str| {
            crate::x509::parse_dn(dn)
                .expect("a name")
                .to_der()
                .expect("encodes")
        };
        let second = encoded(&tenant_ca_subject_dn(t, 2));
        assert!(issuer_is(&second, &tenant_ca_subject_dn(t, 2)));
        assert!(!issuer_is(&second, &tenant_ca_subject_dn(t, 1)), "epoch 1 passed for epoch 2");
        assert!(!issuer_is(&second, &tenant_ca_subject_dn(t, 3)));
        assert!(
            !issuer_is(&second, &tenant_ca_subject_dn(Uuid::from_u128(8), 2)),
            "another tenant's CA passed"
        );
        assert!(!issuer_is(&second, "not a distinguished name"));
        assert!(!issuer_is(&[], &tenant_ca_subject_dn(t, 2)));
        let mut damaged = second;
        let last = damaged.len() - 1;
        damaged[last] ^= 0x01;
        assert!(!issuer_is(&damaged, &tenant_ca_subject_dn(t, 2)));
    }

    /// The bytes a tenant CA's subject encodes to - the issuer every
    /// certificate it issued carries, and what api-gw's admission compares
    /// ([`issuer_is`]) - pinned to vectors computed outside this code
    /// (2026-10-07): by hand from the DER rules, and with Python
    /// `cryptography`'s `x509.Name` (`countryName` a `PrintableString`, the
    /// others `UTF8String`), which agree. A change of encoder - `parse_dn`, or
    /// x509-cert's `RdnSequence::from_str` behind it in a dependency update -
    /// would have the admission refuse every certificate issued before it,
    /// until each agent enrols again: this test fails first.
    #[test]
    fn a_tenant_ca_subject_encodes_as_the_certificates_already_issued_carry_it() {
        use std::fmt::Write as _;
        let t = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        let hex = |bytes: &[u8]| {
            bytes.iter().fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            })
        };
        let der = |epoch: u32| {
            crate::x509::parse_dn(&tenant_ca_subject_dn(t, epoch))
                .expect("a name")
                .to_der()
                .expect("encodes")
        };
        assert_eq!(
            hex(&der(1)),
            "305f310b30090603550406130246523111300f060355040a0c084f5648636c6f7564313d303b06035504030c346f4343414d2054656e616e742043412061316232633364342d653566362d346137622d386339642d306531663261336234633564"
        );
        assert_eq!(
            hex(&der(2)),
            "3062310b30090603550406130246523111300f060355040a0c084f5648636c6f75643140303e06035504030c376f4343414d2054656e616e742043412061316232633364342d653566362d346137622d386339642d306531663261336234633564204532"
        );
        assert!(issuer_is(&der(1), &tenant_ca_subject_dn(t, 1)));
    }

    /// The refusal of a rotation asked from another epoch names both, says
    /// nothing rotated, and tells a retry after a lost answer what happened.
    #[test]
    fn an_epoch_refusal_names_the_epoch_in_force() {
        let refused = epoch_refusal(1, 2);
        assert!(refused.starts_with("The tenant CA is at epoch 2, not 1, so nothing was rotated."), "{refused}");
        assert!(refused.contains("failed with a 502 or a timeout, that one committed"), "{refused}");
        assert!(refused.contains("from_epoch 2 only if another rotation is wanted"), "{refused}");
        assert!(!refused.contains("  "), "a lost line continuation: {refused}");
    }

    /// The schema's partial index of the certificates a compromise revoked is
    /// over the prefix [`revoked_by`] writes (2026-10-07), and the prefix is
    /// a plain `LIKE` pattern: no wildcard of its own.
    ///
    /// To watch it fail: change the prefix in `revoked_by` alone.
    #[test]
    fn the_compromise_index_is_over_the_prefix_revoked_by_writes() {
        let schema = include_str!("../../database/occam_database.sql");
        let predicate = format!("WHERE revoked_by LIKE '{COMPROMISE_REVOKED_BY_PREFIX}%';");
        assert_eq!(schema.matches(predicate.as_str()).count(), 1, "the index predicate is not {predicate}");
        assert!(revoked_by("ops-1").starts_with(COMPROMISE_REVOKED_BY_PREFIX));
        assert!(
            !COMPROMISE_REVOKED_BY_PREFIX.chars().any(|c| matches!(c, '%' | '_' | '\'' | '\\')),
            "a LIKE metacharacter in the prefix"
        );
    }

    /// The entry names the request and both keys; the revocation, the caller.
    #[test]
    fn the_entry_and_the_revocation_name_what_was_asked() {
        let details = audit_details(
            RotationMode::Compromise,
            "T_eu-west-gra_a1b2c3d4_PKI",
            1,
            "T_eu-west-gra_a1b2c3d4_E2_PKI",
            2,
        );
        assert_eq!(
            details,
            "mode=compromise from=T_eu-west-gra_a1b2c3d4_PKI from_epoch=1 to=T_eu-west-gra_a1b2c3d4_E2_PKI to_epoch=2"
        );
        assert_eq!(revoked_by("ops-1"), "pki-rotation:compromise:ops-1");
    }
}
