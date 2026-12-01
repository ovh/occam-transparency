//! A tenant's signed policy set as a node receives it (lot K8S-5b).
//!
//! `GET /v1/policy-set` ([`AGENT_PATH`], api-gw, the agent's mTLS) serves the
//! set the service verified under the tenant's key, and a confidential
//! Kubernetes node's agent reads it to hand its policy's signed allowlist to
//! the NRI plugin. This is the one wire form of that answer: api-gw writes it
//! with [`SignedSetWire::of`] and the agent reads it with
//! [`SignedSetWire::into_parts`].
//!
//! Nothing here is trusted. The reader verifies the parts with
//! [`crate::policy_set::verify_set`] under a key it pins itself, never the key
//! the answer carries; the server carries the key only so that a reader can
//! say which key signed. Every object refuses a key it does not know
//! (`deny_unknown_fields`), and the reader refuses another [`WIRE_VERSION`].

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::measurement::Measurement;
use crate::policy_set::{SignableGpu, SignablePolicy};
use crate::tcb_posture_requirement::TcbPostureRequirement;

/// The agent route that serves it, behind the agent's mTLS.
pub const AGENT_PATH: &str = "/v1/policy-set";

/// The version of this form.
pub const WIRE_VERSION: u32 = 1;

/// The largest answer a reader accepts, in bytes: room for about twenty
/// allowlists at their limit, base64-encoded, beside the rest of the set.
pub const MAX_WIRE_BYTES: usize = 32 << 20;

/// A tenant's signed policy set, as served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSetWire {
    /// [`WIRE_VERSION`].
    pub version: u32,
    /// The tenant the set is signed for.
    pub tenant_id: Uuid,
    /// The epoch the signature covers.
    pub epoch: i64,
    /// The tenant's key as the service holds it: uncompressed SEC1, base64url
    /// without padding.
    pub public_key: String,
    /// The signature as stored (raw r‖s or DER), base64url without padding.
    pub signature: String,
    /// Every policy of the set.
    pub policies: Vec<PolicyWire>,
}

/// One policy of the set: [`SignablePolicy`]'s fields, in the stored
/// spellings.
#[allow(clippy::struct_excessive_bools, reason = "one field per signed field of a policy, each read by name")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyWire {
    /// The policy's name, its identity in the signed set.
    pub name: String,
    /// The TEE types, as stored (`SEV_SNP`).
    pub tee_types: Vec<String>,
    /// Lowercase hex, at the measurement's length ([`Measurement::to_hex`]).
    pub mrenclave: Vec<String>,
    /// Lowercase hex, likewise.
    pub mrsigner: Vec<String>,
    /// The minimum ISV SVN.
    pub min_isvsvn: u16,
    /// `strict`, `standard` or `permissive`.
    pub tcb_policy: String,
    /// A whole secret is refused under the policy.
    pub require_split_secret: bool,
    /// A measured root is required.
    pub require_measured_root: bool,
    /// The policy is retired.
    pub retired: bool,
    /// The lifetime of a result.
    pub attestation_ttl_secs: u32,
    /// The lifetime of an agent certificate.
    pub cert_ttl_secs: u32,
    /// The GPU part, `null` without one.
    pub gpu: Option<GpuWire>,
    /// The signed allowlist's bytes, base64url without padding; `null` when
    /// the policy has none (never an empty string).
    pub k8s_allowlist: Option<String>,
    /// The TCB posture requirement (TCB-POSTURE P8), absent when it is
    /// `none`, so a set without one keeps its bytes on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_posture: Option<TcbPostureWire>,
}

/// The TCB posture requirement of a [`PolicyWire`]: the two stored columns,
/// read back by `TcbPostureRequirement::from_columns`, the one reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcbPostureWire {
    /// `current`, `advisories` or `report` (P8b; `none` is the key absent).
    pub mode: String,
    /// The advisories named, empty unless `advisories`.
    pub advisories: Vec<String>,
}

/// The GPU part of a [`PolicyWire`]: [`SignableGpu`]'s fields.
#[allow(clippy::struct_excessive_bools, reason = "one field per signed field of a GPU part, each read by name")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuWire {
    /// Allowed GPU models, as stored.
    pub allowed_models: Vec<String>,
    /// CC mode required.
    pub cc_mode_required: bool,
    /// The minimum driver version, if any.
    pub min_driver_version: Option<String>,
    /// Allowed firmware versions.
    pub allowed_firmware_versions: Vec<String>,
    /// Allowed isolation kinds.
    pub isolation_modes: Vec<String>,
    /// CPU+GPU co-attestation required.
    pub co_attestation_required: bool,
    /// SPDM required.
    pub spdm_required: bool,
    /// A GPU in `devtools` mode admitted.
    pub dev_mode_allowed: bool,
    /// The minimum GPU count, `0` for none.
    pub min_count: u8,
    /// The constraints apply without requiring a GPU.
    pub constrained_only: bool,
}

/// What a [`SignedSetWire`] carries, decoded, before it is verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireParts {
    /// The tenant the set is said to be signed for.
    pub tenant_id: Uuid,
    /// The epoch the signature is said to cover.
    pub epoch: i64,
    /// The key the server says signed: uncompressed SEC1, never trusted.
    pub public_key: Vec<u8>,
    /// The signature, raw r‖s or DER.
    pub signature: Vec<u8>,
    /// The policies, as [`crate::policy_set::verify_set`] reads them.
    pub policies: Vec<SignablePolicy>,
}

/// Why a [`SignedSetWire`] cannot be read. Each names the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Another version of this form.
    Version(u32),
    /// A field that is not base64url without padding.
    Base64(String),
    /// A measurement that is not one.
    Measurement(String),
    /// An allowlist carried as an empty string: absent is `null`.
    EmptyAllowlist(String),
    /// A TCB posture requirement that is not one (the policy's name, the
    /// reason), or `none` carried where none is the key absent.
    TcbPosture(String, String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(v) => write!(f, "the signed policy set is of version {v}, not {WIRE_VERSION}"),
            Self::Base64(field) => write!(f, "the signed policy set's {field} is not base64url without padding"),
            Self::Measurement(field) => write!(f, "the signed policy set's {field} is not a measurement"),
            Self::EmptyAllowlist(name) => write!(
                f,
                "the signed policy set carries policy {name:?}'s allowlist as an empty string, where none is null"
            ),
            Self::TcbPosture(name, reason) => write!(
                f,
                "the signed policy set carries policy {name:?}'s TCB posture requirement, which is not one: {reason}"
            ),
        }
    }
}

impl std::error::Error for WireError {}

impl SignedSetWire {
    /// The answer for a set: what api-gw serves after the set verified.
    #[must_use]
    pub fn of(tenant_id: Uuid, epoch: i64, public_key: &[u8], signature: &[u8], policies: &[SignablePolicy]) -> Self {
        use crate::crypto::base64url_encode;
        let hexes = |v: &[Measurement]| v.iter().map(Measurement::to_hex).collect();
        Self {
            version: WIRE_VERSION,
            tenant_id,
            epoch,
            public_key: base64url_encode(public_key),
            signature: base64url_encode(signature),
            policies: policies
                .iter()
                .map(|p| PolicyWire {
                    name: p.name.clone(),
                    tee_types: p.tee_types.clone(),
                    mrenclave: hexes(&p.mrenclave),
                    mrsigner: hexes(&p.mrsigner),
                    min_isvsvn: p.min_isvsvn,
                    tcb_policy: p.tcb_policy.clone(),
                    require_split_secret: p.require_split_secret,
                    require_measured_root: p.require_measured_root,
                    retired: p.retired,
                    attestation_ttl_secs: p.attestation_ttl_secs,
                    cert_ttl_secs: p.cert_ttl_secs,
                    gpu: p.gpu.as_ref().map(|g| GpuWire {
                        allowed_models: g.allowed_models.clone(),
                        cc_mode_required: g.cc_mode_required,
                        min_driver_version: g.min_driver_version.clone(),
                        allowed_firmware_versions: g.allowed_firmware_versions.clone(),
                        isolation_modes: g.isolation_modes.clone(),
                        co_attestation_required: g.co_attestation_required,
                        spdm_required: g.spdm_required,
                        dev_mode_allowed: g.dev_mode_allowed,
                        min_count: g.min_count,
                        constrained_only: g.constrained_only,
                    }),
                    k8s_allowlist: (!p.k8s_allowlist.is_empty()).then(|| base64url_encode(&p.k8s_allowlist)),
                    tcb_posture: (!p.tcb_posture.is_none()).then(|| TcbPostureWire {
                        mode: p.tcb_posture.mode().to_owned(),
                        advisories: p.tcb_posture.advisories().to_vec(),
                    }),
                })
                .collect(),
        }
    }

    /// The parts, decoded, to verify with [`crate::policy_set::verify_set`].
    ///
    /// # Errors
    ///
    /// [`WireError`] naming the field that cannot be read.
    pub fn into_parts(self) -> Result<WireParts, WireError> {
        use crate::crypto::base64url_decode;
        if self.version != WIRE_VERSION {
            return Err(WireError::Version(self.version));
        }
        let b64 = |v: &str, field: &str| base64url_decode(v).map_err(|_| WireError::Base64(field.to_owned()));
        let digests = |v: &[String], field: String| {
            v.iter()
                .map(|h| Measurement::from_hex(h).map_err(|_| WireError::Measurement(field.clone())))
                .collect::<Result<Vec<_>, _>>()
        };
        let mut policies = Vec::with_capacity(self.policies.len());
        for p in self.policies {
            let k8s_allowlist = match p.k8s_allowlist.as_deref() {
                None => Vec::new(),
                Some("") => return Err(WireError::EmptyAllowlist(p.name)),
                Some(text) => b64(text, &format!("policy {:?}'s k8s_allowlist", p.name))?,
            };
            let tcb_posture = match &p.tcb_posture {
                None => TcbPostureRequirement::None,
                Some(w) if w.mode == crate::tcb_posture_requirement::MODE_NONE => {
                    return Err(WireError::TcbPosture(p.name, "\"none\" is carried as the key absent".to_owned()));
                }
                Some(w) => TcbPostureRequirement::from_columns(&w.mode, &w.advisories)
                    .map_err(|reason| WireError::TcbPosture(p.name.clone(), reason))?,
            };
            policies.push(SignablePolicy {
                mrenclave: digests(&p.mrenclave, format!("policy {:?}'s mrenclave", p.name))?,
                mrsigner: digests(&p.mrsigner, format!("policy {:?}'s mrsigner", p.name))?,
                name: p.name,
                tee_types: p.tee_types,
                min_isvsvn: p.min_isvsvn,
                tcb_policy: p.tcb_policy,
                require_split_secret: p.require_split_secret,
                require_measured_root: p.require_measured_root,
                retired: p.retired,
                attestation_ttl_secs: p.attestation_ttl_secs,
                cert_ttl_secs: p.cert_ttl_secs,
                gpu: p.gpu.map(|g| SignableGpu {
                    allowed_models: g.allowed_models,
                    cc_mode_required: g.cc_mode_required,
                    min_driver_version: g.min_driver_version,
                    allowed_firmware_versions: g.allowed_firmware_versions,
                    isolation_modes: g.isolation_modes,
                    co_attestation_required: g.co_attestation_required,
                    spdm_required: g.spdm_required,
                    dev_mode_allowed: g.dev_mode_allowed,
                    min_count: g.min_count,
                    constrained_only: g.constrained_only,
                }),
                k8s_allowlist,
                tcb_posture,
            });
        }
        Ok(WireParts {
            tenant_id: self.tenant_id,
            epoch: self.epoch,
            public_key: b64(&self.public_key, "public_key")?,
            signature: b64(&self.signature, "signature")?,
            policies,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_set::{set_signing_input, verify_set};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    const TENANT: Uuid = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);

    fn policy(name: &str, byte: u8) -> SignablePolicy {
        SignablePolicy {
            name: name.to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![Measurement::from([byte; 48]), Measurement::from([byte; 32])],
            mrsigner: vec![Measurement::from([0x5a; 48])],
            min_isvsvn: 3,
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            ..SignablePolicy::default()
        }
    }

    fn set() -> Vec<SignablePolicy> {
        let mut hgx = policy("hgx", 0xAB);
        hgx.tee_types = vec!["SEV_SNP_WITH_NVIDIA_GPU".to_owned()];
        hgx.retired = true;
        hgx.require_measured_root = true;
        hgx.gpu = Some(SignableGpu {
            allowed_models: vec!["B300".to_owned()],
            cc_mode_required: true,
            min_driver_version: Some("595.58.03".to_owned()),
            co_attestation_required: true,
            spdm_required: true,
            dev_mode_allowed: true,
            min_count: 8,
            constrained_only: true,
            ..SignableGpu::default()
        });
        hgx.k8s_allowlist = br#"{"schema":"occam-k8s-allowlist/v1"}"#.to_vec();
        hgx.tcb_posture = TcbPostureRequirement::Advisories(vec!["AMD-SB-3059".to_owned()]);
        let mut canary = policy("canary", 0xCD);
        canary.tcb_posture = TcbPostureRequirement::Current;
        vec![policy("prod", 0xAB), canary, hgx]
    }

    /// TCB-POSTURE P8: a requirement travels as `{mode, advisories}`, absent
    /// for `none` (so a set without one keeps its bytes on the wire), and a
    /// carried pair the one reading refuses, or `none` carried, is refused
    /// naming the policy.
    #[test]
    fn tcb_posture_p8_the_requirement_travels_and_is_read_by_the_one_reading() {
        let wire = SignedSetWire::of(TENANT, 1, &[4; 65], &[1; 64], &set());
        let value = serde_json::to_value(&wire).expect("serialises");
        assert!(value["policies"][0].get("tcb_posture").is_none(), "none is the key absent");
        assert_eq!(value["policies"][1]["tcb_posture"], serde_json::json!({"mode": "current", "advisories": []}));
        assert_eq!(
            value["policies"][2]["tcb_posture"],
            serde_json::json!({"mode": "advisories", "advisories": ["AMD-SB-3059"]})
        );
        let with = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut v = value.clone();
            change(&mut v);
            serde_json::from_value::<SignedSetWire>(v).expect("reads").into_parts()
        };
        for (change, words) in [
            (&(|v: &mut serde_json::Value| v["policies"][1]["tcb_posture"]["mode"] = serde_json::json!("none"))
                as &dyn Fn(&mut serde_json::Value), "carried as the key absent"),
            (&|v: &mut serde_json::Value| v["policies"][1]["tcb_posture"]["advisories"] = serde_json::json!(["X"]), "must be empty"),
            (&|v: &mut serde_json::Value| v["policies"][2]["tcb_posture"]["advisories"] = serde_json::json!([]), "at least one"),
            (&|v: &mut serde_json::Value| v["policies"][2]["tcb_posture"]["mode"] = serde_json::json!("all"), "is not one of"),
        ] {
            let err = with(change).expect_err("refused");
            assert!(matches!(&err, WireError::TcbPosture(..)), "{err}");
            assert!(err.to_string().contains(words), "{err}");
        }
        let unknown = {
            let mut v = value.clone();
            v["policies"][1]["tcb_posture"]["extra"] = serde_json::json!(1);
            serde_json::from_value::<SignedSetWire>(v)
        };
        assert!(unknown.expect_err("an unknown key").to_string().contains("unknown field"));
    }

    /// TCB-POSTURE P8b: a `report` requirement travels as `{mode: "report",
    /// advisories}`, with or without advisories, and reads back as the
    /// policy signed it.
    ///
    /// To watch it fail: drop the `MODE_REPORT` arm of `from_columns`.
    #[test]
    fn tcb_posture_p8b_a_report_requirement_travels() {
        let mut bare = policy("prod", 0xAB);
        bare.tcb_posture = TcbPostureRequirement::Report(Vec::new());
        let mut named = policy("canary", 0xCD);
        named.tcb_posture = TcbPostureRequirement::Report(vec!["AMD-SB-3059".to_owned()]);
        let policies = vec![bare, named];
        let wire = SignedSetWire::of(TENANT, 3, &[4; 65], &[1; 64], &policies);
        let value = serde_json::to_value(&wire).expect("serialises");
        assert_eq!(value["policies"][0]["tcb_posture"], serde_json::json!({"mode": "report", "advisories": []}));
        assert_eq!(
            value["policies"][1]["tcb_posture"],
            serde_json::json!({"mode": "report", "advisories": ["AMD-SB-3059"]})
        );
        let read: SignedSetWire = serde_json::from_value(value).expect("reads");
        assert_eq!(read.into_parts().expect("decodes").policies, policies);
    }

    /// K8S-5b: what api-gw writes is what the agent reads back, every field of
    /// every policy, and the signature it carries verifies over those parts.
    #[test]
    fn a_set_round_trips_through_the_wire_and_verifies() {
        let key = SigningKey::from_bytes(&[0x42u8; 32].into()).expect("a scalar");
        let sec1 = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let policies = set();
        let sig: Signature = key.sign(&set_signing_input(TENANT, 9, &policies).expect("encodes"));
        let sig = sig.to_der().as_bytes().to_vec();
        let wire = SignedSetWire::of(TENANT, 9, &sec1, &sig, &policies);
        assert_eq!(wire.policies[0].k8s_allowlist, None);
        assert!(wire.policies[2].k8s_allowlist.is_some());
        let text = serde_json::to_string(&wire).expect("serialises");
        let read: SignedSetWire = serde_json::from_str(&text).expect("reads");
        let parts = read.into_parts().expect("decodes");
        assert_eq!(parts.policies, policies);
        assert_eq!((parts.tenant_id, parts.epoch), (TENANT, 9));
        assert_eq!(parts.public_key, sec1);
        verify_set(&parts.public_key, parts.tenant_id, parts.epoch, &parts.policies, &parts.signature)
            .expect("the carried signature verifies over the decoded parts");
    }

    /// K8S-5b: an unknown key anywhere, another version, a field that does
    /// not decode and an allowlist sent as `""` are each refused, naming the
    /// field.
    #[test]
    fn the_wire_refuses_what_it_does_not_know() {
        let wire = SignedSetWire::of(TENANT, 1, &[4; 65], &[1; 64], &set());
        let value = serde_json::to_value(&wire).expect("serialises");
        let with = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut v = value.clone();
            change(&mut v);
            v
        };
        for unknown in [
            with(&|v| v["extra"] = serde_json::json!(1)),
            with(&|v| v["policies"][0]["extra"] = serde_json::json!(1)),
            with(&|v| v["policies"][2]["gpu"]["extra"] = serde_json::json!(1)),
        ] {
            let err = serde_json::from_value::<SignedSetWire>(unknown).expect_err("an unknown key");
            assert!(err.to_string().contains("unknown field"), "{err}");
        }
        let read = |v: serde_json::Value| {
            serde_json::from_value::<SignedSetWire>(v).expect("reads").into_parts().expect_err("refused")
        };
        assert_eq!(read(with(&|v| v["version"] = serde_json::json!(2))), WireError::Version(2));
        assert_eq!(
            read(with(&|v| v["policies"][0]["mrenclave"][0] = serde_json::json!("zz"))),
            WireError::Measurement("policy \"prod\"'s mrenclave".to_owned())
        );
        assert_eq!(
            read(with(&|v| v["policies"][2]["k8s_allowlist"] = serde_json::json!("e30="))),
            WireError::Base64("policy \"hgx\"'s k8s_allowlist".to_owned())
        );
        assert_eq!(
            read(with(&|v| v["policies"][2]["k8s_allowlist"] = serde_json::json!(""))),
            WireError::EmptyAllowlist("hgx".to_owned())
        );
        assert_eq!(read(with(&|v| v["signature"] = serde_json::json!("+/"))), WireError::Base64("signature".to_owned()));
        assert!(WireError::Version(2).to_string().contains("version 2, not 1"));
    }
}
