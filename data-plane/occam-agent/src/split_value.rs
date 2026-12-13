//! A value no measured commitment names, held to the tenant's signature
//! (S-SPLITCOMMIT, 2026-12-13).
//!
//! A split secret is recombined here by a bare XOR, which carries no
//! integrity: the operator, who holds one share and answers the release, can
//! wrap its share XOR a delta of its choice to this enclave's public key, or
//! answer `is_share: false` with a value of its own. A value the builder
//! knew is held to its measured commitment (S-KEYCOMMIT); a value stored after
//! the build had nothing. Core security audit of 2026-12-12, finding
//! X-a31fbb6838.
//!
//! An image built with `occam-image build --split-signer` (a disk-bound node
//! built with `build-disk-bound-guest.sh --split-signer`) pins the tenant's
//! policy key by its RFC 7638 thumbprint in its measured environment,
//! `OCCAM_SPLIT_SIGNER`. Then [`Guard::admit`] takes every value released by
//! the control-plane source (recombined from two shares or released whole)
//! that no commitment names only as the envelope of
//! [`occam_shared::split_signature`], signed for its stored name by the pinned
//! key, at an epoch not below the highest this process accepted for that name
//! (and not equal to it with another payload: one rule,
//! [`occam_shared::k8s_secret_signature::judge`]); the payload alone is
//! returned.
//!
//! What passes unchanged: everything on an image or node that pins no signer
//! (built before, or whole); a committed value (its commitment is the stronger
//! check, made right after); a GPU image's weights key (the one uncommitted
//! when its model owner kept a share elsewhere: the image pins the volume's
//! verity root, so a substituted key opens nothing it could use); and the names the Kubernetes guard holds to the
//! tenant's signature in their own format (`k8s_secret::Guard`): a join, a
//! network and a pod secret always, the inference gateway's API key list on a
//! node that pins its signer (`OCCAM_CI_POLICY_SIGNER`). The list on a node
//! that pins none is held here.
//!
//! What it does not hold: the floor lives in memory, so a restart takes any
//! value the tenant signed for the name (the enclave's key is new then, so an
//! answer recorded before cannot be replayed to it); and a disk-bound node's
//! names (`disk-data`) carry no image id, so a value signed for another of the
//! tenant's nodes under that name verifies (it needs both shares of it).

use std::collections::BTreeMap;
use std::sync::Mutex;

use occam_shared::k8s_secret_signature::{judge, payload_digest, FloorVerdict, Kind};
use occam_shared::split_signature::{thumbprint_is_valid, verify, SIGNER_VAR};
use zeroize::Zeroizing;

/// One floor: the highest epoch accepted and its payload's SHA-256.
type Floor = (u64, [u8; 32]);

/// The rule an image or node holds its uncommitted values to.
#[derive(Debug, Default)]
pub struct Guard {
    /// The pinned thumbprint of the tenant's policy key; `None` on an image
    /// or node built before S-SPLITCOMMIT, whose values pass unchanged.
    signer: Option<String>,
    /// Whether the node pins the API key list's signer (S-CIKEYS): the
    /// Kubernetes guard holds the list then.
    ci_signer_pinned: bool,
    /// The weights key's stored name, held by the volume it opens.
    weights: Option<String>,
    /// The floor, per stored name.
    floors: Mutex<BTreeMap<String, Floor>>,
}

impl Guard {
    /// The guard of an agent, read through `var` (its measured environment);
    /// `weights` the weights key's stored name, when the image has one.
    ///
    /// # Errors
    ///
    /// [`crate::config::ConfigError::Invalid`] for an `OCCAM_SPLIT_SIGNER`
    /// that is set and not a thumbprint: a measured pin that cannot pin is a
    /// broken image, never one without a pin.
    pub fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        weights: Option<&str>,
    ) -> Result<Self, crate::config::ConfigError> {
        let signer = match var(SIGNER_VAR) {
            None => None,
            Some(s) if thumbprint_is_valid(&s) => Some(s),
            Some(_) => {
                return Err(crate::config::ConfigError::Invalid(
                    SIGNER_VAR,
                    "not an RFC 7638 thumbprint (43 base64url characters)",
                ))
            }
        };
        Ok(Self {
            signer,
            ci_signer_pinned: var(crate::k8s_secret::CI_SIGNER_ENV).is_some_and(|s| !s.is_empty()),
            weights: weights.map(ToOwned::to_owned),
            floors: Mutex::new(BTreeMap::new()),
        })
    }

    /// Whether the image or node pins a signer.
    #[must_use]
    pub const fn is_pinned(&self) -> bool {
        self.signer.is_some()
    }

    /// Whether `name` is held to the tenant's signature by the Kubernetes
    /// guard, in its own format.
    fn held_by_the_k8s_guard(&self, name: &str) -> bool {
        match Kind::of_stored_name(name) {
            Some((_, Kind::CiApiKeys)) => self.ci_signer_pinned,
            Some(_) => true,
            None => Kind::of_pod_stored_name(name).is_some(),
        }
    }

    /// `value`, released for `name`: unchanged without a pinned signer, for a
    /// committed name (`committed`) and for a name the Kubernetes guard
    /// holds; else its payload once the signature and the floor hold.
    ///
    /// # Errors
    ///
    /// A text naming the refusal: the envelope's ([`occam_shared::split_signature::Refusal`])
    /// or the floor's.
    pub fn admit(&self, name: &str, committed: bool, value: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, String> {
        let Some(signer) = self.signer.as_deref() else {
            return Ok(value);
        };
        if committed || self.held_by_the_k8s_guard(name) || self.weights.as_deref() == Some(name) {
            return Ok(value);
        }
        let verified = verify(&value, name, signer).map_err(|e| {
            format!(
                "{name} refused: {e}. This image pins the tenant's key ({SIGNER_VAR}) and no commitment names \
                 {name}, so its value is taken only signed by that key for this name (S-SPLITCOMMIT): a host or \
                 an operator that holds one share changed it, or it was stored unsigned (store it again with \
                 the SDK of 2026-12-13 or later)"
            )
        })?;
        let digest = payload_digest(&verified.payload);
        let mut floors = self.floors.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match judge(floors.get(name).copied(), verified.epoch, &digest).map_err(|e| format!("{name} refused: {e}"))? {
            FloorVerdict::Same => {}
            FloorVerdict::Raise => {
                tracing::info!(secret = %name, epoch = verified.epoch, "signed by the pinned tenant key for this name, above the floor");
            }
        }
        floors.insert(name.to_owned(), (verified.epoch, digest));
        drop(floors);
        Ok(Zeroizing::new(verified.payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/split_signature.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
        v[k].as_str().unwrap_or_else(|| panic!("{k} is a string"))
    }

    fn pinned(extra: &[(&str, &str)]) -> Guard {
        let v = fixture();
        let signer = s(&v, "pinned_thumbprint").to_owned();
        let extra: Vec<(String, String)> = extra.iter().map(|(k, x)| ((*k).to_owned(), (*x).to_owned())).collect();
        Guard::from_vars(
            move |k| {
                if k == SIGNER_VAR {
                    return Some(signer.clone());
                }
                extra.iter().find(|(n, _)| n == k).map(|(_, x)| x.clone())
            },
            Some("0123456789ab-weights"),
        )
        .expect("a thumbprint")
    }

    fn accepted(i: usize) -> (String, Vec<u8>, Vec<u8>) {
        let v = fixture();
        let c = &v["accepted"][i];
        let payload = (0..s(c, "payload_hex").len())
            .step_by(2)
            .map(|j| u8::from_str_radix(&s(c, "payload_hex")[j..j + 2], 16).expect("hex"))
            .collect();
        (s(c, "stored_name").to_owned(), s(c, "envelope").as_bytes().to_vec(), payload)
    }

    /// S-SPLITCOMMIT: on an image that pins the tenant's key, an uncommitted
    /// value is taken signed only, and its payload alone comes out.
    #[test]
    fn split_signed_a_signed_value_gives_its_payload() {
        let (name, env, payload) = accepted(0);
        let got = pinned(&[]).admit(&name, false, Zeroizing::new(env)).expect("signed");
        assert_eq!(got.as_slice(), payload.as_slice());
    }

    /// S-SPLITCOMMIT, the finding: the operator's XOR delta on its share,
    /// and an unsigned value, are refused on an image that pins the key.
    #[test]
    fn split_signed_the_operators_delta_and_an_unsigned_value_are_refused() {
        let g = pinned(&[]);
        let v = fixture();
        for c in v["refused"].as_array().expect("refused") {
            assert_eq!(s(c, "pinned_thumbprint"), s(&v, "pinned_thumbprint"), "{}", s(c, "name"));
            let got = g.admit(s(c, "expect_name"), false, Zeroizing::new(s(c, "envelope").as_bytes().to_vec()));
            assert!(got.is_err(), "{}", s(c, "name"));
        }
        let err = g.admit("0123456789ab-db-password", false, Zeroizing::new(b"api-token=x\n".to_vec())).expect_err("unsigned");
        assert!(err.contains("S-SPLITCOMMIT") && err.contains("unsigned value"), "{err}");
    }

    /// S-SPLITCOMMIT: an image or node built before pins nothing, and takes
    /// what it took before; a committed name is the commitment's; a
    /// Kubernetes secret is the Kubernetes guard's.
    #[test]
    fn split_signed_what_passes_unchanged() {
        let raw = b"api-token=x\n".to_vec();
        let before = Guard::from_vars(|_| None, None).expect("no pin");
        assert!(!before.is_pinned());
        assert_eq!(before.admit("disk-data", false, Zeroizing::new(raw.clone())).expect("as before").as_slice(), raw.as_slice());
        let g = pinned(&[]);
        assert!(g.is_pinned());
        assert_eq!(g.admit("0123456789ab-db-password", true, Zeroizing::new(raw.clone())).expect("committed").as_slice(), raw.as_slice());
        for k8s in ["0123456789ab-k8s-join", "0123456789ab-k8s-net", "0123456789ab-pod-db"] {
            assert_eq!(g.admit(k8s, false, Zeroizing::new(raw.clone())).expect("the k8s guard's").as_slice(), raw.as_slice());
        }
        // The API key list: the Kubernetes guard's on a node that pins its
        // signer, this guard's otherwise.
        assert!(g.admit("0123456789ab-ci-api-keys", false, Zeroizing::new(raw.clone())).is_err());
        let ci = pinned(&[(crate::k8s_secret::CI_SIGNER_ENV, "x")]);
        assert!(ci.admit("0123456789ab-ci-api-keys", false, Zeroizing::new(raw.clone())).is_ok());
        // The weights key: its volume's pinned verity root holds it.
        assert!(g.admit("0123456789ab-weights", false, Zeroizing::new(raw.clone())).is_ok());
        assert!(g.admit("ba9876543210-weights", false, Zeroizing::new(raw)).is_err());
    }

    /// S-SPLITCOMMIT: an older value, signed by the tenant, replayed in the
    /// same run is refused (the floor), the same value again is taken.
    #[test]
    fn split_signed_an_older_value_is_refused_once_a_newer_was_taken() {
        let v = fixture();
        let g = pinned(&[]);
        // The accepted vectors 0 (epoch 1765584000000) and 5 (epoch 2) are
        // both signed for the same application secret.
        let (name, newer, _) = accepted(0);
        let (older_name, older, _) = accepted(5);
        assert_eq!(name, older_name, "{}", s(&v["accepted"][5], "name"));
        g.admit(&name, false, Zeroizing::new(newer.clone())).expect("first");
        g.admit(&name, false, Zeroizing::new(newer)).expect("the same again");
        let err = g.admit(&name, false, Zeroizing::new(older)).expect_err("older");
        assert!(err.contains("below the highest"), "{err}");
    }

    #[test]
    fn split_signed_a_pin_that_is_not_a_thumbprint_stops_the_agent() {
        assert!(matches!(
            Guard::from_vars(|k| (k == SIGNER_VAR).then(|| "not-a-thumbprint".to_owned()), None),
            Err(crate::config::ConfigError::Invalid(SIGNER_VAR, _))
        ));
        assert!(Guard::from_vars(|k| (k == SIGNER_VAR).then(String::new), None).is_err());
    }
}
