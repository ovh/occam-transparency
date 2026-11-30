//! A Kubernetes pod's secret volume, between a node's agent and api-gw
//! (K8S-7, K8S-SEC-01 to -04, C-K-32).
//!
//! ```text
//!  the Secrets Store CSI provider occam ──POST /pod-secret──> agent (/run/occam-csi/agent.sock)
//!  agent: the measured allowlist's secret volume, mounted by an entry, its
//!         namespace and service account restrictions
//!  agent ──POST /v1/k8s/pod-secret-requests {PodSecretRequest}──> api-gw  (audited first)
//!  agent ──POST /v1/secrets/<image id>-pod-<NAME>/release──> api-gw       (unchanged)
//! ```
//!
//! # Why this is a module
//!
//! Two sides agree on two things here, so each lives once:
//!
//! - **the stored name** of a pod's secret, `<image id>-pod-<NAME>`
//!   ([`stored_name`]). The agent asks the service for it; the customer
//!   stores it with `occam-k8s pod-secret put` (`occam.k8s.pod_secret_name`
//!   in the SDK, the independent half). Both read
//!   `control-plane/shared/tests/fixtures/k8s_pod_secret_names.json`, written
//!   by `tools/testdata/k8s-pod-secret-names-vectors.py` outside both. Pod
//!   secrets are stored per image, as the application secrets of 2026-10-08
//!   are (`<image id>-NAME`): the measured allowlist cannot carry the id of
//!   its own image, so the agent reads it out of its own join entry,
//!   `<image id>-k8s-join` ([`image_id_of_join`]).
//! - **the request the agent records** before it claims anything
//!   ([`PodSecretRequest`], [`check`]): the agent writes it, api-gw reads it
//!   and stores its audit entry first (`secret.pod_release_requested`).
//!
//! # What a request proves, and what it does not
//!
//! The namespace, the pod's name and UID and its service account are the
//! untrusted Kubernetes server's, declared to the kubelet and handed to the
//! provider; the audit entry says so (`declared_by_server`). The node never
//! lets them open a secret on their own: a secret volume is released only
//! when the measured allowlist's definition exists and an entry mounts it
//! under that volume's name, and a namespace or a service account only
//! narrows that (C-K-32). The digest condition is held when a container is
//! created, by the NRI plugin, which reads the marker the provider wrote
//! beside the files (`data-plane/occam-nri/internal/secretvolume`).
//!
//! The character rules of [`check`] also keep the audit details (fields
//! separated by spaces, `key:value`) free of anything a field could inject.
//!
//! Written 2026-10-18 (K8S-7); built and tested in WSL, not built on the
//! server, never run in a node.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The agent route api-gw stores the audit entry of a pod's secret volume
/// at, before the agent claims anything.
pub const REQUESTS_PATH: &str = "/v1/k8s/pod-secret-requests";
/// Between the image id and the pod secret's own name.
pub const POD_INFIX: &str = "-pod-";
/// The secrets one secret volume may hold: each needs its own attestation
/// when a share releaser is configured, about 60 s at most for eight.
pub const MAX_SECRETS: usize = 8;
/// The `schema` of the agent's answer on its CSI socket.
pub const ANSWER_SCHEMA: &str = "occam-pod-secret-answer/v1";
/// The suffix of the join entry the agent claims, `<image id>-k8s-join`.
pub const JOIN_SUFFIX: &str = "-k8s-join";
/// The length of an image id: 12 lowercase hexadecimal characters.
pub const IMAGE_ID_LEN: usize = 12;
/// The longest pod secret name: the builder's rule for an application
/// secret, `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`.
pub const MAX_NAME_LEN: usize = 128;

/// The refusals the agent records with `decision: refused`, in its order.
///
/// A node without an allowlist (`no_allowlist`) or with one it cannot read
/// (`allowlist_invalid`) answers before any of these and records nothing:
/// there is no allowlist whose SHA-256 the entry could name.
///
/// The first four are decided from the allowlist, before any secret is
/// claimed. The last two (F-PODAUDIT, 2026-11-13) are recorded AFTER the
/// `admitted` entry, when a claim of the volume then fails: a secret
/// refused (`release_refused`, among its causes a value the node refuses,
/// S-PODSIG) or not obtained (`release_unavailable`). Until then the audit
/// read `admitted` for a volume the pod never received.
pub const REFUSALS: [&str; 6] = [
    "secret_volume_unknown",
    "secret_volume_unmounted",
    "namespace_not_allowed",
    "service_account_not_allowed",
    "release_refused",
    "release_unavailable",
];

/// Why a stored name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameRefusal {
    /// The image id is not 12 lowercase hexadecimal characters.
    ImageId,
    /// The name is not `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`.
    Name,
}

impl std::fmt::Display for NameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ImageId => "the image id is not 12 lowercase hexadecimal characters",
            Self::Name => "the pod secret's name is not [A-Za-z0-9][A-Za-z0-9._-]{0,127}",
        })
    }
}

/// Whether `s` is an image id: 12 lowercase hex characters. Read by
/// `enclave_role` too, for the image a cVM's hostname names.
#[must_use]
pub fn is_image_id(s: &str) -> bool {
    s.len() == IMAGE_ID_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `s` is a pod secret's own name: the builder's rule for an
/// application secret's name.
#[must_use]
pub fn is_secret_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The name the service stores a pod's secret `name` under, for the image
/// `image_id`: `<image id>-pod-<name>`.
///
/// # Errors
///
/// [`NameRefusal::ImageId`] for an image id that is not 12 lowercase
/// hexadecimal characters, [`NameRefusal::Name`] for a name outside the
/// builder's rule.
pub fn stored_name(image_id: &str, name: &str) -> Result<String, NameRefusal> {
    if !is_image_id(image_id) {
        return Err(NameRefusal::ImageId);
    }
    if !is_secret_name(name) {
        return Err(NameRefusal::Name);
    }
    Ok(format!("{image_id}{POD_INFIX}{name}"))
}

/// The image id of the join entry `<12 hex>-k8s-join`, and `None` for any
/// other secret name.
#[must_use]
pub fn image_id_of_join(stored: &str) -> Option<&str> {
    stored.strip_suffix(JOIN_SUFFIX).filter(|id| is_image_id(id))
}

/// The node's decision on a pod's secret volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The secret volume is released, every secret claimed next.
    Admitted,
    /// Refused by the node, `refusal` naming why: nothing is claimed.
    Refused,
}

/// What the agent records with api-gw, before it claims a pod's secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodSecretRequest {
    /// The agent's enclave: the certificate's, which api-gw compares.
    pub enclave_id: Uuid,
    /// The pod's namespace, as the Kubernetes server declared it.
    pub namespace: String,
    /// The pod's name, as the Kubernetes server declared it.
    pub pod_name: String,
    /// The pod's UID, read from the kubelet's target path.
    pub pod_uid: String,
    /// The pod's service account, as the Kubernetes server declared it.
    pub service_account: String,
    /// The pod volume's name, read from the kubelet's target path.
    pub volume: String,
    /// The allowlist's secret volume the request names.
    pub secret_volume: String,
    /// The stored names the node will claim: `<image id>-pod-<NAME>`, empty
    /// when the definition is unknown.
    pub secrets: Vec<String>,
    /// The SHA-256 of the allowlist's bytes as read, 64 lowercase hex.
    pub allowlist_sha256: String,
    /// The node's decision.
    pub decision: Decision,
    /// Why the node refused, one of [`REFUSALS`]; `None` when admitted.
    pub refusal: Option<String>,
}

fn is_dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

fn is_dns_subdomain(s: &str) -> bool {
    s.len() <= 253 && s.split('.').all(is_dns_label)
}

fn is_canonical_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12].iter().zip(&parts).all(|(n, p)| {
            p.len() == *n && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Whether `s` is an allowlist secret volume's id: the allowlist's entry
/// id pattern, `^[a-z0-9][a-z0-9-]{0,62}$`.
#[must_use]
pub fn is_secret_volume_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What the provider says of a pod: the six fields [`check`] holds first,
/// in its order. The agent's CSI socket holds a request to them before it
/// reads the allowlist.
#[derive(Debug, Clone, Copy)]
pub struct PodFields<'a> {
    /// The pod's namespace.
    pub namespace: &'a str,
    /// The pod volume's name.
    pub volume: &'a str,
    /// The pod's name.
    pub pod_name: &'a str,
    /// The pod's service account.
    pub service_account: &'a str,
    /// The pod's UID.
    pub pod_uid: &'a str,
    /// The allowlist's secret volume.
    pub secret_volume: &'a str,
}

/// The rules of a pod's six fields, the first rule broken in [`check`]'s
/// order.
///
/// # Errors
///
/// One sentence naming the rule.
pub fn check_pod_fields(f: &PodFields<'_>) -> Result<(), &'static str> {
    if !is_dns_label(f.namespace) {
        return Err("namespace is not a DNS-1123 label");
    }
    if !is_dns_label(f.volume) {
        return Err("volume is not a DNS-1123 label");
    }
    if !is_dns_subdomain(f.pod_name) {
        return Err("pod_name is not a DNS-1123 subdomain");
    }
    if !is_dns_subdomain(f.service_account) {
        return Err("service_account is not a DNS-1123 subdomain");
    }
    if !is_canonical_uuid(f.pod_uid) {
        return Err("pod_uid is not a canonical lowercase UUID");
    }
    if !is_secret_volume_id(f.secret_volume) {
        return Err("secret_volume is not ^[a-z0-9][a-z0-9-]{0,62}$");
    }
    Ok(())
}

/// A request api-gw records, or the first rule it breaks, in a fixed order.
///
/// # Errors
///
/// One sentence naming the rule: the namespace and the volume DNS-1123
/// labels, the pod's name and its service account DNS-1123 subdomains, the
/// pod UID a canonical lowercase UUID, the secret volume the allowlist's id
/// pattern, the allowlist's SHA-256 64 lowercase hexadecimal characters, at
/// most [`MAX_SECRETS`] secrets, each a stored name of one image id, none
/// twice; an admitted request names a secret and no refusal, a refused one
/// a refusal of [`REFUSALS`].
pub fn check(req: &PodSecretRequest) -> Result<(), &'static str> {
    check_pod_fields(&PodFields {
        namespace: &req.namespace,
        volume: &req.volume,
        pod_name: &req.pod_name,
        service_account: &req.service_account,
        pod_uid: &req.pod_uid,
        secret_volume: &req.secret_volume,
    })?;
    if !is_sha256_hex(&req.allowlist_sha256) {
        return Err("allowlist_sha256 is not 64 lowercase hexadecimal characters");
    }
    if req.secrets.len() > MAX_SECRETS {
        return Err("more than 8 secrets in one secret volume");
    }
    let mut image = None;
    for (i, s) in req.secrets.iter().enumerate() {
        let Some((id, name)) = s.split_once(POD_INFIX) else {
            return Err("a secret is not <image id>-pod-<NAME>");
        };
        if stored_name(id, name).as_deref() != Ok(s.as_str()) {
            return Err("a secret is not <image id>-pod-<NAME>");
        }
        if *image.get_or_insert(id) != id {
            return Err("the secrets name two image ids");
        }
        if req.secrets[..i].contains(s) {
            return Err("a secret is named twice");
        }
    }
    match req.decision {
        Decision::Admitted if req.secrets.is_empty() => Err("an admitted request names no secret"),
        Decision::Admitted if req.refusal.is_some() => Err("an admitted request carries a refusal"),
        Decision::Refused => match req.refusal.as_deref() {
            None => Err("a refused request carries no refusal"),
            Some(code) if !REFUSALS.contains(&code) => Err("a refusal the node does not record"),
            Some(_) => Ok(()),
        },
        Decision::Admitted => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/k8s_pod_secret_names.json")).expect("the fixture is JSON")
    }

    #[test]
    fn stored_name_is_the_image_scoped_pod_name() {
        let v = fixture();
        assert_eq!(v["infix"], POD_INFIX);
        let accepted = v["accepted"].as_array().expect("accepted");
        assert!(accepted.len() >= 5, "the fixture holds its vectors");
        for case in accepted {
            let (id, name) = (case["image_id"].as_str().unwrap(), case["name"].as_str().unwrap());
            assert_eq!(stored_name(id, name).as_deref(), Ok(case["stored"].as_str().unwrap()), "{case}");
        }
        let refused = v["refused"].as_array().expect("refused");
        assert!(refused.len() >= 10, "the fixture holds its refused vectors");
        for case in refused {
            let (id, name) = (case["image_id"].as_str().unwrap(), case["name"].as_str().unwrap());
            assert!(stored_name(id, name).is_err(), "{case}");
        }
        assert_eq!(stored_name("a55837b7cf6", "x"), Err(NameRefusal::ImageId));
        assert_eq!(stored_name("a55837b7cf68", ".x"), Err(NameRefusal::Name));
    }

    #[test]
    fn image_id_of_join_reads_only_the_join_entry() {
        for case in fixture()["joins"].as_array().expect("joins") {
            let entry = case["entry"].as_str().unwrap();
            assert_eq!(image_id_of_join(entry), case["image_id"].as_str(), "{entry}");
        }
        assert_eq!(image_id_of_join("a55837b7cf68-k8s-join"), Some("a55837b7cf68"));
        assert_eq!(image_id_of_join("a55837b7cf68-k8s-join2"), None);
        assert_eq!(image_id_of_join("x-k8s-join"), None);
    }

    fn admitted() -> PodSecretRequest {
        PodSecretRequest {
            enclave_id: Uuid::from_u128(7),
            namespace: "prod".to_owned(),
            pod_name: "app-7d9f.b".to_owned(),
            pod_uid: "0b9c7e5e-6f4d-4f2a-9a3e-1c2d3e4f5a6b".to_owned(),
            service_account: "app".to_owned(),
            volume: "db".to_owned(),
            secret_volume: "db-credentials".to_owned(),
            secrets: vec!["a55837b7cf68-pod-db-password".to_owned(), "a55837b7cf68-pod-tls.key".to_owned()],
            allowlist_sha256: "ab".repeat(32),
            decision: Decision::Admitted,
            refusal: None,
        }
    }

    /// One change to a valid request.
    type Alter = fn(&mut PodSecretRequest);

    #[test]
    fn check_refuses_each_rule_in_its_order() {
        assert_eq!(check(&admitted()), Ok(()));
        let refused = PodSecretRequest {
            decision: Decision::Refused,
            refusal: Some("namespace_not_allowed".to_owned()),
            ..admitted()
        };
        let no_list = PodSecretRequest { refusal: Some("no_allowlist".to_owned()), ..refused.clone() };
        assert!(check(&no_list).is_err(), "no_allowlist is answered, never recorded");
        assert_eq!(check(&refused), Ok(()));
        let unknown = PodSecretRequest { secrets: Vec::new(), ..refused.clone() };
        assert_eq!(check(&unknown), Ok(()), "a refused request may name no secret");
        let cases: [(Alter, &str); 17] = [
            (|r| r.namespace = "Prod".to_owned(), "namespace is not"),
            (|r| r.namespace = "a".repeat(64), "namespace is not"),
            (|r| r.volume = "db vol".to_owned(), "volume is not"),
            (|r| r.pod_name = "a".repeat(254), "pod_name is not"),
            (|r| r.service_account = "prod:app".to_owned(), "service_account is not"),
            (|r| r.service_account = "a b".to_owned(), "service_account is not"),
            (|r| r.pod_uid = "0B9C7E5E-6F4D-4F2A-9A3E-1C2D3E4F5A6B".to_owned(), "pod_uid is not"),
            (|r| r.secret_volume = "-db".to_owned(), "secret_volume is not"),
            (|r| r.allowlist_sha256 = "ab".repeat(31) + "a", "allowlist_sha256 is not"),
            (|r| r.secrets = (0..9).map(|i| format!("a55837b7cf68-pod-s{i}")).collect(), "more than 8"),
            (|r| r.secrets[1] = "000000000000-pod-tls.key".to_owned(), "two image ids"),
            (|r| r.secrets[1] = r.secrets[0].clone(), "named twice"),
            (|r| r.secrets[1] = "a55837b7cf68-tls.key".to_owned(), "is not <image id>-pod-<NAME>"),
            (|r| r.secrets.clear(), "names no secret"),
            (|r| r.refusal = Some("secret_volume_unknown".to_owned()), "carries a refusal"),
            (|r| r.decision = Decision::Refused, "carries no refusal"),
            (
                |r| {
                    r.decision = Decision::Refused;
                    r.refusal = Some("pod_not_allowed".to_owned());
                },
                "does not record",
            ),
        ];
        for (alter, needle) in cases {
            let mut r = admitted();
            alter(&mut r);
            match check(&r) {
                Err(why) => assert!(why.contains(needle), "{why} for {needle}"),
                Ok(()) => panic!("{needle}: accepted"),
            }
        }
        let mut body = serde_json::to_value(admitted()).expect("serialises");
        body["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<PodSecretRequest>(body).is_err(), "an unknown key is refused");
        let wire = serde_json::to_value(refused).expect("serialises");
        assert_eq!(wire["decision"], "refused");
        assert_eq!(wire["refusal"], "namespace_not_allowed");
    }

    #[test]
    fn the_refusals_are_the_agents_order() {
        assert_eq!(REFUSALS[0], "secret_volume_unknown");
        assert_eq!(REFUSALS.len(), 6);
        // F-PODAUDIT: the two a claim decides after the admitted entry.
        assert_eq!(&REFUSALS[4..], ["release_refused", "release_unavailable"]);
        assert_eq!(MAX_SECRETS, 8);
        assert_eq!(REQUESTS_PATH, "/v1/k8s/pod-secret-requests");
    }
}
