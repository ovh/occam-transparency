//! What an enclave is, as the listings show it (ENC-ROLE, 2026-10-21).
//!
//! A Kubernetes node, a cVM built by `occam-image`, the same cVM launched by
//! Cloud Hypervisor (2026-12-01), a cVM of an OpenStack Nova host
//! (2026-11-26), an `occam-image` cVM launched by OpenStack Nova
//! (2026-11-26), a confidential VM of the customer's own image with the
//! agent installed, on any hypervisor (2026-11-29), a disk-bound node, a lab
//! VM, or unknown.
//!
//! # Platform and protection
//!
//! Each role says where the enclave runs and what protects it (the user's
//! decision of 2026-11-26):
//!
//! - `cvm_image`: an `occam-image` cVM launched by `image-guest.sh` on an
//!   oCCAM SEV-SNP or TDX host: memory encrypted, the OS measured (a
//!   dm-verity root whose `roothash=` is on the measured command line),
//!   `/data` opened only with a key released after attestation;
//! - `cvm_ch_image`: the same image launched by Cloud Hypervisor from an
//!   IGVM stage0 (lots CH-0 and CH-1, the user's request of 2026-12-01): the
//!   same three protections. Its hostname is `cvm_image`'s, byte for byte
//!   (the same image boots under either launcher), so what tells it is the
//!   measurement the enclave attests with, below;
//! - `cvm_nova_image`: the same image built `--target nova` and launched by
//!   OpenStack Nova (a direct kernel boot with kernel hashes): the same
//!   three protections;
//! - `cvm_nova`: an ordinary Nova guest whose agent `deployment/agent/install.sh`
//!   installed: memory encrypted and the firmware and launch attested, the
//!   OS on its disk not measured and no disk encrypted by oCCAM;
//! - `cvm_agent`: a confidential VM of the customer's own image, on any
//!   hypervisor (Cloud Hypervisor, QEMU, ...), whose agent
//!   `deployment/agent/install.sh` installed outside OpenStack Nova (the
//!   user's decision of 2026-11-29): `cvm_nova`'s protection outside Nova,
//!   memory encrypted and the firmware and launch attested, the OS on its
//!   disk not measured and no disk encrypted by oCCAM. Not an oCCAM image.
//!
//! A Kubernetes pool on Nova is out of scope: `occam-k8s` launches its nodes
//! with `image-guest.sh`, so a `cvm_nova_image` is never a `k8s_node`.
//!
//! # Derived, not attested
//!
//! The control plane stores no role: `enclaves.policy_id` is null for almost
//! every enclave (measured on 2026-10-21), and nothing the agent sends names
//! one. The role is read, when a listing is read, from two things the
//! control plane already holds:
//!
//! - the hostname inside the stored node id, `N_<hostname>_<32 hex>`
//!   (enrollment-svc's `derive_node_id`, held to
//!   `tests/fixtures/enclave_node_id.json`). The hostname is the agent's
//!   declaration, bound into the node id's hash and nothing more: a guest
//!   that names itself `occam-snp-guest` is listed as a lab VM;
//! - whether the enclave's tenant stores the join secret `<image id>-k8s-join`
//!   of the image the hostname names (`k8s_pod_secret::image_id_of_join`);
//! - whether the tenant's policy of that image, `image-<image id>`, is
//!   declared an image of Kubernetes nodes (`policy_image_kinds`, `PUT
//!   /api/v1/policies/{id}/image-kind`, ROLE-KIND, 2026-11-02). A pool built
//!   in the customer key mode stores no secret with oCCAM, its join secret
//!   included (`docs/architecture/customer-key-mode.md`), so the join secret
//!   alone listed its nodes as cVMs; `occam-k8s register` declares every
//!   pool's image, whatever its key mode. The declaration is the tenant's
//!   tool's word, recorded once, like the join secret's presence;
//! - whether the measurement of the enclave's newest passing result is, in
//!   its tenant's whitelist, a `source = build` row whose `source_ref` opens
//!   with [`CLOUD_HYPERVISOR_SOURCE_REF_PREFIX`]: the sentence
//!   `/compute?vmm=cloud-hypervisor` writes, and no other route of api-gw
//!   writes (CH-ROLE, 2026-12-01). `source_ref` is covered by the row's
//!   gate-1 MAC, so the fact is read where it is already authenticated, not
//!   from a second column copied from it. A tenant may still register a
//!   value by hand with that sentence (`POST /enclaves/mrenclaves`, `source
//!   build` and a `source_ref` of its choosing): its own label, as its
//!   hostname is.
//!
//! So a role is a label for a person reading the table, never a fact a
//! decision rests on: no policy, release or verdict reads it, and it is in
//! no signed result. Every surface that shows it says "derived, not
//! attested".
//!
//! # The rule, in this order
//!
//! 1. the hostname is `occam-image-<12 hex>-<instance>` and the tenant holds
//!    `<12 hex>-k8s-join` or its policy `image-<12 hex>` is declared
//!    [`ImageKind::K8sNode`]: [`EnclaveRole::K8sNode`];
//! 2. the hostname is `occam-image-<12 hex>-<instance>` and the enclave's
//!    measurement is a Cloud Hypervisor launch's ([`ImageFacts`]'s
//!    `cloud_hypervisor_launch`): [`EnclaveRole::CvmChImage`]. After rule 1:
//!    a Kubernetes node stays `k8s_node` whatever launched it;
//! 3. the hostname is `occam-image-<12 hex>-<instance>` otherwise:
//!    [`EnclaveRole::CvmImage`] (`cvm_image`, `cvm` until 2026-11-26);
//! 4. the hostname is `occam-nova-image-<12 hex>-<instance>`, the node an
//!    `occam-image` built `--target nova` names itself:
//!    [`EnclaveRole::CvmNovaImage`], whatever the tenant holds of that
//!    image (no Kubernetes pool runs on Nova);
//! 5. the hostname starts `occam-openstack-`, the prefix
//!    `deployment/agent/install.sh` gives the default node id of an
//!    OpenStack Nova guest (detected from DMI, or `--platform openstack`):
//!    [`EnclaveRole::CvmNova`];
//! 6. the hostname starts `occam-vm-`, the prefix `deployment/agent/install.sh`
//!    gives the default node id of any other VM (2026-11-29):
//!    [`EnclaveRole::CvmAgent`]. No hostname starts with both `occam-vm-`
//!    and another rule's prefix (each differs from it right after
//!    `occam-`), so its place decides no role and none listed before
//!    2026-11-29 moves: an OpenStack guest whose hostname happens to start
//!    `occam-vm-` is `occam-openstack-occam-vm-...`, still `cvm_nova`. It
//!    sits after `cvm_nova`, the other installer prefix, and before the
//!    operator's disk-bound and lab nodes;
//! 7. the hostname starts `occam-disk-bound-node`:
//!    [`EnclaveRole::DiskBoundNode`];
//! 8. the hostname starts `occam-snp-guest` or `occam-tdx-lab`:
//!    [`EnclaveRole::Lab`];
//! 9. anything else, a node id that is not `N_<hostname>_<32 hex>` included
//!    (an agent installed outside Nova before 2026-11-29, its node id
//!    `<hostname>-<12 of machine-id>`, among them):
//!    [`EnclaveRole::Unknown`].
//!
//! Measured right on the live data of 2026-10-21 by the SQL the user ran
//! (`split_part(node_id, '_', 2)` for the hostname, which agrees with
//! [`hostname_of`] on every hostname the rule names, none of them holding an
//! underscore). The one implementation: api-gw's two listings call
//! [`role`], the database only gathers the tenant's join secrets, declared
//! image kinds and Cloud Hypervisor measurements ([`ImageFacts`]).

use serde::{Deserialize, Serialize};

use crate::k8s_pod_secret;

/// What an enclave is, derived from its node id and its tenant's secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnclaveRole {
    /// A node of a confidential Kubernetes pool: a cVM of an image whose
    /// join secret the tenant stores.
    K8sNode,
    /// A cVM built by `occam-image`, outside any Kubernetes pool, launched
    /// by `image-guest.sh` (`cvm` until 2026-11-26): memory encrypted, OS
    /// measured, `/data` encrypted.
    CvmImage,
    /// A cVM built by `occam-image`, outside any Kubernetes pool, launched
    /// by Cloud Hypervisor from an IGVM stage0 (CH-ROLE, 2026-12-01): its
    /// measurement a Cloud Hypervisor launch's. Memory encrypted, OS
    /// measured, `/data` encrypted.
    CvmChImage,
    /// A cVM built by `occam-image --target nova`, launched by OpenStack
    /// Nova (2026-11-26): memory encrypted, OS measured, `/data` encrypted.
    CvmNovaImage,
    /// A cVM of an OpenStack Nova host, its agent installed by
    /// `deployment/agent/install.sh`: memory encrypted, the firmware and launch
    /// attested, the OS on its disk not measured.
    CvmNova,
    /// A confidential VM of the customer's own image on any hypervisor, its
    /// agent installed by `deployment/agent/install.sh` outside OpenStack
    /// Nova (2026-11-29): memory encrypted, the firmware and launch attested,
    /// the OS on its disk not measured. Not an oCCAM image.
    CvmAgent,
    /// The disk-bound node of the reference host.
    DiskBoundNode,
    /// A lab VM: the SEV-SNP lab guest or the TDX lab TD.
    Lab,
    /// None of the above, or a node id this rule cannot read.
    Unknown,
}

impl EnclaveRole {
    /// Every role, in the order of the rule.
    pub const ALL: [Self; 9] = [
        Self::K8sNode,
        Self::CvmImage,
        Self::CvmChImage,
        Self::CvmNovaImage,
        Self::CvmNova,
        Self::CvmAgent,
        Self::DiskBoundNode,
        Self::Lab,
        Self::Unknown,
    ];

    /// The wire spelling, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::K8sNode => "k8s_node",
            Self::CvmImage => "cvm_image",
            Self::CvmChImage => "cvm_ch_image",
            Self::CvmNovaImage => "cvm_nova_image",
            Self::CvmNova => "cvm_nova",
            Self::CvmAgent => "cvm_agent",
            Self::DiskBoundNode => "disk_bound_node",
            Self::Lab => "lab",
            Self::Unknown => "unknown",
        }
    }
}

/// The hostname prefix of a cVM built by `occam-image`.
pub const IMAGE_HOST_PREFIX: &str = "occam-image-";
/// The hostname prefix of a cVM built by `occam-image --target nova`
/// (`NOVA_NODE_PREFIX` of `deployment/image/builder/build.py`, and
/// image-init.sh's `NODE_PREFIX` when node.env says `TARGET=nova`).
pub const NOVA_IMAGE_HOST_PREFIX: &str = "occam-nova-image-";
/// The hostname prefix of the disk-bound node.
pub const DISK_BOUND_HOST_PREFIX: &str = "occam-disk-bound-node";
/// The hostname prefixes of the lab VMs: the SEV-SNP guest, the TDX TD.
pub const LAB_HOST_PREFIXES: [&str; 2] = ["occam-snp-guest", "occam-tdx-lab"];
/// The hostname prefix of a cVM of an OpenStack Nova host: the agent
/// installer's default node id there (`OPENSTACK_NODE_PREFIX` of
/// `deployment/agent/install.sh`).
pub const OPENSTACK_HOST_PREFIX: &str = "occam-openstack-";
/// The hostname prefix of a confidential VM of the customer's own image,
/// outside OpenStack Nova: the agent installer's default node id there
/// (`VM_NODE_PREFIX` of `deployment/agent/install.sh`, 2026-11-29).
pub const AGENT_VM_HOST_PREFIX: &str = "occam-vm-";

/// How a Cloud Hypervisor row's `source_ref` opens (CH-ROLE, 2026-12-01).
///
/// The row `/compute?vmm=cloud-hypervisor` computed: api-gw's
/// `mrenclaves::cloud_hypervisor::source_ref` writes it, held to it by a test
/// there, and the role's reader binds it: one spelling for both.
pub const CLOUD_HYPERVISOR_SOURCE_REF_PREFIX: &str = "computed by api-gw: Cloud Hypervisor ";

/// The name prefix of an image's policy, `image-<12 hex>`, as `occam-image
/// register` writes it (`occam.image.policy_name`).
pub const IMAGE_POLICY_PREFIX: &str = "image-";

/// What an image's policy may be declared to be (`policy_image_kinds.kind`):
/// declared by the tenant's tool, never attested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    /// An image of Kubernetes nodes: `occam-k8s register` declares it.
    K8sNode,
}

impl ImageKind {
    /// Every kind, as the schema's CHECK lists them.
    pub const ALL: [Self; 1] = [Self::K8sNode];

    /// The wire spelling, as serde writes it and the database stores it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::K8sNode => "k8s_node",
        }
    }

    /// The kind spelt `s` exactly, or `None`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// What the control plane holds of one image of the enclave's tenant, and
/// of the enclave's measurement: the facts rules 1 and 2 read, gathered by
/// api-gw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImageFacts {
    /// The tenant stores `<image id>-k8s-join`.
    pub k8s_join_stored: bool,
    /// The kind declared on the tenant's policy `image-<image id>`, if any.
    pub declared_kind: Option<ImageKind>,
    /// The measurement of the enclave's newest passing result is a row of
    /// its tenant's whitelist computed for a Cloud Hypervisor launch
    /// (`source = build`, `source_ref` opening with
    /// [`CLOUD_HYPERVISOR_SOURCE_REF_PREFIX`]). False when the enclave never
    /// passed.
    pub cloud_hypervisor_launch: bool,
}

/// The image id an image's policy name names: `image-<12 hex>` exactly.
#[must_use]
pub fn image_of_policy(name: &str) -> Option<&str> {
    let image = name.strip_prefix(IMAGE_POLICY_PREFIX)?;
    k8s_pod_secret::is_image_id(image).then_some(image)
}

/// The hash's length in a stored node id: 16 bytes in lowercase hex.
const NODE_HASH_HEX_LEN: usize = 32;

/// The hostname inside a stored node id `N_<hostname>_<32 hex>`.
///
/// Everything between `N_` and the last `_`, which must be followed by
/// exactly 32 lowercase hex characters. `None` for anything else, an empty
/// hostname included.
#[must_use]
pub fn hostname_of(node_id: &str) -> Option<&str> {
    let rest = node_id.strip_prefix("N_")?;
    let (host, hash) = rest.rsplit_once('_')?;
    let is_hash = hash.len() == NODE_HASH_HEX_LEN
        && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (is_hash && !host.is_empty()).then_some(host)
}

/// The image id a cVM's hostname names: `occam-image-<12 hex>-<instance>`,
/// the instance not empty.
#[must_use]
pub fn image_of_hostname(host: &str) -> Option<&str> {
    image_after(host, IMAGE_HOST_PREFIX)
}

/// The image id a Nova image cVM's hostname names:
/// `occam-nova-image-<12 hex>-<instance>`, the instance not empty.
#[must_use]
pub fn nova_image_of_hostname(host: &str) -> Option<&str> {
    image_after(host, NOVA_IMAGE_HOST_PREFIX)
}

/// `<12 hex>` of `<prefix><12 hex>-<instance>`, the instance not empty.
fn image_after<'a>(host: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = host.strip_prefix(prefix)?;
    let (image, instance) = rest.split_once('-')?;
    (k8s_pod_secret::is_image_id(image) && !instance.is_empty()).then_some(image)
}

/// The role of the enclave whose stored node id is `node_id`.
///
/// `facts` answers what the enclave's tenant holds of the image id it is
/// given (its join secret, its policy's declared kind) and whether the
/// enclave's measurement is a Cloud Hypervisor launch's; it is asked only for
/// a cVM's image.
#[must_use]
pub fn role(node_id: &str, facts: impl Fn(&str) -> ImageFacts) -> EnclaveRole {
    let Some(host) = hostname_of(node_id) else {
        return EnclaveRole::Unknown;
    };
    if let Some(image) = image_of_hostname(host) {
        let f = facts(image);
        return if f.k8s_join_stored || f.declared_kind == Some(ImageKind::K8sNode) {
            EnclaveRole::K8sNode
        } else if f.cloud_hypervisor_launch {
            EnclaveRole::CvmChImage
        } else {
            EnclaveRole::CvmImage
        };
    }
    if nova_image_of_hostname(host).is_some() {
        return EnclaveRole::CvmNovaImage;
    }
    if host.starts_with(OPENSTACK_HOST_PREFIX) {
        return EnclaveRole::CvmNova;
    }
    if host.starts_with(AGENT_VM_HOST_PREFIX) {
        return EnclaveRole::CvmAgent;
    }
    if host.starts_with(DISK_BOUND_HOST_PREFIX) {
        return EnclaveRole::DiskBoundNode;
    }
    if LAB_HOST_PREFIXES.iter().any(|p| host.starts_with(p)) {
        return EnclaveRole::Lab;
    }
    EnclaveRole::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/enclave_node_id.json"))
            .expect("the fixture is JSON")
    }

    const IMAGE: &str = "0123456789ab";

    /// The facts of a tenant that stores the join secret when `joined`.
    fn join(joined: bool) -> ImageFacts {
        ImageFacts { k8s_join_stored: joined, ..ImageFacts::default() }
    }

    /// The facts of a tenant that declares the image's policy when `declared`.
    fn declared(declared: bool) -> ImageFacts {
        ImageFacts { declared_kind: declared.then_some(ImageKind::K8sNode), ..ImageFacts::default() }
    }

    fn node(host: &str) -> String {
        format!("N_{host}_7ae8d0156fe927a1f7fe4cab0c0f88ac")
    }

    #[test]
    fn the_hostname_is_the_fixtures_for_every_accepted_node_id() {
        let v = fixture();
        let accepted = v["accepted"].as_array().expect("accepted");
        assert!(accepted.len() >= 7, "the fixture holds its vectors");
        for case in accepted {
            let node_id = case["node_id"].as_str().expect("node_id");
            let host = case["hostname"].as_str().expect("hostname");
            assert_eq!(hostname_of(node_id), Some(host), "{}", case["name"]);
        }
    }

    #[test]
    fn every_refused_node_id_has_no_hostname_and_is_unknown() {
        let v = fixture();
        let refused = v["refused"].as_array().expect("refused");
        assert!(refused.len() >= 8, "the fixture holds its refused vectors");
        for case in refused {
            let node_id = case["node_id"].as_str().expect("node_id");
            assert_eq!(hostname_of(node_id), None, "{}", case["name"]);
            assert_eq!(role(node_id, |_| join(true)), EnclaveRole::Unknown, "{}", case["name"]);
        }
    }

    #[test]
    fn the_fixtures_image_nodes_are_cvms_or_k8s_nodes_by_their_join_secret() {
        let v = fixture();
        for case in v["accepted"].as_array().expect("accepted") {
            let node_id = case["node_id"].as_str().expect("node_id");
            let host = case["hostname"].as_str().expect("hostname");
            let Some(image) = host
                .strip_prefix("occam-image-")
                .and_then(|r| r.split('-').next())
            else {
                assert_eq!(role(node_id, |_| join(true)), EnclaveRole::Unknown, "{host}");
                continue;
            };
            assert_eq!(role(node_id, |_| join(false)), EnclaveRole::CvmImage, "{host}");
            assert_eq!(role(node_id, |i| join(i == image)), EnclaveRole::K8sNode, "{host}");
            assert_eq!(role(node_id, |i| join(i != image)), EnclaveRole::CvmImage, "{host}");
        }
    }

    #[test]
    fn a_k8s_node_needs_its_own_images_join_secret() {
        let id = node(&format!("occam-image-{IMAGE}-89abcdef"));
        assert_eq!(role(&id, |i| join(i == IMAGE)), EnclaveRole::K8sNode);
        assert_eq!(role(&id, |i| join(i == "fedcba987654")), EnclaveRole::CvmImage);
        assert_eq!(role(&id, |_| join(false)), EnclaveRole::CvmImage);
    }

    /// ROLE-KIND: a pool in the customer key mode stores no join secret: its
    /// image's policy declared `k8s_node` makes its nodes Kubernetes nodes,
    /// for its own image only, and either fact alone is enough.
    #[test]
    fn a_declared_image_policy_makes_a_k8s_node_without_its_join_secret() {
        let id = node(&format!("occam-image-{IMAGE}-89abcdef"));
        assert_eq!(role(&id, |i| declared(i == IMAGE)), EnclaveRole::K8sNode);
        assert_eq!(role(&id, |i| declared(i == "fedcba987654")), EnclaveRole::CvmImage);
        assert_eq!(role(&id, |_| declared(false)), EnclaveRole::CvmImage);
        let both = ImageFacts { k8s_join_stored: true, declared_kind: Some(ImageKind::K8sNode), cloud_hypervisor_launch: false };
        assert_eq!(role(&id, |_| both), EnclaveRole::K8sNode);
        assert_eq!(role(&id, |_| ImageFacts::default()), EnclaveRole::CvmImage);
        // A declaration never makes a Kubernetes node of a hostname that is
        // not an image's.
        for host in ["occam-disk-bound-node", "occam-snp-guest", "node-42"] {
            assert_ne!(role(&node(host), |_| declared(true)), EnclaveRole::K8sNode, "{host}");
        }
    }

    /// ROLE-KIND: an image's policy is `image-<12 lowercase hex>` exactly,
    /// the name `occam-image register` writes.
    #[test]
    fn an_image_policy_is_image_and_twelve_lowercase_hex() {
        assert_eq!(image_of_policy("image-0123456789ab"), Some(IMAGE));
        for name in [
            "image-0123456789a",
            "image-0123456789abc",
            "image-0123456789AB",
            "image-0123456789ag",
            "ximage-0123456789ab",
            "image-",
            "prod",
        ] {
            assert_eq!(image_of_policy(name), None, "{name}");
        }
        let sdk = include_str!("../../../clients/occam-sdk-python/occam/image.py").replace("\r\n", "\n");
        assert!(sdk.contains("def policy_name(image_id: str) -> str:\n    return f\"image-{image_id}\""));
    }

    /// ROLE-KIND: the kinds are the schema's CHECK and serde's spelling.
    #[test]
    fn the_image_kinds_are_the_schemas() {
        for k in ImageKind::ALL {
            assert_eq!(
                serde_json::to_value(k).expect("serialises"),
                serde_json::Value::String(k.as_str().to_string())
            );
            assert_eq!(ImageKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(ImageKind::parse("K8s_node"), None);
        assert_eq!(ImageKind::parse("cvm"), None);
        let schema = crate::schema_fixture::create_table(crate::schema_fixture::SCHEMA, "policy_image_kinds");
        assert!(schema.contains("CHECK ((kind = 'k8s_node'::text))"), "{schema}");
    }

    #[test]
    fn the_join_secret_is_asked_only_for_an_image() {
        for host in ["occam-disk-bound-node", "occam-snp-guest", "node-42"] {
            let asked = std::cell::Cell::new(false);
            let _ = role(&node(host), |_| {
                asked.set(true);
                join(true)
            });
            assert!(!asked.get(), "{host}");
        }
    }

    #[test]
    fn an_image_hostname_needs_twelve_lowercase_hex_and_an_instance() {
        for host in [
            "occam-image-0123456789a-89abcdef",
            "occam-image-0123456789abc-89abcdef",
            "occam-image-0123456789AB-89abcdef",
            "occam-image-0123456789ag-89abcdef",
            "occam-image-0123456789ab-",
            "occam-image-0123456789ab",
            "xoccam-image-0123456789ab-89abcdef",
        ] {
            assert_eq!(image_of_hostname(host), None, "{host}");
            assert_eq!(role(&node(host), |_| join(true)), EnclaveRole::Unknown, "{host}");
        }
        assert_eq!(
            image_of_hostname("occam-image-0123456789ab-89abcdef"),
            Some(IMAGE)
        );
    }

    #[test]
    fn the_disk_bound_node_and_the_lab_vms() {
        assert_eq!(role(&node("occam-disk-bound-node"), |_| join(true)), EnclaveRole::DiskBoundNode);
        assert_eq!(role(&node("occam-disk-bound-node-2"), |_| join(true)), EnclaveRole::DiskBoundNode);
        assert_eq!(role(&node("occam-snp-guest"), |_| join(true)), EnclaveRole::Lab);
        assert_eq!(role(&node("occam-snp-guest-1"), |_| join(true)), EnclaveRole::Lab);
        assert_eq!(role(&node("occam-tdx-lab"), |_| join(true)), EnclaveRole::Lab);
        assert_eq!(role(&node("occam-tdx-lab-td"), |_| join(true)), EnclaveRole::Lab);
    }

    /// CVM-NOVA: the installer's default node id on an OpenStack Nova
    /// guest, `occam-openstack-<hostname>-<12 of machine-id>`.
    #[test]
    fn a_nova_cvm_is_its_installers_prefix() {
        for host in [
            "occam-openstack-vm-snp-1-0123456789ab",
            "occam-openstack-x",
            "occam-openstack-occam-snp-guest",
        ] {
            assert_eq!(role(&node(host), |_| join(true)), EnclaveRole::CvmNova, "{host}");
        }
        for host in [
            "occam-openstack",
            "occam-openstackvm-1",
            "OCCAM-OPENSTACK-vm-1",
            "xoccam-openstack-vm-1",
            "openstack-vm-1",
            "vm-occam-openstack-1",
        ] {
            assert_eq!(role(&node(host), |_| join(true)), EnclaveRole::Unknown, "{host}");
        }
        // The prefix inside an image's hostname takes nothing from the image
        // rules, and the image rules nothing from it.
        let id = node(&format!("occam-image-{IMAGE}-occam-openstack-1"));
        assert_eq!(role(&id, |_| join(false)), EnclaveRole::CvmImage);
        assert_eq!(role(&id, |_| join(true)), EnclaveRole::K8sNode);
        assert_eq!(
            role(&node("occam-openstack-occam-image-0123456789ab-89abcdef"), |_| join(true)),
            EnclaveRole::CvmNova
        );
    }

    /// CVM-NOVA: the prefix is the installer's, byte for byte.
    #[test]
    fn the_openstack_prefix_is_the_installers() {
        let installer = include_str!("../../../deployment/agent/install.sh").replace("\r\n", "\n");
        let line = format!("readonly OPENSTACK_NODE_PREFIX=\"{OPENSTACK_HOST_PREFIX}\"\n");
        assert_eq!(installer.matches(line.as_str()).count(), 1, "{line}");
    }

    /// CVM-AGENT (2026-11-29): the installer's default node id outside
    /// OpenStack Nova, `occam-vm-<hostname>-<12 of machine-id>`, any
    /// hypervisor; its tenant is asked nothing.
    #[test]
    fn an_agent_vm_is_its_installers_prefix() {
        for host in [
            "occam-vm-krillbox-1-0123456789ab",
            "occam-vm-x",
            "occam-vm-occam-snp-guest",
            "occam-vm-occam-disk-bound-node",
            "occam-vm-occam-image-0123456789ab-89abcdef",
        ] {
            let asked = std::cell::Cell::new(false);
            let r = role(&node(host), |_| {
                asked.set(true);
                join(true)
            });
            assert_eq!(r, EnclaveRole::CvmAgent, "{host}");
            assert!(!asked.get(), "{host}: an agent VM's tenant is asked nothing");
        }
        for host in [
            "occam-vm",
            "occam-vmx-1",
            "occam-vm1",
            "OCCAM-VM-krillbox-1",
            "xoccam-vm-krillbox-1",
            "vm-krillbox-1",
            "krillbox-occam-vm-1",
            "krillbox-1-0123456789ab",
        ] {
            assert_eq!(role(&node(host), |_| join(true)), EnclaveRole::Unknown, "{host}");
        }
        // No role a rule named before this one changes: an OpenStack guest
        // named occam-vm-... stays cvm_nova, the image, disk-bound and lab
        // hostnames keep theirs.
        assert_eq!(role(&node("occam-openstack-occam-vm-1"), |_| join(true)), EnclaveRole::CvmNova);
        assert_eq!(
            role(&node(&format!("occam-image-{IMAGE}-occam-vm-1")), |_| join(false)),
            EnclaveRole::CvmImage
        );
        assert_eq!(
            role(&node(&format!("occam-nova-image-{IMAGE}-1")), |_| join(false)),
            EnclaveRole::CvmNovaImage
        );
        assert_eq!(role(&node("occam-disk-bound-node"), |_| join(true)), EnclaveRole::DiskBoundNode);
        assert_eq!(role(&node("occam-snp-guest"), |_| join(true)), EnclaveRole::Lab);
        assert_eq!(role(&node("occam-tdx-lab"), |_| join(true)), EnclaveRole::Lab);
    }

    /// CVM-AGENT: the prefix is the installer's, byte for byte.
    #[test]
    fn the_agent_vm_prefix_is_the_installers() {
        let installer = include_str!("../../../deployment/agent/install.sh").replace("\r\n", "\n");
        let line = format!("readonly VM_NODE_PREFIX=\"{AGENT_VM_HOST_PREFIX}\"\n");
        assert_eq!(installer.matches(line.as_str()).count(), 1, "{line}");
    }

    #[test]
    fn anything_else_is_unknown() {
        for host in ["node-42", "lab_guest_1", "occam-snp", "occam-tdx", "disk-bound-node", "OCCAM-SNP-GUEST"] {
            assert_eq!(role(&node(host), |_| join(true)), EnclaveRole::Unknown, "{host}");
        }
    }

    #[test]
    fn the_wire_spelling_is_serdes() {
        for r in EnclaveRole::ALL {
            assert_eq!(
                serde_json::to_value(r).expect("serialises"),
                serde_json::Value::String(r.as_str().to_string())
            );
        }
        let spelled: Vec<&str> = EnclaveRole::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(
            spelled,
            ["k8s_node", "cvm_image", "cvm_ch_image", "cvm_nova_image", "cvm_nova", "cvm_agent", "disk_bound_node", "lab", "unknown"]
        );
    }

    /// The facts of an enclave whose measurement is a Cloud Hypervisor
    /// launch's when `ch`.
    fn ch(ch: bool) -> ImageFacts {
        ImageFacts { cloud_hypervisor_launch: ch, ..ImageFacts::default() }
    }

    /// CH-ROLE (2026-12-01): an `occam-image` cVM whose measurement is a
    /// Cloud Hypervisor launch's is `cvm_ch_image`; the same hostname with
    /// any other measurement stays `cvm_image`.
    #[test]
    fn an_image_cvm_launched_by_cloud_hypervisor_is_cvm_ch_image() {
        let id = node(&format!("occam-image-{IMAGE}-89abcdef"));
        assert_eq!(role(&id, |i| ch(i == IMAGE)), EnclaveRole::CvmChImage);
        assert_eq!(role(&id, |_| ch(false)), EnclaveRole::CvmImage);
        assert_eq!(role(&id, |_| ImageFacts::default()), EnclaveRole::CvmImage);
    }

    /// CH-ROLE: a Kubernetes node stays `k8s_node` whatever launched it, and
    /// the Cloud Hypervisor fact makes no `cvm_ch_image` of a hostname that is
    /// not an `occam-image` cVM's (a Nova image, an agent VM, the operator's
    /// nodes, anything else).
    #[test]
    fn the_cloud_hypervisor_fact_yields_to_k8s_and_names_no_other_hostname() {
        let id = node(&format!("occam-image-{IMAGE}-89abcdef"));
        let joined = ImageFacts { k8s_join_stored: true, cloud_hypervisor_launch: true, ..ImageFacts::default() };
        assert_eq!(role(&id, |_| joined), EnclaveRole::K8sNode);
        let declared = ImageFacts {
            declared_kind: Some(ImageKind::K8sNode),
            cloud_hypervisor_launch: true,
            ..ImageFacts::default()
        };
        assert_eq!(role(&id, |_| declared), EnclaveRole::K8sNode);
        for (host, want) in [
            (format!("occam-nova-image-{IMAGE}-89abcdef"), EnclaveRole::CvmNovaImage),
            ("occam-openstack-vm-1".to_owned(), EnclaveRole::CvmNova),
            ("occam-vm-krillbox-1".to_owned(), EnclaveRole::CvmAgent),
            ("occam-disk-bound-node".to_owned(), EnclaveRole::DiskBoundNode),
            ("occam-snp-guest".to_owned(), EnclaveRole::Lab),
            ("node-42".to_owned(), EnclaveRole::Unknown),
            (format!("occam-image-{IMAGE}"), EnclaveRole::Unknown),
        ] {
            assert_eq!(role(&node(&host), |_| ch(true)), want, "{host}");
        }
        assert_eq!(role("not a node id", |_| ch(true)), EnclaveRole::Unknown);
    }

    /// CVM-NOVA-IMAGE: an `occam-image` built `--target nova` names its node
    /// `occam-nova-image-<12 hex>-<instance>`; it is that role whatever the
    /// tenant holds of the image, and its tenant is never asked.
    #[test]
    fn a_nova_image_cvm_is_its_builders_prefix() {
        let id = node(&format!("occam-nova-image-{IMAGE}-89abcdef"));
        assert_eq!(nova_image_of_hostname(&format!("occam-nova-image-{IMAGE}-89abcdef")), Some(IMAGE));
        let asked = std::cell::Cell::new(false);
        let r = role(&id, |_| {
            asked.set(true);
            ImageFacts { k8s_join_stored: true, declared_kind: Some(ImageKind::K8sNode), cloud_hypervisor_launch: true }
        });
        assert_eq!(r, EnclaveRole::CvmNovaImage);
        assert!(!asked.get(), "a Nova image's tenant is asked nothing");
        for host in [
            "occam-nova-image-0123456789a-89abcdef",
            "occam-nova-image-0123456789abc-89abcdef",
            "occam-nova-image-0123456789AB-89abcdef",
            "occam-nova-image-0123456789ab-",
            "occam-nova-image-0123456789ab",
            "xoccam-nova-image-0123456789ab-89abcdef",
            "OCCAM-NOVA-IMAGE-0123456789ab-89abcdef",
        ] {
            assert_eq!(nova_image_of_hostname(host), None, "{host}");
            assert_eq!(role(&node(host), |_| join(true)), EnclaveRole::Unknown, "{host}");
        }
        // The two image prefixes take nothing from each other, nor from the
        // installer's OpenStack prefix.
        assert_eq!(image_of_hostname(&format!("occam-nova-image-{IMAGE}-89abcdef")), None);
        assert_eq!(nova_image_of_hostname(&format!("occam-image-{IMAGE}-89abcdef")), None);
        assert_eq!(role(&node(&format!("occam-image-{IMAGE}-1")), |_| join(false)), EnclaveRole::CvmImage);
        assert_eq!(
            role(&node(&format!("occam-openstack-occam-nova-image-{IMAGE}-1")), |_| join(true)),
            EnclaveRole::CvmNova
        );
    }

    /// CVM-NOVA-IMAGE: the prefix is the builder's and the /init's, byte for
    /// byte.
    #[test]
    fn the_nova_image_prefix_is_the_builders_and_the_inits() {
        // The builder and the /init join the prefix and the image id with a
        // dash: the constant is theirs plus that one dash.
        let bare = NOVA_IMAGE_HOST_PREFIX.strip_suffix('-').expect("the prefix ends with the dash before the image id");
        assert!(!bare.ends_with('-'), "one dash");
        let builder = include_str!("../../../deployment/image/builder/build.py").replace("\r\n", "\n");
        let want = format!("NOVA_NODE_PREFIX = \"{bare}\"\n");
        assert_eq!(builder.matches(want.as_str()).count(), 1, "{want}");
        let init = include_str!("../../../deployment/image/image-init.sh").replace("\r\n", "\n");
        let want = format!("    nova) NODE_PREFIX={bare}\n");
        assert_eq!(init.matches(want.as_str()).count(), 1, "{want}");
    }
}
