//! A confidential Kubernetes node's join and network secrets, held to the
//! tenant's signature before anything is written (lot K8S-SIGNED, 2026-11-08).
//!
//! `<id>-k8s-join` and `<id>-k8s-net` are rotated without a new image, so the
//! image cannot measure their commitment (S-KEYCOMMIT); a value that merely
//! unwraps to this enclave's key proves only that someone had its public key.
//! The tenant signs each value with its policy key
//! ([`occam_shared::k8s_secret_signature`]), and [`Guard::admit`] holds every
//! claimed value of those two names, at start and at each refresh (K8S-2):
//!
//! 1. the node must pin the tenant's key (`OCCAM_K8S_POLICY_SIGNER` of the
//!    measured `/etc/occam-k8s/k8s-policy.env`, K8S-5b): a node that pins none
//!    takes no join or network secret at all;
//! 2. the value must be the envelope, signed for THIS node's image (its
//!    measured node id `occam-image-<id>-...`) and kind, by the pinned key;
//! 3. its epoch must not be below the highest this node accepted for the
//!    kind, nor equal to it with another payload ([`occam_shared::k8s_secret_signature::judge`]).
//!    That floor is kept in memory and, when `OCCAM_K8S_SECRET_STATE_DIR` names
//!    a directory, in `<dir>/<kind>.floor` (the k8s-node recipe's drop-in names
//!    one on the node's `/data`, the LUKS volume whose key the image commits
//!    to), written BEFORE the payload is returned, so that a restart or a
//!    reboot does not reset it. A floor file that cannot be read refuses.
//!
//! Only the payload leaves this module: the files `k8s_join.py` and the
//! network component read keep their formats.
//!
//! A pod's secret (`<id>-pod-<NAME>`, K8S-7) goes through [`Guard::admit_pod`]
//! since S-PODSIG (the Fable security pass of 2026-11-09): the agent's CSI
//! socket claims it after the build, so no commitment can hold it either,
//! and in the key mode split the operator could replay the kept share of a
//! value the tenant replaced (`occam-k8s pod-secret put --replace`). The same
//! three rules apply, its kind `pod-<NAME>`, its floor `pod-<NAME>.floor` in
//! the same directory, one per name. Unlike [`Guard::admit`], which lets any
//! other name through unchanged, `admit_pod` refuses a name that is not a pod
//! secret's: the CSI socket asks for nothing else.
//!
//! The confidential inference gateway's API key list (`<id>-ci-api-keys`,
//! CI-2c) is held the same way since S-CIKEYS (the Fable security pass of
//! 2026-11-10): the agent claims it again every hour, so it is uncommitted,
//! and in the key mode split the host could impose its own list. On a node
//! whose measured root pins the tenant's key for it (`OCCAM_CI_POLICY_SIGNER`
//! of `/etc/occam-ci/ci-policy.env`, which the inference recipe writes with
//! `--policy-signer`), [`Guard::admit`] takes the list only signed by that
//! key for this image as the kind `ci-api-keys` (its own domain), above its
//! floor `ci-api-keys.floor`; a refusal leaves the list the gateway reads as
//! it was, until the second failed refresh in a row, when the heartbeat loop
//! removes it (S-LOW1212, `heartbeat::loop_task`'s `ApiKeyListBound`). On a node that pins no such key (a plain cVM, or an inference
//! image built before S-CIKEYS) the name passes unchanged, as any other
//! application secret: the pin is measured, so the host cannot remove it.
//!
//! What it does not hold: a host that puts back an older copy of the whole
//! encrypted `/data` puts back an older floor; and a node's first claim takes
//! any value the tenant signed for its image (for a pod secret, the first
//! mount of that name on the node).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use occam_shared::k8s_secret_signature::{judge, parse_floor_line, payload_digest, verify, FloorVerdict, Kind};
use zeroize::Zeroizing;

/// Where the floor is persisted: a directory the agent can write.
pub const STATE_DIR_ENV: &str = "OCCAM_K8S_SECRET_STATE_DIR";

/// The pinned thumbprint of the tenant key that signs an inference node's
/// API key list (S-CIKEYS): the inference recipe's measured `ci-policy.env`.
/// Not `OCCAM_K8S_POLICY_SIGNER`, which turns the Kubernetes policy task on.
pub const CI_SIGNER_ENV: &str = "OCCAM_CI_POLICY_SIGNER";

/// One floor: the highest epoch accepted and its payload's SHA-256.
type Floor = (u64, [u8; 32]);

/// The node's rule for its join and network secrets.
#[derive(Debug, Default)]
pub struct Guard {
    /// The pinned thumbprint of the tenant's policy key.
    signer: Option<String>,
    /// The pinned thumbprint of the key that signs the API key list.
    ci_signer: Option<String>,
    /// This node's image id, from its measured node id.
    image_id: Option<String>,
    /// Where the floor is persisted.
    state_dir: Option<PathBuf>,
    /// The floor in memory, per kind.
    floors: Mutex<BTreeMap<Kind, Floor>>,
}

impl Guard {
    /// The guard of a node, read through `var` (the agent's environment) and
    /// its node id.
    #[must_use]
    pub fn from_vars(var: impl Fn(&str) -> Option<String>, node_id: &str) -> Self {
        Self {
            signer: var(crate::k8s_policy::SIGNER_ENV).filter(|s| !s.is_empty()),
            ci_signer: var(CI_SIGNER_ENV).filter(|s| !s.is_empty()),
            image_id: crate::k8s_policy::image_policy_name(node_id)
                .and_then(|p| p.strip_prefix(crate::k8s_policy::POLICY_PREFIX).map(ToOwned::to_owned)),
            state_dir: var(STATE_DIR_ENV).filter(|s| !s.is_empty()).map(PathBuf::from),
            floors: Mutex::new(BTreeMap::new()),
        }
    }

    /// `value`, released for `name`: unchanged when `name` is not a join or
    /// network secret; else its payload once the signature and the floor
    /// hold, the floor raised (and persisted) first.
    ///
    /// # Errors
    ///
    /// A text naming the refusal: no pinned key, a node id that is not an
    /// image's, a name of another image, the envelope's refusal, the floor's,
    /// or a floor that cannot be read or written.
    pub fn admit(&self, name: &str, value: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, String> {
        let Some((named_id, kind)) = Kind::of_stored_name(name) else {
            return Ok(value);
        };
        if kind == Kind::CiApiKeys {
            // S-CIKEYS: held only on a node that pins its signer.
            let Some(signer) = self.ci_signer.as_deref() else {
                return Ok(value);
            };
            return self.admit_signed(name, named_id, &kind, &value, Some(signer), ("the API key list", "S-CIKEYS"));
        }
        self.admit_signed(name, named_id, &kind, &value, self.signer.as_deref(), ("a join or network secret", "K8S-SIGNED"))
    }

    /// `value`, released for the pod secret `name` (`<id>-pod-<NAME>`, the
    /// CSI socket's, K8S-7): its payload once the tenant's signature for this
    /// image and kind `pod-<NAME>` and the name's floor hold, the floor
    /// raised (and persisted) first (S-PODSIG, 2026-11-09).
    ///
    /// # Errors
    ///
    /// A text naming the refusal: a name that is not a pod secret's, then
    /// [`Self::admit`]'s.
    pub fn admit_pod(&self, name: &str, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let (named_id, kind) = Kind::of_pod_stored_name(name)
            .ok_or_else(|| format!("{name} refused: not a pod secret's name, <image id>-pod-<NAME>"))?;
        self.admit_signed(name, named_id, &kind, value, self.signer.as_deref(), ("a pod secret", "S-PODSIG"))
    }

    /// The one rule of [`Self::admit`] and [`Self::admit_pod`]; `about` is
    /// what the secret is and the lot that requires it signed, for the
    /// refusal's text.
    fn admit_signed(
        &self,
        name: &str,
        named_id: &str,
        kind: &Kind,
        value: &[u8],
        signer: Option<&str>,
        about: (&str, &str),
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let (what, lot) = about;
        let signer = signer.ok_or_else(|| {
            format!(
                "{name} refused: this node pins no tenant policy key ({}), and {what} is accepted only signed \
                 by the pinned key ({lot}): rebuild the node image with --policy-signer",
                crate::k8s_policy::SIGNER_ENV
            )
        })?;
        let own = self
            .image_id
            .as_deref()
            .ok_or_else(|| format!("{name} refused: this node's id is not an image's, so no image id to hold it to"))?;
        if named_id != own {
            return Err(format!("{name} refused: it is image {named_id}'s, this node is image {own}'s"));
        }
        let verified = verify(value, own, kind, signer).map_err(|e| format!("{name} refused: {e}"))?;
        let digest = payload_digest(&verified.payload);
        let mut floors = self.floors.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let persisted = self.read_floor(kind).map_err(|e| format!("{name} refused: {e}"))?;
        let floor = higher(floors.get(kind).copied(), persisted);
        match judge(floor, verified.epoch, &digest).map_err(|e| format!("{name} refused: {e}"))? {
            FloorVerdict::Same => {}
            FloorVerdict::Raise => {
                self.write_floor(kind, verified.epoch, &digest).map_err(|e| format!("{name} refused: {e}"))?;
                tracing::info!(secret = %name, epoch = verified.epoch, "signed by the pinned tenant key, above the node's floor: the floor raised");
            }
        }
        floors.insert(kind.clone(), (verified.epoch, digest));
        // Held from the read of the floor to here on purpose: two claims of
        // one kind judge and raise it one after the other, never both on the
        // floor they read before the other wrote.
        drop(floors);
        Ok(Zeroizing::new(verified.payload))
    }

    fn floor_path(&self, kind: &Kind) -> Option<PathBuf> {
        self.state_dir.as_ref().map(|d| d.join(format!("{}.floor", kind.as_str())))
    }

    fn read_floor(&self, kind: &Kind) -> Result<Option<Floor>, String> {
        let Some(path) = self.floor_path(kind) else {
            return Ok(None);
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => parse_floor_line(&text)
                .map(Some)
                .ok_or_else(|| format!("the floor {} is not `<epoch> <sha256>`: not trusted", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("the floor {} cannot be read: {e}", path.display())),
        }
    }

    fn write_floor(&self, kind: &Kind, epoch: u64, digest: &[u8; 32]) -> Result<(), String> {
        let Some(path) = self.floor_path(kind) else {
            return Ok(());
        };
        write_replacing(&path, occam_shared::k8s_secret_signature::floor_line(epoch, digest).as_bytes())
            .map_err(|e| format!("the floor {} cannot be written: {e}", path.display()))
    }
}

/// The higher of two floors (the memory's, the file's).
fn higher(a: Option<Floor>, b: Option<Floor>) -> Option<Floor> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.0 > x.0 { y } else { x }),
        (x, y) => x.or(y),
    }
}

/// `bytes` at `path`, 0600, written beside it, synced, then renamed over it.
fn write_replacing(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let staged = path.with_extension("floor.new");
    match std::fs::remove_file(&staged) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&staged)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&staged, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// What the other modules' tests need to claim a join or network secret
/// through the real guard: a node pinning a fixed test key, and values that
/// key signs.
#[cfg(test)]
pub mod test_support {
    use super::{Guard, Kind};
    use occam_shared::crypto::base64url_encode as b64;
    use occam_shared::k8s_secret_signature::{signing_input, HEADER};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[0x5a; 32].into()).expect("a scalar")
    }

    fn sec1() -> Vec<u8> {
        key().verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// A guard of the node `occam-image-<image_id>-0a1b2c3d` pinning the test
    /// key, its floor in memory only.
    #[must_use]
    pub fn guard(image_id: &str) -> Guard {
        let thumb = occam_shared::policy_set_store::key_thumbprint(&sec1()).expect("a point");
        Guard::from_vars(
            move |n| (n == crate::k8s_policy::SIGNER_ENV).then(|| thumb.clone()),
            &format!("occam-image-{image_id}-0a1b2c3d"),
        )
    }

    /// A guard of the inference node `occam-image-<image_id>-0a1b2c3d`
    /// pinning the test key as the API key list's signer (S-CIKEYS), its
    /// floor in memory only.
    #[must_use]
    pub fn ci_guard(image_id: &str) -> Guard {
        let thumb = occam_shared::policy_set_store::key_thumbprint(&sec1()).expect("a point");
        Guard::from_vars(
            move |n| (n == super::CI_SIGNER_ENV).then(|| thumb.clone()),
            &format!("occam-image-{image_id}-0a1b2c3d"),
        )
    }

    /// `payload` signed by the test key for `image_id`, as `kind`, at `epoch`.
    #[must_use]
    #[allow(clippy::needless_pass_by_value, reason = "the callers name a kind inline, `Kind::Join`")]
    pub fn signed(image_id: &str, kind: Kind, epoch: u64, payload: &[u8]) -> Vec<u8> {
        let sig: Signature = key().sign(&signing_input(image_id, &kind, epoch, payload));
        format!(
            "{HEADER}\nimage={image_id}\nkind={}\nepoch={epoch}\nkey={}\nsignature={}\npayload={}\nEND\n",
            kind.as_str(),
            b64(&sec1()),
            b64(&sig.to_bytes()),
            b64(payload)
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::crypto::base64url_encode as b64;
    use occam_shared::k8s_secret_signature::{signing_input, HEADER};
    use occam_shared::policy_set_store::key_thumbprint;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    const IMG: &str = "0123456789ab";
    const NODE: &str = "occam-image-0123456789ab-0a1b2c3d";

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32].into()).expect("a scalar")
    }

    fn sec1(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    #[allow(clippy::needless_pass_by_value, reason = "the tests name a kind inline, `Kind::Join`")]
    fn signed(k: &SigningKey, image: &str, kind: Kind, epoch: u64, payload: &[u8]) -> Zeroizing<Vec<u8>> {
        let sig: Signature = k.sign(&signing_input(image, &kind, epoch, payload));
        Zeroizing::new(
            format!(
                "{HEADER}\nimage={image}\nkind={}\nepoch={epoch}\nkey={}\nsignature={}\npayload={}\nEND\n",
                kind.as_str(),
                b64(&sec1(k)),
                b64(&sig.to_bytes()),
                b64(payload)
            )
            .into_bytes(),
        )
    }

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("occam-k8s-secret-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).expect("scratch");
        d
    }

    fn guard(signer: Option<&SigningKey>, dir: Option<&Path>) -> Guard {
        let thumb = signer.map(|k| key_thumbprint(&sec1(k)).expect("point"));
        let dir = dir.map(|d| d.display().to_string());
        Guard::from_vars(
            move |n| match n {
                crate::k8s_policy::SIGNER_ENV => thumb.clone(),
                STATE_DIR_ENV => dir.clone(),
                _ => None,
            },
            NODE,
        )
    }

    const JOIN: &str = "0123456789ab-k8s-join";
    const NET: &str = "0123456789ab-k8s-net";

    /// K8S-SIGNED: a name that is not a join or network secret passes
    /// through untouched, whatever the node pins.
    #[test]
    fn another_secret_passes_through_unchanged() {
        let g = guard(None, None);
        let v = Zeroizing::new(b"anything".to_vec());
        assert_eq!(g.admit("0123456789ab-db-password", v).expect("passes").as_slice(), b"anything");
    }

    /// K8S-SIGNED: a node that pins no key takes no join or network secret,
    /// signed or not.
    #[test]
    fn a_node_without_a_pin_takes_no_join_or_net_secret() {
        let k = key(0x11);
        let g = guard(None, None);
        let e = g.admit(JOIN, signed(&k, IMG, Kind::Join, 5, b"OCCAM-K8S-JOIN/1\n")).expect_err("refused");
        assert!(e.contains("pins no tenant policy key"), "{e}");
        assert!(g.admit(NET, signed(&k, IMG, Kind::Net, 5, b"x")).is_err());
    }

    /// K8S-SIGNED: the signed value gives its payload alone; the unsigned
    /// value, another key's, another image's and the other kind's are refused.
    #[test]
    fn only_the_pinned_keys_signature_for_this_image_and_kind_is_taken() {
        let (k, other) = (key(0x11), key(0x22));
        let g = guard(Some(&k), None);
        assert_eq!(g.admit(JOIN, signed(&k, IMG, Kind::Join, 5, b"payload")).expect("taken").as_slice(), b"payload");
        let refused = |name: &str, v: Zeroizing<Vec<u8>>| g.admit(name, v).expect_err("refused");
        assert!(refused(JOIN, Zeroizing::new(b"OCCAM-K8S-JOIN/1\nEND\n".to_vec())).contains("unsigned"));
        assert!(refused(JOIN, signed(&other, IMG, Kind::Join, 6, b"p")).contains("does not pin"));
        assert!(refused(JOIN, signed(&k, "ba9876543210", Kind::Join, 6, b"p")).contains("another image"));
        assert!(refused(JOIN, signed(&k, IMG, Kind::Net, 6, b"p")).contains("another kind"));
        assert!(refused("ba9876543210-k8s-join", signed(&k, "ba9876543210", Kind::Join, 6, b"p")).contains("image ba9876543210's"));
    }

    /// K8S-SIGNED: below the floor is a replay, refused; the floor's epoch
    /// with its payload is the value held; with another payload refused;
    /// the kinds have each their own floor.
    #[test]
    fn the_floor_refuses_a_replay_and_a_reused_epoch() {
        let k = key(0x11);
        let g = guard(Some(&k), None);
        g.admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"new")).expect("taken");
        assert!(g.admit(JOIN, signed(&k, IMG, Kind::Join, 9, b"old")).expect_err("replay").contains("below"));
        assert_eq!(g.admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"new")).expect("same").as_slice(), b"new");
        assert!(g.admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"other")).expect_err("reused").contains("another payload"));
        g.admit(NET, signed(&k, IMG, Kind::Net, 3, b"net")).expect("its own floor");
        g.admit(JOIN, signed(&k, IMG, Kind::Join, 11, b"newer")).expect("raised");
    }

    /// K8S-SIGNED: the floor survives the agent (a new guard on the same
    /// directory), is written before the payload is returned, and a floor
    /// file that does not read refuses.
    #[test]
    fn the_floor_is_persisted_and_read_back() {
        let k = key(0x11);
        let dir = scratch();
        guard(Some(&k), Some(&dir)).admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"new")).expect("taken");
        let text = std::fs::read_to_string(dir.join("k8s-join.floor")).expect("persisted");
        assert!(text.starts_with("10 "), "{text}");
        let again = guard(Some(&k), Some(&dir));
        assert!(again.admit(JOIN, signed(&k, IMG, Kind::Join, 9, b"old")).expect_err("replay after restart").contains("below"));
        assert!(again.admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"other")).is_err());
        again.admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"new")).expect("the value held");
        std::fs::write(dir.join("k8s-join.floor"), "garbage\n").expect("write");
        assert!(guard(Some(&k), Some(&dir)).admit(JOIN, signed(&k, IMG, Kind::Join, 12, b"x")).expect_err("unread").contains("not trusted"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// K8S-SIGNED: a floor that cannot be written refuses the value: never
    /// a payload returned above a floor that did not move.
    #[test]
    fn a_floor_that_cannot_be_written_refuses() {
        let k = key(0x11);
        let missing = std::env::temp_dir().join(format!("occam-k8s-secret-absent-{}", uuid::Uuid::new_v4().simple()));
        let e = guard(Some(&k), Some(&missing)).admit(JOIN, signed(&k, IMG, Kind::Join, 10, b"new")).expect_err("refused");
        assert!(e.contains("cannot be written"), "{e}");
    }

    /// K8S-SIGNED: the agent's configuration builds the guard from its
    /// environment: the pin the recipe's `k8s-policy.env` sets, the state
    /// directory its drop-in names, the image id of its node id.
    #[test]
    fn the_configuration_builds_the_guard_from_the_environment() {
        let k = key(0x11);
        let dir = scratch();
        let thumb = key_thumbprint(&sec1(&k)).expect("point");
        let state = dir.display().to_string();
        let vars = [
            ("OCCAM_CP_ENDPOINT", "https://cp.example"),
            ("OCCAM_REGION", "eu-west-gra"),
            ("OCCAM_NODE_ID", NODE),
            (crate::k8s_policy::SIGNER_ENV, thumb.as_str()),
            (STATE_DIR_ENV, state.as_str()),
        ];
        let config = crate::config::AgentConfig::from_vars(|n| {
            vars.iter().find(|(k, _)| *k == n).map(|(_, v)| (*v).to_owned())
        })
        .expect("a configuration");
        assert_eq!(config.k8s_secrets.admit(JOIN, signed(&k, IMG, Kind::Join, 4, b"p")).expect("taken").as_slice(), b"p");
        assert!(dir.join("k8s-join.floor").is_file(), "the state directory not the environment's");
        let unpinned = crate::config::AgentConfig::from_vars(|n| {
            vars.iter().take(3).find(|(k, _)| *k == n).map(|(_, v)| (*v).to_owned())
        })
        .expect("a configuration");
        assert!(unpinned.k8s_secrets.admit(JOIN, signed(&k, IMG, Kind::Join, 5, b"p")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const POD: &str = "0123456789ab-pod-db";

    fn pod(name: &str) -> Kind {
        Kind::parse(&format!("pod-{name}")).expect("a pod kind")
    }

    /// S-PODSIG: a pod secret is taken only signed by the pinned key for this
    /// image as its own kind `pod-<NAME>`: unsigned, another key's, another
    /// image's, another pod secret's and the join secret's kind refused; and
    /// [`Guard::admit`], the configured secrets' rule, still lets a pod
    /// secret's name through (an application secret of a plain cVM may be
    /// named `pod-...`).
    #[test]
    fn a_pod_secret_is_taken_only_signed_for_its_own_name() {
        let (k, other) = (key(0x11), key(0x22));
        let g = guard(Some(&k), None);
        assert_eq!(g.admit_pod(POD, &signed(&k, IMG, pod("db"), 5, b"secret")).expect("taken").as_slice(), b"secret");
        let refused = |v: Zeroizing<Vec<u8>>| g.admit_pod(POD, &v).expect_err("refused");
        assert!(refused(Zeroizing::new(b"secret\n".to_vec())).contains("unsigned"));
        assert!(refused(signed(&other, IMG, pod("db"), 6, b"p")).contains("does not pin"));
        assert!(refused(signed(&k, "ba9876543210", pod("db"), 6, b"p")).contains("another image"));
        assert!(refused(signed(&k, IMG, pod("cache"), 6, b"p")).contains("another kind"));
        assert!(refused(signed(&k, IMG, Kind::Join, 6, b"p")).contains("another kind"));
        assert!(g
            .admit_pod("ba9876543210-pod-db", &signed(&k, "ba9876543210", pod("db"), 6, b"p"))
            .expect_err("another image's name")
            .contains("image ba9876543210's"));
        assert!(g.admit_pod(JOIN, &signed(&k, IMG, Kind::Join, 6, b"p")).expect_err("a join").contains("not a pod secret"));
        assert_eq!(guard(None, None).admit(POD, Zeroizing::new(b"plain".to_vec())).expect("passes").as_slice(), b"plain");
    }

    /// S-PODSIG: a node that pins no key takes no pod secret.
    #[test]
    fn a_node_without_a_pin_takes_no_pod_secret() {
        let k = key(0x11);
        let e = guard(None, None).admit_pod(POD, &signed(&k, IMG, pod("db"), 5, b"p")).expect_err("refused");
        assert!(e.contains("pins no tenant policy key") && e.contains("a pod secret"), "{e}");
    }

    /// S-PODSIG: each pod secret has its own floor, persisted beside the
    /// join's, so a replay of a value the tenant replaced is refused, after a
    /// restart too; another name's floor is not this one's.
    #[test]
    fn a_pod_secrets_floor_refuses_a_replay_and_survives_the_agent() {
        let k = key(0x11);
        let dir = scratch();
        let g = guard(Some(&k), Some(&dir));
        g.admit_pod(POD, &signed(&k, IMG, pod("db"), 10, b"replaced")).expect("taken");
        assert!(g.admit_pod(POD, &signed(&k, IMG, pod("db"), 9, b"old")).expect_err("replay").contains("below"));
        assert!(g.admit_pod(POD, &signed(&k, IMG, pod("db"), 10, b"other")).expect_err("reused").contains("another payload"));
        g.admit_pod("0123456789ab-pod-cache", &signed(&k, IMG, pod("cache"), 3, b"c")).expect("its own floor");
        g.admit(JOIN, signed(&k, IMG, Kind::Join, 4, b"j")).expect("the join's own floor");
        let text = std::fs::read_to_string(dir.join("pod-db.floor")).expect("persisted");
        assert!(text.starts_with("10 "), "{text}");
        let again = guard(Some(&k), Some(&dir));
        assert!(again.admit_pod(POD, &signed(&k, IMG, pod("db"), 9, b"old")).expect_err("after restart").contains("below"));
        assert_eq!(again.admit_pod(POD, &signed(&k, IMG, pod("db"), 10, b"replaced")).expect("held").as_slice(), b"replaced");
        again.admit_pod(POD, &signed(&k, IMG, pod("db"), 11, b"newer")).expect("raised");
        let _ = std::fs::remove_dir_all(&dir);
    }

    const CI: &str = "0123456789ab-ci-api-keys";

    fn ci_guard(signer: Option<&SigningKey>, dir: Option<&Path>) -> Guard {
        let thumb = signer.map(|k| key_thumbprint(&sec1(k)).expect("point"));
        let dir = dir.map(|d| d.display().to_string());
        Guard::from_vars(
            move |n| match n {
                CI_SIGNER_ENV => thumb.clone(),
                STATE_DIR_ENV => dir.clone(),
                _ => None,
            },
            NODE,
        )
    }

    /// S-CIKEYS: on an inference node that pins the list's signer, the API
    /// key list is taken only signed by that key for this image as
    /// `ci-api-keys`: unsigned, another key's, another image's, a join
    /// secret's and one signed by the Kubernetes pin alone are refused.
    #[test]
    fn the_api_key_list_is_taken_only_signed_by_the_ci_pin() {
        let (k, other) = (key(0x11), key(0x22));
        let g = ci_guard(Some(&k), None);
        assert_eq!(g.admit(CI, signed(&k, IMG, Kind::CiApiKeys, 5, b"list")).expect("taken").as_slice(), b"list");
        let refused = |v: Zeroizing<Vec<u8>>| g.admit(CI, v).expect_err("refused");
        assert!(refused(Zeroizing::new(format!("{}\n", "ab".repeat(32)).into_bytes())).contains("unsigned"));
        assert!(refused(signed(&other, IMG, Kind::CiApiKeys, 6, b"p")).contains("does not pin"));
        assert!(refused(signed(&k, "ba9876543210", Kind::CiApiKeys, 6, b"p")).contains("another image"));
        assert!(refused(signed(&k, IMG, Kind::Join, 6, b"p")).contains("another kind"));
        // The Kubernetes pin is not the list's: a node pinning only it takes
        // no join secret signed for the list's pin, and the list's pin alone
        // signs no join secret.
        assert!(g.admit(JOIN, signed(&k, IMG, Kind::Join, 6, b"p")).expect_err("no k8s pin").contains("pins no tenant"));
    }

    /// S-CIKEYS: the list's floor refuses a replay of a list the tenant
    /// replaced, after a restart too, in its own file.
    #[test]
    fn the_api_key_lists_floor_refuses_a_replay_and_survives_the_agent() {
        let k = key(0x11);
        let dir = scratch();
        let g = ci_guard(Some(&k), Some(&dir));
        g.admit(CI, signed(&k, IMG, Kind::CiApiKeys, 10, b"new")).expect("taken");
        assert!(g.admit(CI, signed(&k, IMG, Kind::CiApiKeys, 9, b"old")).expect_err("replay").contains("below"));
        let text = std::fs::read_to_string(dir.join("ci-api-keys.floor")).expect("persisted");
        assert!(text.starts_with("10 "), "{text}");
        let again = ci_guard(Some(&k), Some(&dir));
        assert!(again.admit(CI, signed(&k, IMG, Kind::CiApiKeys, 9, b"old")).expect_err("after restart").contains("below"));
        assert_eq!(again.admit(CI, signed(&k, IMG, Kind::CiApiKeys, 10, b"new")).expect("held").as_slice(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S-CIKEYS: a node that pins no signer for the list (a plain cVM, an
    /// inference image built before) takes the name as any other secret.
    #[test]
    fn a_node_without_the_ci_pin_takes_the_list_unchanged() {
        let k = key(0x11);
        let plain = Zeroizing::new(b"list\n".to_vec());
        assert_eq!(guard(Some(&k), None).admit(CI, plain.clone()).expect("passes").as_slice(), b"list\n");
        assert_eq!(ci_guard(None, None).admit(CI, plain).expect("passes").as_slice(), b"list\n");
    }

    /// K8S-SIGNED: the image id is the node id's, `occam-image-<id>-<instance>`.
    #[test]
    fn the_image_id_is_the_node_ids() {
        let k = key(0x11);
        let g = Guard::from_vars(
            |n| (n == crate::k8s_policy::SIGNER_ENV).then(|| key_thumbprint(&sec1(&key(0x11))).expect("point")),
            "not-an-image",
        );
        assert!(g.admit(JOIN, signed(&k, IMG, Kind::Join, 5, b"p")).expect_err("no image").contains("not an image's"));
    }
}
