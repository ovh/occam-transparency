//! The shape of a Kubernetes allowlist the tenant signs into a policy (lot
//! K8S-5b, Q-K-04).
//!
//! A confidential Kubernetes node admits only the containers its allowlist
//! describes, an `occam-k8s-allowlist/v1` JSON document read by the node's NRI
//! plugin (`data-plane/occam-nri`, package `allowlist`). Since K8S-5b the
//! tenant can sign one into the policy that governs the node's image (the
//! trailer `0xFE 0x06` of [`crate::policy_set`]): api-gw stores it on
//! `POST`/`PUT /policies`, and the node's agent hands it to the plugin once the
//! tenant's signature verifies.
//!
//! [`problem`] is a light check both of them run before they accept the bytes:
//! not empty, at most [`MAX_BYTES`], UTF-8, a JSON object whose `schema` is
//! [`SCHEMA`]. It is **not the parser**: the plugin is, and it refuses what
//! this does not look at (an unknown key, a key in another case or twice, a
//! layout that does not hold). A second reading of the allowlist's rules here
//! would be a second chance to read them otherwise. It is not a canonicality
//! check either: the tenant's signature covers the bytes whatever they are,
//! and the canonical form is the SDK's (`occam.tenant_signing`), so that one
//! document signs to one digest. Both limits are the plugin's own, held to its
//! source by a test.

/// The one value of the allowlist's `schema` key: `allowlist.Schema` of the
/// plugin.
pub const SCHEMA: &str = "occam-k8s-allowlist/v1";

/// The largest allowlist accepted, in bytes: `allowlist.MaxBytes` of the
/// plugin, which refuses a larger file before it parses it.
pub const MAX_BYTES: usize = 1 << 20;

/// Why `bytes` cannot be a signed Kubernetes allowlist, or `None`.
///
/// The reasons name what to fix, and none of them quotes the document.
#[must_use]
pub fn problem(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some("the Kubernetes allowlist is empty".to_owned());
    }
    if bytes.len() > MAX_BYTES {
        return Some(format!(
            "the Kubernetes allowlist is {} bytes, more than the {MAX_BYTES} a node loads",
            bytes.len()
        ));
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Some("the Kubernetes allowlist is not UTF-8".to_owned());
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text) else {
        return Some("the Kubernetes allowlist is not a JSON object".to_owned());
    };
    match doc.get("schema") {
        Some(serde_json::Value::String(s)) if s == SCHEMA => None,
        Some(_) => Some(format!("the Kubernetes allowlist's schema is not {SCHEMA:?}")),
        None => Some(format!("the Kubernetes allowlist has no schema; it must be {SCHEMA:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plugin's own source: its constants are the limits read here.
    const PLUGIN: &str = include_str!("../../../data-plane/occam-nri/internal/allowlist/allowlist.go");

    /// The SDK's canonical form of the plugin's valid test allowlist, written
    /// by tools/testdata/k8s-allowlist-trailer-vectors.py.
    const CANONICAL: &[u8] = include_bytes!("../../../data-plane/occam-nri/testdata/allowlist-valid.canonical.json");

    /// K8S-5b: `SCHEMA` and `MAX_BYTES` are the plugin's `Schema` and
    /// `MaxBytes`, read from its source, so that what api-gw stores and the
    /// agent hands over is never refused by the plugin for its size or its
    /// schema alone.
    #[test]
    fn the_limits_are_the_plugins() {
        assert!(
            PLUGIN.contains(&format!("const Schema = \"{SCHEMA}\"")),
            "allowlist.go's Schema is not {SCHEMA:?}"
        );
        assert!(PLUGIN.contains("const MaxBytes = 1 << 20"), "allowlist.go's MaxBytes moved");
        assert_eq!(MAX_BYTES, 1 << 20);
    }

    /// K8S-5b: each shape is refused with its own reason, and the smallest
    /// allowlist and the plugin's valid test allowlist are not.
    #[test]
    fn problem_refuses_each_shape() {
        assert_eq!(problem(br#"{"schema":"occam-k8s-allowlist/v1"}"#), None);
        assert_eq!(problem(CANONICAL), None);
        let refused: [(&[u8], &str); 6] = [
            (b"", "is empty"),
            (b"{\"schema\":\"occam-k8s-allowlist/v1\",\"x\":\"\xff\"}", "not UTF-8"),
            (br#"[{"schema":"occam-k8s-allowlist/v1"}]"#, "not a JSON object"),
            (br#"{"layout":{}}"#, "has no schema"),
            (br#"{"schema":"occam-k8s-allowlist/v10"}"#, "schema is not"),
            (br#"{"schema":["occam-k8s-allowlist/v1"]}"#, "schema is not"),
        ];
        for (bytes, reason) in refused {
            let got = problem(bytes).unwrap_or_else(|| panic!("{bytes:?} accepted"));
            assert!(got.contains(reason), "{got}");
        }
        let mut big = br#"{"schema":"occam-k8s-allowlist/v1","pad":""#.to_vec();
        big.resize(MAX_BYTES, b' ');
        big.extend_from_slice(b"\"}");
        let got = problem(&big).expect("more than MAX_BYTES");
        assert!(got.contains("more than the 1048576"), "{got}");
        assert_eq!(problem(&big[big.len() - MAX_BYTES..]).map(|r| r.contains("more than")), Some(false));
    }
}
