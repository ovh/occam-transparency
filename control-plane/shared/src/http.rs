//! Shared HTTP client builder for intra-cluster Control-Plane traffic.
//!
//! All in-cluster service-to-service calls must go through
//! [`build_internal_http_client`] so that TLS validation policy is centralised.
//!
//! ## Default behaviour
//!
//! TLS certificates are validated against the system trust store, plus the
//! internal CA at `OCCAM_INTERNAL_CA_CERT` when that path is set. That is the
//! other half of the fix in [`crate::tls`]: the server presents a certificate
//! issued by an internal CA, and this is where callers learn to trust it.
//!
//! With neither a mounted CA nor a public chain, every service-to-service
//! call fails - silently, because kubelet probes skip verification and the
//! pods still report `Ready`. A missing CA is therefore logged at `warn!`.
//!
//! ## Escape hatch - `OCCAM_INSECURE_TLS=1`
//!
//! Setting `OCCAM_INSECURE_TLS=1` disables certificate validation for
//! internal CP traffic. **This is meant for local development only.**
//! When set, an `error!`-level log line is emitted on every client build so
//! that the unsafe configuration cannot slip into a production deployment
//! unnoticed.
//!
//! ## Control-Plane authentication
//!
//! Every client built here carries
//! `Authorization: Bearer $OCCAM_INTERNAL_TOKEN`, marked sensitive so it is
//! not printed in debug output: this service's OWN token since S-DBROLES
//! (2026-11-13), which each callee admits only when this service is one of
//! its callers - see [`crate::internal_auth`]. A missing token is logged at
//! `error!` and the calls will be refused upstream.
//!
//! ## The roots
//!
//! Every reqwest client this workspace builds that verifies a server against
//! roots goes through [`with_bundled_roots`]: Mozilla's root set as
//! webpki-roots carries it (`webpki-root-certs`, the same set as whole
//! certificates), plus the roots a caller adds, and nothing of the host's own
//! store. reqwest 0.12's `rustls-tls` loaded webpki-roots by itself; 0.13 reads
//! the operating system's store through rustls-platform-verifier unless a
//! client names its roots, and a decision-plane guest carries no store at all
//! (2026-11-27). A client given a whole rustls configuration
//! (`use_preconfigured_tls`, the agent's mTLS clients) names its own.
//!
//! ## SSRF hardening
//!
//! Redirect-following is disabled (`Policy::none()`) on every client built
//! through this helper. A malicious upstream cannot redirect us to an
//! internal address it should not have access to.

/// Build an HTTP client suitable for in-cluster service-to-service calls.
///
/// * `timeout_secs` - total request timeout in seconds.
///
/// TLS validation is enabled by default. It is disabled only when
/// `OCCAM_INSECURE_TLS=1` is exported in the environment.
///
/// # Panics
///
/// Panics if the underlying `reqwest` builder fails - this should only happen
/// if the system TLS backend is fundamentally broken, in which case the
/// process cannot meaningfully continue.
#[must_use]
pub fn build_internal_http_client(timeout_secs: u64) -> reqwest::Client {
    let insecure = std::env::var("OCCAM_INSECURE_TLS")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    if insecure {
        tracing::error!(
            "OCCAM_INSECURE_TLS=1 - TLS validation DISABLED for internal CP traffic. \
             This is unsafe for production. Use a real CA or service-mesh mTLS."
        );
    }

    let mut builder = with_bundled_roots(reqwest::Client::builder())
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(insecure);

    // Trust the internal CA, so a certificate issued by it validates without
    // turning validation off wholesale.
    match std::env::var("OCCAM_INTERNAL_CA_CERT") {
        Ok(path) if !path.is_empty() => match std::fs::read(&path) {
            Ok(pem) => match reqwest::Certificate::from_pem(&pem) {
                Ok(ca) => {
                    builder = builder.tls_certs_merge([ca]);
                    tracing::info!(path = %path, "Internal CA added to the trust store");
                }
                Err(e) => tracing::error!(
                    error = %e, path = %path,
                    "OCCAM_INTERNAL_CA_CERT is not a PEM certificate; internal TLS will fail"
                ),
            },
            Err(e) => tracing::error!(
                error = %e, path = %path,
                "OCCAM_INTERNAL_CA_CERT cannot be read; internal TLS will fail"
            ),
        },
        _ if !insecure => tracing::warn!(
            "OCCAM_INTERNAL_CA_CERT is not set - internal calls will only succeed if the services present certificates signed by a publicly trusted CA"
        ),
        _ => {}
    }

    // Attach the Control-Plane token to every internal request, so callers
    // do not each have to remember to. The internal routers require it; see
    // crate::internal_auth.
    if let Some(token) = crate::internal_auth::internal_token() {
        let mut headers = reqwest::header::HeaderMap::new();
        if let Ok(mut value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
            value.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, value);
            builder = builder.default_headers(headers);
        } else {
            tracing::error!(
                "OCCAM_INTERNAL_TOKEN contains characters that cannot appear in an HTTP header; internal calls will be rejected"
            );
        }
    } else {
        tracing::error!(
            "OCCAM_INTERNAL_TOKEN is not set or too short; internal calls will be rejected by the Control-Plane services"
        );
    }

    builder.build().expect("reqwest internal CP client build")
}

/// Mozilla's root set as webpki-roots 1.0 carries it, as whole certificates
/// (`webpki-root-certs`, released with it, the same roots), read once.
///
/// # Panics
///
/// Never: reqwest keeps a certificate's DER as given, `from_der` checks
/// nothing (a root it cannot parse fails the client's build instead).
#[must_use]
pub fn bundled_roots() -> Vec<reqwest::Certificate> {
    static ROOTS: std::sync::LazyLock<Vec<reqwest::Certificate>> = std::sync::LazyLock::new(|| {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|c| reqwest::Certificate::from_der(c.as_ref()).expect("a root's DER"))
            .collect()
    });
    ROOTS.clone()
}

/// `builder` trusting [`bundled_roots`] only: the roots reqwest 0.12's
/// `rustls-tls` loaded, never the host's store. A caller's own roots are
/// added after with `tls_certs_merge`.
pub fn with_bundled_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.tls_certs_only(bundled_roots())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every production reqwest client of the workspace names its roots:
    /// `Client::builder()` inside [`with_bundled_roots`], or followed within
    /// three lines by `use_preconfigured_tls`, and no `Client::new()`, which would read the
    /// host's store (2026-11-27, reqwest 0.13).
    #[test]
    fn every_production_client_names_its_roots() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("a source directory") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    if !path.ends_with("tests") {
                        rust_files(&path, out);
                    }
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        for member in [
            "control-plane/shared/src",
            "control-plane/api-gw/src",
            "control-plane/enrollment-svc/src",
            "control-plane/verifier-svc/src",
            "control-plane/policy-engine/src",
            "control-plane/audit-svc/src",
            "data-plane/occam-agent/src",
            "data-plane/occam-ci-gateway/src",
        ] {
            rust_files(&root.join(member), &mut files);
        }
        assert!(files.len() > 50, "{} files: the walk reads nothing", files.len());
        let mut builders = 0;
        for path in &files {
            let text = std::fs::read_to_string(path).expect("source").replace("\r\n", "\n");
            let cut = ["#[cfg(test)]\nmod tests {", "#[cfg(test)]\npub mod tests {"]
                .iter()
                .filter_map(|marker| text.find(marker))
                .min();
            let production = cut.map_or(text.as_str(), |i| &text[..i]);
            let lines: Vec<&str> = production.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                if line.trim_start().starts_with("//") || path.ends_with("testkit.rs") {
                    continue;
                }
                // reqwest's own `Client::new()`, not a `MockKmsClient::new()`.
                let bare_new = line.match_indices("Client::new()").any(|(at, _)| {
                    !line[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                });
                assert!(!bare_new, "{}: a client on the host's roots: `{}`", path.display(), line.trim());
                if line.contains("Client::builder()") {
                    builders += 1;
                    let next = lines.iter().skip(i + 1).take(3).any(|l| l.contains(".use_preconfigured_tls("));
                    assert!(
                        line.contains("with_bundled_roots(") || next,
                        "{}: a client that names no roots: `{}`",
                        path.display(),
                        line.trim()
                    );
                }
            }
        }
        assert!(builders >= 10, "{builders} builders: the reading finds none");
    }

    #[test]
    fn the_bundled_roots_are_the_webpki_roots_set() {
        assert_eq!(bundled_roots().len(), webpki_roots::TLS_SERVER_ROOTS.len());
        with_bundled_roots(reqwest::Client::builder()).build().expect("every bundled root parses");
    }
}
