//! Public agent package distribution endpoints.
//!
//! These routes serve the occam-agent `.deb` packages and the install script
//! without authentication - they are called *before* any enrollment takes place.
//!
//! # Endpoints
//!
//! | Method | Path | Description |
//! |--------|------|-------------|
//! | GET | `/agent/install.sh` | Installation script (pipe to `bash`) |
//! | GET | `/agent/uninstall.sh` | Uninstall script (pipe to `sh`) |
//! | GET | `/agent/latest` | Latest agent version string |
//! | GET | `/agent/:version/:filename` | Download a `.deb` package, or its `.buildinfo` |
//! | GET | `/agent/signing-key.pem` | The public key `CHECKSUMS.sig` verifies under |
//! | GET | `/agent/:version/CHECKSUMS.txt` | SHA-256 of the version's `.deb` files |
//! | GET | `/agent/:version/CHECKSUMS.sig` | ECDSA signature over `CHECKSUMS.txt` |
//!
//! # On-disk layout
//!
//! ```text
//! $AGENT_PACKAGES_DIR/          (default: /var/lib/occam/packages)
//!   install.sh                  ← deployment/agent/install.sh (copied by CI)
//!   uninstall.sh                ← deployment/uninstall-agent.sh (copied by CI)
//!   latest                      ← plain text file containing "1.0.0"
//!   1.0.0/
//!     occam-agent_1.0.0_amd64.deb
//!     occam-agent_1.0.0_amd64.buildinfo   what a rebuild needs (F-AGENTVERIFY)
//!     CHECKSUMS.txt, CHECKSUMS.sig
//! ```
//!
//! The directory is `.build/agent-packages/`, written by
//! `deployment/control-plane/06-deploy.sh`'s `build_agent_package` and copied whole into the
//! api-gw image (`Dockerfile.api-gw`).
//!
//! # Example
//!
//! ```sh
//! # One-liner install from the Control Plane
//! curl -sfL https://occam.example.net/agent/install.sh | sudo bash -s -- \
//!     --cp-endpoint https://occam.example.net \
//!     --region eu-west-gra \
//!     --tenant-id <uuid>
//! ```

use axum::{
    extract::Path,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use tracing::warn;

const DEFAULT_PACKAGES_DIR: &str = "/var/lib/occam/packages";

fn packages_dir() -> std::path::PathBuf {
    std::env::var("AGENT_PACKAGES_DIR")
        .unwrap_or_else(|_| DEFAULT_PACKAGES_DIR.to_string())
        .into()
}

/// Register the public `/agent` routes (no authentication required).
pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/agent/install.sh", get(serve_install_script))
        .route("/agent/uninstall.sh", get(serve_uninstall_script))
        .route("/agent/latest", get(serve_latest_version))
        .route("/agent/signing-key.pem", get(serve_signing_key))
        .route("/agent/{version}/CHECKSUMS.txt", get(serve_checksums))
        .route("/agent/{version}/CHECKSUMS.sig", get(serve_checksums_sig))
        .route("/agent/{version}/{filename}", get(serve_package))
}

/// `GET /agent/latest` - returns the latest version string (e.g. `1.0.0`).
async fn serve_latest_version() -> impl IntoResponse {
    let path = packages_dir().join("latest");
    match tokio::fs::read_to_string(&path).await {
        Ok(v) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain")],
            v.trim().to_string(),
        ),
        Err(e) => {
            warn!(path = %path.display(), error = %e, "Could not read latest version file");
            (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain")],
                "version file not found".to_string(),
            )
        }
    }
}

/// `GET /agent/install.sh` - serve the installer script for curl-pipe usage.
async fn serve_install_script() -> Response {
    let path = packages_dir().join("install.sh");
    match tokio::fs::read(&path).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/x-sh; charset=utf-8")
            .header(header::CONTENT_LENGTH, bytes.len())
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| internal_error("failed to build response")),
        Err(e) => {
            warn!(path = %path.display(), error = %e, "Could not read install.sh");
            not_found("install.sh not found")
        }
    }
}

/// `GET /agent/uninstall.sh` - serve the uninstall script for curl-pipe usage.
async fn serve_uninstall_script() -> Response {
    let path = packages_dir().join("uninstall.sh");
    match tokio::fs::read(&path).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/x-sh; charset=utf-8")
            .header(header::CONTENT_LENGTH, bytes.len())
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| internal_error("failed to build response")),
        Err(e) => {
            warn!(path = %path.display(), error = %e, "Could not read uninstall.sh");
            not_found("uninstall.sh not found")
        }
    }
}

/// What `GET /agent/:version/:filename` serves.
#[derive(Debug, PartialEq, Eq)]
enum PackageFile {
    /// A `.deb` package (any name ending `.deb`, case-insensitively).
    Deb,
    /// `occam-agent_<version>_<arch>.buildinfo`, `<version>` the path's own:
    /// what `tools/verify-deb-reproducible.sh` needs beside the package
    /// (`deployment/agent/install.sh --verify reproducible` fetches it, F-AGENTVERIFY).
    Buildinfo,
}

/// Why a name is not served.
#[derive(Debug, PartialEq, Eq)]
enum PackageRefusal {
    /// `..`, `/` or `\` in a segment: `400`.
    Traversal,
    /// Any other name: `403`, whether or not such a file exists.
    NotServed,
}

/// The one rule of what this route serves, before anything is read.
///
/// The `.buildinfo`'s name is exact: the package's own prefix, the version
/// of the path, an architecture of lowercase letters and digits, the
/// extension in lowercase. A cosign bundle, a `CHECKSUMS` file (its own
/// routes) or any other file left in the version directory stays refused.
fn classify(version: &str, filename: &str) -> Result<PackageFile, PackageRefusal> {
    if has_traversal(version) || has_traversal(filename) {
        return Err(PackageRefusal::Traversal);
    }
    // Compared through Path::extension so a file literally named ".deb" is
    // rejected, and case-insensitively so an uploaded ".DEB" is not silently
    // treated as a different kind of file.
    if std::path::Path::new(filename)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("deb"))
    {
        return Ok(PackageFile::Deb);
    }
    let arch = filename
        .strip_prefix("occam-agent_")
        .and_then(|rest| rest.strip_prefix(version))
        .and_then(|rest| rest.strip_prefix('_'))
        .and_then(|rest| rest.strip_suffix(".buildinfo"));
    match arch {
        Some(arch)
            if !version.is_empty()
                && !arch.is_empty()
                && arch
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) =>
        {
            Ok(PackageFile::Buildinfo)
        }
        _ => Err(PackageRefusal::NotServed),
    }
}

/// `GET /agent/:version/:filename` - serve a `.deb` package or its
/// `.buildinfo`.
///
/// Path traversal attempts (`..`, `/`, `\`) in either path segment are
/// rejected with `400 Bad Request`; any other name with `403`.
async fn serve_package(Path((version, filename)): Path<(String, String)>) -> Response {
    serve_package_in(&packages_dir(), &version, &filename).await
}

async fn serve_package_in(dir: &std::path::Path, version: &str, filename: &str) -> Response {
    let kind = match classify(version, filename) {
        Ok(kind) => kind,
        Err(PackageRefusal::Traversal) => return bad_request("invalid path component"),
        Err(PackageRefusal::NotServed) => {
            return forbidden(
                "only .deb packages and their occam-agent_<version>_<arch>.buildinfo are served from this endpoint",
            )
        }
    };
    let content_type = match kind {
        PackageFile::Deb => "application/vnd.debian.binary-package",
        PackageFile::Buildinfo => "text/plain; charset=utf-8",
    };

    let path = dir.join(version).join(filename);

    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let content_length = bytes.len();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}\""),
                )
                .header(header::CONTENT_LENGTH, content_length)
                .body(axum::body::Body::from(bytes))
                .unwrap_or_else(|_| internal_error("failed to build response"))
        }
        Err(e) => {
            warn!(version, filename, error = %e, "Package file not found");
            not_found(&format!("{filename} not found for version {version}"))
        }
    }
}

/// `GET /agent/signing-key.pem` - serves the EC P-256 public key used to
/// verify agent package signatures.
async fn serve_signing_key() -> Response {
    let path = packages_dir().join("signing-key.pem");
    match tokio::fs::read(&path).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-pem-file")
            .header(header::CACHE_CONTROL, "public, max-age=86400")
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| internal_error("failed to build response")),
        Err(e) => {
            warn!(error = %e, "Could not read signing-key.pem");
            not_found("signing key not found")
        }
    }
}

/// `GET /agent/:version/CHECKSUMS.txt` - SHA-256 checksums for the version.
async fn serve_checksums(Path(version): Path<String>) -> Response {
    if has_traversal(&version) {
        return bad_request("invalid path component");
    }
    let path = packages_dir().join(&version).join("CHECKSUMS.txt");
    match tokio::fs::read(&path).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| internal_error("failed to build response")),
        Err(e) => {
            warn!(version, error = %e, "CHECKSUMS.txt not found");
            not_found("checksums not found")
        }
    }
}

/// `GET /agent/:version/CHECKSUMS.sig` - ECDSA signature over CHECKSUMS.txt.
async fn serve_checksums_sig(Path(version): Path<String>) -> Response {
    if has_traversal(&version) {
        return bad_request("invalid path component");
    }
    let path = packages_dir().join(&version).join("CHECKSUMS.sig");
    match tokio::fs::read(&path).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| internal_error("failed to build response")),
        Err(e) => {
            warn!(version, error = %e, "CHECKSUMS.sig not found");
            not_found("signature not found")
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn has_traversal(s: &str) -> bool {
    s.contains("..") || s.contains('/') || s.contains('\\')
}

/// Build a plain-text status response without ever panicking.
///
/// Uses the `IntoResponse` impl for `(StatusCode, [(HeaderName, &str); N], String)`,
/// which constructs the response infallibly - header/body construction errors
/// cannot occur with this constructor (unlike `Response::builder()...body(..).unwrap()`).
fn text_status(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg.to_string(),
    )
        .into_response()
}

fn not_found(msg: &str) -> Response {
    text_status(StatusCode::NOT_FOUND, msg)
}

fn bad_request(msg: &str) -> Response {
    text_status(StatusCode::BAD_REQUEST, msg)
}

fn forbidden(msg: &str) -> Response {
    text_status(StatusCode::FORBIDDEN, msg)
}

fn internal_error(msg: &str) -> Response {
    text_status(StatusCode::INTERNAL_SERVER_ERROR, msg)
}

#[cfg(test)]
mod tests {
    use super::{classify, serve_package_in, PackageFile, PackageRefusal};
    use axum::http::{header, StatusCode};

    /// A directory of the test's own, laid out as `.build/agent-packages/`.
    fn packages(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "occam-agent-packages-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("1.0.0")).unwrap();
        std::fs::write(dir.join("1.0.0/occam-agent_1.0.0_amd64.deb"), b"deb bytes").unwrap();
        std::fs::write(
            dir.join("1.0.0/occam-agent_1.0.0_amd64.buildinfo"),
            b"package: occam-agent_1.0.0_amd64.deb\nsha256: 00\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("1.0.0/occam-agent_1.0.0_amd64.deb.cosign.bundle"),
            b"{}",
        )
        .unwrap();
        std::fs::write(dir.join("1.0.0/notes.txt"), b"not served").unwrap();
        std::fs::write(dir.join("secret.buildinfo"), b"outside the version").unwrap();
        dir
    }

    async fn body_of(response: axum::response::Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec()
    }

    #[test]
    fn the_buildinfo_name_is_exact() {
        assert_eq!(
            classify("1.0.0", "occam-agent_1.0.0_amd64.buildinfo"),
            Ok(PackageFile::Buildinfo)
        );
        assert_eq!(
            classify("1.0.0", "occam-agent_1.0.0_arm64.buildinfo"),
            Ok(PackageFile::Buildinfo)
        );
        assert_eq!(classify("1.0.0", "occam-agent_1.0.0_amd64.deb"), Ok(PackageFile::Deb));
        for refused in [
            "occam-agent_1.0.1_amd64.buildinfo",
            "occam-agent_1.0.0_.buildinfo",
            "occam-agent_1.0.0_AMD64.buildinfo",
            "occam-agent_1.0.0_amd64.BUILDINFO",
            "occam-agent_1.0.0_amd64.buildinfo.bak",
            "other_1.0.0_amd64.buildinfo",
            "occam-agent_1.0.0amd64.buildinfo",
            "occam-agent_1.0.0_am-d64.buildinfo",
            "occam-agent_1.0.0_amd64.deb.cosign.bundle",
            ".buildinfo",
            "notes.txt",
        ] {
            assert_eq!(
                classify("1.0.0", refused),
                Err(PackageRefusal::NotServed),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_traversal_is_refused_in_either_segment() {
        for (version, filename) in [
            ("..", "occam-agent_.._amd64.buildinfo"),
            ("1.0.0", "../secret.buildinfo"),
            ("1.0.0", "..\\secret.buildinfo"),
            ("1.0.0", "x/occam-agent_1.0.0_amd64.buildinfo"),
            ("1.0.0/..", "occam-agent_1.0.0_amd64.deb"),
        ] {
            assert_eq!(
                classify(version, filename),
                Err(PackageRefusal::Traversal),
                "{version} {filename}"
            );
        }
    }

    #[tokio::test]
    async fn the_buildinfo_beside_the_package_is_served_as_written() {
        let dir = packages("served");
        let response =
            serve_package_in(&dir, "1.0.0", "occam-agent_1.0.0_amd64.buildinfo").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            body_of(response).await,
            b"package: occam-agent_1.0.0_amd64.deb\nsha256: 00\n"
        );
        let deb = serve_package_in(&dir, "1.0.0", "occam-agent_1.0.0_amd64.deb").await;
        assert_eq!(deb.status(), StatusCode::OK);
        assert_eq!(
            deb.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/vnd.debian.binary-package"
        );
        assert_eq!(body_of(deb).await, b"deb bytes");
        let missing = serve_package_in(&dir, "1.0.0", "occam-agent_1.0.0_arm64.buildinfo").await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn another_file_of_the_version_directory_is_refused() {
        let dir = packages("refused");
        for name in ["occam-agent_1.0.0_amd64.deb.cosign.bundle", "notes.txt"] {
            let response = serve_package_in(&dir, "1.0.0", name).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
            assert!(!String::from_utf8_lossy(&body_of(response).await).contains("not served"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_traversal_reads_nothing() {
        let dir = packages("traversal");
        let response = serve_package_in(&dir, "1.0.0", "../secret.buildinfo").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!String::from_utf8_lossy(&body_of(response).await).contains("outside"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
