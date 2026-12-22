//! The public demo's page (DEMO-3, 2026-10-14).
//!
//! ```text
//! GET /demo, GET /demo/ - one self-contained HTML file, no credential
//! ```
//!
//! # Why compiled into api-gw
//!
//! The page is `control-plane/api-gw/static/demo/index.html`, embedded with
//! `include_bytes!` and served as it is. Served by the decision-plane
//! guests, its bytes are part of the binary whose measurement the page itself
//! checks against AMD's root (Q-D-01): served by the pods or the dashboard,
//! nothing would cover it. The consequence is that every version of the page
//! moves the decision-plane measurement, and that the page cannot pin the
//! measurement of the build that contains it. It carries none (the user's
//! decision of 2026-10-14): the reference value comes from the link the
//! operator publishes, `/demo#measurement=<96 lowercase hex>` (a fragment,
//! never sent to the server; `5_SNP_HOST_CONFIGURATION.sh after-deploy`
//! prints it), or from the visitor; without one, the card says the
//! measurement read is the operator's until a release statement signed
//! offline publishes it (DEMO-4). The 48-byte values it does carry are the
//! demo VMs' expected measurements (the user's decision of 2026-10-15), in
//! one object, `DEMO_CVMS`: the demo VMs are not in this binary, so pinning
//! their values is honest, and a rebuilt VM is one edit of that object
//! (`docs/operations/public-demo-cvms.md`). Since DEMO-K8S-02 (2026-10-21)
//! the demo cluster's two node pools' measurements too, in one object,
//! `DEMO_K8S`, for the same reason.
//!
//! What this does not exclude, and the page says so (DEMO-SEC-06): the host
//! terminates TLS and can serve other bytes under `/demo` without passing by
//! a guest. Only a visitor who saves the page and compares its SHA-256 with a
//! statement published elsewhere rules that out.
//!
//! # The headers
//!
//! [`CSP`] admits the page's two inline scripts and its two style blocks
//! (its own, then the OVHcloud Labs look laid over it since 2026-10-24) by
//! their SHA-256 (never `'unsafe-inline'`), connections to this origin alone,
//! images from `data:` (the Architecture tab's reference figure, the README's
//! PNG byte for byte since DEMO-PAGE, 2026-10-17), fonts from `data:` (the
//! two typefaces of its theme, Source Sans 3 and JetBrains Mono, embedded in
//! the style block since 2026-10-15), nothing else, and no frame.
//! The hashes are written here, not computed at startup, so that a change to
//! the page is a deliberate change to this file: the test
//! `the_csp_hashes_are_those_of_the_inline_blocks` recomputes them from the
//! file and names the header to write. The page carries the same policy in a
//! `<meta>` for the copy a visitor saves and opens from disk (DEMO-PAGE-07),
//! with `connect-src` naming the service's origin beside the release log's
//! bucket and without `frame-ancestors`, which a `<meta>` cannot set. The
//! served page is held to the header AND the meta (a browser enforces both),
//! so a source the meta lacks is blocked there too: a meta without the bucket
//! blocked every read of the release log on 2026-12-13. `Cache-Control: no-store`,
//! `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
//!
//! The route sits behind `middleware::rate_limit` like the feed
//! (DEMO-FEED-05), and is mounted at the root only, as the feed is.

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::AppState;

/// The page, byte for byte as committed.
pub const PAGE: &[u8] = include_bytes!("../../static/demo/index.html");

/// The route.
pub const PATH: &str = "/demo";

/// The Content-Security-Policy of `GET /demo` (DEMO-PAGE-02). The four
/// hashes are the page's two `<script>` blocks and its two `<style>` blocks
/// (its own, then the OVHcloud Labs look laid over it), in the order they
/// appear. `connect-src` admits this origin and, since DEMO-4 (2026-12-12),
/// the release log's bucket ([`crate::rest::transparency_page::RELEASE_LOG_ORIGIN`]),
/// which the page reads with the transparency page's reader; the copy saved
/// to disk reads no log (the page refuses it there, and the bucket's CORS
/// admits the service's origin only), though its meta names the bucket.
pub const CSP: &str = concat!(
    "default-src 'none'; ",
    "script-src 'sha256-Cd4ouA+CNg2Hl6IgrDWWTXq0dqvJJ6L+C2of9f/vSsE=' ",
    "'sha256-by4rX/yEWsAVW6uT8nimpThmrnt+p3CuBnEnMEqy1Q8='; ",
    "style-src 'sha256-6ka2Kg2x6ztT/cFi9LeKsw4ZM4ZcXEdanGD2a5dXuAo=' ",
    "'sha256-F4N+0fD8AXO5fJF5ZDkQLBJC7ooiFrZP8unKnZyfQzk='; ",
    "img-src data:; ",
    "font-src data:; ",
    "connect-src 'self' https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net; ",
    "base-uri 'none'; ",
    "form-action 'none'; ",
    "frame-ancestors 'none'",
);

/// The routes, behind the rate limiter.
pub fn routes() -> Router<AppState> {
    Router::new()
        // The literals, not `PATH`: tools/check-status-drift.py reads routes
        // by their literal path.
        .route("/demo", get(page))
        .route("/demo/", get(page))
        .layer(axum::middleware::from_fn_with_state(
            crate::middleware::rate_limit::LimitClass::PublicPage,
            crate::middleware::rate_limit::by_address,
        ))
}

/// `GET /demo`.
async fn page() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        PAGE,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use crate::rest::transparency_page::RELEASE_LOG_ORIGIN;

    /// The file in the repository, read now, not through `include_bytes!`.
    fn file() -> Vec<u8> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/static/demo/index.html");
        std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    async fn get(path: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = crate::build_router(crate::rest::tests::test_state())
            .oneshot(Request::builder().uri(path).body(Body::empty()).expect("request builds"))
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.expect("a body");
        (status, headers, bytes.to_vec())
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    /// Standard base64 with padding, the encoding of a CSP hash source.
    fn base64_std(bytes: &[u8]) -> String {
        let mut text = occam_shared::crypto::base64url_encode(bytes).replace('-', "+").replace('_', "/");
        while !text.len().is_multiple_of(4) {
            text.push('=');
        }
        text
    }

    /// The contents of every `<tag>...</tag>` block, in order. A tag written
    /// with attributes (`<script src=...>`) is refused: the page has none.
    fn blocks<'a>(page: &'a str, tag: &str) -> Vec<&'a str> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        assert_eq!(
            page.matches(&format!("<{tag}")).count(),
            page.matches(&open).count(),
            "a <{tag}> with attributes: every block must be inline and bare"
        );
        let mut out = Vec::new();
        let mut rest = page;
        while let Some(start) = rest.find(&open) {
            let after = &rest[start + open.len()..];
            let end = after.find(&close).unwrap_or_else(|| panic!("a <{tag}> never closed"));
            out.push(&after[..end]);
            rest = &after[end + close.len()..];
        }
        out
    }

    /// The source list of `directive` in a policy.
    fn sources<'a>(policy: &'a str, directive: &str) -> Vec<&'a str> {
        policy
            .split(';')
            .map(str::trim)
            .find_map(|d| d.strip_prefix(directive).filter(|s| s.is_empty() || s.starts_with(' ')))
            .unwrap_or_else(|| panic!("{directive} missing from {policy}"))
            .split_whitespace()
            .collect()
    }

    /// Why `policy` does not admit exactly the inline blocks of `page` by
    /// their hashes, or nothing.
    fn hash_problems(page: &str, policy: &str) -> Vec<String> {
        let mut problems = Vec::new();
        for (tag, directive) in [("script", "script-src"), ("style", "style-src")] {
            let want: Vec<String> = blocks(page, tag)
                .iter()
                .map(|b| format!("'sha256-{}'", base64_std(&occam_shared::crypto::sha256(b.as_bytes()))))
                .collect();
            let have = sources(policy, directive);
            if have != want {
                problems.push(format!("{directive}: the policy says {have:?}, the page's blocks hash to {want:?}"));
            }
        }
        problems
    }

    /// The `content` of the page's `<meta http-equiv="Content-Security-Policy">`.
    fn meta_policy(page: &str) -> &str {
        let marker = "<meta http-equiv=\"Content-Security-Policy\" content=\"";
        let start = page.find(marker).expect("the page carries its policy in a meta") + marker.len();
        let len = page[start..].find('"').expect("the meta's content closes");
        &page[start..start + len]
    }

    /// The service's origin the page names for its copy opened from disk
    /// (`var SERVICE`), read from the page so that no test restates the
    /// deployment's address: an `https://` origin, no path.
    fn service_origin(page: &str) -> &str {
        let marker = "var SERVICE = \"";
        let start = page.find(marker).expect("the page names the service's origin") + marker.len();
        let len = page[start..].find('"').expect("the origin's string closes");
        let origin = &page[start..start + len];
        assert!(origin.starts_with("https://") && origin.len() > "https://".len(), "not an https origin: {origin}");
        assert!(!origin["https://".len()..].contains(['/', '"', ' ']), "not an origin: {origin}");
        origin
    }

    /// DEMO-PAGE-01: what `GET /demo` and `GET /demo/` answer is the
    /// committed file, byte for byte.
    #[tokio::test]
    async fn the_served_bytes_are_the_file() {
        let want = occam_shared::crypto::sha256(&file());
        for path in [PATH, "/demo/"] {
            let (status, _, body) = get(path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(hex(&occam_shared::crypto::sha256(&body)), hex(&want), "{path} serves other bytes than the file");
        }
    }

    /// DEMO-PAGE-02: the headers, on the answer of the whole router.
    #[tokio::test]
    async fn the_page_carries_its_headers() {
        let (status, headers, _) = get(PATH).await;
        assert_eq!(status, StatusCode::OK);
        let header_of = |name: header::HeaderName| {
            headers.get(&name).and_then(|v| v.to_str().ok()).map(str::to_owned).unwrap_or_default()
        };
        assert_eq!(header_of(header::CONTENT_TYPE), "text/html; charset=utf-8");
        assert_eq!(header_of(header::CACHE_CONTROL), "no-store");
        assert_eq!(header_of(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
        assert_eq!(header_of(header::REFERRER_POLICY), "no-referrer");
        let policy = header_of(header::CONTENT_SECURITY_POLICY);
        assert_eq!(policy, CSP);
        assert!(!policy.contains("unsafe"), "{policy}");
        assert_eq!(sources(&policy, "default-src"), ["'none'"]);
        // this origin, and the release log's bucket (DEMO-4: the one origin the
        // page's RELEASE_LOG_ORIGIN names, the transparency page's)
        assert_eq!(sources(&policy, "connect-src"), ["'self'", RELEASE_LOG_ORIGIN]);
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        assert!(page.contains(&format!("var RELEASE_LOG_ORIGIN = \"{RELEASE_LOG_ORIGIN}\";")), "the page reads another origin than its policy admits");
        assert_eq!(sources(&policy, "img-src"), ["data:"]);
        assert_eq!(sources(&policy, "font-src"), ["data:"]);
        assert_eq!(sources(&policy, "frame-ancestors"), ["'none'"]);
        assert_eq!(sources(&policy, "base-uri"), ["'none'"]);
        assert_eq!(sources(&policy, "form-action"), ["'none'"]);
        assert!(headers.get(header::SET_COOKIE).is_none(), "the page sets no cookie (DEMO-PAGE-09)");
    }

    /// DEMO-PAGE-02: the hashes of [`CSP`] are those of the file's inline
    /// blocks, recomputed here from the file.
    #[test]
    fn the_csp_hashes_are_those_of_the_inline_blocks() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let problems = hash_problems(&page, CSP);
        assert!(problems.is_empty(), "rewrite CSP in rest/demo_page.rs and the page's meta: {problems:#?}");
        assert_eq!(blocks(&page, "script").len(), 2);
        assert_eq!(blocks(&page, "style").len(), 2);
    }

    /// The theme of 2026-10-15 embeds its two fonts: the policy admits fonts
    /// from `data:` and nothing broader, it names exactly its nine
    /// directives, and every `url(` of the style block is a `data:` font.
    #[test]
    fn the_policy_admits_the_embedded_fonts_and_nothing_broader() {
        let directives: Vec<&str> = CSP.split("; ").map(|d| d.split(' ').next().unwrap_or_default()).collect();
        assert_eq!(
            directives,
            ["default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "base-uri", "form-action", "frame-ancestors"]
        );
        assert_eq!(sources(CSP, "font-src"), ["data:"]);
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let style = blocks(&page, "style")[0];
        let urls: Vec<&str> = style.match_indices("url(").map(|(at, _)| &style[at + 4..(at + 40).min(style.len())]).collect();
        assert_eq!(urls.len(), 2, "the two embedded fonts: {urls:?}");
        assert!(urls.iter().all(|u| u.starts_with("data:font/woff2;base64,")), "a url( other than a data: font: {urls:?}");
        // The Labs look laid over it (2026-10-24) loads nothing: no url(, no @import.
        let labs = blocks(&page, "style")[1];
        assert!(!labs.contains("url(") && !labs.contains("@import"), "the second style block loads something");
        for family in ["font-family: \"Source Sans 3\"", "font-family: \"JetBrains Mono\""] {
            assert_eq!(style.matches(&format!("@font-face {{ {family};")).count(), 1, "{family}");
        }
    }

    /// The check above refuses a policy whose hash was altered by one
    /// character, and one that admits one block too few.
    #[test]
    fn an_altered_hash_is_refused() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let hash_at = CSP.find("'sha256-").expect("a hash") + "'sha256-".len();
        let mut altered = CSP.to_owned();
        let was = altered.as_bytes()[hash_at];
        altered.replace_range(hash_at..=hash_at, if was == b'A' { "B" } else { "A" });
        assert!(!hash_problems(&page, &altered).is_empty(), "an altered hash was admitted");
        let first_script = sources(CSP, "script-src")[0];
        let fewer = CSP.replacen(&format!("{first_script} "), "", 1);
        assert!(!hash_problems(&page, &fewer).is_empty(), "a policy missing a block was admitted");
    }

    /// DEMO-PAGE-07: the policy the page carries for its copy opened from
    /// disk is the header's, `connect-src` naming the service's origin before
    /// the bucket, without `frame-ancestors`. The meta must keep the bucket:
    /// the served page is held to both policies, and on 2026-12-13 a meta
    /// without it blocked the release log in every browser (DEMO-4).
    #[test]
    fn the_page_carries_the_same_policy_for_its_saved_copy() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let meta = meta_policy(&page);
        assert!(hash_problems(&page, meta).is_empty(), "{:#?}", hash_problems(&page, meta));
        let connect = format!("connect-src 'self' {} {RELEASE_LOG_ORIGIN}", service_origin(&page));
        assert!(sources(meta, "connect-src").contains(&RELEASE_LOG_ORIGIN), "the meta blocks the release log on the served page");
        let served = format!("connect-src 'self' {RELEASE_LOG_ORIGIN}");
        let without_frames: Vec<&str> = CSP
            .split("; ")
            .filter(|d| !d.starts_with("frame-ancestors"))
            .map(|d| if d == served { connect.as_str() } else { d })
            .collect();
        assert_eq!(meta, without_frames.join("; "), "the meta's policy is not the header's with the origin read from disk");
    }

    /// DEMO-PAGE-01, -05, -09: no external resource, no inline handler or
    /// style attribute (the policy would block them), no storage or cookie,
    /// no internal server, private address or node id.
    #[test]
    fn the_page_loads_nothing_and_keeps_nothing() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        for forbidden in [
            "<link", "<iframe", "<object", "<embed", "@import", "url(http", "src=\"http", "src=\"//",
            " style=\"", "javascript:", "document.cookie", "localStorage", "sessionStorage", "indexedDB",
            "eval(", "new Function", "unsafe-inline",
        ] {
            assert!(!page.contains(forbidden), "the page contains {forbidden:?}");
        }
        assert!(!page.split(['<', ' ', '\n']).any(|t| t.starts_with("on") && t.contains("=\"")), "an inline event handler");
        // The SDK's public repository, named in the install commands, never
        // fetched; never the internal `github.com/ovh/occam` itself.
        let allowed = [
            "http://www.w3.org/2000/svg",
            service_origin(&page),
            "https://&lt;domain&gt;",
            "https://github.com/ovh/occam-sdk",
            RELEASE_LOG_ORIGIN,
            // the release statement's type names (in-toto), never fetched (DEMO-4)
            "https://in-toto.io/Statement/v1",
            "https://occam.ovhcloud.com/release-statement/v1",
        ];
        for (at, _) in page.match_indices("http") {
            let rest = &page[at..];
            if rest.starts_with("http://") || rest.starts_with("https://") {
                assert!(allowed.iter().any(|a| rest.starts_with(a)), "an address outside the allowed: {}", &rest[..rest.len().min(60)]);
            }
        }
        let words: Vec<&str> = page.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')).collect();
        for word in words {
            let internal = word.len() >= 8 && word.starts_with("ns3") && word[3..].bytes().all(|b| b.is_ascii_digit());
            assert!(!internal, "names an internal server: {word}");
            assert!(!(word.starts_with("192.168.") || word.starts_with("10.0.") || word.starts_with("172.16.")), "a private address: {word}");
            assert!(!(word.starts_with("N_") && word.len() > 12), "a node id: {word}");
        }
    }

    /// DEMO-PAGE-03: every card that can say "verified by your browser",
    /// "signed by the verified decision plane" or "oCCAM's verdict" names the
    /// function of the page that decides it, and that function exists. Since
    /// DEMO-PAGE (2026-10-17, the user's request "everything green, honestly")
    /// every card decides: ten cards, the disk card by the signed release
    /// receipts it verifies (`checkReleaseReceipts`, DEMO-VER-12) and the root
    /// disk card by the measurement (`checkRootDisk`, DEMO-VER-15); none reads
    /// the audit log's word any more. Seventeen since DEMO-K8S-UI (2026-10-21,
    /// the user's request: cK8S in the demo VMs' format): the relay pod's six
    /// checks, each a card decided by `checkPodAnswer`, and the pod EAT's
    /// revocation by `checkRevocation`. Twenty-three since DEMO-CHAT
    /// (2026-10-25, the user's request: the confidential inference chat live
    /// in the B300 view): the oCCAM verifier's card for the gateway, decided
    /// by `checkCiVerifier`, and the gateway's five, by `checkGatewayKey`.
    #[test]
    fn every_verified_card_names_the_function_that_decides_it() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let mut named = 0;
        for attribute in ["data-verified-by=\"", "data-signed-by=\""] {
            for (at, _) in page.match_indices(attribute) {
                let rest = &page[at + attribute.len()..];
                let name = &rest[..rest.find('"').expect("the attribute closes")];
                assert!(page.contains(&format!("function {name}(")), "{attribute}{name}\" names no function of the page");
                named += 1;
            }
        }
        assert_eq!(named, 23, "twenty-three cards, each decided by a function of the page");
        assert_eq!(page.matches("class=\"check\" data-id=").count(), 23);
        assert!(!page.contains("data-signed-by=\""), "a card decided by reading a verdict alone");
        for (card, function) in [
            ("disk", "checkReleaseReceipts"),
            ("root", "checkRootDisk"),
            ("k8s-c-shape", "checkPodAnswer"),
            ("k8s-c-cluster", "checkPodAnswer"),
            ("k8s-c-binding", "checkPodAnswer"),
            ("k8s-c-node", "checkPodAnswer"),
            ("k8s-c-image", "checkPodAnswer"),
            ("k8s-c-fresh", "checkPodAnswer"),
            ("k8s-c-revoc", "checkRevocation"),
            ("ci-dp", "checkCiVerifier"),
            ("ci-key", "checkGatewayKey"),
            ("ci-bind", "checkGatewayKey"),
            ("ci-td", "checkGatewayKey"),
            ("ci-gpu", "checkGatewayKey"),
            ("ci-revoc", "checkGatewayKey"),
        ] {
            let want = format!("<div class=\"check\" data-id=\"{card}\" data-verified-by=\"{function}\">");
            assert!(page.contains(&want), "the {card} card is not decided by {function}");
        }
    }

    /// The page with its base64 cut out, which is not text: the architecture
    /// figure's, the two embedded fonts' and, since the OVHcloud Labs look
    /// (2026-10-24), the lockup's two images (lowercased, base64 can spell a word).
    fn without_base64(page: &str) -> String {
        // Every PNG figure: the Architecture tab's and, since DEMO-CHAT-SIMPLE (2026-10-26),
        // the B300 view's architecture diagram.
        assert!(page.contains("src=\"data:image/png;base64,"), "the figure");
        let mut rest = page.to_owned();
        while let Some(start) = rest.find("src=\"data:image/png;base64,") {
            let end = start + rest[start..].find("\">").expect("the figure's attribute closes");
            rest.replace_range(start..end, "");
        }
        while let Some(start) = rest.find("url(data:font/woff2;base64,") {
            let end = start + rest[start..].find(')').expect("the font's url closes");
            rest.replace_range(start..=end, "");
        }
        while let Some(start) = rest.find("src=\"data:image/svg+xml;base64,") {
            let end = start + rest[start..].find("\" ").expect("the lockup's attribute closes");
            rest.replace_range(start..end, "");
        }
        rest
    }

    /// The user's decisions of 2026-10-14: the page shows the live attestation
    /// chain on the live cVMs and nothing announced. No "coming" label, no
    /// limits section, no sealed channel, no GPU section. One exception, the
    /// user's request of 2026-10-15: the platform selector's third choice,
    /// NVIDIA B300, marked "soon", and the view it shows (a diagram, nothing
    /// live), every piece of it between `<!--b300-->` and `<!--/b300-->`.
    /// Outside those regions the page still announces nothing and names no
    /// GPU; inside, the view must say that no GPU is in the demo yet. A second
    /// exception, the user's request of 2026-10-16: the choice cK8S,
    /// confidential Kubernetes, and its view, every piece of it between
    /// `<!--k8s-->` and `<!--/k8s-->`. Outside those regions the page names no
    /// Kubernetes; inside, no GPU. Live since the user's request of 2026-10-21
    /// (DEMO-K8S-02, -06): the choice comes third, after the TDX cVM, no cK8S
    /// region says "soon", and the view lists the demo cluster's nodes from
    /// the feed and says what the Kubernetes server can still do and that
    /// Ready, label and taint are declared, never attested (a contract
    /// change of this test, said in the CHANGELOG). Since DEMO-K8S-UI
    /// (2026-10-21, the user's request: cK8S in the demo VMs' format) the
    /// pod's test is cards in the live part and the nodes are listed after
    /// them, two regions more; what the view must say is read over every
    /// cK8S region.
    /// A fifth B300 region since DEMO-PAGE (2026-10-17): the weights key's row in
    /// the Architecture tab's key list, which says what that key opens. A sixth
    /// since DEMO-SIMPLE (2026-10-22): the chip "an AI model served by vLLM",
    /// marked soon, among what a confidential workload can be under the title,
    /// named "confidential inference" since DEMO-CLEAN (2026-10-23).
    /// DEMO-HEAD (2026-10-22, the user's request): the platform selector is gone,
    /// the workload chips choosing cK8S and B300 and a sub-choice under the VM
    /// chip SEV-SNP or TDX, so one region fewer of each (the selector's choice);
    /// each platform's note stays, in the Detailed view's block.
    /// DEMO-CHAT (2026-10-25, the user's request for the summit, a contract
    /// change of this test said in the CHANGELOG): the B300 workload is live,
    /// a chat in its view, its chip saying live; no B300 region says soon. Its
    /// code is two regions more, one in each script (`OccamCi` in the first,
    /// the chat's DOM in the second), each marked in a comment, so that the
    /// rest of the page still names no GPU. The view's markup still carries no
    /// script, form, input or address: its one text field is a `<textarea>`;
    /// since DEMO-CHAT-SIMPLE (2026-10-26) its one image is the architecture
    /// diagram's demo copy, a `data:` PNG which `without_base64` strips with
    /// the Architecture tab's.
    /// The confidential agent (2026-11-12, the user's request, a contract change): one
    /// region, its chip alone, disabled and soon, naming no GPU and no Kubernetes.
    fn assert_agent_region(agent: &[String]) {
        assert_eq!(agent.len(), 1, "the confidential agent's region: its chip");
        let chip = &agent[0];
        assert!(
            [
                "id=\"wl-agent\"", ">Agent confidentiel<", ">Confidential agent<", ">bientôt<", ">soon<",
                " aria-disabled=\"true\" disabled>",
            ]
            .iter()
            .all(|t| chip.contains(t))
                && !chip.contains(">en direct<")
                && !chip.to_lowercase().contains("nvidia")
                && !chip.to_lowercase().contains("kubernetes"),
            "{chip}"
        );
        assert!(chip.starts_with("<!--agent--><button") && chip.ends_with("</button><!--/agent-->"), "the agent's region holds more than its chip: {chip}");
    }

    #[test]
    fn the_page_announces_nothing_to_come() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let mut rest = without_base64(&page);
        let cut = |rest: &mut String, tag: &str| -> Vec<String> {
            let (open_marker, close_marker) = (format!("<!--{tag}-->"), format!("<!--/{tag}-->"));
            let mut regions = Vec::new();
            while let Some(open) = rest.find(&open_marker) {
                let close = open + rest[open..].find(&close_marker).expect("a region closes") + close_marker.len();
                regions.push(rest[open..close].to_owned());
                rest.replace_range(open..close, "");
            }
            regions
        };
        let tab = rest.find("id=\"tab-arch\"").expect("the Architecture tab");
        let weights = rest.find("&lt;id&gt;-weights").expect("the weights key's row");
        assert!(weights > tab, "the weights key's row is the Architecture tab's");
        let regions = cut(&mut rest, "b300");
        assert_eq!(
            regions.len(),
            7,
            "the B300 regions: the AI model's chip under the title, its note in the Detailed block, the lead, the view, the key list's weights row, and the chat's code in each script"
        );
        assert_eq!(regions.iter().filter(|r| r.starts_with("<!--b300-->\n// DEMO-CHAT")).count(), 1, "OccamCi's region in the first script");
        assert_eq!(regions.iter().filter(|r| r.starts_with("<!--b300-->\n  // ── DEMO-CHAT")).count(), 1, "the chat's DOM region in the second script");
        // Since 2026-11-03 (no B300 host behind the demo) the chip alone says soon, disabled.
        for region in regions.iter().filter(|r| !r.contains("id=\"wl-ai\"")) {
            let lower = region.to_lowercase();
            for soon in ["bientôt", ">soon<", "coming soon", "b3-soon", "wl-soon", "wl-later"] {
                assert!(!lower.contains(soon), "a B300 region other than the chip says {soon:?}");
            }
        }
        let row = regions.iter().find(|r| r.contains("&lt;id&gt;-weights")).expect("the weights row in a B300 region");
        assert!(row.starts_with("<!--b300--><div class=\"krow\">"), "the weights row's region holds more than the row: {row}");
        // DEMO-SIMPLE (2026-10-22): the B300 workload says soon in its own region; DEMO-CLEAN (2026-10-23,
        // the user's request) names it confidential inference.
        let chip = regions.iter().find(|r| r.contains("id=\"wl-ai\"")).expect("the confidential inference chip in a B300 region");
        assert!(
            [">Inférence confidentielle<", ">Confidential inference<", ">bientôt<", ">soon<", " aria-disabled=\"true\" disabled>"].iter().all(|t| chip.contains(t)) && !chip.contains(">en direct<"),
            "{chip}"
        );
        assert!(!page.contains("vLLM"), "vLLM named in the page");
        assert_agent_region(&cut(&mut rest, "agent"));
        let k8s = cut(&mut rest, "k8s");
        // Thirteen since DEMO-SIMPLE (2026-10-22, the user's request: a Simple view and a Detailed one):
        // the pod's chip under the title, the Simple lead, steps, verdict and questions, the Detailed
        // stages, the SDK's sentence naming cK8S, and the nodes split from the view.
        assert_eq!(
            k8s.len(),
            12,
            "the cK8S regions: the pod's chip, the lead, the Simple lead, its note in the Detailed block, the Simple steps, the Detailed stages, the Simple verdict, the Simple questions, the pod's cards, the nodes, the view, the SDK's sentence"
        );
        let lower = rest.to_lowercase();
        for forbidden in [
            "à venir", "coming", "bientôt", "pas encore en service", "not in service yet",
            "les limites</span>", ">limits</span>", "canal scellé", "sealed channel", "id=\"msg\"",
            "nvidia", "gpu", "kubernetes", "ck8s", "k3s", "kubelet",
        ] {
            assert!(!lower.contains(forbidden), "the page says {forbidden:?} outside the B300, agent and cK8S regions");
        }
        assert!(regions.iter().all(|r| !r.to_lowercase().contains("kubernetes")), "a B300 region names Kubernetes");
        for region in &k8s {
            let lower = region.to_lowercase();
            for forbidden in ["nvidia", "gpu", "c8s", "bientôt", "soon", "class=\"soon\"", "b3-soon"] {
                assert!(!lower.contains(forbidden), "a cK8S region says {forbidden:?}");
            }
        }
        // DEMO-HEAD: the workload chips choose the platform (the VM, cK8S, B300), the VM chip's
        // sub-choice SEV-SNP or TDX right after them; no selector of its own is left.
        let chip = k8s.iter().find(|r| r.contains("id=\"wl-pod\"")).expect("the cK8S chip");
        assert!(chip.contains("<small>cK8S</small>"), "the cK8S chip: {chip}");
        assert!(!page.contains("id=\"plat-k8s\"") && !page.contains("id=\"plat-b300\"") && !page.contains("class=\"seg both\"") && !page.contains("class=\"seg\" role=\"group\""), "the old selector");
        let order = ["id=\"wl-vm\"", "id=\"wl-pod\"", "id=\"wl-ai\"", "id=\"wl-agent\"", "id=\"wl-plat\"", "id=\"plat-snp\"", "id=\"plat-tdx\"", "id=\"wl-view\"", "id=\"mode-simple\"", "id=\"mode-detail\""]
            .map(|b| page.find(b).expect("a choice"));
        assert!(order.windows(2).all(|w| w[0] < w[1]), "the head's order: the VM, cK8S, B300, the agent, then SEV-SNP and TDX, then the view");
        assert!(k8s.iter().any(|r| r.contains("<section class=\"b3 p-k8s\"")), "the cK8S view");
        let k8s_view = k8s.concat();
        for said in [
            "cK8S : comment oCCAM protège votre Kubernetes", "cK8S: how oCCAM protects your Kubernetes",
            "id=\"k8s-nodes\"", "Rien n'est lu dans l'API Kubernetes.", "Nothing is read from the Kubernetes API.",
            // DEMO-K8S-06, both languages.
            "Il peut encore refuser le service, choisir le placement des pods, lire les métadonnées des pods et ignorer le cordon d'un nœud révoqué.",
            "It can still refuse service, choose the pods' placement, read the pods' metadata and ignore the cordon of a revoked node.",
            "Ready, le label et le taint d'un nœud sont déclarés par le serveur Kubernetes, jamais attestés",
            "A node's Ready, label and taint are declared by the Kubernetes server, never attested",
            // DEMO-K8S-03 to 05 (2026-10-21): the pod test and the nodes' refusal of exec (2026-11-03: said as what
            // the product does, no observation log).
            "id=\"k8s-group\"", "data-id=\"k8s-c-fresh\"", "Les nœuds refusent toute commande <code>exec</code>",
            "The nodes refuse every <code>exec</code> command", "id=\"k8s-state\"",
            // DEMO-K8S-NOMODEL (the user's request of 2026-10-22): who does what and what is protected, no model named.
            "<svg class=\"sd-svg\" viewBox=\"0 0 960 800\"", "hors enclave, hors confiance", "outside any enclave, untrusted",
            "Ce qui n'est pas protégé", "What is not protected", "un pod n'est pas une enclave", "a pod is not an enclave",
        ] {
            assert!(k8s_view.contains(said), "the cK8S view does not say {said:?}");
        }
        for live in ["<script", "<input", "<form", "http", "<img", "<style", "style=\""] {
            assert!(!k8s_view.contains(live), "the cK8S view carries {live:?}");
        }
        let view = regions.iter().find(|r| r.contains("<section class=\"b3 p-b300\"")).expect("the B300 view");
        for said in [
            // DEMO-CHAT (2026-10-25): the chat and its cards, live.
            "id=\"ci-group\"", "<textarea id=\"ci-q\"", "Chiffrer et envoyer", "Encrypt and send",
            "Rien ne quitte votre navigateur en clair", "Nothing leaves your browser in clear",
            // The shared diagram of docs/specs/confidential-inference.html (2026-10-15), drawn inline.
            "<svg class=\"sd-svg\" viewBox=\"0 0 1120 644\"",
            // DEMO-CLEAN (2026-10-23): the diagram carries no status; what oCCAM does on HGX B300 is said in text.
            "Avec oCCAM sur HGX B300 : une VM confidentielle Intel TDX", "With oCCAM on HGX B300: an Intel TDX confidential VM",
        ] {
            assert!(view.contains(said), "the B300 view does not say {said:?}");
        }
        for status in ["class=\"sd-tgt\"", "sd-chip sd-ct", ">construit<", ">cible<", ">built<", ">target<", "Pas encore observé", "Not observed yet"] {
            assert!(!view.contains(status), "the B300 view draws a per-element status: {status:?}");
        }
        for live in ["<script", "<input", "<form", "http", "<style", "style=\""] {
            assert!(!view.contains(live), "the B300 view carries {live:?}");
        }
        assert!(view.matches("<img").count() == 1 && view.contains("<img id=\"ci-arch-img\" "), "the B300 view's one image is not the architecture figure (DEMO-CHAT-SIMPLE)");
    }

    /// The HTTP console is closed when the page loads and the script never
    /// opens it; the calls beside the diagram are hidden when the page loads,
    /// their button saying so. Nothing remembers a choice (no storage: the
    /// test above).
    #[test]
    fn the_console_and_the_calls_are_closed_by_default() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        assert!(page.contains("<details class=\"console\" id=\"console\">"), "the console must be a closed <details>");
        assert!(!page.contains("$(\"console\").open = true"), "the script opens the console");
        assert!(!page.contains(".open = true"), "the script opens a panel");
        assert!(page.contains("<div class=\"flow-body closed\" id=\"fl-body\">"), "the calls are shown at load");
        assert!(page.contains("id=\"fl-side\" aria-expanded=\"false\""), "the calls' button says they are shown");
        assert!(page.contains(".flow-body.closed .flow-aside { display: none; }"), "a closed body still shows the calls");
    }

    /// DEMO-SIMPLE (2026-10-22, the user's request): two views of one live
    /// test, Simple by default and Detailed, switched by a control in the page,
    /// neither in the URL nor remembered (the storage the test above refuses):
    /// every load opens Simple, even before the script runs (the stylesheet
    /// hides the Detailed view unless the page says otherwise).
    #[test]
    fn the_page_opens_on_the_simple_view_and_remembers_none() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let style = blocks(&page, "style")[0];
        assert!(style.contains("html:not([data-mode=\"detail\"]) .m-detail, html[data-mode=\"detail\"] .m-simple { display: none !important; }"));
        // DEMO-HEAD (2026-10-22): the view is two chips in the workload chips' look, Simple pressed at load,
        // and the control plane's line is the Detailed view's alone.
        assert!(page.contains("<button type=\"button\" class=\"wl-chip\" id=\"mode-simple\" aria-pressed=\"true\">"));
        assert!(page.contains("<button type=\"button\" class=\"wl-chip\" id=\"mode-detail\" aria-pressed=\"false\">"));
        let cpd = page.find("<div class=\"cpd m-detail\" id=\"cpd\">").expect("the control plane's Detailed block");
        assert_eq!(page.find("id=\"origin\""), page[cpd..].find("id=\"origin\"").map(|i| cpd + i), "the control plane outside the Detailed block");
        assert!(!page.contains("<div class=\"cp\">"), "the old control plane box");
        let dom = blocks(&page, "script")[1];
        assert!(dom.contains("\n  setMode(\"simple\");\n  setLang(OccamDemo.DEFAULT_LANG);"), "the page does not open on Simple");
        for no in ["data-mode=\"detail\">", "?mode=", "location.search", "history.replaceState", "history.pushState"] {
            assert!(!page.contains(no), "the view written outside the page's control: {no}");
        }
    }

    /// DEMO-PAGE-04, as the user decided on 2026-10-14: the page makes no
    /// claim of production. A word "production" anywhere in it must come with
    /// the three written reserves, in both languages, and "production ready"
    /// never; the page of that day says neither.
    #[test]
    fn the_page_says_no_production_without_its_reserves() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let lower = page.to_lowercase();
        assert!(!lower.contains("production ready"));
        if lower.contains("production") {
            for phrase in [
                "aucune sauvegarde n'a jamais été exécutée, aucune revue externe, aucune supervision",
                "no backup has ever been run, no external review, no monitoring",
            ] {
                assert!(page.contains(phrase), "\"production\" said without its reserves: {phrase:?} missing");
            }
        }
    }

    /// The user's decision of 2026-10-14: the page pins no decision-plane
    /// measurement (it cannot carry the one of the binary serving it, and the
    /// value of before it read as a failure), and reads the reference value
    /// from its URL fragment. The only 48-byte values it carries are the demo
    /// VMs' expected measurements (the user's decision of 2026-10-15), each
    /// once, inside the one object `DEMO_CVMS`, and since DEMO-K8S-02 (the
    /// user's request of 2026-10-21, a contract change of this test said in
    /// the CHANGELOG) the demo cluster's two pool measurements, each once,
    /// inside the one object `DEMO_K8S`: none of them is in the page's own
    /// binary, so pinning them is honest. Since DEMO-CHAT (2026-10-25, the
    /// user's request, a contract change of this test said in the CHANGELOG)
    /// the B300 TD's measurement, once, inside the one object `DEMO_CI`: the
    /// confidential inference image the chat requires, not the page's binary.
    #[test]
    fn the_page_pins_no_decision_plane_measurement() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let marker = "<input id=\"p2\" ";
        let at = page.find(marker).expect("the reference measurement's field");
        let input = &page[at..at + page[at..].find('>').expect("the input closes")];
        assert!(input.contains("value=\"\""), "the field carries a value: {input}");
        let hex96 = |text: &str| -> Vec<String> {
            text.split(|c: char| !c.is_ascii_hexdigit()).filter(|w| w.len() == 96).map(str::to_lowercase).collect()
        };
        let object = |name: &str| -> Vec<String> {
            let start = page.find(&format!("  var {name} = {{\n")).expect("the constants");
            let end = start + page[start..].find("\n  };\n").expect("the constants close");
            hex96(&page[start..end])
        };
        let demo = object("DEMO_CVMS");
        assert_eq!(demo.len(), 2, "one expected measurement per demo VM: {demo:?}");
        let pools = object("DEMO_K8S");
        assert_eq!(pools.len(), 2, "one measurement per demo cluster pool: {pools:?}");
        let inference = object("DEMO_CI");
        assert_eq!(inference.len(), 1, "one measurement, the B300 TD's: {inference:?}");
        let mut all = hex96(&page);
        assert_eq!(all.len(), 5, "a 48-byte measurement outside the demo constants: {all:?}");
        assert!(all.iter().all(|m| demo.contains(m) || pools.contains(m) || inference.contains(m)), "{all:?}");
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 5, "a measurement pinned twice");
        assert!(!page.contains("from before this page") && !page.contains("d'avant cette page"), "the old wording");
        assert!(page.contains("OccamVerify.referenceFromFragment(location.hash)"), "the fragment is not read");
    }

    /// DEMO-K8S-01 (DEMO-PICK, 2026-10-18): the page picks each demo VM in
    /// the feed by the measurement `DEMO_CVMS` pins for its platform, never
    /// the first row of a TEE type, and reads that VM's release receipts and
    /// `secret.released` entries from the feed's per-enclave lists
    /// (`receipts_by_enclave`, `releases_by_enclave`), never from the
    /// tenant's newest: the demo tenant may run other VMs of that type, under
    /// other measurements, and those must never take the demo VM's place on
    /// the page. The markers `tools/k8s-lab.py` probes on the served page
    /// before it starts such VMs (`PAGE_MARKERS`, read from the tool) are
    /// held here to the page.
    #[test]
    fn the_page_selects_each_demo_vm_by_its_pinned_measurement() {
        let page = String::from_utf8(file()).expect("the page is UTF-8");
        let scripts = blocks(&page, "script");
        assert_eq!(scripts.len(), 2, "the verifier's script and the DOM's");
        for said in [
            "function cvmOfPlatform(plat, enclaves) {",
            "cvmOfPlatform: cvmOfPlatform",
            "function announcedOf(c, enclaves) {",
            "announcedOf: announcedOf",
            "function ofDemoVm(feed, plat) {",
            "ofDemoVm: ofDemoVm",
            "feed.receipts_by_enclave",
            "feed.releases_by_enclave",
        ] {
            assert!(scripts[0].contains(said), "the first script does not carry {said:?}");
        }
        assert!(
            scripts[0].contains("e.tee_type !== v.feedTee") && scripts[0].contains("String(e.measurement).toLowerCase() === v.measurement"),
            "cvmOfPlatform no longer compares the TEE type and the pinned measurement"
        );
        for call in ["OccamDemo.cvmOfPlatform(", "OccamDemo.announcedOf(", "OccamDemo.ofDemoVm(feed, pl)", "OccamDemo.ofDemoVm(feed, vmPlat())"] {
            assert!(scripts[1].contains(call), "the DOM's script never calls {call:?}");
        }
        for read in ["feed.receipts ", "feed.receipts)", "feed.receipts;", "feed.receipts.", "feed.releases ", "feed.releases)", "feed.releases.", "feed.releases;"] {
            assert!(!scripts[1].contains(read), "the DOM's script reads the tenant's newest ({read:?})");
        }
        let firsts: Vec<&str> = page.lines().filter(|l| l.contains("tee_type ===") && l.contains(")[0]")).collect();
        assert!(firsts.is_empty(), "the first row of a TEE type taken for the demo VM: {firsts:?}");

        // The lab tool's probe, read from its own line, finds every marker.
        let tool = include_str!("../../../../tools/k8s-lab.py");
        let line = tool.lines().find(|l| l.starts_with("PAGE_MARKERS = (")).expect("k8s-lab.py's PAGE_MARKERS");
        let markers: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
        assert_eq!(markers, ["cvmOfPlatform", "receipts_by_enclave", "releases_by_enclave"], "{line}");
        for m in markers {
            assert!(page.contains(m), "the page lacks the lab tool's marker {m:?}");
        }
    }

    /// DEMO-FEED-05: the page sits behind the rate limiter like the feed.
    #[tokio::test]
    async fn the_201st_request_of_a_window_is_a_429() {
        let router = crate::build_router(crate::rest::tests::test_state());
        let peer = std::net::SocketAddr::from(([198, 51, 100, 206], 40000));
        let mut statuses = Vec::new();
        for _ in 0..201 {
            let mut request = Request::builder().uri(PATH).body(Body::empty()).expect("request builds");
            request.extensions_mut().insert(axum::extract::ConnectInfo(peer));
            let response = router.clone().oneshot(request).await.expect("the router answers");
            statuses.push(response.status());
        }
        assert!(statuses[..200].iter().all(|s| *s == StatusCode::OK), "{statuses:?}");
        assert_eq!(statuses[200], StatusCode::TOO_MANY_REQUESTS);
    }
}
