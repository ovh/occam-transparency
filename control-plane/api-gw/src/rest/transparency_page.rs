//! The public transparency page (TRANSPARENCY-PAGE, 2026-10-31).
//!
//! ```text
//! GET /transparency, GET /transparency/ - one self-contained HTML file, no credential
//! ```
//!
//! # What it is
//!
//! The page that says to anyone, a customer, an auditor or a visitor, what
//! this service publishes so that its decision plane can be checked without
//! trusting the operator: what the decision plane is and why its SEV-SNP
//! measurement matters, a diagram from the sources to a verdict with each
//! element marked LIVE or NOT YET, the record of the decision plane in
//! service read live (`GET /.well-known/decision-plane-bundle`) with a link
//! to each file of its launch bundle (never to a folder of the bucket, which
//! answers AccessDenied: the base address is shown as text, for tools), the
//! discovery document's
//! `result_signer` and `release_log`, the SDK commands that do the same
//! checks outside the page, and what it proves and what it does not.
//! In the public demo page's look since 2026-10-31 (the user's request: one
//! design system for the two pages): the OVHcloud Labs bar and lockup, the
//! embedded fonts, the colour tokens, the cards; dark by default, as the
//! demo page, and nothing remembers either switch (the page touches no
//! storage). English by default since 2026-11-01 (the user's decision: this
//! page is oCCAM's public entry in each region, the demo a demonstration
//! beside it); French from 2026-10-31 to that day, as the demo page still
//! is, so the default language is no longer a shared region. Standalone since
//! 2026-11-01 (the user's decision): no tab of the demo, its own bar (the
//! page's name, its region, one plain link to the demo in a new tab, the
//! switches), and the demo's bar no longer carries it as a tab but as a link
//! beside the switches, in a new tab: the bar's entries are no shared region
//! any more.
//!
//! # Never degraded by the guests' state (2026-11-01)
//!
//! With no single verifier in service (the guests stopped, the route on the
//! pods), `GET /.well-known/decision-plane-bundle` answers 404: the page then
//! reads `?latest=1`, the newest record, and shows it amber
//! (`judgeNewestBundle`, in the shared region). With no `release_log` in the
//! discovery document, it reads the log at the address it pins (the
//! `/release-log/` of [`RELEASE_LOG_ORIGIN`]). A copy of these bytes is kept in
//! the region's bucket at `transparency/<measurement>/index.html`
//! (`tools/dp-bundle.py publish-transparency-page`, run by after-deploy):
//! served from there, the page reads `record.json` and the log beside it
//! (its own origin, `'self'` in the meta policy) and says it is a copy.
//!
//! # Why compiled into api-gw, as the demo page is
//!
//! `control-plane/api-gw/static/transparency/index.html`, embedded with
//! `include_bytes!` and served as committed (`rest::demo_page`'s model):
//! served by the decision-plane guests, its bytes are in the measurement it
//! explains, so every version of it moves that measurement, and it pins none
//! (a reference value comes from the visitor, or from `#measurement=`).
//! What this does not exclude, and the page says so: the host terminates TLS
//! and can serve other bytes here without passing by a guest.
//!
//! # One reading of the bundle record, in two pages
//!
//! The record's rules (`bundleRecord`, `bundleManifestProblem`,
//! `judgeBundle`, `referenceFromFragment`, `bundleCommand`) are the demo
//! page's, written once there (R-DPBUNDLE, its tests in
//! `demo-tests/verifier.test.mjs`, held to the shared fixture
//! `control-plane/shared/tests/fixtures/dp_bundle_manifest.json`). The page
//! carries the same lines, between the markers `>>> shared: decision-plane
//! bundle` and `<<< shared: decision-plane bundle`, and
//! [`tests::the_shared_region_is_the_demo_pages_byte_for_byte`] holds the two
//! copies equal: an edit to one fails here until the other carries it.
//! The release log's reader goes the other way (DEMO-4, 2026-12-12): written
//! here (`fetchReleaseLog`, `readReleaseLog`, `entriesNaming`, `isRetired`,
//! `releaseKeyIdFromFragment`, the DSSE and tree rules under them), carried
//! by the demo page between `>>> shared: release log` and `<<< shared:
//! release log`, and held equal by
//! [`tests::the_release_log_region_is_the_demo_pages_byte_for_byte`].
//! Not a script both pages load: each page is one self-contained file, its
//! scripts admitted by hash and nothing else (`default-src 'none'`, no
//! `script-src 'self'`), and the demo page works saved to disk
//! (DEMO-PAGE-07), which a second file would break.
//!
//! # One design system, in two pages
//!
//! The same mechanism holds the look: the demo page's fonts and base rules,
//! its Labs palette and bar, its hero, the bar's link to the other page
//! (its style), the lockup, the switches' markup and the switches' code are
//! carried here byte for byte between markers
//! `>>> shared: Labs ...` and `<<< shared: Labs ...` (CSS comments, HTML
//! comments or `//` lines), [`SHARED_LABS`] names them, and
//! [`tests::the_labs_regions_are_the_demo_pages_byte_for_byte`] holds each
//! copy equal to the demo page's. This page's own rules come after them and
//! use only their tokens. Not shared since 2026-11-01: the navigation (its
//! markup, its logic, its marking), the demo page's own two tabs now, which
//! this page does not carry
//! ([`tests::each_page_has_its_own_bar_and_links_the_other_in_a_new_tab`]).
//!
//! # The headers
//!
//! [`CSP`] admits the page's two inline scripts and its two style blocks by
//! their SHA-256, images and fonts as `data:` only (the Labs lockup, the
//! embedded fonts, as the demo page's policy), connections to this origin
//! and, since 2026-10-31, to the release log's bucket alone
//! ([`RELEASE_LOG_ORIGIN`]: the page reads the log there and verifies it in
//! the browser, when the bucket answers CORS), no frame. The page carries the same policy in a `<meta>`, without
//! `frame-ancestors`. `Cache-Control: no-store`, `X-Content-Type-Options:
//! nosniff`, `Referrer-Policy: no-referrer`. Behind `middleware::rate_limit`,
//! like `/demo`, mounted at the root.
//!
//! Written on the workstation on 2026-10-31: built and tested in WSL, not
//! built on the server, not deployed.

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::AppState;

/// The page, byte for byte as committed.
pub const PAGE: &[u8] = include_bytes!("../../static/transparency/index.html");

/// The route.
pub const PATH: &str = "/transparency";

/// The Content-Security-Policy of `GET /transparency`: the page's two
/// `<script>` blocks and its two `<style>` blocks by their SHA-256, in the
/// order they appear.
pub const CSP: &str = concat!(
    "default-src 'none'; ",
    "script-src 'sha256-6WTcDJLj15GdaXaI+mmAgbOGcUx1PjUwoK34mURnLhk=' ",
    "'sha256-SpOaUkR8HkaNZSSHl9Cz4EUYoAI/ICmlOCRFepbbjNI='; ",
    "style-src 'sha256-hl95LW+4fcGXBP8Tiwhqs40YJ3tkIdZ8ReNd0DZxPP8=' ",
    "'sha256-NlqvCMWRKIzgmJBXvBOoAbqcuim0zSGnCSS9GWvPF3o='; ",
    "img-src data:; ",
    "font-src data:; ",
    "connect-src 'self' https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net; ",
    "base-uri 'none'; ",
    "form-action 'none'; ",
    "frame-ancestors 'none'",
);

/// The one origin besides this one the page connects to: the deployment's
/// regional Object Storage bucket, where the release log is published
/// (`tools/dp-bundle.py publish-release-log`, the address the discovery
/// document's `release_log` names). The page reads the log there only when
/// the bucket answers CORS for this origin (`publish-release-log
/// --cors-origin`); otherwise it says it could not, and verifies nothing.
/// An exact host, not a wildcard over OVHcloud's Object Storage: a log moved
/// to another bucket is an edit of the page.
pub const RELEASE_LOG_ORIGIN: &str = "https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net";

/// The regions this page carries from the demo page, byte for byte. The
/// navigation's three regions (`Labs navigation`, `Labs nav logic`, `Labs nav
/// marking`) left this list on 2026-11-01: this page stands alone, and the
/// tabs are the demo page's own.
pub const SHARED_LABS: [&str; 8] = [
    "Labs base",
    "Labs palette and bar",
    "Labs hero",
    "Labs bar link",
    "Labs lockup",
    "Labs tools",
    "Labs setLang",
    "Labs switches",
];

/// The navigation's former shared regions, which neither page may carry any
/// more (a marker left behind would hold nothing).
pub const FORMER_SHARED_LABS: [&str; 3] = ["Labs navigation", "Labs nav logic", "Labs nav marking"];

/// The routes, behind the rate limiter.
pub fn routes() -> Router<AppState> {
    Router::new()
        // The literals, not `PATH`: tools/check-status-drift.py reads routes
        // by their literal path.
        .route("/transparency", get(page))
        .route("/transparency/", get(page))
        .layer(axum::middleware::from_fn_with_state(
            crate::middleware::rate_limit::LimitClass::PublicPage,
            crate::middleware::rate_limit::by_address,
        ))
}

/// `GET /transparency`.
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

    /// The file in the repository, read now, not through `include_bytes!`.
    fn file() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/static/transparency/index.html");
        String::from_utf8(std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))).expect("the page is UTF-8")
    }

    fn demo_file() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/static/demo/index.html");
        String::from_utf8(std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))).expect("the demo page is UTF-8")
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

    /// Standard base64 with padding, the encoding of a CSP hash source.
    fn base64_std(bytes: &[u8]) -> String {
        let mut text = occam_shared::crypto::base64url_encode(bytes).replace('-', "+").replace('_', "/");
        while !text.len().is_multiple_of(4) {
            text.push('=');
        }
        text
    }

    /// The contents of every bare `<tag>...</tag>` block, in order.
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

    fn sources<'a>(policy: &'a str, directive: &str) -> Vec<&'a str> {
        policy
            .split(';')
            .map(str::trim)
            .find_map(|d| d.strip_prefix(directive).filter(|s| s.is_empty() || s.starts_with(' ')))
            .unwrap_or_else(|| panic!("{directive} missing from {policy}"))
            .split_whitespace()
            .collect()
    }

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

    fn meta_policy(page: &str) -> &str {
        let marker = "<meta http-equiv=\"Content-Security-Policy\" content=\"";
        let start = page.find(marker).expect("the page carries its policy in a meta") + marker.len();
        let len = page[start..].find('"').expect("the meta's content closes");
        &page[start..start + len]
    }

    /// The region between the shared markers, the markers included.
    fn shared_region(page: &str) -> &str {
        named_region(page, "decision-plane bundle")
    }

    /// The region between the shared markers of `name`, the markers included.
    fn named_region<'a>(page: &'a str, name: &str) -> &'a str {
        let open = format!("  // >>> shared: {name} (");
        let close = format!("  // <<< shared: {name}\n");
        assert_eq!(page.matches(&open).count(), 1, "{name}: the opening marker, once");
        assert_eq!(page.matches(&close).count(), 1, "{name}: the closing marker, once");
        let start = page.find(&open).expect("opens");
        let end = page.find(&close).expect("closes") + close.len();
        assert!(start < end, "{name}: the markers in order");
        &page[start..end]
    }

    /// One shared region of the Labs look, by name, from the start of its
    /// opening marker's line to the end of its closing marker's line.
    fn labs_region<'a>(page: &'a str, name: &str) -> &'a str {
        let open = format!(">>> shared: {name} (");
        assert_eq!(page.matches(&open).count(), 1, "{name}: the opening marker, once");
        let closes: Vec<usize> = page
            .match_indices(&format!("<<< shared: {name}"))
            .filter(|(at, m)| page[at + m.len()..].starts_with([' ', '\n']))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(closes.len(), 1, "{name}: the closing marker, once");
        let start = page[..page.find(&open).expect("opens")].rfind('\n').map_or(0, |n| n + 1);
        let end = closes[0] + page[closes[0]..].find('\n').expect("the marker's line ends") + 1;
        assert!(start < end, "{name}: the markers in order");
        &page[start..end]
    }

    /// The Labs look is ONE design system: each region named in
    /// [`SHARED_LABS`] is the demo page's own bytes, in the block of the same
    /// kind (a style region in a `<style>`, a script region in the script of
    /// the same rank, markup in the bar), and this page calls its switches.
    #[test]
    fn the_labs_regions_are_the_demo_pages_byte_for_byte() {
        let page = file();
        let demo = demo_file();
        for name in SHARED_LABS {
            let mine = labs_region(&page, name);
            assert_eq!(mine, labs_region(&demo, name), "{name} differs from the demo page's: copy it again, byte for byte");
            assert!(mine.len() > 80, "{name} is nearly empty");
        }
        let styles = blocks(&page, "style");
        assert!(styles[0].contains(labs_region(&page, "Labs base")), "the base in the first style block");
        for name in ["Labs palette and bar", "Labs hero", "Labs bar link"] {
            assert!(styles[1].contains(labs_region(&page, name)), "{name} in the second style block");
        }
        let scripts = blocks(&page, "script");
        for name in ["Labs setLang", "Labs switches"] {
            assert!(scripts[1].contains(labs_region(&page, name)), "{name} in the DOM script");
        }
        let bar = &page[page.find("<header class=\"top\"").expect("the bar")..page.find("</header>").expect("the bar closes")];
        for name in ["Labs lockup", "Labs tools"] {
            assert!(bar.contains(labs_region(&page, name)), "{name} in the bar");
        }
        for name in FORMER_SHARED_LABS {
            let marker = format!("shared: {name} (");
            assert!(!page.contains(&marker) && !demo.contains(&marker), "{name}: a shared marker left behind");
        }
        assert!(labs_region(&page, "Labs base").contains("@font-face { font-family: \"Source Sans 3\""));
        assert!(labs_region(&page, "Labs base").contains("@font-face { font-family: \"JetBrains Mono\""));
        // English by default here, French on the demo page (2026-11-01): each page's own line.
        assert_eq!(scripts[0].matches("var DEFAULT_LANG = \"en\";").count(), 1, "this page opens in English");
        assert_eq!(blocks(&demo, "script")[0].matches("var DEFAULT_LANG = \"fr\";").count(), 1, "the demo page stays French");
        assert!(!page.contains("shared: Labs default language") && !demo.contains("shared: Labs default language"));
        assert!(scripts[1].contains("setLang(T.DEFAULT_LANG);"), "the page opens in its default"); 
        assert!(scripts[0].contains("DEFAULT_LANG: DEFAULT_LANG"), "the default exported");
    }

    /// The bar of each page between `<header class="top"` and `</header>`.
    fn bar_of(page: &str) -> &str {
        &page[page.find("<header class=\"top\"").expect("the bar")..page.find("</header>").expect("the bar closes")]
    }

    /// The two public pages stand apart (2026-11-01, the user's decision):
    /// /transparency is no tab of the demo. The demo page's bar has its own
    /// two tabs, Demo and Architecture, and a link to /transparency outside
    /// them, in a new tab with `rel="noopener"`; this page's bar has no
    /// navigation at all, its name and region, and one plain link to the demo,
    /// in a new tab too.
    #[test]
    fn each_page_has_its_own_bar_and_links_the_other_in_a_new_tab() {
        let page = file();
        let demo = demo_file();
        // this page: no tab, no navigation logic, its own name and region, the demo a link in a new tab
        let bar = bar_of(&page);
        assert!(bar.starts_with("<header class=\"top\"><div class=\"bar\">"), "this page marks no tab");
        for gone in ["<nav", "id=\"nav-", "data-nav=", "class=\"tabs\""] {
            assert!(!bar.contains(gone), "this page's bar carries {gone:?}: the demo's tabs again");
        }
        for gone in ["function markNav(", "function navHrefs(", "function tabFromFragment(", "copyNavHrefs"] {
            assert!(!page.contains(gone), "this page carries {gone:?}: the demo's navigation again");
        }
        assert!(bar.contains("<p class=\"bar-title\"><span class=\"en\">Transparency</span><span class=\"fr\">Transparence</span><span class=\"bar-region\" id=\"bar-reg\" hidden><span class=\"en\">Region: </span><span class=\"fr\">Région&nbsp;: </span><span id=\"bar-region\"></span></span></p>"));
        assert!(blocks(&page, "script")[1].contains("$(\"bar-region\").textContent = region || \"\";"), "the region in the bar");
        assert!(bar.contains("<a class=\"bar-ext\" id=\"bar-demo\" href=\"/demo\" target=\"_blank\" rel=\"noopener\">"), "the demo, a link in a new tab");
        assert_eq!(bar.matches("<a ").count(), 1, "one link in this page's bar");
        // the demo page: its two tabs, then the link to /transparency outside them, in a new tab
        let dbar = bar_of(&demo);
        assert!(dbar.starts_with("<header class=\"top\" data-current=\"demo\">"), "the demo's tab shown before any script");
        let nav = &dbar[dbar.find("<nav class=\"tabs\"").expect("the demo's tabs")..dbar.find("</nav>").expect("the tabs close")];
        let tabs: Vec<&str> = nav.match_indices("<a id=\"").map(|(at, _)| &nav[at + 7..at + 7 + nav[at + 7..].find('"').expect("an id")]).collect();
        assert_eq!(tabs, ["nav-demo", "nav-arch"], "the demo's two tabs, Transparency no longer among them");
        assert!(nav.contains("<a id=\"nav-demo\" data-nav=\"demo\" href=\"/demo\">") && nav.contains("<a id=\"nav-arch\" data-nav=\"arch\" href=\"/demo#architecture\">"));
        assert!(!dbar.contains("nav-transparency") && !dbar.contains("data-nav=\"transparency\""), "Transparency a tab again");
        let ext = "<a class=\"bar-ext\" id=\"bar-transparency\" href=\"/transparency\" target=\"_blank\" rel=\"noopener\">";
        assert_eq!(dbar.matches(ext).count(), 1, "the link to /transparency, in a new tab, once");
        assert!(dbar.find(ext).expect("the link") > dbar.find("</nav>").expect("the tabs close"), "the link inside the tabs");
        for b in [bar, dbar] {
            assert!(b.contains("<svg class=\"ext-mark\" aria-hidden=\"true\""), "the external-link mark");
            assert!(b.contains("(opens in a new tab)") && b.contains("(s'ouvre dans un nouvel onglet)"), "the new tab said to a screen reader");
        }
        let demo_dom = blocks(&demo, "script")[1];
        assert!(demo_dom.contains("[\"demo\", \"arch\"].forEach(function (n) {"), "markNav marks the two tabs");
        assert!(demo_dom.contains("$(\"bar-transparency\").setAttribute(\"href\", hrefs.transparency);"), "the link carries the reference");
        assert!(demo_dom.contains("markNav(t, OccamDemo.navHrefs(location.hash));"), "the demo page marks its tab");
        assert!(demo_dom.contains("tab(OccamDemo.tabFromFragment(location.hash));"), "the demo page opens the tab its fragment names");
    }

    /// A bucket's folder is never a link (the user's report of 2026-11-01:
    /// OVHcloud's Object Storage keeps listings private, so a folder answers
    /// AccessDenied while each object answers 200). Both pages link the files
    /// themselves; the base address is shown as text, for tools, with the
    /// shared `FOLDER_NOTE`; and this page's `link()` writes text for any
    /// address `linkable` refuses.
    #[test]
    fn no_bucket_folder_is_offered_as_a_link() {
        let page = file();
        let demo = demo_file();
        let region = shared_region(&page);
        for s in ["var FOLDER_NOTE = [", "function linkable(href) {", "AccessDenied", "cannot be listed", "ne peuvent pas être listés"] {
            assert!(region.contains(s), "the shared region lacks {s:?}");
        }
        for p in [&page, &demo] {
            assert!(!p.contains("href=\"https://occam-storage"), "a static link into the bucket");
        }
        let dom = blocks(&page, "script")[1];
        assert!(dom.contains("    if (!T.linkable(href)) return code(text);\n"), "link() guards nothing");
        for folder in ["link(b.url,", "link(named.url,", "link(r.url,", "link(base,", "link(T.RELEASE_LOG_ORIGIN"] {
            assert!(!dom.contains(folder), "a folder given to link(): {folder}");
        }
        for base in ["baseAddress(b.url)", "baseAddress(named.url)", "baseAddress(r.url)"] {
            assert!(dom.contains(base), "{base}: a base address not said as one");
        }
        assert!(dom.contains("n.appendChild(bi(T.FOLDER_NOTE[0], T.FOLDER_NOTE[1]));"));
        let demo_dom = blocks(&demo, "script")[1];
        assert!(!demo_dom.contains("<a href=\\\"\" + esc(b.url) + \"\\\""), "the demo page links the bucket's folder");
        for s in ["esc(b.url + \"manifest.json\")", "esc(b.url + \"SHA256SUMS\")",
            "\"<code>\" + esc(b.url) + \"</code><br>\" + bi(esc(OccamVerify.FOLDER_NOTE[0]), esc(OccamVerify.FOLDER_NOTE[1]))"] {
            assert!(demo_dom.contains(s), "the demo page's bundle rows lack {s}");
        }
    }

    /// The customer key mode said as what it does, in both languages, with no
    /// observation log (the user's request of 2026-11-03), never "not yet run".
    #[test]
    fn the_customer_key_mode_is_said_as_what_it_does() {
        let page = file();
        // Since 2026-11-04 one table of proofs, the key modes its columns: the
        // customer mode is said in the operator's row.
        let row = &page[page.find("<tr><th scope=\"row\"><span class=\"en\">The operator cannot read the keys and secrets").expect("the row")..];
        let row = &row[..row.find("</tr>").expect("the row closes")];
        assert!(row.contains("With the releaser stopped, no key is handed over and the disks stay locked")
            && row.contains("Le releaser arrêté, aucune clé n'est remise et les disques restent fermés"), "{row}");
        for stale in ["not yet run", "pas encore lancé", "never run", "jamais lancé", "Observed", "Observé"] {
            assert!(!row.contains(stale), "the row still says {stale:?}");
        }
    }

    /// What `GET /transparency` and `GET /transparency/` answer is the
    /// committed file, byte for byte.
    #[tokio::test]
    async fn the_served_bytes_are_the_file() {
        let want = occam_shared::crypto::sha256(file().as_bytes());
        for path in [PATH, "/transparency/"] {
            let (status, _, body) = get(path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(occam_shared::crypto::sha256(&body), want, "{path} serves other bytes than the file");
        }
    }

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
        let directives: Vec<&str> = CSP.split("; ").map(|d| d.split(' ').next().unwrap_or_default()).collect();
        assert_eq!(
            directives,
            ["default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "base-uri", "form-action", "frame-ancestors"]
        );
        assert_eq!(sources(&policy, "default-src"), ["'none'"]);
        assert_eq!(sources(&policy, "img-src"), ["data:"]);
        assert_eq!(sources(&policy, "font-src"), ["data:"]);
        // this origin, and the release log's bucket (the one origin the page's
        // RELEASE_LOG_ORIGIN names, read only when the bucket answers CORS)
        assert_eq!(sources(&policy, "connect-src"), ["'self'", RELEASE_LOG_ORIGIN]);
        let page = file();
        assert!(page.contains(&format!("var RELEASE_LOG_ORIGIN = \"{RELEASE_LOG_ORIGIN}\";")), "the page reads another origin than its policy admits");
        assert_eq!(sources(&policy, "frame-ancestors"), ["'none'"]);
        assert!(headers.get(header::SET_COOKIE).is_none(), "the page sets no cookie");
    }

    #[test]
    fn the_csp_hashes_are_those_of_the_inline_blocks() {
        let page = file();
        let problems = hash_problems(&page, CSP);
        assert!(problems.is_empty(), "rewrite CSP in rest/transparency_page.rs and the page's meta: {problems:#?}");
        assert_eq!(blocks(&page, "script").len(), 2);
        assert_eq!(blocks(&page, "style").len(), 2);
    }

    /// The check above refuses a hash altered by one character.
    #[test]
    fn an_altered_hash_is_refused() {
        let page = file();
        let hash_at = CSP.find("'sha256-").expect("a hash") + "'sha256-".len();
        let mut altered = CSP.to_owned();
        let was = altered.as_bytes()[hash_at];
        altered.replace_range(hash_at..=hash_at, if was == b'A' { "B" } else { "A" });
        assert!(!hash_problems(&page, &altered).is_empty(), "an altered hash was admitted");
    }

    /// The policy the page carries for a saved copy is the header's, without
    /// `frame-ancestors` (a `<meta>` cannot set it).
    #[test]
    fn the_page_carries_the_same_policy_for_its_saved_copy() {
        let page = file();
        let without_frames: Vec<&str> = CSP.split("; ").filter(|d| !d.starts_with("frame-ancestors")).collect();
        assert_eq!(meta_policy(&page), without_frames.join("; "));
    }

    /// The decision plane's bundle record is read by ONE set of functions,
    /// the demo page's: the page carries them byte for byte, between the same
    /// markers, and calls them.
    #[test]
    fn the_shared_region_is_the_demo_pages_byte_for_byte() {
        let page = file();
        let demo = demo_file();
        let mine = shared_region(&page);
        let theirs = shared_region(&demo);
        assert_eq!(mine, theirs, "the shared region differs from the demo page's: copy it again, byte for byte");
        for f in [
            "function bundleRecord(",
            "function judgeBundle(",
            "function judgeNewestBundle(",
            "function referenceFromFragment(",
            "function bundleCommand(",
        ] {
            assert!(mine.contains(f), "{f} is not in the shared region");
            assert_eq!(page.matches(f).count(), 1, "{f} defined outside the shared region");
        }
        let script = blocks(&page, "script")[1];
        for call in [
            "T.judgeBundle(bundleAnswer.status, bundleAnswer.json, ref)",
            "T.judgeNewestBundle(bundleAnswer.status, bundleAnswer.json, ref)",
            "getJson(\"/.well-known/decision-plane-bundle?latest=1\")",
            "T.referenceFromFragment(location.hash)",
        ] {
            assert!(script.contains(call), "the DOM does not call {call}");
        }
    }

    /// The release log is read by ONE set of functions, this page's (DEMO-4,
    /// 2026-12-12): the demo page carries them byte for byte, between the same
    /// markers, in its first script, and judges the oCCAM verifier's
    /// measurement with them.
    #[test]
    fn the_release_log_region_is_the_demo_pages_byte_for_byte() {
        let page = file();
        let demo = demo_file();
        let mine = named_region(&page, "release log");
        assert_eq!(mine, named_region(&demo, "release log"), "the release log region differs from the demo page's: copy it again, byte for byte");
        for f in [
            "function fetchReleaseLog(",
            "function readReleaseLog(",
            "function verifyStatement(",
            "function verifyHead(",
            "function entriesNaming(",
            "function isRetired(",
            "function releaseKeyIdFromFragment(",
        ] {
            assert!(mine.contains(f), "{f} is not in the release log region");
            assert_eq!(page.matches(f).count(), 1, "{f} defined outside the region here");
            assert_eq!(demo.matches(f).count(), 1, "{f} defined outside the region in the demo page");
        }
        assert!(blocks(&page, "script")[0].contains(mine), "here, the region is in the first script");
        assert!(blocks(&demo, "script")[0].contains(mine), "in the demo page, the region is in the first script");
        let dom = blocks(&demo, "script")[1];
        for call in [
            "OccamLog.fetchReleaseLog(lbase, getBytes)",
            "OccamLog.readReleaseLog(f, Date.now())",
            "OccamLog.releaseKeyIdFromFragment(location.hash)",
            "OccamLog.judgeDecisionPlane(current.map(function (g) { return g.facts.measurement; }), ref, logState())",
        ] {
            assert!(dom.contains(call), "the demo page's DOM does not call {call}");
        }
    }

    /// The page with every `data:` URI's payload taken out: the embedded
    /// fonts and the lockup's images are base64, whose letters spell words by
    /// chance.
    fn without_data_uris(page: &str) -> String {
        let mut out = String::with_capacity(page.len());
        let mut rest = page;
        while let Some(at) = rest.find(";base64,") {
            out.push_str(&rest[..at]);
            let after = &rest[at + ";base64,".len()..];
            let end = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')).unwrap_or(after.len());
            rest = &after[end..];
        }
        out.push_str(rest);
        out
    }

    /// No external resource, no inline handler or style attribute, no
    /// storage at all (the demo page's switches keep nothing), an image only
    /// as `data:` inside the shared lockup, no internal server, private
    /// address or node id.
    #[test]
    fn the_page_loads_nothing_and_keeps_nothing() {
        let page = file();
        for forbidden in [
            "<link", "<iframe", "<object", "<embed", "@import", "url(http", "src=\"http", "src=\"//",
            " style=\"", "javascript:", "document.cookie", "localStorage", "sessionStorage", "indexedDB", "eval(", "new Function",
            "unsafe-inline", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
        ] {
            assert!(!page.contains(forbidden), "the page contains {forbidden:?}");
        }
        let lockup = labs_region(&page, "Labs lockup");
        assert_eq!(page.matches("<img").count(), 2, "the lockup's two images, nothing else");
        assert_eq!(lockup.matches("<img class=\"lk lk-").count(), 2, "the images are the lockup's");
        assert_eq!(lockup.matches("src=\"data:image/svg+xml;base64,").count(), 2, "the lockup's images inline");
        let page = without_data_uris(&page);
        assert!(!page.split(['<', ' ', '\n']).any(|t| t.starts_with("on") && t.contains("=\"")), "an inline event handler");
        let allowed = ["http://www.w3.org/2000/svg", "https://&lt;domain&gt;", "https://<domain>", RELEASE_LOG_ORIGIN,
            // the release statement's type names (in-toto), never fetched
            "https://in-toto.io/Statement/v1", "https://occam.ovhcloud.com/release-statement/v1",
            // the two public repositories, named in the commands, never fetched;
            // never the internal `github.com/ovh/occam` itself
            "https://github.com/ovh/occam-sdk", "https://github.com/ovh/occam-transparency"];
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

    /// The page pins no measurement: no 48-byte value anywhere, the
    /// reference field empty, the reference read from the visitor or the
    /// URL's fragment.
    #[test]
    fn the_page_pins_no_measurement() {
        let page = without_data_uris(&file());
        let hex96 = page.split(|c: char| !c.is_ascii_hexdigit()).filter(|w| w.len() >= 64).count();
        assert_eq!(hex96, 0, "a digest written into the page");
        let at = page.find("<input id=\"ref\" ").expect("the reference field");
        let input = &page[at..at + page[at..].find('>').expect("the input closes")];
        assert!(input.contains("value=\"\""), "the field carries a value: {input}");
    }

    /// The wording rules this page adopts from the demo page's: nothing
    /// announced to come, no claim of production, every text in both
    /// languages.
    #[test]
    fn the_page_announces_nothing_and_says_everything_twice() {
        let page = file();
        let lower = without_data_uris(&page).to_lowercase();
        for word in ["soon", "upcoming", "bientôt", "prochainement", "à venir", "roadmap", "planned", "prévu", "production"] {
            assert!(!lower.contains(word), "the page says {word:?}");
        }
        let en = page.matches("class=\"en\"").count();
        let fr = page.matches("class=\"fr\"").count();
        assert!(en > 100, "{en}");
        assert_eq!(en, fr, "a text in one language only: {en} en, {fr} fr");
        assert!(
            page.starts_with("<!doctype html>\n<html lang=\"en\" data-lang=\"en\" data-theme=\"dark\">"),
            "English and dark by default (2026-11-01)"
        );
    }

    /// The diagram's labels are the state of 2026-10-31: the reproducible
    /// archive (observed at that day's deploy: the archive in service equal
    /// to the rebuild from the commit), the launch bundle, the measurement,
    /// the report, the key, the verdicts and the release log (its key made,
    /// its first entry published in the bucket by after-deploy, read and
    /// verified by the page) LIVE; nothing NOT YET. A change of state is an
    /// edit of the page (which moves the decision plane's measurement).
    #[test]
    fn the_diagram_marks_what_is_live_and_what_is_not() {
        let page = file();
        let svg_start = page.find("<svg id=\"svg-tp\"").expect("the diagram");
        let svg = &page[svg_start..svg_start + page[svg_start..].find("</svg>").expect("closes")];
        assert_eq!(svg.matches("data-state=\"live\"").count(), 7);
        assert_eq!(svg.matches("data-state=\"notyet\"").count(), 0);
        for (label, state) in [("Reproducible build", "live"), ("Release log", "live"), ("Launch bundle", "live")] {
            let at = svg.find(&format!("<tspan class=\"en\">{label}</tspan>")).unwrap_or_else(|| panic!("{label}"));
            let node = svg[..at].rfind("data-state=\"").expect("a node before the label");
            assert!(svg[node..].starts_with(&format!("data-state=\"{state}\"")), "{label} is not {state}");
        }
        assert!(svg.contains("/.well-known/decision-plane-bundle") && svg.contains("/.well-known/signer-evidence"));
    }

    /// The discovery document the page's bulletins section is tested and
    /// rendered on (`demo-tests/fixtures/discovery-tcb-baseline-r2.json`,
    /// TCB-POSTURE Q12) is this build's: its `tcb_baseline` is
    /// `tcb_baseline_document()` value for value (the embedded baseline,
    /// revision 2, with its right firmware), its `snp_tcb_floor` the one
    /// `snp_tcb_floor_of` writes for its configured text, and each guest's
    /// posture a `TcbPosture` read and written back unchanged. A baseline
    /// revision fails this test until the fixture is written again.
    #[test]
    fn the_bulletins_fixture_is_the_discovery_documents_shape() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/demo-tests/fixtures/discovery-tcb-baseline-r2.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))).expect("the fixture is JSON");
        assert_eq!(doc["tcb_baseline"], crate::rest::well_known::tcb_baseline_document(), "the fixture's tcb_baseline");
        let configured = doc["snp_tcb_floor"]["configured"].as_str().expect("a configured floor");
        assert_eq!(doc["snp_tcb_floor"], crate::rest::well_known::snp_tcb_floor_of(Some(configured)), "the fixture's snp_tcb_floor");
        let guests = doc["decision_plane_tcb_posture"]["guests"].as_array().expect("guests");
        assert_eq!(guests.len(), 2, "the fixture's two guests");
        for g in guests {
            let p: occam_shared::tcb_baseline::TcbPosture =
                serde_json::from_value(g["tcb_posture"].clone()).expect("a guest's posture is a TcbPosture");
            assert_eq!(serde_json::to_value(&p).expect("serialises"), g["tcb_posture"], "a guest's posture written back");
            assert_eq!(p.baseline.as_ref().map(|b| b.digest.as_str()), doc["tcb_baseline"]["digest"].as_str(), "judged against the fixture's baseline");
        }
    }

    #[tokio::test]
    async fn the_201st_request_of_a_window_is_a_429() {
        let router = crate::build_router(crate::rest::tests::test_state());
        let peer = std::net::SocketAddr::from(([198, 51, 100, 207], 40000));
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
