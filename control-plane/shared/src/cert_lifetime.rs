//! How long an agent certificate lives, and when it is renewed.
//!
//! # The problem this closes
//!
//! These numbers lived twice. The agent renewed when fewer than
//! `CERT_RENEWAL_THRESHOLD_SECS` remained (`cert_store.rs`, `2 * 3600`); the
//! control plane took its renewal branch when fewer than
//! `CERT_RENEWAL_WINDOW_SECS` remained (`enrollment.rs`, `2 * 3600`). Two
//! crates, two constants, no link - and renewal worked only because they
//! happened to be equal.
//!
//! Unequal, neither side reports anything useful:
//!
//! - **agent threshold > service window** - the agent asks early, the service
//!   does not consider the certificate near expiry, so it takes the
//!   duplicate-enrolment branch and answers `409 AlreadyEnrolled`. The agent
//!   retries every heartbeat and fails every time, until the service's own
//!   window finally opens. The logs show an agent enrolling repeatedly and a
//!   service refusing repeatedly, both behaving exactly as written.
//! - **agent threshold < service window** - renewal is merely late, and the
//!   certificate can expire between two heartbeats on a node that missed a
//!   few.
//!
//! This is the same shape as `enrolment_binding` and `attest_binding`: a value
//! both ends must agree on, so it is defined once and imported, never restated.
//!
//! # Why the TTL cannot simply be made short
//!
//! `enrollment-svc` refuses to start when `CERT_TTL_SECS <= RENEWAL_WINDOW`,
//! and the reason is not cosmetic. A certificate at or below the window is
//! "near expiry" from the moment it is issued, so every re-enrolment takes the
//! renewal branch - which runs *before* the MRENCLAVE whitelist check. The
//! whitelist is then permanently bypassed for any enclave that has enrolled
//! once, and duplicate detection never fires. That was found by a test which
//! could not produce a 409 with the one-hour TTL its fixture used.
//!
//! [`minimum_ttl_secs`] encodes the rule, so the guard and this reasoning stay
//! in one place too.
//!
//! # Why these values
//!
//! These values were chosen because the control plane had **no
//! per-certificate revocation**: issued agent certificates were recorded
//! nowhere, and `revocation_list` is keyed on `enclave_id`, which the old
//! certificate and its replacement both carry. So a superseded certificate
//! stayed usable until it expired, and the TTL *was* the only bound on that
//! exposure. It was 24 hours.
//!
//! That premise changed on 2026-09-19. Every issued leaf is now recorded in
//! `agent_certificates`, a specific certificate can be revoked, and the mTLS
//! path checks the serial - so a superseded certificate can be cut short
//! instead of waited out.
//!
//! **The values do not change, and the reason is worth stating.** The new
//! path has since been built and deployed (`POST /pki/certificates/{serial}/revoke`,
//! the serial check in api-gw's `middleware/revocation.rs`), but no revocation
//! of a live agent certificate has been run and dated - this sentence said
//! "not compiled, run or deployed" until 2026-09-24. Since 2026-09-24
//! `enrollment-svc` also revokes the enclave's previous certificates when it
//! re-issues one (`revoke_superseded_certificates`), so a superseded
//! certificate is refused at the mTLS serial check from the moment its
//! replacement is recorded. **Observed on the reference host on 2026-10-01**
//! (`24df51f`): the lab guest and the disk-bound node each renewed in place,
//! one new row in `agent_certificates` each and the previous certificate
//! revoked `superseded`. This sentence said "written, not built since
//! 2026-09-24, never run against a live agent" until 2026-10-05. The TTL is
//! therefore no longer the only measured bound on a superseded certificate;
//! it is left at four hours because nothing has asked for shorter, not
//! because the revocation is unproven.
//!
//! This paragraph asserted the old premise as present tense for a day after
//! it stopped being true. It is rewritten rather than deleted because the
//! numbers below are only defensible if the reasoning behind them is visible -
//! and a comment that quietly outlives its premise is how this repository
//! keeps finding things.
//!
//! The window was two hours against a 60-second heartbeat - 120 chances to
//! renew, for something that needs a handful. Thirty minutes is still 30
//! chances and lets the TTL come down to four hours, cutting the superseded
//! certificate's life by six.
//!
//! It is a bound, not a fix. The fix - certificate identity in the database
//! and revocation of the superseded one at renewal - is the paragraph above,
//! observed since 2026-10-01.

/// Remaining validity, in seconds, below which a certificate is renewed.
///
/// Read by the agent to decide when to re-enrol, and by `enrollment-svc` to
/// decide whether a re-enrolment is a renewal or a duplicate. Those two
/// decisions must be the same decision.
pub const RENEWAL_WINDOW_SECS: u32 = 30 * 60;

/// The shortest TTL that does not disable the MRENCLAVE whitelist.
///
/// Twice the window: a certificate must spend a meaningful part of its life
/// *not* renewable, or every re-enrolment takes the renewal branch and skips
/// the whitelist check. Twice is the smallest multiple for which "half its
/// life" is true.
#[must_use]
pub const fn minimum_ttl_secs() -> u32 {
    RENEWAL_WINDOW_SECS * 2
}

/// The TTL a certificate is actually issued with, for a requested one.
///
/// `requested` raised to [`minimum_ttl_secs`], never lowered. The one place
/// that rule is applied to a value: `enrollment-svc` passes a policy's
/// `cert_ttl_secs` through it before signing, and signs `notAfter` from its
/// answer, so the certificate, `agent_certificates.not_after`,
/// `enclaves.cert_expires_at` and the `cert_ttl` the agent schedules its
/// renewal from are one number. Until 2026-09-24 the last three followed the
/// policy while the certificate itself followed `CERT_TTL_SECS`.
#[must_use]
pub const fn effective_ttl_secs(requested: u32) -> u32 {
    let floor = minimum_ttl_secs();
    if requested < floor {
        floor
    } else {
        requested
    }
}

/// The default certificate TTL, in seconds, when `CERT_TTL_SECS` is unset.
///
/// Four hours. Comfortably above [`minimum_ttl_secs`], and an eighth of the
/// day-long certificate it replaces.
pub const DEFAULT_TTL_SECS: u32 = 4 * 3600;

/// Whether a certificate valid for `validity_secs` is due for renewal once
/// `elapsed_secs` have passed since it was asked for.
///
/// # Elapsed time, not the wall clock (2026-10-05, audit of 2026-10-03)
///
/// The agent decides with this, on a **monotonic** clock started when it sent
/// the enrolment request, and `validity_secs` read from the certificate it
/// got back ([`validity_secs`]): `notAfter − notBefore`, both written by the
/// control plane's clock. Neither its own wall clock nor the certificate's
/// `notAfter` compared with it enters the decision. A guest boots with
/// whatever time its firmware gives it and is corrected by NTP later, in a
/// step: an expiry computed as `now + ttl` before the step is wrong by the
/// step after it - renewed hours late when the clock was ahead and is set
/// back. A `notAfter` compared with a skewed clock is wrong by the skew. An
/// interval measured on one machine's monotonic clock is neither, and since
/// the clock is started *before* the request leaves, the agent's deadline
/// falls no later than the certificate's, by the round trip.
///
/// The control plane's own decision (`cert_near_expiry` in enrollment-svc)
/// compares the stored `notAfter` with its own clock, the clock that wrote
/// it, and is unaffected.
#[must_use]
pub fn renewal_due(validity_secs: u64, elapsed_secs: u64) -> bool {
    elapsed_secs.saturating_add(u64::from(RENEWAL_WINDOW_SECS)) >= validity_secs
}

/// `notAfter − notBefore` of a DER certificate, in seconds: how long the
/// certificate says it is valid, independent of any clock reading.
///
/// `None` for bytes that are not a certificate, or a validity that ends
/// before it starts.
#[must_use]
pub fn validity_secs(cert_der: &[u8]) -> Option<u64> {
    let (not_before, not_after) = validity_unix(cert_der)?;
    not_after.checked_sub(not_before)
}

/// `notBefore` and `notAfter` of a DER certificate, as Unix seconds.
///
/// What the agent compares with its own wall clock to *report* a skew - never
/// to decide when to renew (see [`renewal_due`]).
#[must_use]
pub fn validity_unix(cert_der: &[u8]) -> Option<(u64, u64)> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(cert_der).ok()?;
    let v = &cert.tbs_certificate().validity();
    Some((
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    ))
}

/// The default TTL survives the guard `enrollment-svc` applies at startup.
///
/// An anonymous const rather than a `#[test]`: every operand is a constant, so
/// there is nothing to run, and as a const this is checked on every build of
/// the crate - release included. That distinction stopped being academic on
/// 2026-09-17, when three separate pieces of test code turned out not to have
/// been compiled for several commits, because the deployment only runs
/// `cargo build --release` and that does not build test targets.
const _: () = {
    assert!(
        DEFAULT_TTL_SECS > minimum_ttl_secs(),
        "the built-in default would be rejected by enrollment-svc's own check"
    );

    // A window shorter than a few heartbeats leaves no room to renew. The
    // agent's default interval is 60 seconds and the control plane may
    // lengthen it; ten intervals is the floor, well under the thirty the
    // current value gives, so this catches a drastic change without failing
    // on a reasonable one.
    assert!(
        RENEWAL_WINDOW_SECS >= 60 * 10,
        "the renewal window is under ten heartbeats: an agent that misses a \
         couple has no second chance before its certificate expires"
    );

    // The floor is a floor: a request below it is raised to it, one at or
    // above it is left alone.
    assert!(effective_ttl_secs(0) == minimum_ttl_secs());
    assert!(effective_ttl_secs(minimum_ttl_secs() - 1) == minimum_ttl_secs());
    assert!(effective_ttl_secs(minimum_ttl_secs()) == minimum_ttl_secs());
    assert!(effective_ttl_secs(DEFAULT_TTL_SECS) == DEFAULT_TTL_SECS);
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Both sides of the window, and nothing before it: a certificate is not
    /// renewed on its first heartbeat, and is renewed inside its last window.
    #[test]
    fn renewal_is_due_inside_the_last_window_only() {
        let validity = u64::from(DEFAULT_TTL_SECS);
        let window = u64::from(RENEWAL_WINDOW_SECS);
        assert!(!renewal_due(validity, 0), "renewed the moment it was issued");
        assert!(!renewal_due(validity, validity - window - 1));
        assert!(renewal_due(validity, validity - window));
        assert!(renewal_due(validity, validity - 1));
        // Past its end: still due, never an overflow.
        assert!(renewal_due(validity, u64::MAX));
    }

    /// The validity is read from the certificate's two dates, so a
    /// certificate whose dates are years from this machine's clock - a guest
    /// whose clock is wrong - reports its true length.
    #[test]
    fn the_validity_is_the_certificates_own_length() {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(vec!["agent".to_owned()]).expect("params");
        params.not_before = rcgen::date_time_ymd(2001, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 2);
        let cert = params.self_signed(&key).expect("certificate");

        assert_eq!(validity_secs(cert.der()), Some(86_400));
        let (nb, na) = validity_unix(cert.der()).expect("dates");
        assert_eq!(nb, 978_307_200, "2001-01-01T00:00:00Z");
        assert_eq!(na - nb, 86_400);
    }

    #[test]
    fn bytes_that_are_not_a_certificate_have_no_validity() {
        assert_eq!(validity_secs(&[]), None);
        assert_eq!(validity_secs(&[0x30, 0x03, 0x02, 0x01, 0x01]), None);
    }
}
