//! A measured root filesystem - the `roothash=` token of a measured command
//! line, and what a policy that requires one decides.
//!
//! # Why this exists
//!
//! A SEV-SNP measurement of a measured direct boot covers OVMF, the VMSA
//! pages, and the kernel, initrd and command line through the kernel-hashes
//! table. A node whose root is checked by dm-verity is therefore measured
//! *including its root* as soon as the root hash is inside one of those - and
//! until 2026-09-25 the disk-bound node carried it in its initrd, where the
//! measurement covered it and nobody could read it back: the service is sent
//! the initrd's SHA-256, not the initrd.
//!
//! Moved to the command line, it can be read. The service is sent the command
//! line byte for byte, so it can check that the token is there, record the
//! root hash beside the measurement, and a policy can require that it was.
//!
//! # The token
//!
//! `roothash=<64 lowercase hex>`, one whitespace-separated token of the kernel
//! command line - the spelling systemd's veritysetup generator reads. Exactly
//! one: the guest's init (`deployment/snp/disk-bound-init.sh`) counts them and
//! halts on zero or two, and [`cmdline_carries`] refuses the same cases, so the
//! service never records a root hash the guest would not use.
//!
//! Tokens are split on space, tab and newline, which is busybox `sh`'s default
//! `IFS` - the splitting the init applies to `/proc/cmdline`. Splitting here on
//! a wider set (Rust's `split_ascii_whitespace` adds form feed and carriage
//! return) would let the two ends see different tokens in one string.
//!
//! # What this does not establish
//!
//! That the initrd enforces dm-verity with that hash. The service is sent the
//! initrd's SHA-256 and cannot open it. A token on the command line of an
//! image whose init ignores it is recorded exactly like one whose init obeys
//! it; what the measurement guarantees is that the token and the init are the
//! ones the tenant registered. Nor does it say anything about a writable
//! volume: `/data` of the disk-bound node is never in any measurement.
//!
//! Standalone - std only, no `crate::` sibling - so that
//! `tools/typecheck-no-linker.sh` can type-check it on the workstation.

/// The key of the command-line token.
pub const CMDLINE_KEY: &str = "roothash=";

/// Length of a root hash in hex characters: SHA-256, as `veritysetup format`
/// prints it by default.
pub const ROOT_HASH_HEX_LEN: usize = 64;

/// What `covers` says of a measured direct boot whose root hash was checked.
pub const COVERS_WITH_ROOT: &str = "OVMF, kernel, initrd, cmdline, VMSA, root filesystem (dm-verity)";

/// The refusal a policy that requires a measured root gives when the
/// whitelist row records none.
pub const NOT_ESTABLISHED: &str =
    "the measurement's root filesystem was not established as dm-verity-measured at registration";

/// How the refusal starts when the whitelist row's root hash could not be
/// read or did not verify.
///
/// The reason follows a colon. A constant so that `fail_code` classifies the
/// sentence this module writes (2026-10-06).
pub const NOT_VERIFIED: &str =
    "the measurement's root filesystem could not be established as dm-verity-measured";

/// Why a root hash, or a command line naming one, is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootHashError {
    /// Not 64 characters.
    Length(usize),
    /// A character that is not hexadecimal.
    NotHex,
    /// The command line carries no `roothash=` token.
    Absent,
    /// It carries more than one. The init refuses that, so the service does.
    Several(usize),
    /// It carries one, naming another value - or the right value in another
    /// case, which the init refuses.
    Different,
}

impl std::fmt::Display for RootHashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length(n) => write!(
                f,
                "root_hash must be {ROOT_HASH_HEX_LEN} hex characters, got {n}"
            ),
            Self::NotHex => f.write_str("root_hash is not hexadecimal"),
            Self::Absent => f.write_str(
                "root_hash was given and the cmdline carries no roothash= token: the root hash \
                 must be on the measured command line, where the guest's init reads it",
            ),
            Self::Several(n) => write!(
                f,
                "the cmdline carries {n} roothash= tokens; exactly one is required, and the \
                 guest's init refuses to boot with more"
            ),
            Self::Different => f.write_str(
                "the cmdline's roothash= token is not root_hash, in lowercase: the service records \
                 only the root hash the measured command line names",
            ),
        }
    }
}

impl std::error::Error for RootHashError {}

/// A root hash as the caller gave it, checked and lowercased.
///
/// Case-insensitive on input, lowercase on output: the stored form, and the
/// form the command line must carry.
///
/// # Errors
///
/// [`RootHashError::Length`] or [`RootHashError::NotHex`]. Surrounding
/// whitespace is trimmed first, as for every other digest this API takes.
pub fn parse_root_hash(value: &str) -> Result<String, RootHashError> {
    let value = value.trim();
    if value.len() != ROOT_HASH_HEX_LEN {
        return Err(RootHashError::Length(value.len()));
    }
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RootHashError::NotHex);
    }
    Ok(value.to_ascii_lowercase())
}

/// The command line's tokens, split the way busybox `sh` splits
/// `/proc/cmdline` with its default `IFS`.
fn tokens(cmdline: &str) -> impl Iterator<Item = &str> {
    cmdline
        .split([' ', '\t', '\n'])
        .filter(|t| !t.is_empty())
}

/// Whether `cmdline` carries exactly one `roothash=` token, and that it names
/// `root_hash` (already lowercase, from [`parse_root_hash`]).
///
/// # Errors
///
/// [`RootHashError::Absent`], [`RootHashError::Several`] or
/// [`RootHashError::Different`].
pub fn cmdline_carries(cmdline: &str, root_hash: &str) -> Result<(), RootHashError> {
    let found: Vec<&str> = tokens(cmdline)
        .filter_map(|t| t.strip_prefix(CMDLINE_KEY))
        .collect();
    match found.as_slice() {
        [] => Err(RootHashError::Absent),
        [one] if *one == root_hash => Ok(()),
        [_] => Err(RootHashError::Different),
        many => Err(RootHashError::Several(many.len())),
    }
}

/// What a policy decides about the measured root, given what the whitelist
/// lookup established.
///
/// `required` is the policy's `require_measured_root`. `established` is the
/// outcome of reading the tenant's whitelist row for the quote's measurement
/// and verifying it under gate 1: `Ok(Some(root_hash))` when the row records a
/// root hash its MAC covers, `Ok(None)` when it records none (or there is no
/// row), `Err` when it could not be read or did not verify.
///
/// `None` is "no objection"; `Some(reason)` is the `fail_reason`. A policy
/// that does not require it has no objection whatever the lookup said -
/// which is what keeps every existing policy's verdict unchanged.
#[must_use]
pub fn refusal<E: std::fmt::Display>(
    required: bool,
    established: &Result<Option<String>, E>,
) -> Option<String> {
    if !required {
        return None;
    }
    match established {
        Ok(Some(_)) => None,
        Ok(None) => Some(NOT_ESTABLISHED.to_owned()),
        Err(e) => Some(format!("{NOT_VERIFIED}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "2f1c0a9e8b7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3";

    #[test]
    fn a_root_hash_is_sixty_four_hex_characters_stored_lowercase() {
        assert_eq!(parse_root_hash(H).as_deref(), Ok(H));
        assert_eq!(parse_root_hash(&H.to_uppercase()).as_deref(), Ok(H));
        assert_eq!(parse_root_hash(&format!(" {H}\n")).as_deref(), Ok(H));
        assert_eq!(parse_root_hash(&H[..63]), Err(RootHashError::Length(63)));
        assert_eq!(parse_root_hash(""), Err(RootHashError::Length(0)));
        assert_eq!(
            parse_root_hash(&H.replace('a', "z")),
            Err(RootHashError::NotHex)
        );
    }

    #[test]
    fn the_cmdline_must_carry_exactly_that_token() {
        let good = format!("console=ttyS0 rdinit=/init panic=-1 roothash={H}");
        assert_eq!(cmdline_carries(&good, H), Ok(()));
        // Anywhere on the line, tab-separated too.
        assert_eq!(cmdline_carries(&format!("roothash={H}\tquiet"), H), Ok(()));

        assert_eq!(
            cmdline_carries("console=ttyS0 rdinit=/init", H),
            Err(RootHashError::Absent)
        );
        // Part of another token is not the token.
        assert_eq!(
            cmdline_carries(&format!("x.roothash={H}"), H),
            Err(RootHashError::Absent)
        );
        assert_eq!(
            cmdline_carries(&format!("roothash={H} roothash={H}"), H),
            Err(RootHashError::Several(2))
        );
        let other = H.replace('2', "3");
        assert_eq!(
            cmdline_carries(&format!("roothash={other}"), H),
            Err(RootHashError::Different)
        );
        // The init accepts lowercase only, so the service does too.
        assert_eq!(
            cmdline_carries(&format!("roothash={}", H.to_uppercase()), H),
            Err(RootHashError::Different)
        );
    }

    /// A carriage return is not a separator for busybox `sh`, so it is not one
    /// here: the token glued to the one before it is not a token the init
    /// would read.
    #[test]
    fn tokens_are_split_as_the_init_splits_them() {
        assert_eq!(
            cmdline_carries(&format!("quiet\rroothash={H}"), H),
            Err(RootHashError::Absent)
        );
    }

    #[test]
    fn a_policy_that_requires_it_passes_only_with_an_established_root() {
        let with: Result<Option<String>, String> = Ok(Some(H.to_owned()));
        let without: Result<Option<String>, String> = Ok(None);
        let broken: Result<Option<String>, String> = Err("row MAC does not match".to_owned());

        assert_eq!(refusal(true, &with), None);
        assert_eq!(refusal(true, &without).as_deref(), Some(NOT_ESTABLISHED));
        assert!(refusal(true, &broken).is_some_and(|r| r.contains("row MAC does not match")));
        assert_eq!(
            refusal(true, &broken).as_deref(),
            Some(format!("{NOT_VERIFIED}: row MAC does not match").as_str())
        );
    }

    #[test]
    fn a_policy_that_does_not_require_it_is_unaffected() {
        let without: Result<Option<String>, String> = Ok(None);
        let broken: Result<Option<String>, String> = Err("unreadable".to_owned());
        assert_eq!(refusal(false, &without), None);
        assert_eq!(refusal(false, &broken), None);
        assert_eq!(refusal(false, &Ok::<_, String>(Some(H.to_owned()))), None);
    }
}
