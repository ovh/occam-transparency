//! The tenant's enrolment credential, read from its file (2026-10-05).
//!
//! The credential reaches the guest **outside** its measurement - the
//! installer's `--enrolment-credential-file`, cloud-init on the lab guest, a
//! credentials disk the guest's init extracts - into one path,
//! `OCCAM_ENROLMENT_CREDENTIAL_FILE` (default
//! `/etc/occam/enrolment.credential`). It is read once, at start-up, parsed
//! by `occam_shared::enrolment_credential::Credential::parse` (the one
//! reading of the format) and kept in memory; the agent proves possession at
//! each enrolment over the binding its quote commits to, and never sends the
//! key.
//!
//! # Who may own it (review of 2026-10-05)
//!
//! The agent refuses a file anyone else could read or replace:
//!
//! - owned by the agent's effective user, mode `0600` or narrower; or
//! - owned by root, group the agent's (effective or supplementary), mode
//!   `0640` or narrower - what a root-run installer or init writes for an
//!   agent running as `occam`.
//!
//! A file that does not exist is not an error: the agent enrols without a
//! credential, and the control plane decides (a tenant that requires one
//! refuses it, 403 `OCCAM_ERR_018`).

use occam_shared::enrolment_credential::Credential;

/// What reading the credential file came to.
#[derive(Debug)]
pub enum Loaded {
    /// No file at the path: enrol without a credential.
    Absent,
    /// The credential, parsed.
    Present(Credential),
}

/// Why a credential file present at the path is not used. Final: the agent
/// exits with `CREDENTIAL_REFUSED_EXIT_CODE`.
#[derive(Debug, PartialEq, Eq)]
pub struct Unusable(pub String);

impl std::fmt::Display for Unusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Read the credential at `path`.
///
/// # Errors
///
/// [`Unusable`] when a file is there and cannot be read, is owned or
/// readable more widely than the rules above allow, or does not parse.
pub fn load(path: &str) -> Result<Loaded, Unusable> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Loaded::Absent),
        Err(e) => return Err(Unusable(format!("{path}: {e}"))),
    };
    if !meta.is_file() {
        return Err(Unusable(format!("{path} is not a regular file")));
    }
    check_ownership(path, &meta)?;
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| Unusable(format!("{path}: {e}")))?,
    );
    Credential::parse(&text)
        .map(Loaded::Present)
        .map_err(|e| Unusable(format!("{path}: {e}")))
}

#[cfg(unix)]
fn check_ownership(path: &str, meta: &std::fs::Metadata) -> Result<(), Unusable> {
    use std::os::unix::fs::MetadataExt as _;
    let ids = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| process_ids(&s))
        .ok_or_else(|| Unusable("cannot read this process's user and groups from /proc/self/status".to_owned()))?;
    permission_problem(meta.uid(), meta.gid(), meta.mode(), &ids)
        .map_or(Ok(()), |why| Err(Unusable(format!("{path}: {why}"))))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps, reason = "the unix version can fail; this one has nothing to check")]
const fn check_ownership(_path: &str, _meta: &std::fs::Metadata) -> Result<(), Unusable> {
    Ok(())
}

/// The process's effective user and group, and its supplementary groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIds {
    /// Effective uid.
    pub euid: u32,
    /// Effective gid.
    pub egid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
}

/// The ids out of `/proc/self/status` (`Uid:` real effective saved fs,
/// `Gid:` likewise, `Groups:`), with no `unsafe` and no libc.
#[must_use]
pub fn process_ids(status: &str) -> Option<ProcessIds> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|rest| rest.split_whitespace().filter_map(|v| v.parse::<u32>().ok()).collect::<Vec<_>>())
    };
    let uid = field("Uid:")?;
    let gid = field("Gid:")?;
    Some(ProcessIds {
        euid: *uid.get(1)?,
        egid: *gid.get(1)?,
        groups: field("Groups:").unwrap_or_default(),
    })
}

/// Why a file owned `uid:gid` with `mode` may not hold this process's
/// credential, or `None` when it may. The rule of the module documentation.
#[must_use]
pub fn permission_problem(uid: u32, gid: u32, mode: u32, ids: &ProcessIds) -> Option<String> {
    let mode = mode & 0o7777;
    if uid == ids.euid {
        return (mode & 0o077 != 0)
            .then(|| format!("mode {mode:04o}: readable or writable by others than its owner; chmod 0600"));
    }
    let agent_group = gid == ids.egid || ids.groups.contains(&gid);
    if uid == 0 && agent_group {
        return (mode & 0o137 != 0).then(|| {
            format!("mode {mode:04o}: root-owned for the agent's group, it is 0640 at most (group read only)")
        });
    }
    Some(format!(
        "owned by {uid}:{gid}, neither this agent's user ({}) nor root with its group ({})",
        ids.euid, ids.egid
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tocc\nUid:\t998\t998\t998\t998\nGid:\t997\t997\t997\t997\nGroups:\t44 997 \n";

    fn occam() -> ProcessIds {
        process_ids(STATUS).expect("parses")
    }

    #[test]
    fn the_ids_are_read_from_proc_self_status() {
        assert_eq!(
            occam(),
            ProcessIds { euid: 998, egid: 997, groups: vec![44, 997] }
        );
        assert_eq!(process_ids("Name:\tx\n"), None);
    }

    /// Its own file at 0600, or root's for its group at 0640: read. Anything
    /// wider, or anyone else's: refused, saying why.
    #[test]
    fn only_the_agents_own_file_or_roots_for_its_group_is_read() {
        let ids = occam();
        assert_eq!(permission_problem(998, 997, 0o100_600, &ids), None);
        assert_eq!(permission_problem(998, 997, 0o400, &ids), None);
        assert!(permission_problem(998, 997, 0o640, &ids).is_some(), "group-readable own file");
        assert_eq!(permission_problem(0, 997, 0o640, &ids), None);
        assert_eq!(permission_problem(0, 44, 0o440, &ids), None, "a supplementary group");
        assert!(permission_problem(0, 997, 0o660, &ids).is_some(), "group-writable");
        assert!(permission_problem(0, 997, 0o644, &ids).is_some(), "world-readable");
        assert!(permission_problem(0, 0, 0o600, &ids).is_some(), "root's own, unreadable by occam");
        assert!(permission_problem(1000, 997, 0o600, &ids).is_some(), "another user's");
        let root = ProcessIds { euid: 0, egid: 0, groups: vec![] };
        assert_eq!(permission_problem(0, 0, 0o600, &root), None, "root reads its own 0600");
    }

    #[test]
    fn an_absent_file_is_not_an_error() {
        let path = std::env::temp_dir().join(format!("occam-no-credential-{}", uuid::Uuid::new_v4()));
        assert!(matches!(load(&path.to_string_lossy()), Ok(Loaded::Absent)));
    }
}
