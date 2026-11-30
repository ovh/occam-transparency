//! The GPUs' ready state set through the root helper `occam-gpu-ready`
//! (B300-READY, written 2026-10-22).
//!
//! # Why
//!
//! On the HGX B300 TD on 2026-10-22 the first composite attestations passed,
//! then every call of `nvmlSystemSetConfComputeGpusReadyState` by the agent
//! answered `NVML_ERROR_NO_PERMISSION` (4): the agent runs as
//! `occam:occamgrp` with `CAP_DAC_OVERRIDE` alone, by design, and the
//! driver's control behind that call is a privileged one. Read in NVIDIA's
//! open kernel modules (open-gpu-kernel-modules, main at 615.78.08, read on
//! 2026-10-22; the TD's 595.58.03 not read): the control
//! `NV_CONF_COMPUTE_CTRL_CMD_SYSTEM_SET_GPUS_STATE` (`0xcb330105`) carries
//! `RMCTRL_FLAGS_PRIVILEGED` (`g_conf_compute_api_nvoc.c`, flags `0x4u`;
//! `rmapi/control.h`), which `rmControlValidateClientPrivilegeAccess`
//! (`rmapi/control.c`) admits from user mode only at
//! `RS_PRIV_LEVEL_USER_ROOT`, given when `osIsAdministrator()` (unix
//! `escape.c`), that is `capable(CAP_SYS_ADMIN)` (`nv-linux.h`,
//! `NV_IS_SUSER`). So a capability suffices, not uid 0; `nvml.h` itself says
//! nothing of a permission for this call. The agent is never given
//! `CAP_SYS_ADMIN`: it asks a root oneshot instead.
//!
//! # How
//!
//! The agent writes a request, one line of 32 random lowercase hex
//! characters, at `/run/occam/gpu-ready/request`, in a directory it creates
//! `0700` under its own runtime directory, so that only it (and root) can
//! ask; written beside it and renamed, so that the helper never reads half
//! a line. `occam-gpu-ready.path` (`PathChanged=`) starts
//! `occam-gpu-ready.service`, which runs `nvidia-smi conf-compute -srs 1`
//! (accepting, never 0, AI-DRV-03) and answers `<tag> ok` or
//! `<tag> error: <text>` in root's own directory, `/run/occam-gpu-ready/result`,
//! written whole by a rename, the tag the SHA-256 of the request's line
//! ([`tag_of`]): root never publishes what it read. The agent waits for the
//! answer naming its tag (an older answer names another and is ignored),
//! [`WAIT`] at most, then
//! its caller reads the state back through NVML and requires 1. The helper
//! decides nothing: the request is written only where the agent called the
//! setter before (after the first passing result that carried every
//! declared GPU's evidence, B300-16b), and the retry bound is the loop's.
//! A request written while the oneshot still runs starts nothing (systemd
//! merges the start into the running job): the agent writes one request per
//! attempt, and its attempts are minutes apart.
//!
//! # What it is not
//!
//! Never run on a TD: the helper, its units and this module were written on
//! 2026-10-22 and tested against a simulated helper (here) and the script
//! against a fake `nvidia-smi` (`tools/test-gpu-ready-helper.sh`).

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The helper the agent's package and a GPU image install. Its presence is
/// what makes the agent ask it rather than call NVML's setter itself.
pub const HELPER: &str = "/usr/lib/occam/occam-gpu-ready";
/// The agent's request directory, under its `RuntimeDirectory=occam`.
pub const REQUEST_DIR: &str = "/run/occam/gpu-ready";
/// The helper's answer, in its own `RuntimeDirectory=occam-gpu-ready`.
pub const RESULT: &str = "/run/occam-gpu-ready/result";
/// How long the agent waits for an answer: half the unit's own bound
/// (`TimeoutStartSec=60`); a missing answer is an attempt failed, retried by
/// the loop within B300-16b's bound.
pub const WAIT: Duration = Duration::from_secs(30);
/// Between two reads of the answer.
const POLL: Duration = Duration::from_millis(250);
/// The longest answer read: the helper writes at most about 360 bytes.
const MAX_ANSWER: usize = 4096;

/// Where the helper and its two files are, and how long to wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyHelper {
    helper: PathBuf,
    request_dir: PathBuf,
    result: PathBuf,
    wait: Duration,
}

impl ReadyHelper {
    /// The installed paths.
    #[must_use]
    pub fn production() -> Self {
        Self {
            helper: PathBuf::from(HELPER),
            request_dir: PathBuf::from(REQUEST_DIR),
            result: PathBuf::from(RESULT),
            wait: WAIT,
        }
    }

    /// The same layout under `root`, for the tests.
    #[cfg(test)]
    pub fn under(root: &Path, wait: Duration) -> Self {
        Self {
            helper: root.join("usr-lib-occam/occam-gpu-ready"),
            request_dir: root.join("run-occam/gpu-ready"),
            result: root.join("run-occam-gpu-ready/result"),
            wait,
        }
    }

    /// The helper's path, for the journal.
    #[must_use]
    pub fn helper(&self) -> &Path {
        &self.helper
    }

    /// The request's path.
    #[must_use]
    pub fn request_path(&self) -> PathBuf {
        self.request_dir.join("request")
    }

    /// The answer's path.
    #[cfg(test)]
    pub fn result_path(&self) -> &Path {
        &self.result
    }

    /// Whether the helper is installed (a regular file at its path).
    #[must_use]
    pub fn installed(&self) -> bool {
        std::fs::symlink_metadata(&self.helper).is_ok_and(|m| m.is_file())
    }

    /// Ask the helper to set the ready state, and wait for its answer.
    ///
    /// # Errors
    ///
    /// The request directory or file could not be written, the helper
    /// answered an error (its text), or did not answer within the wait.
    pub async fn request(&self) -> Result<(), String> {
        self.prepare_dir().await?;
        let id = new_id();
        let request = self.request_path();
        // Written whole beside it, then renamed: `PathChanged=` fires when
        // `request` appears (systemd 255's path.c, path_check_good: an
        // existence change), so a file created in place could start the
        // helper before its line is written.
        let staged = self.request_dir.join("request.tmp");
        tokio::fs::write(&staged, format!("{id}\n"))
            .await
            .map_err(|e| format!("the request could not be written to {}: {e}", staged.display()))?;
        tokio::fs::rename(&staged, &request)
            .await
            .map_err(|e| format!("the request could not be renamed to {}: {e}", request.display()))?;
        let tag = tag_of(&id);
        let deadline = tokio::time::Instant::now() + self.wait;
        loop {
            if let Some(answer) = self.read_answer(&tag).await {
                return answer;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(POLL).await;
        }
        Err(format!(
            "occam-gpu-ready did not answer request {id} within {} s at {}: is occam-gpu-ready.path \
             enabled (`systemctl enable --now occam-gpu-ready.path`)?",
            self.wait.as_secs(),
            self.result.display()
        ))
    }

    /// The request directory, `0700`, created if absent; refused when the
    /// path is anything but a directory (a symbolic link included).
    async fn prepare_dir(&self) -> Result<(), String> {
        match tokio::fs::symlink_metadata(&self.request_dir).await {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(format!("{} exists and is not a directory", self.request_dir.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => tokio::fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.request_dir)
                .await
                .map_err(|e| format!("{} could not be created: {e}", self.request_dir.display())),
            Err(e) => Err(format!("{} could not be read: {e}", self.request_dir.display())),
        }
    }

    /// The answer to the request tagged `tag`, when there is one; `None`
    /// while there is none.
    async fn read_answer(&self, tag: &str) -> Option<Result<(), String>> {
        match tokio::fs::read(&self.result).await {
            Ok(bytes) if bytes.len() > MAX_ANSWER => {
                Some(Err(format!("{} holds {} bytes, more than an answer", self.result.display(), bytes.len())))
            }
            Ok(bytes) => answer_of(&String::from_utf8_lossy(&bytes), tag),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(Err(format!("{} could not be read: {e}", self.result.display()))),
        }
    }
}

/// 32 random lowercase hex characters.
fn new_id() -> String {
    rand::random::<[u8; 16]>().iter().fold(String::with_capacity(32), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The tag the helper answers a request under: the SHA-256 of its line
/// (the id, without its end of line), lowercase hex. The helper never
/// publishes what it read, only this.
#[must_use]
pub fn tag_of(id: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(id.as_bytes()).iter().fold(String::with_capacity(64), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// What an answer says of the request tagged `tag`: `None` when it is
/// incomplete (no end of line) or names another request (an older one),
/// else the helper's verdict.
fn answer_of(text: &str, tag: &str) -> Option<Result<(), String>> {
    let line = text.split_once('\n')?.0;
    let (named, said) = line.split_once(' ')?;
    if named != tag {
        return None;
    }
    if said == "ok" {
        return Some(Ok(()));
    }
    Some(Err(said.strip_prefix("error: ").map_or_else(
        || format!("an answer the agent cannot read: {said:?}"),
        str::to_owned,
    )))
}

#[cfg(test)]
pub mod test_doubles {
    //! A helper that answers as the script does, run as a task.

    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::ReadyHelper;

    /// A temporary root, removed when dropped.
    pub struct Root(PathBuf);

    impl Root {
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The helper's layout under a fresh temporary root, both runtime
    /// directories made (systemd's, in a real system).
    pub fn layout(wait_ms: u64) -> (Root, ReadyHelper) {
        let root = Root(std::env::temp_dir().join(format!("occam-gpu-ready-{}", uuid::Uuid::new_v4().simple())));
        let helper = ReadyHelper::under(root.path(), Duration::from_millis(wait_ms));
        std::fs::create_dir_all(root.path().join("run-occam")).expect("the agent's runtime directory");
        std::fs::create_dir_all(root.path().join("run-occam-gpu-ready")).expect("the helper's");
        (root, helper)
    }

    /// What the simulated helper does with a request.
    pub enum Act {
        /// Run this, then answer `ok`.
        Ok(Box<dyn FnOnce() + Send>),
        /// Answer this error.
        Error(&'static str),
        /// Answer nothing.
        Silent,
    }

    /// Wait for one request, 5 s at most (then give up, answering
    /// nothing), then act; the answer written whole by a rename under the
    /// request's tag, as the script writes it.
    pub fn spawn(helper: &ReadyHelper, act: Act) -> tokio::task::JoinHandle<()> {
        let request = helper.request_path();
        let result = helper.result_path().to_path_buf();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let id = loop {
                if let Ok(text) = tokio::fs::read_to_string(&request).await {
                    if let Some(id) = text.strip_suffix('\n') {
                        break id.to_owned();
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let said = match act {
                Act::Ok(run) => {
                    tokio::task::spawn_blocking(run).await.expect("the helper's action");
                    "ok".to_owned()
                }
                Act::Error(text) => format!("error: {text}"),
                Act::Silent => return,
            };
            let tmp = result.with_extension("tmp");
            tokio::fs::write(&tmp, format!("{} {said}\n", super::tag_of(&id))).await.expect("the answer");
            tokio::fs::rename(&tmp, &result).await.expect("the answer renamed");
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::test_doubles::{layout, spawn, Act};
    use super::*;

    /// The production paths are the ones the units and the script name.
    #[test]
    fn the_production_paths_are_the_units_and_the_script_s() {
        let script = include_str!("../pkg/gpu-ready/occam-gpu-ready");
        let path_unit = include_str!("../pkg/gpu-ready/occam-gpu-ready.path");
        let service = include_str!("../pkg/gpu-ready/occam-gpu-ready.service");
        assert!(path_unit.contains(&format!("PathChanged={REQUEST_DIR}/request\n")));
        assert!(script.contains(&format!("REQUEST=${{OCCAM_GPU_READY_REQUEST:-{REQUEST_DIR}/request}}\n")));
        let result_dir = Path::new(RESULT).parent().expect("a directory");
        assert!(script.contains(&format!("RESULT_DIR=${{OCCAM_GPU_READY_RESULT_DIR:-{}}}\n", result_dir.display())));
        assert!(service.contains(&format!("ExecStart={HELPER}\n")));
        assert!(service.contains("RuntimeDirectory=occam-gpu-ready\n"));
        assert_eq!(ReadyHelper::production().request_path(), Path::new("/run/occam/gpu-ready/request"));
    }

    /// The request is 32 hex characters in a directory the agent made 0700;
    /// the helper's `ok` naming it is taken.
    #[tokio::test]
    async fn an_ok_naming_the_request_is_taken() {
        let (_root, helper) = layout(5000);
        let task = spawn(&helper, Act::Ok(Box::new(|| {})));
        helper.request().await.expect("answered ok");
        task.await.expect("the helper");
        let request = std::fs::read_to_string(helper.request_path()).expect("the request");
        let id = request.strip_suffix('\n').expect("one line");
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{id}");
        assert!(!helper.request_path().with_file_name("request.tmp").exists(), "the staged request left");
        let mode = std::fs::metadata(helper.request_path().parent().expect("dir")).expect("dir").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "the request directory is the agent's alone");
    }

    /// The helper's error is the request's error, its text kept.
    #[tokio::test]
    async fn the_helper_s_error_is_returned_with_its_text() {
        let (_root, helper) = layout(5000);
        let task = spawn(&helper, Act::Error("nvidia-smi conf-compute -srs 1 exited 4: Insufficient Permissions"));
        let err = helper.request().await.expect_err("an error");
        task.await.expect("the helper");
        assert_eq!(err, "nvidia-smi conf-compute -srs 1 exited 4: Insufficient Permissions");
    }

    /// No answer within the wait is an error naming the path unit, never a
    /// success; an older answer (another id) is no answer.
    #[tokio::test]
    async fn no_answer_or_an_older_one_is_an_error_within_the_wait() {
        let (_root, helper) = layout(600);
        let older = tag_of("0123456789abcdef0123456789abcdef");
        std::fs::write(helper.result_path(), format!("{older} ok\n")).expect("an older answer");
        let task = spawn(&helper, Act::Silent);
        let started = std::time::Instant::now();
        let err = helper.request().await.expect_err("no answer");
        task.await.expect("the helper");
        assert!(started.elapsed() < Duration::from_secs(5), "the wait is bounded");
        assert!(err.contains("did not answer") && err.contains("occam-gpu-ready.path"), "{err}");
    }

    /// The request directory is refused when it is not a directory (a
    /// symbolic link to elsewhere included): nothing is written there.
    #[tokio::test]
    async fn a_request_path_that_is_not_a_directory_is_refused() {
        let (root, helper) = layout(200);
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, root.path().join("run-occam/gpu-ready")).expect("a link");
        let err = helper.request().await.expect_err("a link");
        assert!(err.contains("is not a directory"), "{err}");
        assert!(!elsewhere.join("request").exists(), "a request written through the link");
    }

    /// The helper is installed when its file is a regular file.
    #[test]
    fn installed_means_a_regular_file_at_the_helper_s_path() {
        let (root, helper) = layout(100);
        assert!(!helper.installed());
        std::fs::create_dir_all(root.path().join("usr-lib-occam")).expect("dir");
        std::fs::write(helper.helper(), "#!/bin/sh\n").expect("the helper");
        assert!(helper.installed());
    }

    /// The reading of an answer, rule by rule.
    #[test]
    fn an_answer_is_read_line_by_line_and_by_its_tag() {
        // The tag is SHA-256 in lowercase hex, as `sha256sum` prints it
        // (FIPS 180-2's vector for "abc").
        assert_eq!(tag_of("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let id = tag_of("00112233445566778899aabbccddeeff");
        let id = id.as_str();
        assert_eq!(answer_of(&format!("{id} ok\n"), id), Some(Ok(())));
        assert_eq!(answer_of(&format!("{id} ok"), id), None, "an incomplete answer");
        let other = tag_of("ffeeddccbbaa99887766554433221100");
        assert_eq!(answer_of(&format!("{other} ok\n"), id), None, "another request's");
        assert_eq!(answer_of(&format!("{id} error: refused\n"), id), Some(Err("refused".to_owned())));
        assert!(matches!(answer_of(&format!("{id} maybe\n"), id), Some(Err(e)) if e.contains("cannot read")));
        assert_eq!(new_id().len(), 32);
        assert_ne!(new_id(), new_id());
    }
}
