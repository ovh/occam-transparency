//! The API keys the gateway checks itself, inside the envelope (CI-2c,
//! CI-API-04, Q-CI-15).
//!
//! A client's key travels in the sealed request's `authorization` field
//! (`Bearer <key>`), so the ingress never links an identity to a content.
//! The gateway holds a list of the keys' SHA-256 fingerprints, never the
//! keys: a file the tenant writes (`occam.ci_api_keys` in the SDK, the
//! independent half), delivered to the VM as an application secret
//! (`<image id>-ci-api-keys`, refreshed hourly by the agent, K8S-2's
//! mechanism) and copied by root for the gateway's group
//! (`occam-ci-api-keys.service`). Both halves are held to one fixture,
//! `tests/fixtures/ci_api_keys.json`, written by
//! `tools/testdata/ci-api-keys-vectors.py` outside both.
//!
//! # The list
//!
//! UTF-8 text, at most [`MAX_LIST_BYTES`]; lines end with LF (a CR before
//! it is admitted); an empty line or a line starting `#` is ignored; every
//! other line is exactly 64 lowercase hex characters, the SHA-256 of a key's
//! bytes. Anything else refuses the WHOLE list (fail closed): a list the
//! gateway cannot read is `503 api_keys_unavailable` for every request,
//! never "no key needed".
//!
//! # A key
//!
//! `authorization: Bearer <key>`, the scheme in any case, one or more spaces,
//! the key 1 to [`MAX_KEY_BYTES`] visible ASCII bytes (0x21 to 0x7e). Its
//! fingerprint is compared with every listed one in constant time, with no
//! early exit. The key and the header are never logged, never relayed
//! upstream (the inference server never sees them), never in a refusal.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use sha2::{Digest as _, Sha256};

use crate::error::{self, Refusal};

/// The largest list read.
pub const MAX_LIST_BYTES: u64 = 1 << 20;
/// The most fingerprints a list holds (10 000 lines of 65 bytes fit in
/// [`MAX_LIST_BYTES`], so both bounds can be reached).
pub const MAX_KEYS: usize = 10_000;
/// The longest key read.
pub const MAX_KEY_BYTES: usize = 512;
/// Where the gateway reads the list unless `OCCAM_CI_API_KEYS` says
/// otherwise: the copy `occam-ci-api-keys.service` makes for the group
/// `occam-ci`.
pub const DEFAULT_PATH: &str = "/run/occam-ci/api-keys";

/// A key's fingerprint: SHA-256 of its bytes.
#[must_use]
pub fn fingerprint(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

const fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// The fingerprints of a list, or why it is refused (a sentence naming the
/// line, never its content).
///
/// # Errors
///
/// The list is refused whole: too large, not UTF-8, a line that is not 64
/// lowercase hex characters, more than [`MAX_KEYS`] fingerprints.
pub fn parse_list(text: &[u8]) -> Result<Vec<[u8; 32]>, String> {
    if text.len() as u64 > MAX_LIST_BYTES {
        return Err(format!("the list is larger than {MAX_LIST_BYTES} bytes"));
    }
    let text = std::str::from_utf8(text).map_err(|_| "the list is not UTF-8".to_owned())?;
    let mut out = Vec::new();
    for (n, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = line.as_bytes();
        if bytes.len() != 64 {
            return Err(format!("line {}: not 64 lowercase hex characters", n + 1));
        }
        let mut fp = [0u8; 32];
        for (i, pair) in bytes.chunks(2).enumerate() {
            let (Some(hi), Some(lo)) = (hex_digit(pair[0]), hex_digit(pair[1])) else {
                return Err(format!("line {}: not 64 lowercase hex characters", n + 1));
            };
            fp[i] = (hi << 4) | lo;
        }
        out.push(fp);
        if out.len() > MAX_KEYS {
            return Err(format!("the list holds more than {MAX_KEYS} fingerprints"));
        }
    }
    Ok(out)
}

/// The key of an `authorization` value, or `api_key_missing`.
///
/// # Errors
///
/// `api_key_missing`: no header, another scheme, an empty key, a key with a
/// byte outside 0x21 to 0x7e, a key longer than [`MAX_KEY_BYTES`].
pub fn presented(authorization: Option<&[u8]>) -> Result<&[u8], Refusal> {
    let value = authorization.ok_or(error::API_KEY_MISSING)?;
    if value.len() < 7 || !value[..6].eq_ignore_ascii_case(b"bearer") || value[6] != b' ' {
        return Err(error::API_KEY_MISSING);
    }
    let key = value[7..].trim_ascii_start();
    if key.is_empty() || key.len() > MAX_KEY_BYTES || !key.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(error::API_KEY_MISSING);
    }
    Ok(key)
}

/// Whether `fp` is in `list`: every entry compared in constant time, no early
/// exit, so the time says nothing of where (or whether) it matched.
#[must_use]
pub fn listed(list: &[[u8; 32]], fp: &[u8; 32]) -> bool {
    let mut found = false;
    for entry in list {
        found |= occam_shared::crypto::constant_time_eq(entry, fp);
    }
    found
}

/// What the file looked like when it was last read: a new length, time or
/// inode reads it again (the copy is renamed into place, so a new inode).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    ino: u64,
}

#[cfg(unix)]
fn ino(m: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    m.ino()
}

#[cfg(not(unix))]
const fn ino(_: &std::fs::Metadata) -> u64 {
    0
}

/// The list last read, and the stamp it was read at.
pub struct Cached {
    stamp: Stamp,
    list: Result<Arc<Vec<[u8; 32]>>, String>,
}

/// The gateway's API key check.
pub enum ApiKeys {
    /// No key checked (`OCCAM_CI_API_KEYS=off`, said at start): a public
    /// demonstration, never the default.
    Off,
    /// The list at this path, read again whenever the file changes.
    File {
        /// The list's path.
        path: PathBuf,
        /// What was read last.
        cache: Mutex<Option<Cached>>,
    },
}

impl ApiKeys {
    /// The check of the list at `path`.
    #[must_use]
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self::File {
            path: path.into(),
            cache: Mutex::new(None),
        }
    }

    /// The list in force now, read again when the file changed.
    fn list(&self) -> Result<Arc<Vec<[u8; 32]>>, Refusal> {
        let Self::File { path, cache } = self else {
            return Ok(Arc::new(Vec::new()));
        };
        let meta = match std::fs::metadata(path) {
            Ok(m) if m.is_file() => m,
            // The reason a list cannot be used goes to the journal when it is
            // read, never to a client: nothing a client can act on.
            _ => return Err(error::API_KEYS_UNAVAILABLE),
        };
        let stamp = Stamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            ino: ino(&meta),
        };
        let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = cache.as_ref().filter(|c| c.stamp == stamp) {
            return c.list.clone().map_err(|_| error::API_KEYS_UNAVAILABLE);
        }
        let list = if stamp.len > MAX_LIST_BYTES {
            Err(format!("the list is larger than {MAX_LIST_BYTES} bytes"))
        } else {
            std::fs::read(path)
                .map_err(|_| "the list cannot be read".to_owned())
                .and_then(|bytes| parse_list(&bytes))
                .map(Arc::new)
        };
        match &list {
            Ok(l) => tracing::info!(fingerprints = l.len(), "api keys: the list read"),
            Err(why) => tracing::error!(why = %why, "api keys: the list refused, every request refused"),
        }
        let out = list.clone().map_err(|_| error::API_KEYS_UNAVAILABLE);
        *cache = Some(Cached { stamp, list });
        out
    }

    /// Hold an opened request's `authorization` to the list.
    ///
    /// # Errors
    ///
    /// `api_keys_unavailable` (the list), `api_key_missing`,
    /// `api_key_refused`.
    pub fn check(&self, authorization: Option<&[u8]>) -> Result<(), Refusal> {
        if matches!(self, Self::Off) {
            return Ok(());
        }
        let list = self.list()?;
        let key = presented(authorization)?;
        if listed(&list, &fingerprint(key)) {
            Ok(())
        } else {
            Err(error::API_KEY_REFUSED)
        }
    }
}

#[cfg(test)]
mod tests;
