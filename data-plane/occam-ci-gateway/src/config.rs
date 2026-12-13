//! The gateway's configuration, read once from the environment at start
//! (`docs/specs/confidential-inference-wire.md`, section 8).
//!
//! A pure function of a variable reader, so every refusal is a test. A value
//! out of bounds stops the gateway with a sentence naming the variable.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// An address or a CIDR block `OCCAM_CI_TRUSTED_PROXIES` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// `a.b.c.d`, `a.b.c.d/n`, an IPv6 address, or one with `/n`.
    ///
    /// # Errors
    ///
    /// A sentence when it is neither.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr = addr.trim().parse().map_err(|_| format!("{text:?} is not an address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{text:?}: the prefix is not 0 to {max}"))?,
        };
        Ok(Self { addr, prefix })
    }

    /// Whether `ip` is in the block.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// Everything the gateway reads at start.
#[derive(Debug, Clone)]
pub struct Config {
    /// Where the gateway listens.
    pub listen: SocketAddr,
    /// The inference server, `http://` to a loopback address.
    pub upstream: SocketAddr,
    /// The agent's workload socket.
    pub agent_socket: String,
    /// A key's lifetime, from its birth to its `not_after`.
    pub key_lifetime_secs: u64,
    /// The window after `not_after` in which a key still opens requests.
    pub key_grace_secs: u64,
    /// How often the current key's attestation is published again.
    pub publish_secs: u64,
    /// The largest encapsulated request.
    pub max_request_bytes: usize,
    /// The largest answer relayed from the inference server.
    pub max_response_bytes: usize,
    /// Encapsulated requests in flight at once.
    pub max_in_flight: usize,
    /// How long the inference server has for one answer.
    pub upstream_timeout: Duration,
    /// The proxies whose `X-Forwarded-For` is believed (the ingress).
    pub trusted_proxies: Vec<Cidr>,
    /// The list of the API keys' fingerprints (CI-2c), or `None` when
    /// `OCCAM_CI_API_KEYS=off`.
    pub api_keys: Option<String>,
    /// How long a request's body has to arrive once its headers have
    /// (audit L-6): [`BODY_READ_SECS`], not read from the environment.
    pub body_timeout: Duration,
    /// How long a request's headers have to arrive (audit L-6):
    /// [`HEADER_READ_SECS`], not read from the environment.
    pub header_timeout: Duration,
    /// Connections held at once (S-CICONN): [`MAX_CONNECTIONS`], not read
    /// from the environment.
    pub max_connections: usize,
    /// Connections one address holds at once (S-LOW1212):
    /// [`MAX_CONNECTIONS_PER_ADDRESS`], not read from the environment.
    pub max_connections_per_address: usize,
}

/// The connections the gateway holds at once (S-CICONN, the security
/// analysis of 2026-11-17): past it the accept loop takes no new one until
/// one closes, so whoever reaches the port directly cannot hold connections
/// until the process runs out of file descriptors. Behind the ingress, the
/// ingress pools far fewer.
pub const MAX_CONNECTIONS: usize = 1024;

/// The connections one peer address (an IPv6 one by its /64) holds at once
/// (S-LOW1212, F-5c4335e4db of the audit of 2026-12-12): a quarter of
/// [`MAX_CONNECTIONS`], so one source can no longer hold every place. A
/// trusted proxy (the ingress) is not bounded by it: every client behind it
/// shares its address. Far above a client's pool (httpx's default is 100).
pub const MAX_CONNECTIONS_PER_ADDRESS: usize = MAX_CONNECTIONS / 4;

/// The seconds a request's body has to arrive (audit L-6): a client that
/// sends its headers and then trickles or withholds its body is answered
/// `408 body_timeout` and holds nothing longer.
pub const BODY_READ_SECS: u64 = 30;
/// The seconds a request's headers have to arrive (audit L-6), after which
/// the connection is closed.
pub const HEADER_READ_SECS: u64 = 30;

/// `OCCAM_CI_API_KEYS`: unset is [`crate::api_keys::DEFAULT_PATH`] (keys
/// required, the default), `off` checks none, else an absolute path.
///
/// # Errors
///
/// The sentence for `OCCAM_CI_API_KEYS`.
pub fn parse_api_keys(raw: Option<&str>) -> Result<Option<String>, String> {
    match raw.map(str::trim) {
        None => Ok(Some(crate::api_keys::DEFAULT_PATH.to_owned())),
        Some("off") => Ok(None),
        Some(path) if path.starts_with('/') => Ok(Some(path.to_owned())),
        Some(_) => Err("OCCAM_CI_API_KEYS must be off or the absolute path of the list of API key fingerprints".to_owned()),
    }
}

fn bounded(get: &dyn Fn(&str) -> Option<String>, name: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let Some(raw) = get(name) else { return Ok(default) };
    raw.trim()
        .parse::<u64>()
        .ok()
        .filter(|v| (min..=max).contains(v))
        .ok_or_else(|| format!("{name} must be an integer from {min} to {max}"))
}

fn to_usize(name: &str, value: u64) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| format!("{name} does not fit this machine"))
}

/// `http://` and a loopback address with its port: a prompt never leaves the
/// VM. A name is refused, since its resolution is not this process's to hold.
///
/// # Errors
///
/// The sentence for `OCCAM_CI_UPSTREAM`.
pub fn parse_upstream(raw: &str) -> Result<SocketAddr, String> {
    let refuse = || {
        format!("OCCAM_CI_UPSTREAM must be http://<loopback address>:<port>, such as http://127.0.0.1:8000; got {raw:?}")
    };
    let rest = raw.trim().strip_prefix("http://").ok_or_else(refuse)?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let addr: SocketAddr = authority.parse().map_err(|_| refuse())?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(refuse());
    }
    Ok(addr)
}

impl Config {
    /// The configuration from `get` (the environment in `main`).
    ///
    /// # Errors
    ///
    /// The first variable out of bounds, named.
    pub fn from_vars(get: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let listen = match get("OCCAM_CI_LISTEN") {
            None => SocketAddr::from(([0, 0, 0, 0], 8130)),
            Some(v) => v
                .trim()
                .parse()
                .map_err(|_| "OCCAM_CI_LISTEN must be an address and a port, such as 0.0.0.0:8130".to_owned())?,
        };
        let upstream = parse_upstream(&get("OCCAM_CI_UPSTREAM").unwrap_or_else(|| "http://127.0.0.1:8000".to_owned()))?;
        let agent_socket = get("OCCAM_CI_AGENT_SOCKET").unwrap_or_else(|| "/run/occam/agent.sock".to_owned());
        if !agent_socket.starts_with('/') {
            return Err("OCCAM_CI_AGENT_SOCKET must be an absolute path".to_owned());
        }
        let key_lifetime_secs = bounded(get, "OCCAM_CI_KEY_LIFETIME_SECS", 86_400, 600, 604_800)?;
        let key_grace_secs = bounded(get, "OCCAM_CI_KEY_GRACE_SECS", 600, 0, 3_600)?;
        if key_grace_secs >= key_lifetime_secs {
            return Err("OCCAM_CI_KEY_GRACE_SECS must be below OCCAM_CI_KEY_LIFETIME_SECS".to_owned());
        }
        let publish_secs = bounded(get, "OCCAM_CI_PUBLISH_SECS", 60, 10, 3_600)?;
        let max_request_bytes = to_usize(
            "OCCAM_CI_MAX_REQUEST_BYTES",
            bounded(get, "OCCAM_CI_MAX_REQUEST_BYTES", 1 << 20, 1_024, 64 << 20)?,
        )?;
        let max_response_bytes = to_usize(
            "OCCAM_CI_MAX_RESPONSE_BYTES",
            bounded(get, "OCCAM_CI_MAX_RESPONSE_BYTES", 8 << 20, 1_024, 256 << 20)?,
        )?;
        let max_in_flight = to_usize("OCCAM_CI_MAX_IN_FLIGHT", bounded(get, "OCCAM_CI_MAX_IN_FLIGHT", 64, 1, 4_096)?)?;
        let upstream_timeout =
            Duration::from_secs(bounded(get, "OCCAM_CI_UPSTREAM_TIMEOUT_SECS", 300, 1, 3_600)?);
        let trusted_proxies = get("OCCAM_CI_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Cidr::parse(s).map_err(|e| format!("OCCAM_CI_TRUSTED_PROXIES: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        let api_keys = parse_api_keys(get("OCCAM_CI_API_KEYS").as_deref())?;
        Ok(Self {
            listen,
            upstream,
            agent_socket,
            key_lifetime_secs,
            key_grace_secs,
            publish_secs,
            max_request_bytes,
            max_response_bytes,
            max_in_flight,
            upstream_timeout,
            trusted_proxies,
            api_keys,
            body_timeout: Duration::from_secs(BODY_READ_SECS),
            header_timeout: Duration::from_secs(HEADER_READ_SECS),
            max_connections: MAX_CONNECTIONS,
            max_connections_per_address: MAX_CONNECTIONS_PER_ADDRESS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)]) -> Result<Config, String> {
        let map: HashMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Config::from_vars(&move |k: &str| map.get(k).cloned())
    }

    #[test]
    fn the_defaults_are_the_wire_contracts() {
        let c = config(&[]).expect("defaults");
        assert_eq!(c.listen.to_string(), "0.0.0.0:8130");
        assert_eq!(c.upstream.to_string(), "127.0.0.1:8000");
        assert_eq!(c.agent_socket, "/run/occam/agent.sock");
        assert_eq!((c.key_lifetime_secs, c.key_grace_secs, c.publish_secs), (86_400, 600, 60));
        assert_eq!((c.max_request_bytes, c.max_response_bytes, c.max_in_flight), (1 << 20, 8 << 20, 64));
        assert_eq!(c.upstream_timeout, Duration::from_secs(300));
        assert_eq!((c.body_timeout, c.header_timeout), (Duration::from_secs(30), Duration::from_secs(30)));
        { let left = &c.trusted_proxies; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(c.api_keys.as_deref(), Some("/run/occam-ci/api-keys"), "keys required by default");
    }

    #[test]
    fn api_keys_are_required_unless_off_is_said() {
        assert_eq!(parse_api_keys(None), Ok(Some(crate::api_keys::DEFAULT_PATH.to_owned())));
        assert_eq!(parse_api_keys(Some("off")), Ok(None));
        assert_eq!(parse_api_keys(Some("/etc/keys")), Ok(Some("/etc/keys".to_owned())));
        for bad in ["", "OFF", "no", "false", "relative/keys"] {
            let err = config(&[("OCCAM_CI_API_KEYS", bad)]).expect_err(bad);
            assert!(err.starts_with("OCCAM_CI_API_KEYS"), "{bad}: {err}");
        }
    }

    #[test]
    fn an_upstream_off_the_loopback_is_refused() {
        for bad in [
            "http://10.0.0.5:8000",
            "https://127.0.0.1:8000",
            "http://localhost:8000",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "127.0.0.1:8000",
            "http://[2001:db8::1]:8000",
        ] {
            assert!(parse_upstream(bad).is_err(), "{bad} admitted");
        }
        assert_eq!(parse_upstream("http://127.0.0.2:9000/").expect("loopback").to_string(), "127.0.0.2:9000");
        assert_eq!(parse_upstream("http://[::1]:8000").expect("loopback").to_string(), "[::1]:8000");
        let err = config(&[("OCCAM_CI_UPSTREAM", "http://10.0.0.5:8000")]).expect_err("refused");
        assert!(err.starts_with("OCCAM_CI_UPSTREAM"), "{err}");
    }

    #[test]
    fn a_value_out_of_bounds_is_refused_by_name() {
        for (name, value) in [
            ("OCCAM_CI_KEY_LIFETIME_SECS", "599"),
            ("OCCAM_CI_KEY_GRACE_SECS", "3601"),
            ("OCCAM_CI_PUBLISH_SECS", "9"),
            ("OCCAM_CI_MAX_REQUEST_BYTES", "1023"),
            ("OCCAM_CI_MAX_RESPONSE_BYTES", "x"),
            ("OCCAM_CI_MAX_IN_FLIGHT", "0"),
            ("OCCAM_CI_UPSTREAM_TIMEOUT_SECS", "3601"),
            ("OCCAM_CI_LISTEN", "nowhere"),
            ("OCCAM_CI_AGENT_SOCKET", "run/agent.sock"),
            ("OCCAM_CI_TRUSTED_PROXIES", "10.0.0.0/33"),
        ] {
            let err = config(&[(name, value)]).expect_err(name);
            assert!(err.starts_with(name), "{name}: {err}");
        }
    }

    #[test]
    fn a_grace_not_below_the_lifetime_is_refused() {
        let err = config(&[("OCCAM_CI_KEY_LIFETIME_SECS", "600"), ("OCCAM_CI_KEY_GRACE_SECS", "600")])
            .expect_err("refused");
        assert!(err.starts_with("OCCAM_CI_KEY_GRACE_SECS"), "{err}");
    }

    #[test]
    fn a_trusted_proxy_block_contains_its_addresses_only() {
        let c = config(&[("OCCAM_CI_TRUSTED_PROXIES", "10.42.0.0/16, 192.168.1.7,::1")]).expect("parsed");
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert!(c.trusted_proxies[0].contains(ip("10.42.200.3")));
        assert!(!c.trusted_proxies[0].contains(ip("10.43.0.1")));
        assert!(c.trusted_proxies[1].contains(ip("192.168.1.7")));
        assert!(!c.trusted_proxies[1].contains(ip("192.168.1.8")));
        assert!(c.trusted_proxies[2].contains(ip("::1")));
        assert!(!c.trusted_proxies[2].contains(ip("127.0.0.1")));
        assert!(Cidr::parse("0.0.0.0/0").expect("all").contains(ip("8.8.8.8")));
    }
}
