use std::collections::HashMap;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread;

/// A single scan target: what to print (original hostname or IP) + the
/// resolved IPv4 address actually probed on the wire.
#[derive(Debug, Clone)]
pub struct Target {
    pub display: String,
    pub ip: Ipv4Addr,
}

/// Removes any leading "scheme://" (http, https, ...; case-insensitive).
/// Only the prefix is touched, so a CIDR suffix such as "/24" survives.
fn strip_scheme(mut s: &str) -> &str {
    while let Some((scheme, rest)) = s.split_once("://") {
        let is_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !is_scheme {
            break;
        }
        s = rest;
    }
    s
}

/// One -host entry (the literal argument, or one line of a file/stdin).
#[derive(Debug, PartialEq)]
pub enum HostEntry {
    /// A bare hostname or IPv4 address.
    Host(String),
    /// An "a.b.c.d/prefix" block, still to be expanded.
    Cidr(String),
}

/// Classifies one raw entry. CIDR must be detected BEFORE clean_line(),
/// which cuts at '/' to drop URL paths and would turn "192.168.0.0/24" into
/// "192.168.0.0". Only "<IPv4>/<digits>" counts as CIDR; anything else
/// containing '/' is treated as a URL path.
pub fn parse_target(raw: &str) -> Option<HostEntry> {
    // Some Windows editors put an invisible UTF-8 BOM at the start of a file.
    let raw = raw.trim_start_matches('\u{feff}');
    // The first whitespace-separated word, so "10.0.0.0/24  # office" works.
    let word = raw.split_whitespace().next()?;
    let word = strip_scheme(word);
    if let Some((base, prefix)) = word.split_once('/') {
        if base.parse::<Ipv4Addr>().is_ok()
            && !prefix.is_empty()
            && prefix.chars().all(|c| c.is_ascii_digit())
        {
            return Some(HostEntry::Cidr(word.to_string()));
        }
    }
    clean_line(raw).map(HostEntry::Host)
}

/// Cleans up one raw line from scope.txt into a bare host/IP string.
///
/// Handles the messy real-world formats bug-bounty scope files tend to have:
///   example.com                              -> example.com
///   https://www.sub.example.com               -> www.sub.example.com
///   https://www.sub.example.com/some/path?x=1 -> www.sub.example.com
///   [www.sub.example.com](https://...)        -> www.sub.example.com   (markdown auto-link)
///   192.0.2.10                                -> 192.0.2.10
///   *.example.com                             -> example.com (wildcard scope -> base domain)
pub fn clean_line(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }

    // Markdown link: "[text](url)" -> take "text".
    if s.starts_with('[') {
        if let Some(close) = s.find(']') {
            let inner = &s[1..close];
            if !inner.is_empty() {
                s = inner;
            }
        }
    }

    // Strip scheme.
    let s = strip_scheme(s);

    // Strip path/query/fragment and any trailing punctuation markdown left behind.
    let s = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| c == ')' || c == '(' || c.is_whitespace());

    // Strip a trailing :port if someone embedded one in the scope entry itself.
    let s = s.split(':').next().unwrap_or(s);

    // Wildcard scope entries -> scan the base domain.
    let s = s.strip_prefix("*.").unwrap_or(s);

    if s.is_empty() {
        None
    } else {
        // Hostnames are case-insensitive: lowercase so that later dedup
        // treats "Sub.example.com" and "sub.example.com" as one target.
        Some(s.to_ascii_lowercase())
    }
}

/// Parses a port spec like "80,443,8080" or "1-65535" or "22,80,1000-2000".
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range '{}'", part))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range '{}'", part))?;
            if start > end {
                return Err(format!("invalid port range '{}' (start > end)", part));
            }
            for p in start..=end {
                ports.push(p);
            }
        } else {
            let p: u16 = part
                .parse()
                .map_err(|_| format!("invalid port '{}'", part))?;
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("empty port list".to_string());
    }
    Ok(ports)
}

/// Expands "a.b.c.d/prefix" into every address in the block (inclusive of
/// network/broadcast, matching masscan/zmap's default CIDR behaviour).
pub fn expand_cidr(cidr: &str) -> Result<Vec<Ipv4Addr>, String> {
    let (base, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{}': missing prefix", cidr))?;
    let base: Ipv4Addr = base
        .parse()
        .map_err(|_| format!("invalid CIDR '{}': bad base address", cidr))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|_| format!("invalid CIDR '{}': bad prefix", cidr))?;
    if prefix > 32 {
        return Err(format!("invalid CIDR '{}': prefix must be 0-32", cidr));
    }
    let host_bits = 32 - prefix;
    let count: u64 = 1u64 << host_bits;
    const SAFETY_CAP: u64 = 2_000_000;
    if count > SAFETY_CAP {
        return Err(format!(
            "CIDR '{}' expands to {} addresses, which exceeds the safety cap of {}. \
             Split it into smaller ranges.",
            cidr, count, SAFETY_CAP
        ));
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << host_bits
    };
    let network = u32::from(base) & mask;
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        out.push(Ipv4Addr::from(network | (i as u32)));
    }
    Ok(out)
}

/// Resolves a cleaned host string to zero or more IPv4 addresses.
/// If the string is already a literal IPv4 address, returns it directly
/// without touching the network.
fn resolve_one(host: &str) -> Vec<Ipv4Addr> {
    if let Ok(ip) = Ipv4Addr::from_str(host) {
        return vec![ip];
    }
    // (host, 0) lets std do a plain A/AAAA lookup via getaddrinfo without
    // needing a real port.
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => addrs
            .filter_map(|sa| match sa.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None, // IPv4-only in this version
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Resolves many host strings concurrently (DNS is I/O-bound, so we use far
/// more OS threads than CPU cores to hide lookup latency). Returns the
/// resolved targets plus a reverse IP -> target-index map, and the list of
/// unique IPs actually worth probing on the wire.
pub fn resolve_all(
    hosts: Vec<String>,
    resolver_threads: usize,
) -> (Vec<Target>, HashMap<Ipv4Addr, Vec<usize>>, Vec<Ipv4Addr>) {
    let targets: Arc<Mutex<Vec<Target>>> = Arc::new(Mutex::new(Vec::with_capacity(hosts.len())));
    let hosts = Arc::new(hosts);
    let n = resolver_threads.max(1).min(hosts.len().max(1));

    let mut handles = Vec::with_capacity(n);
    for shard in 0..n {
        let hosts = Arc::clone(&hosts);
        let targets = Arc::clone(&targets);
        handles.push(thread::spawn(move || {
            let mut local = Vec::new();
            let mut i = shard;
            while i < hosts.len() {
                let h = &hosts[i];
                for ip in resolve_one(h) {
                    local.push(Target {
                        display: h.clone(),
                        ip,
                    });
                }
                i += n;
            }
            targets.lock().unwrap().extend(local);
        }));
    }
    for h in handles {
        let _ = h.join();
    }

    let targets = Arc::try_unwrap(targets).unwrap().into_inner().unwrap();

    let mut ip_to_targets: HashMap<Ipv4Addr, Vec<usize>> = HashMap::new();
    for (idx, t) in targets.iter().enumerate() {
        ip_to_targets.entry(t.ip).or_default().push(idx);
    }
    let unique_ips: Vec<Ipv4Addr> = ip_to_targets.keys().copied().collect();

    (targets, ip_to_targets, unique_ips)
}

/// Adds raw IPv4 literals (e.g. from CIDR expansion) as their own targets,
/// where the display string is just the IP itself.
pub fn ips_as_targets(ips: Vec<Ipv4Addr>) -> Vec<Target> {
    ips.into_iter()
        .map(|ip| Target {
            display: ip.to_string(),
            ip,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_line_variants() {
        assert_eq!(clean_line("example.com").as_deref(), Some("example.com"));
        assert_eq!(
            clean_line("[www.sub.examole.com](https://www.sub.examole.com)").as_deref(),
            Some("www.sub.examole.com")
        );
        assert_eq!(clean_line("192.168.50.5").as_deref(), Some("192.168.50.5"));
        assert_eq!(
            clean_line("https://api.example.com/v1/some/path").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(clean_line("*.wild.example.com").as_deref(), Some("wild.example.com"));
        assert_eq!(clean_line("# comment"), None);
        assert_eq!(clean_line(""), None);
        assert_eq!(clean_line("   "), None);
    }

    #[test]
    fn test_parse_target() {
        let host = |s: &str| Some(HostEntry::Host(s.to_string()));
        let cidr = |s: &str| Some(HostEntry::Cidr(s.to_string()));
        assert_eq!(parse_target("example.com"), host("example.com"));
        assert_eq!(parse_target("https://example.com"), host("example.com"));
        assert_eq!(parse_target("HTTP://example.com/24"), host("example.com"));
        assert_eq!(parse_target("192.168.1.1"), host("192.168.1.1"));
        assert_eq!(parse_target("http://192.168.1.1/admin"), host("192.168.1.1"));
        assert_eq!(parse_target("192.168.1.1/24"), cidr("192.168.1.1/24"));
        assert_eq!(parse_target("https://192.168.1.1/24"), cidr("192.168.1.1/24"));
        assert_eq!(parse_target(" 10.0.0.0/30 # lab"), cidr("10.0.0.0/30"));
        assert_eq!(parse_target("# comment"), None);
        assert_eq!(parse_target(""), None);
        assert_eq!(parse_target("\u{feff}example.com"), host("example.com"));
        assert_eq!(parse_target("\u{feff}10.0.0.0/30"), cidr("10.0.0.0/30"));
        assert_eq!(parse_target("\u{feff}# comment"), None);
    }

    #[test]
    fn test_clean_line_lowercases() {
        for raw in ["Sub.Example.COM", "HTTPS://SUB.EXAMPLE.COM/Path", "*.Sub.example.com"] {
            assert_eq!(clean_line(raw).as_deref(), Some("sub.example.com"));
        }
    }

    #[test]
    fn test_parse_ports() {
        assert_eq!(parse_ports("80,443,8080").unwrap(), vec![80, 443, 8080]);
        assert_eq!(parse_ports("1-5").unwrap(), vec![1, 2, 3, 4, 5]);
        let mixed = parse_ports("22,80,1000-1003").unwrap();
        assert_eq!(mixed, vec![22, 80, 1000, 1001, 1002, 1003]);
        assert!(parse_ports("").is_err());
        assert!(parse_ports("abc").is_err());
    }

    #[test]
    fn test_expand_cidr() {
        let ips = expand_cidr("192.168.1.0/30").unwrap();
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(192, 168, 1, 0),
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2),
                Ipv4Addr::new(192, 168, 1, 3),
            ]
        );
        assert!(expand_cidr("192.168.1.0/33").is_err());
        assert!(expand_cidr("not-a-cidr").is_err());
    }
}
