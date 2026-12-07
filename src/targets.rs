// targets.rs
// -----------------------------------------------------------------------------
// Target handling: turns what the user typed (hosts, IPs, CIDR blocks, last-octet
// ranges, an -iL file) into a list of concrete IP addresses, applies --exclude /
// --excludefile, and resolves hostnames ONCE (not once per port like the old
// code did).
//
// Accepted target forms:
//     scanme.nmap.org      hostname (resolved via the system resolver, so
//                          /etc/hosts and lab DNS work)
//     10.10.10.5           IPv4          ::1 / [::1]   IPv6
//     10.10.10.0/24        CIDR (IPv4, up to 65536 addresses)
//     10.10.10.1-20        last-octet range
//
// --exclude takes the same forms (comma separated). Exclusion is applied AFTER
// expansion and resolution, so it also catches a hostname that resolves into an
// excluded range — handy for keeping out-of-scope hosts out of a scan.
// -----------------------------------------------------------------------------

use crate::args::Args;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug)]
pub struct Target {
    /// what the user typed (hostname) or the IP text
    pub name: String,
    pub ip: IpAddr,
    pub is_literal: bool,
}

impl Target {
    pub fn display(&self) -> String {
        if self.is_literal {
            self.ip.to_string()
        } else {
            format!("{} ({})", self.name, self.ip)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Net {
    base: u128,
    prefix: u8,
    v6: bool,
}

fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

impl Net {
    fn host(ip: IpAddr) -> Net {
        Net { base: to_u128(ip), prefix: if ip.is_ipv6() { 128 } else { 32 }, v6: ip.is_ipv6() }
    }

    fn parse(s: &str) -> Option<Net> {
        let (addr, pre) = s.split_once('/')?;
        let ip: IpAddr = addr.trim_matches(|c| c == '[' || c == ']').parse().ok()?;
        let prefix: u8 = pre.parse().ok()?;
        let max = if ip.is_ipv6() { 128 } else { 32 };
        if prefix > max {
            return None;
        }
        Some(Net { base: to_u128(ip), prefix, v6: ip.is_ipv6() })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        if ip.is_ipv6() != self.v6 {
            return false;
        }
        let total: u32 = if self.v6 { 128 } else { 32 };
        if self.prefix == 0 {
            return true;
        }
        let shift = total - self.prefix as u32;
        (to_u128(ip) >> shift) == (self.base >> shift)
    }
}

struct Excludes {
    nets: Vec<Net>,
    names: Vec<String>,
}

impl Excludes {
    fn is_excluded(&self, t: &Target) -> bool {
        self.nets.iter().any(|n| n.contains(t.ip))
            || self.names.iter().any(|n| n.eq_ignore_ascii_case(&t.name))
    }
}

fn read_list_file(path: &str) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        out.extend(line.split_whitespace().map(|s| s.to_string()));
    }
    Ok(out)
}

async fn resolve_name(name: &str, prefer_v6: bool) -> Result<Vec<IpAddr>, String> {
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((name, 0))
        .await
        .map_err(|e| format!("cannot resolve '{name}': {e}"))?
        .map(|a| a.ip())
        .collect();
    let want_v6 = prefer_v6;
    let mut chosen: Vec<IpAddr> = addrs.iter().copied().filter(|a| a.is_ipv6() == want_v6).collect();
    if chosen.is_empty() {
        if want_v6 {
            return Err(format!("'{name}' has no IPv6 (AAAA) address"));
        }
        // no IPv4 record: only fall back to IPv6 if that's all there is
        chosen = addrs;
    }
    chosen.dedup();
    chosen.truncate(1); // one address per name, like nmap's default
    Ok(chosen)
}

/// Expands one spec into targets.
async fn expand_one(spec: &str, prefer_v6: bool) -> Result<Vec<Target>, String> {
    let spec = spec.trim();
    let bare = spec.trim_matches(|c| c == '[' || c == ']');

    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![Target { name: ip.to_string(), ip, is_literal: true }]);
    }

    if spec.contains('/') {
        let net = Net::parse(spec).ok_or_else(|| format!("invalid CIDR '{spec}'"))?;
        if net.v6 {
            if net.prefix < 112 {
                return Err(format!("IPv6 block '{spec}' is too large to expand (max /112)"));
            }
            let count = 1u128 << (128 - net.prefix as u32);
            let base = net.base & !(count - 1);
            return Ok((0..count)
                .map(|i| {
                    let ip = IpAddr::V6((base + i).into());
                    Target { name: ip.to_string(), ip, is_literal: true }
                })
                .collect());
        }
        if net.prefix < 16 {
            return Err(format!("'{spec}' would expand to more than 65536 hosts — split it up"));
        }
        let count = 1u64 << (32 - net.prefix as u32);
        let base = (net.base as u32) & !((count - 1) as u32);
        return Ok((0..count as u32)
            .map(|i| {
                let ip = IpAddr::V4(Ipv4Addr::from(base + i));
                Target { name: ip.to_string(), ip, is_literal: true }
            })
            .collect());
    }

    // 10.10.10.1-20
    if let Some((left, right)) = spec.rsplit_once('-') {
        if let (Ok(start), Ok(end)) = (left.parse::<Ipv4Addr>(), right.parse::<u8>()) {
            let o = start.octets();
            if end < o[3] {
                return Err(format!("invalid range '{spec}'"));
            }
            return Ok((o[3]..=end)
                .map(|last| {
                    let ip = IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], last));
                    Target { name: ip.to_string(), ip, is_literal: true }
                })
                .collect());
        }
    }

    // hostname
    let ips = resolve_name(spec, prefer_v6).await?;
    Ok(ips.into_iter().map(|ip| Target { name: spec.to_string(), ip, is_literal: false }).collect())
}

async fn build_excludes(args: &Args) -> Result<Excludes, String> {
    let mut tokens: Vec<String> = Vec::new();
    for e in &args.exclude {
        tokens.extend(e.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    }
    if let Some(f) = &args.exclude_file {
        tokens.extend(read_list_file(f)?);
    }
    let mut ex = Excludes { nets: Vec::new(), names: Vec::new() };
    for tok in tokens {
        if let Some(n) = Net::parse(&tok) {
            ex.nets.push(n);
        } else if let Ok(ip) = tok.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            ex.nets.push(Net::host(ip));
        } else if tok.contains('-') && tok.split('-').next().and_then(|a| a.parse::<Ipv4Addr>().ok()).is_some() {
            for t in expand_one(&tok, false).await? {
                ex.nets.push(Net::host(t.ip));
            }
        } else {
            ex.names.push(tok.clone());
            // a hostname may resolve to several addresses; exclude all of them
            if let Ok(addrs) = tokio::net::lookup_host((tok.as_str(), 0)).await {
                for a in addrs {
                    ex.nets.push(Net::host(a.ip()));
                }
            }
        }
    }
    Ok(ex)
}

pub async fn build(args: &Args) -> Result<Vec<Target>, String> {
    let mut specs: Vec<String> = args.targets.clone();
    if let Some(f) = &args.input_list {
        specs.extend(read_list_file(f)?);
    }
    if specs.is_empty() {
        return Err("no target specified".to_string());
    }

    let excludes = build_excludes(args).await?;
    let mut out: Vec<Target> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut excluded = 0usize;

    for spec in specs {
        let expanded = match expand_one(&spec, args.ipv6).await {
            Ok(v) => v,
            Err(e) => {
                // One bad entry in an -iL file shouldn't kill the whole run.
                eprintln!("Warning: {e} — skipping");
                continue;
            }
        };
        for t in expanded {
            if excludes.is_excluded(&t) {
                excluded += 1;
                crate::output::vlog(2, format!("[*] excluded {}", t.display()));
                continue;
            }
            if seen.insert(t.ip) {
                out.push(t);
            }
        }
    }
    if excluded > 0 {
        crate::output::vlog(1, format!("[*] --exclude removed {excluded} address(es)"));
    }
    if out.is_empty() {
        return Err("no targets left to scan (everything failed to resolve or was excluded)".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_contains_works_for_v4() {
        let n = Net::parse("10.10.10.0/24").unwrap();
        assert!(n.contains("10.10.10.77".parse().unwrap()));
        assert!(!n.contains("10.10.11.1".parse().unwrap()));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn cidr_contains_works_for_v6() {
        let n = Net::parse("fe80::/10").unwrap();
        assert!(n.contains("fe80::1".parse().unwrap()));
        assert!(!n.contains("2001:db8::1".parse().unwrap()));
        assert!(!n.contains("10.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn expands_cidr_and_ranges() {
        assert_eq!(expand_one("192.168.1.0/30", false).await.unwrap().len(), 4);
        let r = expand_one("10.0.0.5-7", false).await.unwrap();
        assert_eq!(r.iter().map(|t| t.ip.to_string()).collect::<Vec<_>>(), vec!["10.0.0.5", "10.0.0.6", "10.0.0.7"]);
        assert!(expand_one("10.0.0.0/8", false).await.is_err());
    }

    #[tokio::test]
    async fn expands_ip_literals_v4_and_v6() {
        assert_eq!(expand_one("[::1]", false).await.unwrap()[0].ip.to_string(), "::1");
        assert!(expand_one("127.0.0.1", false).await.unwrap()[0].is_literal);
    }
}
