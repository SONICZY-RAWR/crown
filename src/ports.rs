// ports.rs
// -----------------------------------------------------------------------------
// Port lists and service-name tables:
//   - parse_port_spec  : "-p" parser (22,80,8000-8010 / - / -1024 / 1024-)
//   - top_ports(n)     : --top-ports N / -F   (frequency ordered)
//   - service_name     : port -> name guess for the SERVICE column
//
// Frequency data: if nmap is installed (Kali has it) we read its real
// `nmap-services` file, which is the exact source nmap's own --top-ports uses.
// If it isn't found we fall back to a built-in list (TOP_TCP below, ordered
// by how often each port is found open on the internet, which is the idea
// behind nmap's own list) — set CROWN_NMAP_SERVICES=/path to point elsewhere.
// -----------------------------------------------------------------------------

use crate::report::Proto;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Built-in TCP ports, most common first (fallback when nmap-services is absent).
const TOP_TCP: &[u16] = &[
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993,
    5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000,
    8443, 8000, 32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631,
    631, 49153, 8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156,
    543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986,
    13, 1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
];

/// Built-in UDP ports, most common first.
const TOP_UDP: &[u16] = &[
    631, 161, 137, 123, 138, 1434, 445, 135, 67, 53, 139, 500, 68, 520, 1900, 4500, 514, 49152,
    162, 69, 5353, 111, 1701, 1812, 443, 5060, 389, 177, 2049, 11211,
];

/// Crown's original default TCP list (~90 ports, ascending) — still the
/// default when you pass no -p / -F / --top-ports, so old behaviour is kept.
pub fn common_ports() -> Vec<u16> {
    vec![
        21, 22, 23, 25, 53, 80, 81, 110, 111, 113, 135, 139, 143, 179, 199, 443, 445, 465, 514,
        515, 548, 554, 587, 631, 636, 873, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
        1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4000,
        4001, 4045, 4899, 5000, 5001, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
        6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768,
        49152, 49153, 49154, 49155, 49156, 49157,
    ]
}

pub fn default_udp_ports() -> Vec<u16> {
    TOP_UDP.iter().copied().take(20).collect()
}

/*pub fn all_ports() -> Vec<u16> {
    (1.=u16::MAX).collect()
}*/

struct ServiceEntry {
    name: String,
    port: u16,
    proto: Proto,
    freq: f64,
}

fn load_nmap_services() -> Option<Vec<ServiceEntry>> {
    let mut paths: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("CROWN_NMAP_SERVICES") {
        paths.push(p);
    }
    for p in [
        "/usr/share/nmap/nmap-services",
        "/usr/local/share/nmap/nmap-services",
        "/opt/homebrew/share/nmap/nmap-services",
        "/usr/share/nmap/nmap-services.txt",
    ] {
        paths.push(p.to_string());
    }
    let text = paths.iter().find_map(|p| std::fs::read_to_string(p).ok())?;
    Some(parse_nmap_services(&text))
}

fn parse_nmap_services(text: &str) -> Vec<ServiceEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let (Some(name), Some(pp), Some(freq)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let Some((port, proto)) = pp.split_once('/') else {
            continue;
        };
        let proto = match proto {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => continue,
        };
        let (Ok(port), Ok(freq)) = (port.parse::<u16>(), freq.parse::<f64>()) else {
            continue;
        };
        out.push(ServiceEntry {
            name: name.to_string(),
            port,
            proto,
            freq,
        });
    }
    out
}

fn services() -> &'static Option<Vec<ServiceEntry>> {
    static CELL: OnceLock<Option<Vec<ServiceEntry>>> = OnceLock::new();
    CELL.get_or_init(load_nmap_services)
}

/// Returns up to `n` ports for `proto`, most frequently-open first, and a
/// note if we had to fall back to the built-in list.
pub fn top_ports(n: usize, proto: Proto) -> (Vec<u16>, Option<String>) {
    if let Some(entries) = services() {
        let mut v: Vec<&ServiceEntry> = entries.iter().filter(|e| e.proto == proto).collect();
        v.sort_by(|a, b| {
            b.freq
                .partial_cmp(&a.freq)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.port.cmp(&b.port))
        });
        let mut seen = std::collections::HashSet::new();
        let ports: Vec<u16> = v
            .iter()
            .map(|e| e.port)
            .filter(|p| seen.insert(*p))
            .take(n)
            .collect();
        return (ports, None);
    }
    let builtin = if proto == Proto::Tcp {
        TOP_TCP
    } else {
        TOP_UDP
    };
    let take = n.min(builtin.len());
    let note = if n > builtin.len() {
        Some(format!(
            "nmap-services not found — Crown's built-in list only has {} {} ports (install nmap or set CROWN_NMAP_SERVICES for --top-ports {n})",
            builtin.len(),
            proto.as_str()
        ))
    } else {
        None
    };
    (builtin[..take].to_vec(), note)
}

const FALLBACK_NAMES: &[(u16, &str)] = &[
    (7, "echo"),
    (13, "daytime"),
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (37, "time"),
    (53, "domain"),
    (67, "dhcps"),
    (68, "dhcpc"),
    (69, "tftp"),
    (79, "finger"),
    (80, "http"),
    (81, "hosts2-ns"),
    (88, "kerberos-sec"),
    (110, "pop3"),
    (111, "rpcbind"),
    (113, "ident"),
    (119, "nntp"),
    (123, "ntp"),
    (135, "msrpc"),
    (137, "netbios-ns"),
    (138, "netbios-dgm"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (161, "snmp"),
    (162, "snmptrap"),
    (179, "bgp"),
    (389, "ldap"),
    (443, "https"),
    (445, "microsoft-ds"),
    (465, "smtps"),
    (500, "isakmp"),
    (514, "syslog"),
    (515, "printer"),
    (548, "afp"),
    (554, "rtsp"),
    (587, "submission"),
    (631, "ipp"),
    (636, "ldapssl"),
    (873, "rsync"),
    (993, "imaps"),
    (995, "pop3s"),
    (1433, "ms-sql-s"),
    (1521, "oracle"),
    (1723, "pptp"),
    (1900, "upnp"),
    (2049, "nfs"),
    (2121, "ccproxy-ftp"),
    (3128, "squid-http"),
    (3306, "mysql"),
    (3389, "ms-wbt-server"),
    (5060, "sip"),
    (5353, "zeroconf"),
    (5432, "postgresql"),
    (5900, "vnc"),
    (5985, "wsman"),
    (6379, "redis"),
    (8000, "http-alt"),
    (8008, "http"),
    (8080, "http-proxy"),
    (8443, "https-alt"),
    (8888, "sun-answerbook"),
    (9100, "jetdirect"),
    (10000, "snet-sensor-mgmt"),
    (11211, "memcache"),
    (27017, "mongod"),
];

/// Port -> service name guess (what nmap prints without -sV).
pub fn service_name(port: u16, proto: Proto) -> Option<String> {
    static MAP: OnceLock<HashMap<(u16, Proto), String>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut m = HashMap::new();
        if let Some(entries) = services() {
            for e in entries {
                m.entry((e.port, e.proto)).or_insert_with(|| e.name.clone());
            }
        }
        m
    });
    if let Some(n) = map.get(&(port, proto)) {
        return Some(n.clone());
    }
    FALLBACK_NAMES
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, n)| n.to_string())
}

/// Parses a port spec like "80,443,8000-8010" into a Vec<u16>.
///   "-"      all 65535 ports        "-1024"  1..=1024
///   "1024-"  1024..=65535           "a-b"    inclusive range
/// Invalid input is an Error (the old parser silently skipped it).
pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>, String> {
    let spec = spec.trim();
    if spec == "-" {
        return Ok((1..=65535u16).collect());
    }
    let mut seen = vec![false; 65536];
    let mut ports = Vec::new();
    let mut push = |p: u32, ports: &mut Vec<u16>| {
        if !seen[p as usize] {
            seen[p as usize] = true;
            ports.push(p as u16);
        }
    };
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let bad = || format!("invalid port spec '{part}' (use e.g. 22,80,8000-8010 or -)");
        if let Some((a, b)) = part.split_once('-') {
            let start: u32 = if a.trim().is_empty() {
                1
            } else {
                a.trim().parse().map_err(|_| bad())?
            };
            let end: u32 = if b.trim().is_empty() {
                65535
            } else {
                b.trim().parse().map_err(|_| bad())?
            };
            if start > end || end > 65535 {
                return Err(bad());
            }
            for p in start..=end {
                push(p, &mut ports);
            }
        } else {
            let p: u32 = part.parse().map_err(|_| bad())?;
            if p > 65535 {
                return Err(bad());
            }
            push(p, &mut ports);
        }
    }
    if ports.is_empty() {
        return Err("empty port spec".to_string());
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_range_dash_expands_to_all_65535_ports() {
        let ports = parse_port_spec("-").unwrap();
        assert_eq!(ports.len(), 65535);
        assert_eq!((ports[0], ports[65534]), (1, 65535));
    }

    #[test]
    fn mixed_spec_parses_and_dedupes() {
        assert_eq!(
            parse_port_spec("22,80,8000-8002,80").unwrap(),
            vec![22, 80, 8000, 8001, 8002]
        );
    }

    #[test]
    fn open_ended_ranges_work() {
        assert_eq!(parse_port_spec("-3").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_port_spec("65534-").unwrap(), vec![65534, 65535]);
    }

    #[test]
    fn bad_specs_are_errors_not_silent() {
        assert!(parse_port_spec("abc").is_err());
        assert!(parse_port_spec("100-50").is_err());
        assert!(parse_port_spec("70000").is_err());
    }

    #[test]
    fn nmap_services_parser_orders_by_frequency() {
        let text = "# c\nhttp\t80/tcp\t0.48\t# x\nssh\t22/tcp\t0.18\nsnmp\t161/udp\t0.2\n";
        let e = parse_nmap_services(text);
        assert_eq!(e.len(), 3);
        assert_eq!(e[1].port, 22);
        assert_eq!(e[2].proto, Proto::Udp);
    }

    #[test]
    fn service_name_fallback_knows_ssh() {
        assert_eq!(service_name(22, Proto::Tcp).as_deref(), Some("ssh"));
    }
}
