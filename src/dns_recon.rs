// dns_recon.rs
// -----------------------------------------------------------------------------
// DNS reconnaissance — information gathering from public DNS records, plus a
// REAL zone-transfer (AXFR) check.
//
//   A / AAAA / MX / NS / TXT / CNAME, and PTR when the target is an IP.
//
// Fixes vs. the first version:
//   * Uses the SYSTEM resolver config (/etc/resolv.conf, /etc/hosts), not a
//     hard-coded public resolver, so lab / internal names (HTB, VPN DNS) work.
//   * check_zone_transfer used to only test "is TCP/53 open?" — which is true
//     for every name server — and print a manual-verify hint for each. It now
//     actually sends an AXFR query over TCP and reads the answer:
//         REFUSED / error  -> properly configured (the normal case)
//         NOERROR + records -> the server hands its whole zone to anyone (finding)
//     It is a single read-only query, the same thing `dig axfr @ns domain` does.
//     Crown only reports THAT the transfer is allowed and how many records the
//     first message carried; it does not dump the zone.
// -----------------------------------------------------------------------------

use colored::*;
use hickory_resolver::TokioAsyncResolver;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub struct DnsResults {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub mx: Vec<String>,
    pub ns: Vec<String>,
    pub txt: Vec<String>,
    pub cname: Vec<String>,
    pub ptr: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AxfrOutcome {
    Allowed { first_message_records: u16 },
    Refused(String),
    Unreachable,
}

fn resolver() -> Option<TokioAsyncResolver> {
    TokioAsyncResolver::tokio_from_system_conf().ok()
}

pub async fn lookup(target: &str) -> DnsResults {
    let mut results = DnsResults {
        a: vec![],
        aaaa: vec![],
        mx: vec![],
        ns: vec![],
        txt: vec![],
        cname: vec![],
        ptr: vec![],
    };
    let Some(resolver) = resolver() else { return results };

    if let Ok(ip) = target.parse::<IpAddr>() {
        if let Ok(r) = resolver.reverse_lookup(ip).await {
            results.ptr = r.iter().map(|n| n.to_string()).collect();
        }
        return results;
    }

    if let Ok(r) = resolver.ipv4_lookup(target).await {
        results.a = r.iter().map(|ip| ip.to_string()).collect();
    }
    if let Ok(r) = resolver.ipv6_lookup(target).await {
        results.aaaa = r.iter().map(|ip| ip.to_string()).collect();
    }
    if let Ok(r) = resolver.mx_lookup(target).await {
        results.mx = r.iter().map(|mx| format!("{} (priority {})", mx.exchange(), mx.preference())).collect();
    }
    if let Ok(r) = resolver.ns_lookup(target).await {
        results.ns = r.iter().map(|ns| ns.to_string()).collect();
    }
    if let Ok(r) = resolver.txt_lookup(target).await {
        results.txt = r
            .iter()
            .map(|txt| txt.iter().map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join(""))
            .collect();
    }
    if let Ok(r) = resolver.lookup(target, hickory_resolver::proto::rr::RecordType::CNAME).await {
        results.cname = r.iter().map(|rec| rec.to_string()).collect();
    }
    results
}

/// Builds a DNS query message (with the 2-byte TCP length prefix) for `qtype`.
fn build_query(domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut msg = vec![0x43, 0x52, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]; // id "CR", RD=0, QDCOUNT=1
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // class IN
    let mut out = (msg.len() as u16).to_be_bytes().to_vec();
    out.extend(msg);
    Some(out)
}

/// Interprets the first DNS message of an AXFR reply (without length prefix).
fn interpret_axfr_header(msg: &[u8]) -> AxfrOutcome {
    if msg.len() < 12 {
        return AxfrOutcome::Refused("short reply".into());
    }
    let rcode = msg[3] & 0x0F;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    match (rcode, ancount) {
        (0, n) if n > 0 => AxfrOutcome::Allowed { first_message_records: n },
        (0, _) => AxfrOutcome::Refused("NOERROR but no records".into()),
        (5, _) => AxfrOutcome::Refused("REFUSED".into()),
        (9, _) => AxfrOutcome::Refused("NOTAUTH".into()),
        (c, _) => AxfrOutcome::Refused(format!("rcode {c}")),
    }
}

async fn try_axfr(ns_ip: IpAddr, domain: &str) -> AxfrOutcome {
    let Some(query) = build_query(domain, 252) else {
        return AxfrOutcome::Refused("bad domain name".into());
    };
    let addr = SocketAddr::new(ns_ip, 53);
    let Ok(Ok(mut s)) = timeout(Duration::from_millis(2500), TcpStream::connect(addr)).await else {
        return AxfrOutcome::Unreachable;
    };
    if timeout(Duration::from_millis(2500), s.write_all(&query)).await.is_err() {
        return AxfrOutcome::Unreachable;
    }
    let mut len = [0u8; 2];
    match timeout(Duration::from_millis(3000), s.read_exact(&mut len)).await {
        Ok(Ok(_)) => {}
        _ => return AxfrOutcome::Refused("no reply".into()),
    }
    let n = u16::from_be_bytes(len) as usize;
    let mut msg = vec![0u8; n.min(65535)];
    match timeout(Duration::from_millis(3000), s.read_exact(&mut msg)).await {
        Ok(Ok(_)) => interpret_axfr_header(&msg),
        _ => AxfrOutcome::Refused("truncated reply".into()),
    }
}

/// Attempts AXFR against each name server of `domain`.
pub async fn check_zone_transfer(domain: &str, nameservers: &[String]) -> Vec<(String, AxfrOutcome)> {
    let mut out = Vec::new();
    let Some(resolver) = resolver() else { return out };
    for ns in nameservers {
        let ns_clean = ns.trim_end_matches('.').to_string();
        let Ok(ips) = resolver.lookup_ip(ns_clean.as_str()).await else { continue };
        let Some(ip) = ips.iter().next() else { continue };
        out.push((ns_clean, try_axfr(ip, domain).await));
    }
    out
}

pub fn print_results(target: &str, dns: &DnsResults) {
    use crate::output::log;
    log(format!("\n{} {target}", "[DNS]".cyan().bold()));
    if !dns.ptr.is_empty() {
        log("  PTR (reverse):");
        for p in &dns.ptr {
            log(format!("    {p}"));
        }
    }
    if !dns.a.is_empty() {
        log(format!("  A:     {}", dns.a.join(", ")));
    }
    if !dns.aaaa.is_empty() {
        log(format!("  AAAA:  {}", dns.aaaa.join(", ")));
    }
    if !dns.cname.is_empty() {
        log(format!("  CNAME: {}", dns.cname.join(", ")));
    }
    if !dns.mx.is_empty() {
        log("  MX:");
        for mx in &dns.mx {
            log(format!("    {mx}"));
        }
    }
    if !dns.ns.is_empty() {
        log("  NS:");
        for ns in &dns.ns {
            log(format!("    {ns}"));
        }
    }
    if !dns.txt.is_empty() {
        log("  TXT:");
        for txt in &dns.txt {
            log(format!("    {}", truncate(txt, 120)));
        }
    }
    if dns.a.is_empty() && dns.aaaa.is_empty() && dns.mx.is_empty() && dns.ns.is_empty() && dns.txt.is_empty() && dns.cname.is_empty() && dns.ptr.is_empty() {
        log(format!("  {}", "No DNS records found.".dimmed()));
    }
}

pub fn print_zone_transfer(domain: &str, results: &[(String, AxfrOutcome)]) {
    use crate::output::{log, vlog};
    for (ns, outcome) in results {
        match outcome {
            AxfrOutcome::Allowed { first_message_records } => log(format!(
                "  {} {ns} ALLOWS zone transfer for {domain} (≥{first_message_records} records in first message) — confirm with: {}",
                "[!]".red().bold(),
                format!("dig axfr {domain} @{ns}").dimmed()
            )),
            AxfrOutcome::Refused(why) => vlog(1, format!("  {} {ns}: AXFR refused ({why})", "[-]".dimmed())),
            AxfrOutcome::Unreachable => vlog(1, format!("  {} {ns}: TCP/53 unreachable", "[-]".dimmed())),
        }
    }
    if !results.iter().any(|(_, o)| matches!(o, AxfrOutcome::Allowed { .. })) && !results.is_empty() {
        log(format!("  {} zone transfer refused by all {} reachable name server(s)", "[*]".blue(), results.len()));
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axfr_query_is_well_formed() {
        let q = build_query("example.com", 252).unwrap();
        let len = u16::from_be_bytes([q[0], q[1]]) as usize;
        assert_eq!(len, q.len() - 2);
        // 2-byte length + header(12), then 7"example"+3"com"+root+type+class
        assert_eq!(&q[14..22], &[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
        assert_eq!(&q[q.len() - 4..], &[0, 252, 0, 1]);
        assert!(build_query("bad..name", 252).is_none());
    }

    #[test]
    fn axfr_header_interpretation() {
        let mut ok = vec![0u8; 12];
        ok[7] = 3;
        assert_eq!(interpret_axfr_header(&ok), AxfrOutcome::Allowed { first_message_records: 3 });
        let mut refused = vec![0u8; 12];
        refused[3] = 5;
        assert_eq!(interpret_axfr_header(&refused), AxfrOutcome::Refused("REFUSED".into()));
    }
}
