// udp_scan.rs
// -----------------------------------------------------------------------------
// UDP port scanning (nmap's -sU) with NO root needed.
//
// UDP has no handshake, so "open" is fuzzier than TCP:
//   * actual data back from the service        -> open          "udp-response"
//   * ICMP port-unreachable                     -> closed        "port-unreach"
//   * silence                                   -> open|filtered "no-response"
//
// How we see the ICMP without root: connect() the UDP socket to the target;
// when the kernel receives an ICMP port-unreachable for it, the next recv()
// fails with ConnectionRefused.
//
// Improvements:
//   * Real protocol probes for DNS (53), NTP (123), SNMP (161), NetBIOS (137)
//     and SSDP (1900) instead of an empty datagram — services that ignore an
//     empty packet will answer these, turning open|filtered into open.
//   * Retries (--max-retries). Linux rate-limits ICMP unreachables (~1/second
//     per target by default), so a single probe often looks "open|filtered"
//     when the port is actually closed.
//   * Concurrency is capped (UDP floods trigger exactly that rate limit).
//   * IPv6 supported.
// -----------------------------------------------------------------------------

use crate::report::{PortRecord, PortState, Proto};
use futures::stream::{self, StreamExt};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Protocol-specific probe payload for well-known UDP ports.
pub fn payload_for(port: u16) -> &'static [u8] {
    match port {
                // mDNS: standard query for "." NS (same minimal wire format)
        5353 => &[0x00, 0x00, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 1],
        // SIP OPTIONS ping
        5060 => b"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo\r\nFrom: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
        // Memcached UDP: frame header (req id 0, seq 0, total 1, reserved 0) + "version\r\n"
        11211 => b"\x00\x00\x00\x00\x00\x01\x00\x00version\r\n",
        // DNS: standard query for "." NS
        53 => &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1],
        // NTP: client mode request
        123 => &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        // SNMPv1 GetRequest (community "public") for 1.3.6.1.2.1
        161 => &[
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0, 0x19,
            0x02, 0x04, 0x71, 0x5e, 0x2b, 0x3f, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x30,
            0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00,
        ],
        // NetBIOS node-status request
        137 => &[
            0x80, 0xf0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, b'C', b'K', b'A', b'A', b'A', b'A', b'A',
            b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
            b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', 0, 0, 0x21, 0, 1,
        ],
        // SSDP discover
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
        _ => &[],
    }
}

async fn probe(ip: IpAddr, port: u16, timeout_ms: u64, attempts: u8) -> PortRecord {
    let bind = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let unknown = PortRecord::new(port, Proto::Udp, PortState::OpenFiltered, "no-response");
    let Ok(sock) = UdpSocket::bind(bind).await else {
        return unknown;
    };
    if sock.connect(SocketAddr::new(ip, port)).await.is_err() {
        return unknown;
    }
    let payload = payload_for(port);
    let mut buf = [0u8; 1024];

    for _ in 0..attempts.max(1) {
        if sock.send(payload).await.is_err() {
            return PortRecord::new(port, Proto::Udp, PortState::Closed, "port-unreach");
        }
        match timeout(Duration::from_millis(timeout_ms), sock.recv(&mut buf)).await {
            Ok(Ok(_)) => {
                crate::output::vlog(1, format!("Discovered open port {port}/udp on {ip}"));
                return PortRecord::new(port, Proto::Udp, PortState::Open, "udp-response");
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return PortRecord::new(port, Proto::Udp, PortState::Closed, "port-unreach");
            }
            Ok(Err(e)) => {
                crate::output::vlog(2, format!("[*] UDP {ip}:{port} ICMP/socket error: {e}"));
                return PortRecord::new(port, Proto::Udp, PortState::Filtered, "icmp-error");
            }
            Err(_) => {} // silence: try again, then give up as open|filtered
        }
    }
    unknown
}

pub async fn scan_ports(
    ip: IpAddr,
    ports: &[u16],
    timeout_ms: u64,
    concurrency: usize,
    retries: u8,
) -> Vec<PortRecord> {
    let conc = concurrency.clamp(1, 150);
    let attempts = retries.saturating_add(1);
    let mut recs: Vec<PortRecord> = stream::iter(ports.to_vec())
        .map(|port| async move { probe(ip, port, timeout_ms, attempts).await })
        .buffer_unordered(conc)
        .collect()
        .await;
    recs.sort_by_key(|r| r.port);
    recs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_payload_is_a_well_formed_ber_sequence() {
        let p = payload_for(161);
        assert_eq!(p[0], 0x30);
        assert_eq!(p[1] as usize, p.len() - 2);
    }

    #[test]
    fn extra_udp_payloads_are_non_empty() {
        assert!(!payload_for(5353).is_empty());
        assert!(payload_for(5060).starts_with(b"OPTIONS sip:"));
        assert!(payload_for(11211).ends_with(b"version\r\n"));
    }

    #[test]
    fn dns_and_ntp_payload_sizes() {
        assert_eq!(payload_for(123).len(), 48);
        assert_eq!(payload_for(53)[4..6], [0, 1]);
        assert!(payload_for(9999).is_empty());
    }

    #[tokio::test]
    async fn detects_open_udp_port_that_answers() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            if let Ok((_, peer)) = server.recv_from(&mut b).await {
                let _ = server.send_to(b"hi", peer).await;
            }
        });
        let r = probe("127.0.0.1".parse().unwrap(), port, 500, 1).await;
        assert_eq!(r.state, PortState::Open);
    }

    #[tokio::test]
    async fn detects_closed_udp_port_via_icmp() {
        let port = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        let r = probe("127.0.0.1".parse().unwrap(), port, 500, 1).await;
        assert_eq!(r.state, PortState::Closed);
    }
}
