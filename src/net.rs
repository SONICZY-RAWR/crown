// net.rs
// -----------------------------------------------------------------------------
// Shared low-level networking helpers used by the raw-socket modules
// (raw_scan, os_fingerprint, traceroute): TCP segment building for IPv4 AND
// IPv6, reply parsing, ICMP error parsing, and a couple of OS helpers.
//
// IPv4 vs IPv6 raw sockets differ in three ways that matter here:
//   1. IPv4 raw sockets hand you the IP header on receive; IPv6 ones do NOT
//      (the buffer starts at the TCP/ICMPv6 header, the sender address comes
//      from recv_from instead).
//   2. The TCP checksum pseudo-header is different (16-byte addresses and a
//      32-bit length for IPv6).
//   3. IPv6 gives you no TTL/hop-limit for free, so OS TTL guessing is IPv4 only.
// -----------------------------------------------------------------------------

use rand::Rng;
use socket2::Socket;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;
pub const FLAG_URG: u8 = 0x20;

/// Which local address would the kernel use to reach `target`? (Route lookup
/// via a connected UDP socket — sends no packets.)
pub fn local_ip_for(target: IpAddr) -> Option<IpAddr> {
    let bind = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(SocketAddr::new(target, 80)).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

/// Raises the soft open-files limit to the hard limit (Linux/Unix) and returns
/// the resulting soft limit. Every in-flight connect() uses one descriptor, so
/// this is what stops high concurrency from silently turning into errors.
#[allow(clippy::unnecessary_cast)] // `rlim_t` width varies across Unix targets.
pub fn raise_nofile() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return 1024;
        }
        let want = (rl.rlim_max as u64).min(1_048_576);
        if (rl.rlim_cur as u64) < want {
            let new = libc::rlimit { rlim_cur: want as libc::rlim_t, rlim_max: rl.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                return want;
            }
        }
        rl.rlim_cur as u64
    }
    #[cfg(not(unix))]
    {
        512
    }
}

/// RFC 1071 internet checksum.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let [last] = remainder {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// TCP options a Linux-like stack sends on SYN: MSS, SACK-permitted,
/// Timestamps, NOP, Window-scale. Targets only echo options they were offered,
/// so OS fingerprinting needs them on the probe.
fn syn_options() -> [u8; 20] {
    let tsval: u32 = rand::thread_rng().gen();
    let mut o = [0u8; 20];
    o[0..4].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
    o[4..6].copy_from_slice(&[4, 2]); // SACK permitted
    o[6..8].copy_from_slice(&[8, 10]); // Timestamps
    o[8..12].copy_from_slice(&tsval.to_be_bytes());
    // o[12..16] TSecr = 0
    o[16] = 1; // NOP
    o[17..20].copy_from_slice(&[3, 3, 7]); // window scale 7
    o
}

/// Builds a bare TCP segment (20 bytes, or 40 with SYN options) ready for a
/// raw IPPROTO_TCP socket. Works for IPv4 and IPv6 (different pseudo-header).
pub fn build_tcp_segment(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    with_options: bool,
) -> Vec<u8> {
    let hdr_len = if with_options { 40 } else { 20 };
    let mut seg = vec![0u8; hdr_len];
    let seq: u32 = rand::thread_rng().gen();

    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[12] = ((hdr_len / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&1024u16.to_be_bytes());
    if with_options {
        seg[20..40].copy_from_slice(&syn_options());
    }

    let mut pseudo = Vec::with_capacity(40 + seg.len());
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(seg.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        }
        _ => {}
    }
    pseudo.extend_from_slice(&seg);
    let csum = checksum(&pseudo);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

/// recv_from() into a plain &mut [u8] (socket2 wants MaybeUninit).
/// Returns bytes read and the sender address.
pub fn recv_raw(sock: &Socket, buf: &mut [u8]) -> std::io::Result<(usize, Option<IpAddr>)> {
    // SAFETY: &mut [u8] and &mut [MaybeUninit<u8>] have identical layout and
    // an initialised byte is a valid MaybeUninit<u8>.
    let uninit: &mut [MaybeUninit<u8>] =
        unsafe { &mut *(buf as *mut [u8] as *mut [MaybeUninit<u8>]) };
    let (n, addr) = sock.recv_from(uninit)?;
    Ok((n, addr.as_socket().map(|s| s.ip())))
}

pub struct TcpReply {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
    pub window: u16,
    /// IPv4 only
    pub ttl: Option<u8>,
    pub df: Option<bool>,
    /// raw TCP option bytes
    pub options: Vec<u8>,
}

/// Parses a packet received on a raw IPPROTO_TCP socket.
pub fn parse_tcp_reply(packet: &[u8], v6: bool, from: Option<IpAddr>) -> Option<TcpReply> {
    let (src_ip, ttl, df, tcp): (IpAddr, Option<u8>, Option<bool>, &[u8]) = if v6 {
        (from?, None, None, packet)
    } else {
        if packet.len() < 20 {
            return None;
        }
        let ihl = (packet[0] & 0x0F) as usize * 4;
        if packet.len() < ihl + 20 || packet[9] != 6 {
            return None;
        }
        let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        (IpAddr::V4(src), Some(packet[8]), Some(packet[6] & 0x40 != 0), &packet[ihl..])
    };
    if tcp.len() < 20 {
        return None;
    }
    let doff = ((tcp[12] >> 4) as usize * 4).clamp(20, tcp.len());
    Some(TcpReply {
        src_ip,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        ttl,
        df,
        options: tcp[20..doff].to_vec(),
    })
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum IcmpKind {
    Unreachable,
    TimeExceeded,
}

pub struct IcmpError {
    pub kind: IcmpKind,
    pub code: u8,
    /// who sent the ICMP error (a router, or the target itself)
    pub from: IpAddr,
    /// destination of the packet that triggered it
    pub orig_dst: IpAddr,
    pub orig_sport: u16,
    pub orig_dport: u16,
}

/// Parses an ICMP/ICMPv6 error message that quotes one of our TCP probes.
pub fn parse_icmp_error(packet: &[u8], v6: bool, from: Option<IpAddr>) -> Option<IcmpError> {
    if !v6 {
        if packet.len() < 20 {
            return None;
        }
        let ihl = (packet[0] & 0x0F) as usize * 4;
        let outer_src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
        let icmp = packet.get(ihl..)?;
        if icmp.len() < 8 + 20 {
            return None;
        }
        let kind = match icmp[0] {
            3 => IcmpKind::Unreachable,
            11 => IcmpKind::TimeExceeded,
            _ => return None,
        };
        let inner = &icmp[8..];
        let inner_ihl = (inner[0] & 0x0F) as usize * 4;
        if inner[9] != 6 || inner.len() < inner_ihl + 4 {
            return None;
        }
        let dst = IpAddr::V4(Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]));
        let tcp = &inner[inner_ihl..];
        Some(IcmpError {
            kind,
            code: icmp[1],
            from: outer_src,
            orig_dst: dst,
            orig_sport: u16::from_be_bytes([tcp[0], tcp[1]]),
            orig_dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        })
    } else {
        if packet.len() < 8 + 40 + 4 {
            return None;
        }
        let kind = match packet[0] {
            1 => IcmpKind::Unreachable,
            3 => IcmpKind::TimeExceeded,
            _ => return None,
        };
        let inner = &packet[8..];
        if inner[0] >> 4 != 6 || inner[6] != 6 {
            return None;
        }
        let mut d = [0u8; 16];
        d.copy_from_slice(&inner[24..40]);
        let tcp = &inner[40..];
        Some(IcmpError {
            kind,
            code: packet[1],
            from: from?,
            orig_dst: IpAddr::V6(Ipv6Addr::from(d)),
            orig_sport: u16::from_be_bytes([tcp[0], tcp[1]]),
            orig_dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        })
    }
}

/// Human-readable --reason string for an ICMP "unreachable" code.
pub fn icmp_unreach_reason(code: u8, v6: bool) -> &'static str {
    if v6 {
        match code {
            0 => "net-unreach",
            1 => "admin-prohibited",
            3 => "host-unreach",
            4 => "port-unreach",
            _ => "icmp-unreach",
        }
    } else {
        match code {
            0 => "net-unreach",
            1 => "host-unreach",
            2 => "proto-unreach",
            3 => "port-unreach",
            9 => "net-prohibited",
            10 => "host-prohibited",
            13 => "admin-prohibited",
            _ => "icmp-unreach",
        }
    }
}

/// TCP option kinds as a compact string, e.g. "MSS,SACK,TS,NOP,WS".
/// Also returns the MSS and window-scale values if present.
pub fn describe_options(opts: &[u8]) -> (String, Option<u16>, Option<u8>) {
    let mut names: Vec<&str> = Vec::new();
    let mut mss = None;
    let mut ws = None;
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => {
                names.push("EOL");
                break;
            }
            1 => {
                names.push("NOP");
                i += 1;
            }
            kind => {
                let len = *opts.get(i + 1).unwrap_or(&0) as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                match kind {
                    2 => {
                        names.push("MSS");
                        if len == 4 {
                            mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                        }
                    }
                    3 => {
                        names.push("WS");
                        if len == 3 {
                            ws = Some(opts[i + 2]);
                        }
                    }
                    4 => names.push("SACK"),
                    8 => names.push("TS"),
                    _ => names.push("?"),
                }
                i += len;
            }
        }
    }
    (names.join(","), mss, ws)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_known_bytes_is_correct() {
        // RFC 1071's own worked example.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), 0x220d);
    }

    #[test]
    fn segment_has_requested_flags_ports_and_options() {
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let seg = build_tcp_segment(a, b, 12345, 80, FLAG_SYN, false);
        assert_eq!(seg.len(), 20);
        assert_eq!(u16::from_be_bytes([seg[0], seg[1]]), 12345);
        assert_eq!(u16::from_be_bytes([seg[2], seg[3]]), 80);
        assert_eq!(seg[13], FLAG_SYN);
        let seg = build_tcp_segment(a, b, 1, 2, FLAG_SYN, true);
        assert_eq!(seg.len(), 40);
        assert_eq!(seg[12] >> 4, 10);
    }

    #[test]
    fn ipv6_segment_checksum_verifies() {
        // Re-summing pseudo-header + segment (checksum included) must give 0.
        let s: Ipv6Addr = "fe80::1".parse().unwrap();
        let d: Ipv6Addr = "fe80::2".parse().unwrap();
        let seg = build_tcp_segment(IpAddr::V6(s), IpAddr::V6(d), 4000, 443, FLAG_SYN, false);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&s.octets());
        pseudo.extend_from_slice(&d.octets());
        pseudo.extend_from_slice(&(seg.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&seg);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn option_description_parses_linux_style_order() {
        let (s, mss, ws) = describe_options(&[2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7]);
        assert_eq!(s, "MSS,SACK,TS,NOP,WS");
        assert_eq!(mss, Some(1460));
        assert_eq!(ws, Some(7));
    }

    #[test]
    fn unreach_reasons_match_nmap_wording() {
        assert_eq!(icmp_unreach_reason(13, false), "admin-prohibited");
        assert_eq!(icmp_unreach_reason(1, true), "admin-prohibited");
    }
    #[test]
    fn parses_synthetic_ipv4_tcp_reply_and_icmp_error() {
        // IPv4 header (20) + TCP SYN-ACK from 10.0.0.2:80 to :40000
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[6] = 0x40; // DF
        pkt[8] = 57; // TTL
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&80u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&40000u16.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = FLAG_SYN | FLAG_ACK;
        pkt[34..36].copy_from_slice(&29200u16.to_be_bytes());
        let r = parse_tcp_reply(&pkt, false, None).unwrap();
        assert_eq!((r.src_port, r.dst_port, r.ttl, r.df, r.window), (80, 40000, Some(57), Some(true), 29200));

        // ICMP type 3 code 13 from router 10.0.0.1 quoting our probe to 10.0.0.2:81
        let mut icmp = vec![0u8; 20 + 8 + 20 + 8];
        icmp[0] = 0x45;
        icmp[9] = 1;
        icmp[12..16].copy_from_slice(&[10, 0, 0, 1]);
        icmp[20] = 3;
        icmp[21] = 13;
        icmp[28] = 0x45;
        icmp[28 + 9] = 6;
        icmp[28 + 16..28 + 20].copy_from_slice(&[10, 0, 0, 2]);
        icmp[48..50].copy_from_slice(&40000u16.to_be_bytes());
        icmp[50..52].copy_from_slice(&81u16.to_be_bytes());
        let e = parse_icmp_error(&icmp, false, None).unwrap();
        assert_eq!((e.kind, e.code, e.orig_dport), (IcmpKind::Unreachable, 13, 81));
        assert_eq!(e.from.to_string(), "10.0.0.1");
    }

    #[test]
    fn parses_synthetic_ipv6_reply_and_icmpv6_time_exceeded() {
        // IPv6 raw sockets: buffer starts at the TCP header, sender comes from recv_from
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&443u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&41000u16.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = FLAG_RST;
        let from: IpAddr = "2001:db8::2".parse().unwrap();
        let r = parse_tcp_reply(&tcp, true, Some(from)).unwrap();
        assert_eq!((r.src_ip, r.src_port, r.flags, r.ttl), (from, 443, FLAG_RST, None));
        assert!(parse_tcp_reply(&tcp, true, None).is_none());

        // ICMPv6 type 3 (time exceeded) quoting an IPv6+TCP probe
        let mut icmp = vec![0u8; 8 + 40 + 8];
        icmp[0] = 3;
        icmp[8] = 0x60;
        icmp[8 + 6] = 6;
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        icmp[8 + 24..8 + 40].copy_from_slice(&dst.octets());
        icmp[48..50].copy_from_slice(&41000u16.to_be_bytes());
        icmp[50..52].copy_from_slice(&443u16.to_be_bytes());
        let hop: IpAddr = "2001:db8::1".parse().unwrap();
        let e = parse_icmp_error(&icmp, true, Some(hop)).unwrap();
        assert_eq!((e.kind, e.orig_sport, e.orig_dport), (IcmpKind::TimeExceeded, 41000, 443));
        assert_eq!(e.orig_dst, IpAddr::V6(dst));
        assert_eq!(e.from, hop);
    }
}
