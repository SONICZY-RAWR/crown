// raw_scan.rs
// -----------------------------------------------------------------------------
// Raw-socket scans: -sS (SYN), -sN (NULL), -sF (FIN), -sX (Xmas), -sA (ACK),
// -sW (Window) and -sM (Maimon), over IPv4 and IPv6.
//
// What changed vs the first version (these were real correctness problems):
//   * A RECEIVER THREAD now drains the socket while probes are being sent.
//     Before, all probes went out first and replies were read afterwards; the
//     kernel's raw-socket receive buffer holds only a few hundred packets, so on
//     a big scan most replies were dropped and shown as "filtered".
//   * Unanswered ports are RETRIED (--max-retries, default 1).
//   * Replies are stored in a 65536-slot array indexed by port instead of a
//     HashMap + `ports.contains()` (which was O(n) per packet).
//   * A second raw ICMP socket catches "port unreachable / admin prohibited"
//     etc., so filtered ports get an accurate --reason.
//
// HOW RESULTS ARE CLASSIFIED (nmap terminology):
//   SYN     SYN-ACK -> open | RST -> closed | nothing / ICMP -> filtered
//   NULL/FIN/Xmas/Maimon
//           RST -> closed | nothing -> open|filtered | ICMP -> filtered
//   ACK     RST -> unfiltered | nothing / ICMP -> filtered
//   Window  RST with window>0 -> open | RST with window==0 -> closed
//           nothing / ICMP -> filtered   (relies on a stack quirk — see below)
//
// NOTES ON -sW / -sM:
//   Window scan sends an ACK probe and reads the RST's window field. A few old
//   stacks give a non-zero window on open ports and zero on closed ones; most
//   modern systems answer 0 (or always non-zero) for everything, so results
//   are only meaningful against targets that exhibit the quirk.
//   Maimon scan sends FIN+ACK. BSD-derived stacks used to DROP it on open ports
//   (silence = open|filtered) and RST closed ones; modern stacks RST either way,
//   so everything comes back "closed".
//
// Needs root / CAP_NET_RAW (like nmap -sS).
// -----------------------------------------------------------------------------

use crate::net::*;
use crate::report::{PortRecord, PortState, Proto};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanType {
    Syn,
    Null,
    Fin,
    Xmas,
    Ack,
    Window,
    Maimon,
}

impl ScanType {
    fn flags_byte(self) -> u8 {
        match self {
            ScanType::Syn => FLAG_SYN,
            ScanType::Null => 0x00,
            ScanType::Fin => FLAG_FIN,
            ScanType::Xmas => FLAG_FIN | FLAG_PSH | FLAG_URG,
            ScanType::Ack | ScanType::Window => FLAG_ACK,
            ScanType::Maimon => FLAG_FIN | FLAG_ACK,
        }
    }

    pub fn flag_name(self) -> &'static str {
        match self {
            ScanType::Syn => "SYN",
            ScanType::Null => "NULL",
            ScanType::Fin => "FIN",
            ScanType::Xmas => "Xmas",
            ScanType::Ack => "ACK",
            ScanType::Window => "Window",
            ScanType::Maimon => "Maimon",
        }
    }
}

// ---- reply encoding: one AtomicU32 per port --------------------------------
//   0                      no reply yet
//   0x8000_0000 | f<<16 | w   TCP reply: flags f, window w
//   0x4000_0000 | v6<<8 | c   ICMP unreachable with code c

const TCP_BIT: u32 = 0x8000_0000;
const ICMP_BIT: u32 = 0x4000_0000;

fn encode_tcp(flags: u8, window: u16) -> u32 {
    TCP_BIT | ((flags as u32) << 16) | window as u32
}

fn encode_icmp(code: u8, v6: bool) -> u32 {
    ICMP_BIT | ((v6 as u32) << 8) | code as u32
}

fn classify(scan: ScanType, ans: u32) -> (PortState, &'static str) {
    use PortState::*;
    if ans == 0 {
        return match scan {
            ScanType::Syn | ScanType::Ack | ScanType::Window => (Filtered, "no-response"),
            _ => (OpenFiltered, "no-response"),
        };
    }
    if ans & ICMP_BIT != 0 && ans & TCP_BIT == 0 {
        let code = (ans & 0xff) as u8;
        let v6 = ans & 0x100 != 0;
        return (Filtered, icmp_unreach_reason(code, v6));
    }
    let flags = ((ans >> 16) & 0xff) as u8;
    let window = (ans & 0xffff) as u16;
    let rst = flags & FLAG_RST != 0;
    let synack = flags & FLAG_SYN != 0 && flags & FLAG_ACK != 0;
    match scan {
        ScanType::Syn => {
            if synack {
                (Open, "syn-ack")
            } else if rst {
                (Closed, "reset")
            } else {
                (Filtered, "unexpected-response")
            }
        }
        ScanType::Null | ScanType::Fin | ScanType::Xmas | ScanType::Maimon => {
            if rst {
                (Closed, "reset")
            } else {
                (OpenFiltered, "no-response")
            }
        }
        ScanType::Ack => {
            if rst {
                (Unfiltered, "reset")
            } else {
                (Filtered, "unexpected-response")
            }
        }
        ScanType::Window => {
            if rst {
                if window > 0 {
                    (Open, "reset")
                } else {
                    (Closed, "reset")
                }
            } else {
                (Filtered, "unexpected-response")
            }
        }
    }
}

/// Drains both raw sockets until `stop` is set (and the sockets are empty).
fn receiver(
    tcp: &Socket,
    icmp: Option<&Socket>,
    target: IpAddr,
    sport: u16,
    v6: bool,
    answers: &[AtomicU32],
    stop: &AtomicBool,
) {
    let mut buf = [0u8; 4096];
    let store = |port: u16, val: u32| {
        // first reply wins
        let _ = answers[port as usize].compare_exchange(0, val, Ordering::Relaxed, Ordering::Relaxed);
    };
    loop {
        let mut got = false;
        while let Ok((n, from)) = recv_raw(tcp, &mut buf) {
            got = true;
            if let Some(r) = parse_tcp_reply(&buf[..n], v6, from) {
                if r.src_ip == target && r.dst_port == sport {
                    store(r.src_port, encode_tcp(r.flags, r.window));
                }
            }
        }
        if let Some(ic) = icmp {
            while let Ok((n, from)) = recv_raw(ic, &mut buf) {
                got = true;
                if let Some(e) = parse_icmp_error(&buf[..n], v6, from) {
                    if e.kind == IcmpKind::Unreachable && e.orig_dst == target && e.orig_sport == sport {
                        store(e.orig_dport, encode_icmp(e.code, v6));
                    }
                }
            }
        }
        if !got {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn open_raw_sockets(v6: bool) -> Result<(Socket, Option<Socket>), String> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let tcp = Socket::new(domain, Type::RAW, Some(Protocol::TCP))
        .map_err(|e| format!("raw socket creation failed (needs root/CAP_NET_RAW): {e}"))?;
    tcp.set_nonblocking(true).map_err(|e| format!("set_nonblocking: {e}"))?;
    let _ = tcp.set_recv_buffer_size(8 * 1024 * 1024);
    let icmp_proto = if v6 { Protocol::ICMPV6 } else { Protocol::ICMPV4 };
    let icmp = Socket::new(domain, Type::RAW, Some(icmp_proto)).ok();
    if let Some(ic) = &icmp {
        let _ = ic.set_nonblocking(true);
        let _ = ic.set_recv_buffer_size(4 * 1024 * 1024);
    }
    Ok((tcp, icmp))
}

/// Runs a raw scan of `ports` against `target`. Blocking — call through
/// `tokio::task::spawn_blocking`. Returns one PortRecord per probed port.
pub fn scan_blocking(
    target: IpAddr,
    ports: &[u16],
    scan_type: ScanType,
    timeout_ms: u64,
    retries: u8,
) -> Result<Vec<PortRecord>, String> {
    let v6 = target.is_ipv6();
    let src_ip = local_ip_for(target).ok_or_else(|| "could not determine local IP for routing".to_string())?;
    let (tcp, icmp) = open_raw_sockets(v6)?;

    let sport: u16 = rand_port();
    let flags = scan_type.flags_byte();
    let dest: SockAddr = SocketAddr::new(target, 0).into();
    let answers: Vec<AtomicU32> = (0..65536).map(|_| AtomicU32::new(0)).collect();
    let stop = AtomicBool::new(false);

    std::thread::scope(|scope| {
        let rx = scope.spawn(|| receiver(&tcp, icmp.as_ref(), target, sport, v6, &answers, &stop));

        let mut pending: Vec<u16> = ports.to_vec();
        for round in 0..=retries {
            if pending.is_empty() {
                break;
            }
            crate::output::vlog(2, format!("[*] raw {} round {}: {} probe(s)", scan_type.flag_name(), round + 1, pending.len()));
            for (i, &p) in pending.iter().enumerate() {
                let seg = build_tcp_segment(src_ip, target, sport, p, flags, false);
                let _ = tcp.send_to(&seg, &dest);
                if i % 256 == 255 {
                    std::thread::sleep(Duration::from_millis(1)); // gentle pacing
                }
            }
            // wait for replies, leave early once everything answered
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            while Instant::now() < deadline {
                if pending.iter().all(|&p| answers[p as usize].load(Ordering::Relaxed) != 0) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            pending.retain(|&p| answers[p as usize].load(Ordering::Relaxed) == 0);
        }
        stop.store(true, Ordering::Relaxed);
        let _ = rx.join();
    });

    let verbose = crate::output::verbosity() >= 1;
    Ok(ports
        .iter()
        .map(|&port| {
            let (state, reason) = classify(scan_type, answers[port as usize].load(Ordering::Relaxed));
            if verbose && state == PortState::Open {
                crate::output::log(format!("Discovered open port {port}/tcp on {target}"));
            }
            PortRecord::new(port, Proto::Tcp, state, reason)
        })
        .collect())
}

fn rand_port() -> u16 {
    use rand::Rng;
    rand::thread_rng().gen_range(40000..60000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_match_documented_scan_types() {
        assert_eq!(ScanType::Syn.flags_byte(), 0x02);
        assert_eq!(ScanType::Null.flags_byte(), 0x00);
        assert_eq!(ScanType::Fin.flags_byte(), 0x01);
        assert_eq!(ScanType::Xmas.flags_byte(), 0x29);
        assert_eq!(ScanType::Ack.flags_byte(), 0x10);
        assert_eq!(ScanType::Window.flags_byte(), 0x10);
        assert_eq!(ScanType::Maimon.flags_byte(), 0x11);
    }

    #[test]
    fn syn_classification() {
        assert_eq!(classify(ScanType::Syn, encode_tcp(FLAG_SYN | FLAG_ACK, 100)), (PortState::Open, "syn-ack"));
        assert_eq!(classify(ScanType::Syn, encode_tcp(FLAG_RST | FLAG_ACK, 0)), (PortState::Closed, "reset"));
        assert_eq!(classify(ScanType::Syn, 0), (PortState::Filtered, "no-response"));
        assert_eq!(classify(ScanType::Syn, encode_icmp(13, false)), (PortState::Filtered, "admin-prohibited"));
    }

    #[test]
    fn null_fin_xmas_maimon_silence_is_open_filtered() {
        for st in [ScanType::Null, ScanType::Fin, ScanType::Xmas, ScanType::Maimon] {
            assert_eq!(classify(st, 0).0, PortState::OpenFiltered);
            assert_eq!(classify(st, encode_tcp(FLAG_RST, 0)).0, PortState::Closed);
        }
    }

    #[test]
    fn ack_scan_is_never_open_or_closed() {
        assert_eq!(classify(ScanType::Ack, encode_tcp(FLAG_RST, 0)).0, PortState::Unfiltered);
        assert_eq!(classify(ScanType::Ack, 0).0, PortState::Filtered);
    }

    #[test]
    fn window_scan_reads_the_rst_window_field() {
        assert_eq!(classify(ScanType::Window, encode_tcp(FLAG_RST, 512)).0, PortState::Open);
        assert_eq!(classify(ScanType::Window, encode_tcp(FLAG_RST, 0)).0, PortState::Closed);
        assert_eq!(classify(ScanType::Window, 0).0, PortState::Filtered);
    }
}
