// traceroute.rs
// -----------------------------------------------------------------------------
// --traceroute: hop-by-hop path to the target using TCP SYN probes with a rising
// IP TTL / hop limit (the same approach as `nmap --traceroute` and tcptraceroute,
// which gets through firewalls that drop UDP/ICMP traceroute).
//
//   * Router at hop N drops the probe and sends ICMP "time exceeded" -> that's hop N.
//   * The target itself answers the SYN (SYN-ACK or RST) -> we've arrived.
//   * ICMP "destination unreachable" -> stop (the path ends there).
//   * Silence -> "*" (many routers don't answer).
//
// IPv4 and IPv6. Needs root / CAP_NET_RAW (raw TCP + raw ICMP sockets).
// -----------------------------------------------------------------------------

use crate::net::*;
use crate::report::Hop;
use rand::Rng;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

enum Outcome {
    Hop(IpAddr),
    Reached(IpAddr),
    Silent,
}

fn wait_for_reply(
    tcp: &Socket,
    icmp: &Socket,
    target: IpAddr,
    sport: u16,
    dport: u16,
    v6: bool,
    wait: Duration,
) -> Outcome {
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let mut got = false;
        while let Ok((n, from)) = recv_raw(tcp, &mut buf) {
            got = true;
            if let Some(r) = parse_tcp_reply(&buf[..n], v6, from) {
                if r.src_ip == target && r.dst_port == sport && r.src_port == dport {
                    return Outcome::Reached(target);
                }
            }
        }
        while let Ok((n, from)) = recv_raw(icmp, &mut buf) {
            got = true;
            if let Some(e) = parse_icmp_error(&buf[..n], v6, from) {
                if e.orig_dst == target && e.orig_sport == sport {
                    return match e.kind {
                        IcmpKind::TimeExceeded => Outcome::Hop(e.from),
                        IcmpKind::Unreachable => Outcome::Reached(e.from),
                    };
                }
            }
        }
        if !got {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    Outcome::Silent
}

/// Blocking traceroute: call through spawn_blocking.
pub fn trace_blocking(target: IpAddr, port: u16, max_hops: u8, timeout_ms: u64) -> Result<Vec<Hop>, String> {
    let v6 = target.is_ipv6();
    let src = local_ip_for(target).ok_or("could not determine local IP")?;
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let tcp = Socket::new(domain, Type::RAW, Some(Protocol::TCP))
        .map_err(|e| format!("raw socket creation failed (needs root/CAP_NET_RAW): {e}"))?;
    let icmp = Socket::new(domain, Type::RAW, Some(if v6 { Protocol::ICMPV6 } else { Protocol::ICMPV4 }))
        .map_err(|e| format!("raw ICMP socket creation failed: {e}"))?;
    tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
    icmp.set_nonblocking(true).map_err(|e| e.to_string())?;

    let sport: u16 = rand::thread_rng().gen_range(40000..60000);
    let dest: SockAddr = SocketAddr::new(target, 0).into();
    let wait = Duration::from_millis(timeout_ms.max(1000));

    let mut hops: Vec<Hop> = Vec::new();
    let mut silent_run = 0;
    for ttl in 1..=max_hops {
        let set = if v6 { tcp.set_unicast_hops_v6(ttl as u32) } else { tcp.set_ttl(ttl as u32) };
        set.map_err(|e| format!("set TTL: {e}"))?;

        let mut result = Outcome::Silent;
        let mut rtt = None;
        for _attempt in 0..2 {
            let seg = build_tcp_segment(src, target, sport, port, FLAG_SYN, false);
            let start = Instant::now();
            tcp.send_to(&seg, &dest).map_err(|e| e.to_string())?;
            result = wait_for_reply(&tcp, &icmp, target, sport, port, v6, wait);
            if !matches!(result, Outcome::Silent) {
                rtt = Some(start.elapsed().as_secs_f32() * 1000.0);
                break;
            }
        }
        match result {
            Outcome::Hop(ip) => {
                silent_run = 0;
                hops.push(Hop { ttl, ip: Some(ip), rtt_ms: rtt, host: None });
            }
            Outcome::Reached(ip) => {
                hops.push(Hop { ttl, ip: Some(ip), rtt_ms: rtt, host: None });
                break;
            }
            Outcome::Silent => {
                silent_run += 1;
                hops.push(Hop { ttl, ip: None, rtt_ms: None, host: None });
                if silent_run >= 5 {
                    break;
                }
            }
        }
    }
    while matches!(hops.last(), Some(h) if h.ip.is_none()) {
        hops.pop(); // trailing "* * *" tells nothing
    }
    Ok(hops)
}
