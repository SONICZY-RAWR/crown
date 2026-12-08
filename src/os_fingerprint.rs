// os_fingerprint.rs
// -----------------------------------------------------------------------------
// -O / --osscan-guess: OS guess from a live TCP handshake.
//
// nmap's -O compares ~a dozen+ TCP/IP stack behaviours against a database that
// took decades to build. Crown does a MUCH smaller version of the same idea:
// send ONE SYN (with the usual MSS/SACK/Timestamps/NOP/WScale options — a
// target only echoes options it was offered) to an open port and read the
// SYN-ACK:
//
//     initial TTL bucket (32/64/128/255)   | advertised TCP window
//     TCP option ORDER in the SYN-ACK      | DF bit | window-scale value
//
// Each signature in OS_SIGS is scored against that; the score becomes the
// "accuracy" percentage. Without --osscan-guess only a confident match (>= 80%)
// is reported; with it you also get the next-best guesses (>= 40%).
//
// HONEST LIMITS: the table is small and written from well-known stack
// behaviour; real devices (middleboxes, NAT, tuned kernels) will not always
// match. Treat the result as a hint, not a fact — banners/-sV are more reliable.
// IPv4 only: raw IPv6 sockets don't expose the hop limit.
//
// EXTEND THIS: add OsSig lines. Capture a real SYN-ACK from a machine you own
// (run with -vv to see TTL/window/options) and copy its values in.
// Needs root / CAP_NET_RAW.
// -----------------------------------------------------------------------------

use crate::net::*;
use crate::report::{OsInfo, OsMatch};
use rand::Rng;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Observation {
    pub ttl: u8,
    pub window: u16,
    pub df: bool,
    pub options: String,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
}

struct OsSig {
    name: &'static str,
    initial_ttl: u8,
    windows: &'static [u16],
    options: &'static str,
    df: bool,
    wscale: Option<u8>,
}

const OS_SIGS: &[OsSig] = &[
    OsSig { name: "Linux 3.x - 6.x", initial_ttl: 64, windows: &[29200, 28960, 64240, 65160, 14600, 65483, 43690], options: "MSS,SACK,TS,NOP,WS", df: true, wscale: Some(7) },
    OsSig { name: "Microsoft Windows 10 / 11 / Server 2016-2022", initial_ttl: 128, windows: &[64240, 65535], options: "MSS,NOP,WS,NOP,NOP,SACK", df: true, wscale: Some(8) },
    OsSig { name: "Microsoft Windows 7 / 8 / Server 2008-2012", initial_ttl: 128, windows: &[8192, 16384], options: "MSS,NOP,WS,NOP,NOP,SACK", df: true, wscale: Some(8) },
    OsSig { name: "Apple macOS / iOS", initial_ttl: 64, windows: &[65535], options: "MSS,NOP,WS,NOP,NOP,TS,SACK,EOL", df: true, wscale: None },
    OsSig { name: "FreeBSD", initial_ttl: 64, windows: &[65535], options: "MSS,NOP,WS,SACK,TS", df: true, wscale: Some(6) },
    OsSig { name: "Cisco IOS / network appliance", initial_ttl: 255, windows: &[4128, 16384], options: "MSS", df: false, wscale: None },
];

fn ttl_bucket(ttl: u8) -> u8 {
    match ttl {
        0..=32 => 32,
        33..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

fn family_for(ttl: u8) -> &'static str {
    match ttl_bucket(ttl) {
        32 => "old/embedded stack (initial TTL 32)",
        64 => "Linux / BSD / macOS family (initial TTL 64)",
        128 => "Windows family (initial TTL 128)",
        _ => "network appliance / Solaris family (initial TTL 255)",
    }
}

fn kinds(s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = s.split(',').filter(|k| *k != "NOP" && *k != "EOL").collect();
    v.sort_unstable();
    v
}

fn score(sig: &OsSig, o: &Observation) -> u8 {
    let mut got = 0u32;
    let mut max = 3 + 4 + 2 + 1;
    if ttl_bucket(o.ttl) == sig.initial_ttl {
        got += 3;
    }
    if o.options == sig.options {
        got += 4;
    } else if kinds(&o.options) == kinds(sig.options) {
        got += 1; // same options, different order
    }
    if sig.windows.contains(&o.window) {
        got += 2;
    }
    if o.df == sig.df {
        got += 1;
    }
    if let Some(ws) = sig.wscale {
        max += 1;
        if o.wscale == Some(ws) {
            got += 1;
        }
    }
    ((got * 100) / max) as u8
}

pub fn analyze(o: &Observation, guess: bool) -> OsInfo {
    let mut all: Vec<OsMatch> = OS_SIGS.iter().map(|s| OsMatch { name: s.name.to_string(), accuracy: score(s, o) }).collect();
    all.sort_by_key(|a| std::cmp::Reverse(a.accuracy));
    let matches: Vec<OsMatch> = if guess {
        all.into_iter().filter(|m| m.accuracy >= 40).take(4).collect()
    } else {
        all.into_iter().filter(|m| m.accuracy >= 80).take(1).collect()
    };
    OsInfo {
        ttl: o.ttl,
        window: o.window,
        options: o.options.clone(),
        df: o.df,
        family: family_for(o.ttl).to_string(),
        matches,
    }
}

/// Sends SYN(+options) to `port`, reads the SYN-ACK. Blocking: call through spawn_blocking.
pub fn probe_blocking(target: IpAddr, port: u16, timeout_ms: u64) -> Result<Observation, String> {
    let IpAddr::V4(target_v4) = target else {
        return Err("OS detection is IPv4 only (raw IPv6 sockets do not expose the hop limit)".into());
    };
    let src = local_ip_for(target).ok_or("could not determine local IP")?;
    let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))
        .map_err(|e| format!("raw socket creation failed (needs root/CAP_NET_RAW): {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(100))).map_err(|e| e.to_string())?;
    let sport: u16 = rand::thread_rng().gen_range(40000..60000);
    let dest: SockAddr = SocketAddr::new(target, 0).into();
    let mut buf = [0u8; 4096];

    for _attempt in 0..2 {
        let seg = build_tcp_segment(src, target, sport, port, FLAG_SYN, true);
        sock.send_to(&seg, &dest).map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline {
            let Ok((n, from)) = recv_raw(&sock, &mut buf) else { continue };
            let Some(r) = parse_tcp_reply(&buf[..n], false, from) else { continue };
            if r.src_ip != IpAddr::V4(target_v4) || r.dst_port != sport || r.src_port != port {
                continue;
            }
            if r.flags & (FLAG_SYN | FLAG_ACK) != (FLAG_SYN | FLAG_ACK) {
                continue;
            }
            let (options, mss, wscale) = describe_options(&r.options);
            return Ok(Observation { ttl: r.ttl.unwrap_or(0), window: r.window, df: r.df.unwrap_or(false), options, mss, wscale });
        }
    }
    Err("no SYN-ACK received".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(ttl: u8, window: u16, options: &str, df: bool, wscale: Option<u8>) -> Observation {
        Observation { ttl, window, df, options: options.into(), mss: Some(1460), wscale }
    }

    #[test]
    fn linux_synack_matches_linux_best() {
        let o = analyze(&obs(64, 64240, "MSS,SACK,TS,NOP,WS", true, Some(7)), false);
        assert_eq!(o.matches[0].name, "Linux 3.x - 6.x");
        assert!(o.matches[0].accuracy >= 90);
    }

    #[test]
    fn windows_synack_matches_windows_and_hop_decrement_is_tolerated() {
        // 5 hops away: TTL 123 still buckets to 128
        let o = analyze(&obs(123, 65535, "MSS,NOP,WS,NOP,NOP,SACK", true, Some(8)), false);
        assert!(o.matches[0].name.starts_with("Microsoft Windows 10"));
    }

    #[test]
    fn unknown_stack_is_silent_without_guess_and_listed_with_guess() {
        let weird = obs(64, 1234, "MSS,WS", true, Some(2));
        assert!(analyze(&weird, false).matches.is_empty());
        let g = analyze(&weird, true);
        assert!(!g.matches.is_empty());
        assert!(g.family.contains("Linux / BSD"));
    }

    #[test]
    fn option_order_difference_scores_partially() {
        let reordered = score(&OS_SIGS[0], &obs(64, 64240, "MSS,TS,SACK,NOP,WS", true, Some(7)));
        let exact = score(&OS_SIGS[0], &obs(64, 64240, "MSS,SACK,TS,NOP,WS", true, Some(7)));
        assert!(reordered < exact && reordered >= 50);
    }
}
