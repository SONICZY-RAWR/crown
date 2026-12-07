// render.rs
// -----------------------------------------------------------------------------
// Terminal / -oN presentation of a HostReport, nmap-style:
//
//   Crown scan report for host (1.2.3.4)
//   Not shown: 97 closed tcp ports (conn-refused)
//   PORT    STATE SERVICE  REASON   VERSION
//   22/tcp  open  ssh      syn-ack  OpenSSH 9.6p1 (protocol 2.0)
//   | http-title: Welcome
//
//   * REASON column only with --reason, VERSION column only with -sV
//   * --open hides everything that isn't open / possibly open
//   * When more than 25 ports share one non-open state, they are collapsed into
//     the "Not shown:" line (same rule nmap uses) — also used by the XML writer
//     to produce <extraports>.
// -----------------------------------------------------------------------------

use crate::args::Args;
use crate::output::log;
use crate::report::{HostReport, PortRecord, PortState, Proto};
use colored::*;
use std::collections::HashMap;

pub struct Collapsed {
    pub proto: Proto,
    pub state: PortState,
    pub count: usize,
    pub reason: &'static str,
}

const COLLAPSE_OVER: usize = 25;

/// Splits ports into (shown, collapsed-summary). With `open_only`, everything
/// not open-ish is simply dropped (nmap prints no "Not shown" line then).
pub fn visible<'a>(ports: &'a [PortRecord], open_only: bool) -> (Vec<&'a PortRecord>, Vec<Collapsed>) {
    if open_only {
        return (ports.iter().filter(|p| p.state.is_open_ish()).collect(), Vec::new());
    }
    let mut hide: Vec<(Proto, PortState)> = Vec::new();
    let mut summary = Vec::new();
    for proto in [Proto::Tcp, Proto::Udp] {
        let mut counts: HashMap<&'static str, (PortState, usize)> = HashMap::new();
        for p in ports.iter().filter(|p| p.proto == proto && p.state != PortState::Open) {
            counts.entry(p.state.label()).or_insert((p.state, 0)).1 += 1;
        }
        if let Some((state, count)) = counts.values().max_by_key(|(_, c)| *c).copied() {
            if count > COLLAPSE_OVER {
                // most common reason among the collapsed ports
                let mut rc: HashMap<&'static str, usize> = HashMap::new();
                for p in ports.iter().filter(|p| p.proto == proto && p.state == state) {
                    *rc.entry(p.reason).or_default() += 1;
                }
                let reason = rc.into_iter().max_by_key(|(_, c)| *c).map(|(r, _)| r).unwrap_or("");
                hide.push((proto, state));
                summary.push(Collapsed { proto, state, count, reason });
            }
        }
    }
    let shown = ports.iter().filter(|p| !hide.contains(&(p.proto, p.state))).collect();
    (shown, summary)
}

fn state_colored(state: PortState, width: usize) -> ColoredString {
    let padded = format!("{:<width$}", state.label());
    match state {
        PortState::Open => padded.green(),
        PortState::Closed => padded.red(),
        PortState::Filtered | PortState::OpenFiltered => padded.yellow(),
        PortState::Unfiltered => padded.cyan(),
    }
}

fn service_text(p: &PortRecord) -> String {
    match &p.service {
        Some(s) => s.display_name(),
        None => crate::ports::service_name(p.port, p.proto).unwrap_or_else(|| "unknown".to_string()),
    }
}

fn print_scripts(p: &PortRecord) {
    for s in &p.scripts {
        let lines: Vec<&str> = s.output.lines().collect();
        match lines.as_slice() {
            [] => {}
            [one] => log(format!("{}{}: {}", "|_".dimmed(), s.id.cyan(), one)),
            many => {
                log(format!("{}{}:", "| ".dimmed(), s.id.cyan()));
                for (i, l) in many.iter().enumerate() {
                    let lead = if i + 1 == many.len() { "|_" } else { "| " };
                    log(format!("{}  {}", lead.dimmed(), l));
                }
            }
        }
    }
}

pub fn print_host(args: &Args, rep: &HostReport, display: &str) {
    log(format!("\n{} {}", "Crown scan report for".bold(), display.bold()));
    let (shown, collapsed) = visible(&rep.ports, args.open_only);
    for c in &collapsed {
        log(format!("Not shown: {} {} {} ports ({})", c.count, c.state.label(), c.proto.as_str(), c.reason));
    }

    if shown.is_empty() {
        if rep.ports.is_empty() {
            log("No ports were scanned.".yellow().to_string());
        } else {
            log("No open ports found.".yellow().to_string());
        }
    } else {
        let show_version = args.service_version;
        let rows: Vec<(String, &PortRecord, String, String)> = shown
            .iter()
            .map(|p| {
                let ver = p.service.as_ref().map(|s| s.version_text()).unwrap_or_default();
                (format!("{}/{}", p.port, p.proto.as_str()), *p, service_text(p), ver)
            })
            .collect();
        let w_port = rows.iter().map(|r| r.0.len()).max().unwrap_or(4).max(4);
        let w_state = rows.iter().map(|r| r.1.state.label().len()).max().unwrap_or(5).max(5);
        let w_serv = rows.iter().map(|r| r.2.len()).max().unwrap_or(7).max(7);
        let w_reason = rows.iter().map(|r| r.1.reason.len()).max().unwrap_or(6).max(6);

        let mut head = format!("{:<w_port$}  {:<w_state$}  {:<w_serv$}", "PORT", "STATE", "SERVICE");
        if args.reason {
            head.push_str(&format!("  {:<w_reason$}", "REASON"));
        }
        if show_version {
            head.push_str("  VERSION");
        }
        log(head.trim_end().bold().to_string());
        for (port, rec, serv, ver) in &rows {
            let mut line = format!("{:<w_port$}  {}  {:<w_serv$}", port, state_colored(rec.state, w_state), serv);
            if args.reason {
                line.push_str(&format!("  {:<w_reason$}", rec.reason));
            }
            if show_version {
                line.push_str(&format!("  {ver}"));
            }
            log(line.trim_end().to_string());
            print_scripts(rec);
        }
    }

    if !rep.ack_ports.is_empty() {
        let unf: Vec<String> = rep.ack_ports.iter().filter(|p| p.state == PortState::Unfiltered).map(|p| p.port.to_string()).collect();
        let fil = rep.ack_ports.iter().filter(|p| p.state == PortState::Filtered).count();
        log(format!("\n{} (firewall rule map)", "ACK scan".cyan().bold()));
        log(format!("  {} port(s) unfiltered (reachable, no stateful filter), {} filtered", unf.len(), fil));
        if !unf.is_empty() && unf.len() <= 30 {
            log(format!("  unfiltered: {}", unf.join(", ")));
        }
    }

    if let Some(os) = &rep.os {
        log(format!("\n{}", "OS detection".cyan().bold()));
        log(format!("  TTL {}  window {}  options [{}]  DF={}", os.ttl, os.window, os.options, os.df));
        if os.matches.is_empty() {
            log(format!("  No confident match — closest family: {}", os.family.yellow()));
            log("  (use --osscan-guess to list the nearest candidates)".dimmed().to_string());
        } else {
            for m in &os.matches {
                log(format!("  {} ({}%)", m.name.yellow(), m.accuracy));
            }
        }
        log("  Heuristic only — not nmap's full OS fingerprint database.".dimmed().to_string());
    }

    if !rep.hops.is_empty() {
        log(format!("\n{} (using port {}/tcp)", "TRACEROUTE".cyan().bold(), rep.trace_port.unwrap_or(0)));
        log(format!("{:<4} {:<10} ADDRESS", "HOP", "RTT"));
        for h in &rep.hops {
            let rtt = h.rtt_ms.map(|r| format!("{r:.2} ms")).unwrap_or_else(|| "...".into());
            let addr = match (&h.host, h.ip) {
                (Some(name), Some(ip)) => format!("{name} ({ip})"),
                (None, Some(ip)) => ip.to_string(),
                _ => "*".to_string(),
            };
            log(format!("{:<4} {:<10} {}", h.ttl, rtt, addr));
        }
    }
    log(format!("{} {:.2}s", "Host scanned in".dimmed(), rep.elapsed_secs));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(port: u16, state: PortState, reason: &'static str) -> PortRecord {
        PortRecord::new(port, Proto::Tcp, state, reason)
    }

    #[test]
    fn many_closed_ports_collapse_into_not_shown() {
        let mut ports: Vec<PortRecord> = (1..=40).map(|p| rec(p, PortState::Closed, "conn-refused")).collect();
        ports.push(rec(80, PortState::Open, "syn-ack"));
        let (shown, collapsed) = visible(&ports, false);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].port, 80);
        assert_eq!((collapsed[0].count, collapsed[0].state, collapsed[0].reason), (40, PortState::Closed, "conn-refused"));
    }

    #[test]
    fn few_closed_ports_stay_visible() {
        let ports: Vec<PortRecord> = (1..=5).map(|p| rec(p, PortState::Closed, "reset")).collect();
        assert_eq!(visible(&ports, false).0.len(), 5);
    }

    #[test]
    fn open_only_keeps_open_and_possibly_open() {
        let ports = vec![
            rec(1, PortState::Open, "syn-ack"),
            rec(2, PortState::Closed, "reset"),
            rec(3, PortState::OpenFiltered, "no-response"),
            rec(4, PortState::Filtered, "no-response"),
        ];
        let (shown, collapsed) = visible(&ports, true);
        assert_eq!(shown.iter().map(|p| p.port).collect::<Vec<_>>(), vec![1, 3]);
        assert!(collapsed.is_empty());
    }
}
