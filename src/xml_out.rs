// xml_out.rs
// -----------------------------------------------------------------------------
// -oX: nmap-compatible XML report built from the HostReports. The structure
// follows nmap's DTD (nmaprun / scaninfo / host / address / hostnames / ports /
// extraports / port / state / service / script / os / trace / runstats) so tools
// that read nmap XML can ingest it. Crown-specific details are limited to the
// `scanner="crown"` attribute.
// -----------------------------------------------------------------------------

use crate::args::Args;
use crate::render::visible;
use crate::report::{HostReport, PortRecord, Proto};
use std::fmt::Write;
use std::net::IpAddr;

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 => {} // illegal in XML 1.0
            c => out.push(c),
        }
    }
    out
}

/// [22,80,81,82] -> "22,80-82"
pub fn compress_ports(ports: &[u16]) -> String {
    let mut sorted: Vec<u16> = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let start = sorted[i];
        let mut end = start;
        while i + 1 < sorted.len() && sorted[i + 1] == end + 1 {
            i += 1;
            end = sorted[i];
        }
        parts.push(if start == end { start.to_string() } else { format!("{start}-{end}") });
        i += 1;
    }
    parts.join(",")
}

fn port_xml(out: &mut String, p: &PortRecord) {
    let _ = write!(out, "<port protocol=\"{}\" portid=\"{}\"><state state=\"{}\" reason=\"{}\" reason_ttl=\"0\"/>", p.proto.as_str(), p.port, p.state.label(), escape(p.reason));
    if let Some(s) = &p.service {
        let mut attrs = format!("name=\"{}\"", escape(&s.name));
        if let Some(v) = &s.product {
            let _ = write!(attrs, " product=\"{}\"", escape(v));
        }
        if let Some(v) = &s.version {
            let _ = write!(attrs, " version=\"{}\"", escape(v));
        }
        if let Some(v) = &s.extra {
            let _ = write!(attrs, " extrainfo=\"{}\"", escape(v));
        }
        if s.tls {
            attrs.push_str(" tunnel=\"ssl\"");
        }
        let _ = write!(attrs, " method=\"{}\" conf=\"{}\"", s.method, if s.method == "probed" { 10 } else { 3 });
        match &s.cpe {
            Some(c) => {
                let _ = write!(out, "<service {attrs}><cpe>{}</cpe></service>", escape(c));
            }
            None => {
                let _ = write!(out, "<service {attrs}/>");
            }
        }
    } else if let Some(name) = crate::ports::service_name(p.port, p.proto) {
        let _ = write!(out, "<service name=\"{}\" method=\"table\" conf=\"3\"/>", escape(&name));
    }
    for sc in &p.scripts {
        let _ = write!(out, "<script id=\"{}\" output=\"{}\"/>", escape(&sc.id), escape(&sc.output));
    }
    out.push_str("</port>\n");
}

fn host_xml(out: &mut String, args: &Args, h: &HostReport) {
    let _ = writeln!(out, "<host starttime=\"{}\" endtime=\"{}\">", h.start_unix, h.start_unix + h.elapsed_secs.ceil() as u64);
    out.push_str("<status state=\"up\" reason=\"user-set\" reason_ttl=\"0\"/>\n");
    let addrtype = if h.ip.is_ipv6() { "ipv6" } else { "ipv4" };
    let _ = writeln!(out, "<address addr=\"{}\" addrtype=\"{addrtype}\"/>", h.ip);
    if h.target != h.ip.to_string() {
        let _ = writeln!(out, "<hostnames><hostname name=\"{}\" type=\"user\"/></hostnames>", escape(&h.target));
    } else {
        out.push_str("<hostnames/>\n");
    }

    let (shown, collapsed) = visible(&h.ports, args.open_only);
    out.push_str("<ports>");
    for c in &collapsed {
        let _ = write!(
            out,
            "<extraports state=\"{}\" count=\"{}\"><extrareasons reason=\"{}\" count=\"{}\" proto=\"{}\"/></extraports>",
            c.state.label(), c.count, escape(c.reason), c.count, c.proto.as_str()
        );
    }
    out.push('\n');
    for p in shown {
        port_xml(out, p);
    }
    out.push_str("</ports>\n");

    if let Some(os) = &h.os {
        out.push_str("<os>");
        for m in &os.matches {
            let _ = write!(out, "<osmatch name=\"{}\" accuracy=\"{}\"/>", escape(&m.name), m.accuracy);
        }
        let _ = writeln!(out, "<!-- ttl={} window={} options={} df={} family={} --></os>", os.ttl, os.window, escape(&os.options), os.df, escape(&os.family));
    }
    if !h.hops.is_empty() {
        let _ = write!(out, "<trace proto=\"tcp\" port=\"{}\">", h.trace_port.unwrap_or(0));
        for hop in &h.hops {
            let ip: Option<IpAddr> = hop.ip;
            let _ = write!(out, "<hop ttl=\"{}\"", hop.ttl);
            if let Some(ip) = ip {
                let _ = write!(out, " ipaddr=\"{ip}\"");
            }
            if let Some(r) = hop.rtt_ms {
                let _ = write!(out, " rtt=\"{r:.2}\"");
            }
            if let Some(n) = &hop.host {
                let _ = write!(out, " host=\"{}\"", escape(n));
            }
            out.push_str("/>");
        }
        out.push_str("</trace>\n");
    }
    out.push_str("</host>\n");
}

pub fn render(args: &Args, reports: &[HostReport], start_unix: u64, elapsed: f32) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!-- Crown scan report (nmap-compatible XML) -->\n");
    let _ = writeln!(
        out,
        "<nmaprun scanner=\"crown\" args=\"{}\" start=\"{}\" version=\"{}\" xmloutputversion=\"1.05\">",
        escape(&args.cmdline), start_unix, env!("CARGO_PKG_VERSION")
    );
    if let Some(first) = reports.first() {
        for proto in [Proto::Tcp, Proto::Udp] {
            let ports: Vec<u16> = first.ports.iter().filter(|p| p.proto == proto).map(|p| p.port).collect();
            if !ports.is_empty() {
                let stype = if proto == Proto::Udp { "udp".to_string() } else { first.scan_type.clone() };
                let _ = writeln!(out, "<scaninfo type=\"{}\" protocol=\"{}\" numservices=\"{}\" services=\"{}\"/>", escape(&stype), proto.as_str(), ports.len(), compress_ports(&ports));
            }
        }
    }
    let _ = writeln!(out, "<verbose level=\"{}\"/>", args.verbosity);
    for h in reports {
        host_xml(&mut out, args, h);
    }
    let _ = writeln!(
        out,
        "<runstats><finished time=\"{}\" elapsed=\"{:.2}\" exit=\"success\"/><hosts up=\"{n}\" down=\"0\" total=\"{n}\"/></runstats>",
        start_unix + elapsed.ceil() as u64, elapsed, n = reports.len()
    );
    out.push_str("</nmaprun>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_xml_special_chars_and_drops_control_bytes() {
        assert_eq!(escape("a<b>&\"'\u{1}x"), "a&lt;b&gt;&amp;&quot;&apos;x");
    }

    #[test]
    fn port_ranges_are_compressed() {
        assert_eq!(compress_ports(&[80, 22, 81, 82, 443]), "22,80-82,443");
        assert_eq!(compress_ports(&[]), "");
    }
}
