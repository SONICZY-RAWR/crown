// service.rs
// -----------------------------------------------------------------------------
// -sV: real service + version detection.
//
// For each open TCP port:
//   1. PASSIVE: connect and just listen. SSH, FTP, SMTP, POP3, IMAP, MySQL, VNC,
//      Telnet... speak first, so the banner alone usually identifies them.
//   2. ACTIVE (only if the service stayed silent), in an order chosen from the
//      port number: TLS handshake (then HTTP over it, or the TLS service's own
//      greeting), plain HTTP GET, PostgreSQL SSLRequest, RDP X.224 request.
//   3. The reply is matched against signature tables (regex -> product, version,
//      extra info, CPE). Binary protocols (MySQL, Telnet, RDP, PostgreSQL) have
//      small hand-written matchers.
//   4. No match -> we fall back to the port-number guess and mark it `name?`
//      (same convention as nmap: a trailing ? means "guessed, not confirmed").
//
// The CPE feeds the NVD lookup (advisories.rs) so CVE matching is by exact
// product+version instead of text search.
//
// EXTEND THIS: add a Sig line to BANNER_SIGS / HTTP_SERVER_SIGS. Templates use
// $1..$4 for regex capture groups. This is a small curated table, NOT nmap's
// ~12,000-line service-probes database — unknown services stay `name?`.
// -----------------------------------------------------------------------------

use crate::http_client::{parse_response, Response};
use crate::report::{Proto, ServiceInfo};
use regex::{Captures, Regex};
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

struct Sig {
    re: &'static str,
    name: &'static str,
    product: &'static str,
    version: &'static str,
    extra: &'static str,
    cpe: &'static str,
}

const fn sig(
    re: &'static str,
    name: &'static str,
    product: &'static str,
    version: &'static str,
    extra: &'static str,
    cpe: &'static str,
) -> Sig {
    Sig {
        re,
        name,
        product,
        version,
        extra,
        cpe,
    }
}

/// Matched against the first bytes a service sends (or replies to a probe).
const BANNER_SIGS: &[Sig] = &[
    sig(
        r"^SSH-(\d+\.\d+)-OpenSSH[_-]([\w.]+)(?: ([^\r\n]+))?",
        "ssh",
        "OpenSSH",
        "$2",
        "$3; protocol $1",
        "cpe:/a:openbsd:openssh:$2",
    ),
    sig(
        r"^SSH-(\d+\.\d+)-dropbear_([\w.]+)",
        "ssh",
        "Dropbear sshd",
        "$2",
        "protocol $1",
        "cpe:/a:dropbear_ssh_project:dropbear_ssh:$2",
    ),
    sig(r"^SSH-(\d+\.\d+)-(\S+)", "ssh", "$2", "", "protocol $1", ""),
    sig(
        r"^220[ -].*?vsFTPd (\d[\w.]*)",
        "ftp",
        "vsftpd",
        "$1",
        "",
        "cpe:/a:vsftpd_project:vsftpd:$1",
    ),
    sig(
        r"^220[ -].*?ProFTPD (\d[\w.]*)",
        "ftp",
        "ProFTPD",
        "$1",
        "",
        "cpe:/a:proftpd:proftpd:$1",
    ),
    sig(
        r"^220[ -].*?ProFTPD",
        "ftp",
        "ProFTPD",
        "",
        "",
        "cpe:/a:proftpd:proftpd",
    ),
    sig(r"^220[ -].*?Pure-FTPd", "ftp", "Pure-FTPd", "", "", ""),
    sig(
        r"^220[ -].*?ESMTP Postfix(?: \(([^)]*)\))?",
        "smtp",
        "Postfix smtpd",
        "",
        "$1",
        "cpe:/a:postfix:postfix",
    ),
    sig(
        r"^220[ -].*?ESMTP Exim (\d[\w.]*)",
        "smtp",
        "Exim smtpd",
        "$1",
        "",
        "cpe:/a:exim:exim:$1",
    ),
    sig(
        r"^220[ -].*?Sendmail(?:[ /](\d[\w.]*))?",
        "smtp",
        "Sendmail",
        "$1",
        "",
        "cpe:/a:sendmail:sendmail:$1",
    ),
    sig(r"^220[ -].*?\bE?SMTP\b", "smtp", "", "", "", ""),
    sig(r"^220[ -]", "ftp", "", "", "", ""),
    sig(
        r"^\+OK.*?Dovecot",
        "pop3",
        "Dovecot pop3d",
        "",
        "",
        "cpe:/a:dovecot:dovecot",
    ),
    sig(r"^\+OK", "pop3", "", "", "", ""),
    sig(
        r"^\* OK.*?Dovecot",
        "imap",
        "Dovecot imapd",
        "",
        "",
        "cpe:/a:dovecot:dovecot",
    ),
    sig(r"^\* OK", "imap", "", "", "", ""),
    sig(r"^RFB (\d{3}\.\d{3})", "vnc", "", "", "protocol $1", ""),
    sig(
        r"^(?:-(?:ERR|DENIED|NOAUTH|WRONGPASS)\b|\+PONG)",
        "redis",
        "Redis key-value store",
        "",
        "",
        "",
    ),
    sig(r"^@RSYNCD: (\d+\.\d+)", "rsync", "", "", "protocol $1", ""),
    sig(r"^RTSP/1\.\d", "rtsp", "", "", "", ""),
    sig(r"^SIP/2\.0", "sip", "", "", "", ""),
    sig(r"^AMQP", "amqp", "", "", "", ""),
];

/// Matched against the HTTP `Server:` header value.
const HTTP_SERVER_SIGS: &[Sig] = &[
    sig(
        r"^Apache/(\d[\w.]*)(?: \(([^)]*)\))?",
        "http",
        "Apache httpd",
        "$1",
        "$2",
        "cpe:/a:apache:http_server:$1",
    ),
    sig(
        r"^nginx/(\d[\w.]*)",
        "http",
        "nginx",
        "$1",
        "",
        "cpe:/a:f5:nginx:$1",
    ),
    sig(r"^nginx$", "http", "nginx", "", "", ""),
    sig(
        r"^Microsoft-IIS/(\d[\w.]*)",
        "http",
        "Microsoft IIS httpd",
        "$1",
        "",
        "cpe:/a:microsoft:internet_information_services:$1",
    ),
    sig(
        r"^lighttpd/(\d[\w.]*)",
        "http",
        "lighttpd",
        "$1",
        "",
        "cpe:/a:lighttpd:lighttpd:$1",
    ),
    sig(
        r"^openresty/(\d[\w.]*)",
        "http",
        "OpenResty",
        "$1",
        "",
        "cpe:/a:openresty:openresty:$1",
    ),
    sig(
        r"^Jetty\(?(\d[\w.]*)",
        "http",
        "Jetty",
        "$1",
        "",
        "cpe:/a:eclipse:jetty:$1",
    ),
    sig(
        r"^Werkzeug/(\d[\w.]*)",
        "http",
        "Werkzeug httpd",
        "$1",
        "",
        "cpe:/a:palletsprojects:werkzeug:$1",
    ),
    sig(
        r"^Apache-Coyote/(\d[\w.]*)",
        "http",
        "Apache Tomcat/Coyote JSP engine",
        "$1",
        "",
        "",
    ),
    sig(r"^gunicorn/?(\d[\w.]*)?", "http", "gunicorn", "$1", "", ""),
    sig(r"^Caddy", "http", "Caddy httpd", "", "", ""),
    sig(r"^cloudflare", "http", "cloudflare", "", "", ""),
    sig(r"^([A-Za-z][\w.-]*)/(\d[\w.]*)", "http", "$1", "$2", "", ""),
    sig(
        r"^Microsoft-HTTPAPI/(\d[\w.]*)",
        "http",
        "Microsoft HTTPAPI httpd",
        "$1",
        "",
        "cpe:/a:microsoft:httpapi:$1",
    ),
    sig(r"^LiteSpeed", "http", "LiteSpeed httpd", "", "", ""),
    sig(r"^envoy$", "http", "Envoy proxy", "", "", ""),
    sig(r"^HAProxy", "http", "HAProxy", "", "", ""),
    sig(r"^uvicorn", "http", "Uvicorn", "", "", ""),
];

fn compiled(
    table: &'static [Sig],
    cell: &'static OnceLock<Vec<(Regex, &'static Sig)>>,
) -> &'static Vec<(Regex, &'static Sig)> {
    cell.get_or_init(|| {
        table
            .iter()
            .map(|s| (Regex::new(s.re).expect("bad signature regex"), s))
            .collect()
    })
}

fn banner_table() -> &'static Vec<(Regex, &'static Sig)> {
    static C: OnceLock<Vec<(Regex, &'static Sig)>> = OnceLock::new();
    compiled(BANNER_SIGS, &C)
}

fn http_table() -> &'static Vec<(Regex, &'static Sig)> {
    static C: OnceLock<Vec<(Regex, &'static Sig)>> = OnceLock::new();
    compiled(HTTP_SERVER_SIGS, &C)
}

/// Replaces $1..$9 in `tpl` with capture groups (missing group -> empty).
fn fill(tpl: &str, caps: &Captures) -> String {
    let mut out = String::new();
    let mut chars = tpl.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            if let Some(d) = chars.peek().and_then(|d| d.to_digit(10)) {
                chars.next();
                if let Some(m) = caps.get(d as usize) {
                    out.push_str(m.as_str());
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn build(sig: &Sig, caps: &Captures) -> ServiceInfo {
    let extra = fill(sig.extra, caps);
    let extra = extra
        .trim_matches(|c: char| c == ';' || c == ' ')
        .to_string();
    let cpe = fill(sig.cpe, caps);
    let cpe = cpe.trim_end_matches(':').to_string();
    ServiceInfo {
        name: sig.name.to_string(),
        product: non_empty(fill(sig.product, caps)),
        version: non_empty(fill(sig.version, caps)),
        extra: non_empty(extra),
        cpe: non_empty(cpe),
        tls: false,
        method: "probed",
        banner: None,
    }
}

fn printable_first_line(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    let line = text.lines().next()?.trim().to_string();
    let line: String = line.chars().filter(|c| !c.is_control()).take(120).collect();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

fn mysql_info(data: &[u8]) -> Option<ServiceInfo> {
    // 3-byte length, seq 0, protocol version 10, NUL-terminated version string
    if data.len() < 8 || data[3] != 0 || data[4] != 0x0a {
        return None;
    }
    let end = data[5..].iter().position(|&b| b == 0)?;
    let raw = std::str::from_utf8(&data[5..5 + end]).ok()?;
    if raw.is_empty()
        || !raw.chars().all(|c| c.is_ascii_graphic())
        || !raw.chars().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    let mariadb = raw.contains("MariaDB");
    let cleaned = raw.strip_prefix("5.5.5-").unwrap_or(raw);
    let version: String = cleaned
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let extra = cleaned[version.len()..].trim_start_matches('-').to_string();
    let (product, cpe) = if mariadb {
        ("MariaDB", format!("cpe:/a:mariadb:mariadb:{version}"))
    } else {
        ("MySQL", format!("cpe:/a:oracle:mysql:{version}"))
    };
    Some(ServiceInfo {
        name: "mysql".into(),
        product: Some(product.into()),
        version: non_empty(version.clone()),
        extra: non_empty(extra),
        cpe: if version.is_empty() { None } else { Some(cpe) },
        tls: false,
        method: "probed",
        banner: None,
    })
}

fn simple(name: &str, product: Option<&str>) -> ServiceInfo {
    ServiceInfo {
        name: name.into(),
        product: product.map(|s| s.to_string()),
        version: None,
        extra: None,
        cpe: None,
        tls: false,
        method: "probed",
        banner: None,
    }
}

/// Matches the first bytes of a service greeting / probe reply.
pub fn match_banner(data: &[u8]) -> Option<ServiceInfo> {
    if let Some(m) = mysql_info(data) {
        return Some(m);
    }
    if data.len() >= 3 && data[0] == 0xff && (251..=254).contains(&data[1]) {
        return Some(simple("telnet", None));
    }
    let head = &data[..data.len().min(1024)];
    let text = String::from_utf8_lossy(head);
    for (re, sig) in banner_table() {
        if let Some(caps) = re.captures(&text) {
            let mut info = build(sig, &caps);
            info.banner = printable_first_line(data);
            return Some(info);
        }
    }
    None
}

/// Builds the service info for an HTTP response.
pub fn http_info(resp: &Response, tls: bool) -> ServiceInfo {
    let mut info = simple("http", None);
    if let Some(server) = resp.header("server") {
        for (re, sig) in http_table() {
            if let Some(caps) = re.captures(server) {
                info = build(sig, &caps);
                break;
            }
        }
        if info.product.is_none() {
            info.product = Some(server.to_string());
        }
    }
    info.tls = tls;
    info.banner = Some(resp.status_line.clone());
    info
}

fn classify_reply(data: &[u8], tls: bool) -> Option<ServiceInfo> {
    if data.starts_with(b"HTTP/") {
        let resp = parse_response(data)?;
        return Some(http_info(&resp, tls));
    }
    let mut info = match_banner(data)?;
    info.tls = tls;
    Some(info)
}

// ---- I/O -----------------------------------------------------------------

async fn read_some<S: AsyncRead + Unpin>(s: &mut S, wait_ms: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let mut total = Vec::new();
    match timeout(Duration::from_millis(wait_ms), s.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => total.extend_from_slice(&buf[..n]),
        _ => return total,
    }
    // collect the rest of a greeting that arrives in several segments
    while total.len() < 4096 {
        match timeout(Duration::from_millis(150), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => total.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    total
}

async fn speak<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    payload: &[u8],
    wait_ms: u64,
) -> Vec<u8> {
    if timeout(Duration::from_millis(1500), s.write_all(payload))
        .await
        .is_err()
    {
        return Vec::new();
    }
    read_some(s, wait_ms).await
}

async fn connect(ip: IpAddr, port: u16, timeout_ms: u64) -> Option<TcpStream> {
    timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(SocketAddr::new(ip, port)),
    )
    .await
    .ok()?
    .ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Probe {
    Tls,
    Http,
    Postgres,
    Rdp,
}

fn probe_order(port: u16) -> Vec<Probe> {
    use Probe::*;
    match port {
        443 | 8443 | 9443 | 993 | 995 | 465 | 636 | 989 | 990 | 5986 => vec![Tls, Http],
        5432 => vec![Postgres, Http, Tls],
        3389 => vec![Rdp, Tls, Http],
        _ => vec![Http, Tls, Postgres, Rdp],
    }
}

fn build_http_probe(host: &str, ip: IpAddr, port: u16, tls: bool) -> Vec<u8> {
    let h = if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        }
    } else {
        host.to_string()
    };
    let default_port = if tls { 443 } else { 80 };
    let host_hdr = if port == default_port {
        h
    } else {
        format!("{h}:{port}")
    };
    format!(
        "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Crown/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes()
}

const PG_SSL_REQUEST: &[u8] = &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const RDP_X224: &[u8] = &[
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03,
    0x00, 0x00, 0x00,
];

/// Table name with the "…s" TLS variants folded back to the base protocol, so
/// "https" on port 443 shows as ssl/http (nmap's convention).
fn base_name(table_name: &str) -> &str {
    match table_name {
        "https" | "https-alt" => "http",
        "imaps" => "imap",
        "pop3s" => "pop3",
        "smtps" => "smtp",
        "ldapssl" => "ldap",
        other => other,
    }
}

async fn run_probe(
    p: Probe,
    ip: IpAddr,
    host: &str,
    port: u16,
    timeout_ms: u64,
    table: &str,
) -> Option<ServiceInfo> {
    let wait = (timeout_ms * 2).clamp(600, 2000);
    match p {
        Probe::Http => {
            let mut s = connect(ip, port, timeout_ms).await?;
            let req = build_http_probe(host, ip, port, false);
            let data = speak(&mut s, &req, wait).await;
            if data.is_empty() {
                crate::output::vlog(
                    2,
                    format!("[*] -sV HTTP probe on {port}/tcp returned empty reply"),
                );
            }
            classify_reply(&data, false)
        }
        Probe::Tls => {
            let tcp = connect(ip, port, timeout_ms).await?;
            let mut tls = match timeout(
                Duration::from_millis(timeout_ms * 2),
                crate::tls_recon::connector().connect(crate::tls_recon::server_name(host, ip), tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    crate::output::vlog(
                        2,
                        format!("[*] -sV TLS handshake failed on {port}/tcp: {e}"),
                    );
                    return None;
                }
                Err(_) => {
                    crate::output::vlog(
                        2,
                        format!("[*] -sV TLS handshake timed out on {port}/tcp"),
                    );
                    return None;
                }
            };
            // some TLS services greet first (SMTPS, IMAPS, POP3S); others wait for us
            let mut data = read_some(&mut tls, 500).await;
            if data.is_empty() {
                let req = build_http_probe(host, ip, port, true);
                data = speak(&mut tls, &req, wait).await;
            }
            let mut info = classify_reply(&data, true).unwrap_or_else(|| {
                let mut i = ServiceInfo::table_guess(base_name(table));
                i.method = "table";
                i
            });
            info.tls = true;
            Some(info)
        }
        Probe::Postgres => {
            let mut s = connect(ip, port, timeout_ms).await?;
            let data = speak(&mut s, PG_SSL_REQUEST, wait).await;
            match data.first() {
                Some(b'S') | Some(b'N') if data.len() == 1 => {
                    Some(simple("postgresql", Some("PostgreSQL DB")))
                }
                Some(b'E') => Some(simple("postgresql", Some("PostgreSQL DB"))),
                _ => None,
            }
        }
        Probe::Rdp => {
            let mut s = connect(ip, port, timeout_ms).await?;
            let data = speak(&mut s, RDP_X224, wait).await;
            if data.len() >= 11 && data[0] == 3 && data[1] == 0 && data[5] == 0xd0 {
                Some(simple("ms-wbt-server", Some("Microsoft Terminal Services")))
            } else {
                None
            }
        }
    }
}

/// Identifies the service on `ip:port`.
pub async fn detect(ip: IpAddr, host: &str, port: u16, timeout_ms: u64) -> ServiceInfo {
    let table =
        crate::ports::service_name(port, Proto::Tcp).unwrap_or_else(|| "unknown".to_string());

    // 1. passive: does it speak first?
    if let Some(mut s) = connect(ip, port, timeout_ms).await {
        let data = read_some(&mut s, (timeout_ms * 2).clamp(1000, 3000)).await;
        if !data.is_empty() {
            if let Some(info) = classify_reply(&data, false) {
                return info;
            }
            let mut info = ServiceInfo::table_guess(base_name(&table));
            info.banner = printable_first_line(&data);
            return info;
        }
    } else {
        return ServiceInfo::table_guess(base_name(&table));
    }

    // 2. active probes
    for p in probe_order(port) {
        if let Some(info) = run_probe(p, ip, host, port, timeout_ms, &table).await {
            return info;
        }
    }
    ServiceInfo::table_guess(base_name(&table))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> ServiceInfo {
        match_banner(s.as_bytes()).expect("should match")
    }

    #[test]
    fn openssh_banner_gives_product_version_cpe() {
        let i = m("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n");
        assert_eq!(i.name, "ssh");
        assert_eq!(i.product.as_deref(), Some("OpenSSH"));
        assert_eq!(i.version.as_deref(), Some("9.6p1"));
        assert_eq!(i.cpe.as_deref(), Some("cpe:/a:openbsd:openssh:9.6p1"));
        assert!(i.extra.as_deref().unwrap().contains("protocol 2.0"));
    }

    #[test]
    fn ftp_and_smtp_banners() {
        let f = m("220 (vsFTPd 3.0.5)\r\n");
        assert_eq!(
            (f.name.as_str(), f.version.as_deref()),
            ("ftp", Some("3.0.5"))
        );
        let s = m("220 mail.example.com ESMTP Postfix (Ubuntu)\r\n");
        assert_eq!(s.name, "smtp");
        assert_eq!(s.product.as_deref(), Some("Postfix smtpd"));
        // versionless product must not leave a dangling ':' in the CPE
        assert_eq!(s.cpe.as_deref(), Some("cpe:/a:postfix:postfix"));
        let e = m("220 host ESMTP Exim 4.96 Tue\r\n");
        assert_eq!(e.cpe.as_deref(), Some("cpe:/a:exim:exim:4.96"));
    }

    #[test]
    fn imap_pop_vnc_redis_rsync() {
        assert_eq!(
            m("* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n")
                .product
                .as_deref(),
            Some("Dovecot imapd")
        );
        assert_eq!(m("+OK POP3 ready\r\n").name, "pop3");
        assert_eq!(
            m("RFB 003.008\n").extra.as_deref(),
            Some("protocol 003.008")
        );
        assert_eq!(m("-NOAUTH Authentication required.\r\n").name, "redis");
        assert_eq!(m("@RSYNCD: 31.0\n").name, "rsync");
    }

    #[test]
    fn mysql_and_mariadb_handshake() {
        let mut p = vec![0x4a, 0, 0, 0, 0x0a];
        p.extend_from_slice(b"8.0.35-0ubuntu0.22.04.1\0rest");
        let i = match_banner(&p).unwrap();
        assert_eq!(
            (i.name.as_str(), i.product.as_deref(), i.version.as_deref()),
            ("mysql", Some("MySQL"), Some("8.0.35"))
        );
        let mut p = vec![0x4a, 0, 0, 0, 0x0a];
        p.extend_from_slice(b"5.5.5-10.11.6-MariaDB-0ubuntu0.22.04.1\0");
        let i = match_banner(&p).unwrap();
        assert_eq!(
            (i.product.as_deref(), i.version.as_deref()),
            (Some("MariaDB"), Some("10.11.6"))
        );
    }

    #[test]
    fn http_server_header_parsing() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n").unwrap();
        let i = http_info(&r, false);
        assert_eq!(i.product.as_deref(), Some("Apache httpd"));
        assert_eq!(i.version.as_deref(), Some("2.4.49"));
        assert_eq!(i.cpe.as_deref(), Some("cpe:/a:apache:http_server:2.4.49"));
        let r = parse_response(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n").unwrap();
        assert_eq!(http_info(&r, true).display_name(), "ssl/http");
        let r = parse_response(b"HTTP/1.1 200 OK\r\nServer: SomethingOdd/3.1\r\n\r\n").unwrap();
        assert_eq!(
            http_info(&r, false).product.as_deref(),
            Some("SomethingOdd")
        );
    }

    #[test]
    fn unknown_and_telnet() {
        assert!(match_banner(b"hello there").is_none());
        assert_eq!(match_banner(&[0xff, 0xfd, 0x18]).unwrap().name, "telnet");
    }

    #[test]
    fn table_guess_gets_question_mark() {
        assert_eq!(ServiceInfo::table_guess("smtp").display_name(), "smtp?");
        assert_eq!(base_name("https-alt"), "http");
    }

    #[tokio::test]
    async fn detects_a_talkative_service_on_loopback() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n").await;
        });
        let i = detect("127.0.0.1".parse().unwrap(), "", port, 500).await;
        assert_eq!(i.product.as_deref(), Some("OpenSSH"));
    }

    #[tokio::test]
    async fn detects_a_silent_http_service_by_probing() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut b = [0u8; 512];
                    if s.read(&mut b).await.unwrap_or(0) > 0 {
                        let _ = s
                            .write_all(b"HTTP/1.0 200 OK\r\nServer: nginx/1.24.0\r\n\r\nhi")
                            .await;
                    }
                });
            }
        });
        let i = detect("127.0.0.1".parse().unwrap(), "", port, 400).await;
        assert_eq!(i.name, "http");
        assert_eq!(i.version.as_deref(), Some("1.24.0"));
    }
}
