// http_client.rs
// -----------------------------------------------------------------------------
// One shared minimal HTTP client (plain TCP or TLS) used by http_recon, webtech,
// dirs, service detection and the scripts. Before, four modules each carried
// their own copy of "connect, write a request by hand, read the response", and
// none of them could talk HTTPS.
//
// Deliberately tiny: HTTP/1.0 + `Connection: close`, no redirects, no
// compression, no chunking (HTTP/1.0 servers don't chunk). Takes an `IpAddr`
// (resolved once by the caller) and a Host header name.
// -----------------------------------------------------------------------------

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub struct Response {
    pub status: u16,
    pub status_line: String,
    /// header names lower-cased, values trimmed
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

fn host_header(host: &str, ip: IpAddr, port: u16, tls: bool) -> String {
    let h = if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        }
    } else {
        host.to_string()
    };
    let default = if tls { 443 } else { 80 };
    if port == default {
        h
    } else {
        format!("{h}:{port}")
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    req: &[u8],
    timeout_ms: u64,
    max_total: usize,
) -> Option<Vec<u8>> {
    timeout(Duration::from_millis(timeout_ms), s.write_all(req)).await.ok()?.ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms * 3);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() || buf.len() >= max_total {
            break;
        }
        // after the first bytes arrive, a stall longer than timeout_ms ends the read
        let wait = if buf.is_empty() { left } else { left.min(Duration::from_millis(timeout_ms)) };
        match timeout(wait, s.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break, // TLS close_notify-less EOF etc: keep what we have
        }
    }
    if buf.is_empty() {
        None
    } else {
        Some(buf)
    }
}

/// Sends one request. `max_body` caps how much BODY we keep (headers are
/// always kept). Returns None on connect/handshake/parse failure.
#[allow(clippy::too_many_arguments)]
pub async fn request(
    ip: IpAddr,
    host: &str,
    port: u16,
    tls: bool,
    method: &str,
    path: &str,
    timeout_ms: u64,
    max_body: usize,
) -> Option<Response> {
    let req = format!(
        "{method} {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: Crown/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        host_header(host, ip, port, tls),
        env!("CARGO_PKG_VERSION"),
    );
    let tcp = timeout(Duration::from_millis(timeout_ms), TcpStream::connect(SocketAddr::new(ip, port)))
        .await
        .ok()?
        .ok()?;
    let max_total = max_body + 16 * 1024;
    let raw = if tls {
        let mut s = timeout(
            Duration::from_millis(timeout_ms * 2),
            crate::tls_recon::connector().connect(crate::tls_recon::server_name(host, ip), tcp),
        )
        .await
        .ok()?
        .ok()?;
        exchange(&mut s, req.as_bytes(), timeout_ms, max_total).await?
    } else {
        let mut s = tcp;
        exchange(&mut s, req.as_bytes(), timeout_ms, max_total).await?
    };
    let mut resp = parse_response(&raw)?;
    resp.body.truncate(max_body);
    Some(resp)
}

pub fn parse_response(raw: &[u8]) -> Option<Response> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match split {
        Some(p) => (&raw[..p], raw[p + 4..].to_vec()),
        None => (raw, Vec::new()),
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let status_line = lines.next()?.trim().to_string();
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Some(Response { status, status_line, headers, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_headers_and_body() {
        let raw = b"HTTP/1.1 301 Moved\r\nServer: nginx/1.18.0\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nLocation: /x\r\n\r\nhello";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 301);
        assert_eq!(r.header("server"), Some("nginx/1.18.0"));
        assert_eq!(r.headers_all("set-cookie").len(), 2);
        assert_eq!(r.body, b"hello");
    }

    #[test]
    fn non_http_is_rejected() {
        assert!(parse_response(b"SSH-2.0-OpenSSH_9.6\r\n").is_none());
    }

    #[test]
    fn host_header_handles_ipv6_and_ports() {
        let v6: IpAddr = "::1".parse().unwrap();
        assert_eq!(host_header("", v6, 8080, false), "[::1]:8080");
        assert_eq!(host_header("a.com", v6, 443, true), "a.com");
    }

    #[tokio::test]
    async fn talks_to_a_local_server() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\nServer: test/1\r\n\r\n<title>hi</title>").await;
        });
        let r = request("127.0.0.1".parse().unwrap(), "", port, false, "GET", "/", 800, 1024).await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("server"), Some("test/1"));
        assert!(r.body_text().contains("<title>"));
    }
}
