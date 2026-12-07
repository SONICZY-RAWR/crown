// http_recon.rs
// -----------------------------------------------------------------------------
// HTTP header recon: status line, Server / X-Powered-By, and which common
// security headers are MISSING. Now goes through the shared http_client, so it
// works over HTTPS too (the old version was plain-HTTP only).
// -----------------------------------------------------------------------------

use crate::http_client::{self, Response};
use std::net::IpAddr;

const SECURITY_HEADERS_TO_CHECK: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
];

pub async fn fetch(ip: IpAddr, host: &str, port: u16, tls: bool, timeout_ms: u64) -> Option<Response> {
    http_client::request(ip, host, port, tls, "GET", "/", timeout_ms, 1024).await
}

pub fn lines(resp: &Response) -> Vec<String> {
    let mut v = vec![resp.status_line.clone()];
    if let Some(s) = resp.header("server") {
        v.push(format!("Server: {s}"));
    }
    if let Some(p) = resp.header("x-powered-by") {
        v.push(format!("X-Powered-By: {p}"));
    }
    let missing: Vec<&str> = SECURITY_HEADERS_TO_CHECK.iter().copied().filter(|h| resp.header(h).is_none()).collect();
    if !missing.is_empty() {
        v.push(format!("Missing security headers: {}", missing.join(", ")));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::parse_response;

    #[test]
    fn reports_server_and_missing_headers() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Frame-Options: DENY\r\n\r\n").unwrap();
        let l = lines(&r).join("\n");
        assert!(l.contains("Server: nginx"));
        assert!(l.contains("content-security-policy"));
        assert!(!l.contains("x-frame-options"));
    }
}
