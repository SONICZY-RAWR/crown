// banner.rs
// -----------------------------------------------------------------------------
// Basic banner grabbing (used when -sV is NOT given): connect, read whatever the
// service says first, or send a minimal HTTP probe on web ports. -sV (service.rs)
// supersedes this with real probing and signature matching.
// -----------------------------------------------------------------------------

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

fn probe_for_port(port: u16) -> Option<&'static [u8]> {
    match port {
        80 | 8080 | 8000 | 8008 | 81 | 8888 => Some(b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        _ => None,
    }
}

/// Grabs the first line a service sends. None on failure/timeout.
pub async fn grab_banner(ip: IpAddr, port: u16, timeout_ms: u64) -> Option<String> {
    let mut stream = timeout(Duration::from_millis(timeout_ms), TcpStream::connect(SocketAddr::new(ip, port)))
        .await
        .ok()?
        .ok()?;
    if let Some(probe) = probe_for_port(port) {
        let _ = timeout(Duration::from_millis(timeout_ms), stream.write_all(probe)).await;
    }
    let mut buf = vec![0u8; 1024];
    let n = timeout(Duration::from_millis(timeout_ms), stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return None;
    }
    let banner: String = String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if banner.is_empty() {
        None
    } else {
        Some(banner)
    }
}
