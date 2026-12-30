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

const MAX_BANNER_LEN: usize = 160;

fn probe_for_port(port: u16, ip: IpAddr) -> Option<Vec<u8>> {
    match port {
        80 | 81 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888 => {
            Some(format!("HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n").into_bytes())
        }
        _ => None,
    }
}

fn sanitize_banner(raw: &[u8]) -> Option<String> {
    let banner: String = String::from_utf8_lossy(raw)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_BANNER_LEN)
        .collect();
    if banner.is_empty() {
        None
    } else {
        Some(banner)
    }
}

/// Grabs the first line a service sends. None on failure/timeout.
pub async fn grab_banner(ip: IpAddr, port: u16, timeout_ms: u64) -> Option<String> {
    let mut stream = match timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(SocketAddr::new(ip, port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            crate::output::vlog(2, format!("[*] banner connect failed on {ip}:{port}: {e}"));
            return None;
        }
        Err(_) => {
            crate::output::vlog(2, format!("[*] banner connect timed out on {ip}:{port}"));
            return None;
        }
    };

    if let Some(probe) = probe_for_port(port, ip) {
        if let Err(e) = timeout(Duration::from_millis(timeout_ms), stream.write_all(&probe)).await {
            crate::output::vlog(
                2,
                format!("[*] banner probe write timed out on {ip}:{port}: {e}"),
            );
        }
    }

    let mut buf = vec![0u8; 1024];
    let n = match timeout(Duration::from_millis(timeout_ms), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            crate::output::vlog(2, format!("[*] banner read failed on {ip}:{port}: {e}"));
            return None;
        }
        Err(_) => {
            crate::output::vlog(2, format!("[*] banner read timed out on {ip}:{port}"));
            return None;
        }
    };

    if n == 0 {
        return None;
    }
    sanitize_banner(&buf[..n])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_banner_strips_control_and_truncates() {
        let raw = b"SSH-2.0-OpenSSH_9.6\x07\r\nExtra line";
        assert_eq!(sanitize_banner(raw).as_deref(), Some("SSH-2.0-OpenSSH_9.6"));

        let long = vec![b'A'; 250];
        assert_eq!(sanitize_banner(&long).unwrap().len(), MAX_BANNER_LEN);
    }

    #[test]
    fn probe_uses_target_ip_in_host_header() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let probe = String::from_utf8(probe_for_port(8080, ip).unwrap()).unwrap();
        assert!(probe.contains("Host: 127.0.0.1"));
        assert!(probe_for_port(22, ip).is_none());
    }
}
