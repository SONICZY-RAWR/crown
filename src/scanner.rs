// scanner.rs
// -----------------------------------------------------------------------------
// Async TCP connect scan (nmap's -sT), tuned for RustScan-level throughput.
//
// For every port we try a TCP connect with a timeout and record WHY it ended
// that way (for --reason):
//     connect ok            -> open     "syn-ack"
//     connection refused    -> closed   "conn-refused"
//     ENETUNREACH/EHOSTUNREACH -> filtered "net-unreach" / "host-unreach"
//     timeout               -> filtered "no-response"
//
// Changes vs. the first version:
//   * The target is resolved ONCE by the caller; we get an IpAddr, so there is
//     no per-port DNS lookup and IPv6 works (SocketAddr::new, no "host:port"
//     string formatting).
//   * "Too many open files" (EMFILE) is retried instead of being misreported as
//     a closed/filtered port.
//   * Open ports are announced live under -v.
// -----------------------------------------------------------------------------

use crate::report::{PortRecord, PortState, Proto};
use futures::stream::{self, StreamExt};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

async fn scan_port(ip: IpAddr, port: u16, timeout_ms: u64) -> PortRecord {
    let addr = SocketAddr::new(ip, port);
    let mut emfile_retries = 0;
    let (state, reason) = loop {
        match timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                if stream.local_addr().ok() == Some(addr) {
                    break (PortState::Closed, "self-connect");
                }
                break (PortState::Open, "syn-ack");
            } //add new
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::ConnectionRefused {
                    break (PortState::Closed, "conn-refused");
                }
                match e.raw_os_error() {
                    // EMFILE / ENFILE: we ran out of descriptors, not the target's fault
                    Some(24) | Some(23) if emfile_retries < 60 => {
                        emfile_retries += 1;
                        sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                    Some(101) => break (PortState::Filtered, "net-unreach"),
                    Some(113) => break (PortState::Filtered, "host-unreach"),
                    _ => break (PortState::Filtered, "unreachable"),
                }
            }
            Err(_) => break (PortState::Filtered, "no-response"),
        }
    };
    if state == PortState::Open {
        crate::output::vlog(1, format!("Discovered open port {port}/tcp on {ip}"));
    }
    PortRecord::new(port, Proto::Tcp, state, reason)
}

/// Scans `ports` concurrently, capped at `concurrency` connects in flight.
pub async fn scan_ports(
    ip: IpAddr,
    ports: &[u16],
    timeout_ms: u64,
    concurrency: usize,
) -> Vec<PortRecord> {
    let mut recs: Vec<PortRecord> = stream::iter(ports.to_vec())
        .map(|port| async move { scan_port(ip, port, timeout_ms).await })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;
    recs.sort_by_key(|r| r.port);
    recs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn finds_an_open_and_a_closed_port_on_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        // a port that is (almost certainly) closed: bind then drop
        let closed_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let recs = scan_ports(ip, &[open_port, closed_port], 500, 10).await;
        let get = |p| recs.iter().find(|r| r.port == p).unwrap();
        assert_eq!(get(open_port).state, PortState::Open);
        assert_eq!(get(closed_port).state, PortState::Closed);
        assert_eq!(get(closed_port).reason, "conn-refused");
    }
}
