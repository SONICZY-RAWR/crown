// dirs.rs
// -----------------------------------------------------------------------------
// Path discovery using external wordlists (loaded via `worldlist.rs`), paired
// with wildcard / soft-404 filtering so catch-all responses or uniform
// redirects don't flood the results with false positives. Works over HTTPS.
// -----------------------------------------------------------------------------

use crate::http_client::{self, Response};
use crate::worldlist;
use futures::stream::{self, StreamExt};
use rand::Rng;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct PathHit {
    pub path: String,
    pub status: u16,
}

struct Baseline {
    status: u16,
    len: usize,
    location: Option<String>,
    token: String,
}

fn norm_location(loc: &str, needle: &str) -> String {
    loc.replace(needle.trim_end_matches('/'), "{}")
        .trim_end_matches('/')
        .to_string()
}

fn is_wildcard(b: &Baseline, path: &str, resp: &Response) -> bool {
    if b.status == 404 || resp.status != b.status {
        return false;
    }
    if (300..400).contains(&b.status) {
        // redirect-everything rule: same target pattern once the path is factored out
        if let (Some(bl), Some(hl)) = (&b.location, resp.header("location")) {
            return norm_location(bl, &b.token) == norm_location(hl, path);
        }
        return false;
    }
    resp.body.len() == b.len
}

async fn get(
    ip: IpAddr,
    host: &str,
    port: u16,
    tls: bool,
    path: &str,
    timeout_ms: u64,
) -> Option<Response> {
    http_client::request(
        ip,
        host,
        port,
        tls,
        "GET",
        &format!("/{path}"),
        timeout_ms,
        4096,
    )
    .await
}

// [CHANGED] terima `worldlist_level: Option<u8>` untuk pilih worldlist level (contoh: 1 atau 2)
pub async fn probe(
    ip: IpAddr,
    host: &str,
    port: u16,
    tls: bool,
    timeout_ms: u64,
    concurrency: usize,
    worldlist_level: Option<u8>,
) -> Vec<PathHit> {
    // [CHANGED] muat senarai path terus dari `worldlist::load(...)`; jika tiada level dipilih, `Vec::new()`
    let loaded_paths: Vec<String> = match worldlist_level.and_then(worldlist::load_built_in) {
        Some(paths) => paths
            .into_iter()
            .map(|s| s.trim_start_matches('/').to_string())
            .collect(),
        None => Vec::new(),
    };

    if loaded_paths.is_empty() {
        return Vec::new();
    }

    let token: String = format!("crown-{:08x}", rand::thread_rng().gen::<u32>());
    let baseline = get(ip, host, port, tls, &token, timeout_ms)
        .await
        .map(|r| Baseline {
            status: r.status,
            len: r.body.len(),
            location: r.header("location").map(|s| s.to_string()),
            token: token.clone(),
        });
    let baseline = baseline.as_ref();

    let mut hits: Vec<PathHit> = stream::iter(loaded_paths.into_iter())
        .map(|path| async move {
            let r = get(ip, host, port, tls, &path, timeout_ms).await?; // [CHANGED]
            if r.status == 404 {
                return None;
            }
            if let Some(b) = baseline {
                if is_wildcard(b, &path, &r) {
                    // [CHANGED]
                    return None;
                }
            }
            Some(PathHit {
                path,
                status: r.status,
            }) // [CHANGED]
        })
        .buffer_unordered(concurrency.max(1))
        .filter_map(|r| async move { r })
        .collect()
        .await;
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    hits
}

pub fn lines(hits: &[PathHit]) -> Vec<String> {
    hits.iter()
        .map(|h| format!("[{}] /{}", h.status, h.path))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::parse_response;

    #[test]
    fn soft_404_same_status_and_length_is_wildcard() {
        let b = Baseline {
            status: 200,
            len: 5,
            location: None,
            token: "t".into(),
        };
        let same = parse_response(b"HTTP/1.0 200 OK\r\n\r\nhello").unwrap();
        let diff = parse_response(b"HTTP/1.0 200 OK\r\n\r\nhello world").unwrap();
        assert!(is_wildcard(&b, "admin/", &same));
        assert!(!is_wildcard(&b, "admin/", &diff));
    }

    #[test]
    fn redirect_everything_to_https_is_wildcard_but_other_redirects_are_not() {
        let b = Baseline {
            status: 301,
            len: 0,
            location: Some("https://h/crown-1".into()),
            token: "crown-1".into(),
        };
        let echo =
            parse_response(b"HTTP/1.0 301 Moved\r\nLocation: https://h/admin/\r\n\r\n").unwrap();
        let elsewhere =
            parse_response(b"HTTP/1.0 301 Moved\r\nLocation: https://h/login\r\n\r\n").unwrap();
        assert!(is_wildcard(&b, "admin/", &echo));
        assert!(!is_wildcard(&b, "admin/", &elsewhere));
    }

    #[test]
    fn proper_404_baseline_means_no_filtering() {
        let b = Baseline {
            status: 404,
            len: 0,
            location: None,
            token: "t".into(),
        };
        let r = parse_response(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        assert!(!is_wildcard(&b, "x", &r));
    }
}
