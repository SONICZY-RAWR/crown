// dirs.rs
// -----------------------------------------------------------------------------
// Common-path discovery (gobuster/dirsearch idea) with a small built-in
// wordlist: robots.txt, .git/HEAD, .env, admin panels, backups...
//
// Each request is a plain GET, exactly what a browser does. Finding that
// /.git/HEAD or /.env answers tells you a deployment mistake exists.
//
// Fix: WILDCARD / SOFT-404 detection. First we request a random path that
// cannot exist. If the server answers it with something other than 404 (200 for
// everything, or a redirect-everything-to-HTTPS rule), then any hit that looks
// the same as that baseline is dropped — before, such servers produced one
// false positive per path. Works over HTTPS.
// -----------------------------------------------------------------------------

use crate::http_client::{self, Response};
use futures::stream::{self, StreamExt};
use rand::Rng;
use std::net::IpAddr;

const COMMON_PATHS: &[&str] = &[
    "robots.txt", "sitemap.xml", ".git/HEAD", ".git/config", ".env", ".env.local", "config.php.bak",
    "backup.zip", "backup.sql", ".DS_Store", "wp-login.php", "wp-admin/", "admin/", "administrator/",
    "phpinfo.php", "server-status", ".well-known/security.txt", "api/", "api/v1/", "swagger.json",
    "swagger-ui.html", ".htaccess", "web.config", "composer.json", "package.json",
];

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
    loc.replace(needle.trim_end_matches('/'), "{}").trim_end_matches('/').to_string()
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

async fn get(ip: IpAddr, host: &str, port: u16, tls: bool, path: &str, timeout_ms: u64) -> Option<Response> {
    http_client::request(ip, host, port, tls, "GET", &format!("/{path}"), timeout_ms, 4096).await
}

pub async fn probe(ip: IpAddr, host: &str, port: u16, tls: bool, timeout_ms: u64, concurrency: usize) -> Vec<PathHit> {
    let token: String = format!("crown-{:08x}", rand::thread_rng().gen::<u32>());
    let baseline = get(ip, host, port, tls, &token, timeout_ms).await.map(|r| Baseline {
        status: r.status,
        len: r.body.len(),
        location: r.header("location").map(|s| s.to_string()),
        token: token.clone(),
    });
    let baseline = baseline.as_ref();

    let mut hits: Vec<PathHit> = stream::iter(COMMON_PATHS.iter())
        .map(|path| async move {
            let r = get(ip, host, port, tls, path, timeout_ms).await?;
            if r.status == 404 {
                return None;
            }
            if let Some(b) = baseline {
                if is_wildcard(b, path, &r) {
                    return None;
                }
            }
            Some(PathHit { path: path.to_string(), status: r.status })
        })
        .buffer_unordered(concurrency.max(1))
        .filter_map(|r| async move { r })
        .collect()
        .await;
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    hits
}

pub fn lines(hits: &[PathHit]) -> Vec<String> {
    hits.iter().map(|h| format!("[{}] /{}", h.status, h.path)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::parse_response;

    #[test]
    fn soft_404_same_status_and_length_is_wildcard() {
        let b = Baseline { status: 200, len: 5, location: None, token: "t".into() };
        let same = parse_response(b"HTTP/1.0 200 OK\r\n\r\nhello").unwrap();
        let diff = parse_response(b"HTTP/1.0 200 OK\r\n\r\nhello world").unwrap();
        assert!(is_wildcard(&b, "admin/", &same));
        assert!(!is_wildcard(&b, "admin/", &diff));
    }

    #[test]
    fn redirect_everything_to_https_is_wildcard_but_other_redirects_are_not() {
        let b = Baseline { status: 301, len: 0, location: Some("https://h/crown-1".into()), token: "crown-1".into() };
        let echo = parse_response(b"HTTP/1.0 301 Moved\r\nLocation: https://h/admin/\r\n\r\n").unwrap();
        let elsewhere = parse_response(b"HTTP/1.0 301 Moved\r\nLocation: https://h/login\r\n\r\n").unwrap();
        assert!(is_wildcard(&b, "admin/", &echo));
        assert!(!is_wildcard(&b, "admin/", &elsewhere));
    }

    #[test]
    fn proper_404_baseline_means_no_filtering() {
        let b = Baseline { status: 404, len: 0, location: None, token: "t".into() };
        let r = parse_response(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        assert!(!is_wildcard(&b, "x", &r));
    }
}
