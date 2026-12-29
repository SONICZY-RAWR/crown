// advisories.rs
// -----------------------------------------------------------------------------
// LIVE vulnerability-advisory lookup against the NVD (National Vulnerability
// Database) API v2.0 — identification only, no exploit code.
//
// TWO WAYS TO ASK NVD:
//   1. By CPE (-sV gives us one): `virtualMatchString=cpe:2.3:a:openbsd:openssh:9.6:p1:...`
//      NVD matches that against the version ranges in each CVE's configuration —
//      this is exact product+version matching, far better than text search.
//   2. By keyword (fallback, e.g. banner without -sV, or when the CPE query
//      returns nothing): `keywordSearch=...` — fuzzy, expect noise.
//
// Fixes vs. the first version:
//   * HTTP calls now have a timeout (a stalled NVD request used to hang the scan).
//   * Failures (rate-limit, network) are returned as Err and are NOT cached —
//     before they were cached as "no CVEs", i.e. a silent false negative.
//   * Results are sorted by CVSS score before showing the top few (NVD does not
//     return them in relevance order, so "first 5" was arbitrary).
//   * CVSS v4.0 scores are understood.
//   * Plain-text-in-a-banner is no longer sent to NVD ("HTTP/1.0 200 OK" used to
//     produce junk CVEs and burn rate limit).
//
// A match is a LEAD to verify manually. NVD matching is fuzzy; expect false
// positives AND negatives — same caveat every scanner carries.
//
// RATE LIMITS: ~5 req/30s without an API key, ~50 with one:
//     export CROWN_NVD_API_KEY=your-key-here
// -----------------------------------------------------------------------------

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const NVD_ENDPOINT: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const TOP_N: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct CveHit {
    pub id: String,
    pub severity: String,
    pub score: Option<f32>,
    pub summary: String,
}

#[derive(Deserialize)]
struct NvdResponse {
    vulnerabilities: Vec<NvdVulnWrapper>,
}
#[derive(Deserialize)]
struct NvdVulnWrapper {
    cve: NvdCve,
}
#[derive(Deserialize)]
struct NvdCve {
    id: String,
    descriptions: Vec<NvdDescription>,
    metrics: Option<NvdMetrics>,
}
#[derive(Deserialize)]
struct NvdDescription {
    lang: String,
    value: String,
}
#[derive(Deserialize)]
struct NvdMetrics {
    #[serde(rename = "cvssMetricV31")]
    cvss_v31: Option<Vec<NvdCvssWrapper>>,
    #[serde(rename = "cvssMetricV40")]
    cvss_v40: Option<Vec<NvdCvssWrapper>>,
    #[serde(rename = "cvssMetricV30")]
    cvss_v30: Option<Vec<NvdCvssWrapper>>,
    #[serde(rename = "cvssMetricV2")]
    cvss_v2: Option<Vec<NvdCvssWrapper>>,
}
#[derive(Deserialize)]
struct NvdCvssWrapper {
    #[serde(rename = "cvssData")]
    cvss_data: NvdCvssData,
}
#[derive(Deserialize)]
struct NvdCvssData {
    #[serde(rename = "baseScore")]
    base_score: f32,
    #[serde(rename = "baseSeverity")]
    base_severity: Option<String>,
}

static CACHE: Mutex<Option<HashMap<String, Vec<CveHit>>>> = Mutex::new(None);
static LAST_REQUEST: Mutex<Option<Instant>> = Mutex::new(None);

fn lock_unponion<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn api_key() -> Option<String> {
    std::env::var("CROWN_NVD_API_KEY")
        .ok()
        .filter(|k| !k.is_empty())
}

/// Best-effort "product version" keyword out of a raw (non-HTTP) banner, e.g.
/// "220 (vsFTPd 2.3.4)" -> "vsFTPd 2.3.4". Returns None for things that are
/// not a software banner (HTTP status lines, too-short text, no digits).
pub fn extract_keyword(banner: &str) -> Option<String> {
    let b = banner.trim();
    if b.starts_with("HTTP/") {
        return None;
    }
    let b = b
        .strip_prefix("220 ")
        .or_else(|| b.strip_prefix("220-"))
        .unwrap_or(b);
    let b = b
        .strip_prefix("SSH-2.0-")
        .or_else(|| b.strip_prefix("SSH-1.99-"))
        .unwrap_or(b);
    let cleaned = b.replace(['(', ')', '[', ']'], " ");
    let cleaned = cleaned.trim();
    if cleaned.len() < 3 || !cleaned.chars().any(|c| c.is_ascii_digit()) {
        return None; // a version number is needed for the result to mean anything
    }
    Some(
        cleaned
            .chars()
            .take(80)
            .collect::<String>()
            .trim()
            .to_string(),
    )
}

/// cpe:/a:openbsd:openssh:9.6p1  ->  cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*
/// (NVD stores OpenSSH-style "9.6p1" as version "9.6" + update "p1".)
pub fn cpe23(cpe22: &str) -> Option<String> {
    let rest = cpe22.strip_prefix("cpe:/")?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() < 4 || parts[3].is_empty() {
        return None;
    }
    let (part, vendor, product) = (parts[0], parts[1], parts[2]);
    let ver = parts[3];
    let (version, update) = match ver.rfind('p') {
        Some(i)
            if i > 0
                && i + 1 < ver.len()
                && ver[..i].ends_with(|c: char| c.is_ascii_digit())
                && ver[i + 1..].chars().all(|c| c.is_ascii_digit()) =>
        {
            (&ver[..i], &ver[i..])
        }
        _ => (ver, "*"),
    };
    Some(format!(
        "cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"
    ))
}

fn throttle() {
    let min_gap = if api_key().is_some() {
        Duration::from_millis(650)
    } else {
        Duration::from_millis(6500)
    };
    let mut last = lock_unponion(&LAST_REQUEST);
    if let Some(prev) = *last {
        let elapsed = prev.elapsed();
        if elapsed < min_gap {
            std::thread::sleep(min_gap - elapsed);
        }
    }
    *last = Some(Instant::now());
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

fn parse_response(body: &str) -> Result<Vec<CveHit>, String> {
    let parsed: NvdResponse =
        serde_json::from_str(body).map_err(|e| format!("unexpected NVD response: {e}"))?;
    let mut hits: Vec<CveHit> = parsed
        .vulnerabilities
        .into_iter()
        .map(|w| w.cve)
        .map(|cve| {
            let summary = cve
                .descriptions
                .iter()
                .find(|d| d.lang == "en")
                .map(|d| d.value.clone())
                .unwrap_or_default();
            let (score, severity) = cve
                .metrics
                .as_ref()
                .and_then(|m| {
                    m.cvss_v31
                        .as_ref()
                        .or(m.cvss_v40.as_ref())
                        .or(m.cvss_v30.as_ref())
                        .or(m.cvss_v2.as_ref())
                })
                .and_then(|v| v.first())
                .map(|w| {
                    let score = w.cvss_data.base_score;
                    let sev = w
                        .cvss_data
                        .base_severity
                        .clone()
                        .unwrap_or_else(|| severity_from_score(score));
                    (Some(score), sev)
                })
                .unwrap_or((None, "UNKNOWN".to_string()));
            CveHit {
                id: cve.id,
                severity,
                score,
                summary: truncate(&summary, 160),
            }
        })
        .collect();
    hits.sort_by(|a, b| {
        b.score
            .unwrap_or(-1.0)
            .partial_cmp(&a.score.unwrap_or(-1.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits.truncate(TOP_N);
    Ok(hits)
}

fn severity_from_score(s: f32) -> String {
    match s {
        s if s >= 9.0 => "CRITICAL",
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        s if s > 0.0 => "LOW",
        _ => "UNKNOWN",
    }
    .to_string()
}

fn query_nvd_blocking(param: &str, value: &str) -> Result<Vec<CveHit>, String> {
    let mut last_err = String::new();
    for attempt in 0..2 {
        throttle();
        let mut req = ureq::get(NVD_ENDPOINT)
            .timeout(Duration::from_secs(20))
            .query(param, value)
            .query("resultsPerPage", "50");
        if let Some(key) = api_key() {
            req = req.set("apiKey", &key);
        }
        match req.call() {
            Ok(resp) => {
                let body = resp
                    .into_string()
                    .map_err(|e| format!("NVD read error: {e}"))?;
                return parse_response(&body);
            }
            Err(ureq::Error::Status(code, _)) if code == 403 || code == 429 => {
                return Err(format!(
                    "NVD rate-limited the request (HTTP {code}) — set CROWN_NVD_API_KEY or slow down"
                ));
            }
            Err(ureq::Error::Status(code, _)) if (500..=599).contains(&code) && attempt == 0 => {
                last_err = format!("NVD server error (HTTP {code})");
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            Err(e) => {
                last_err = format!("NVD request failed: {e}");
                if attempt == 0 {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            }
        }
    }
    Err(last_err)
}

/// Looks up CVEs for a service. Prefers the CPE; falls back to `keyword`.
/// Caches successful answers per query for the life of the process.
pub async fn lookup(cpe22: Option<&str>, keyword: &str) -> Result<Vec<CveHit>, String> {
    let queries: Vec<(&'static str, String)> = {
        let mut q = Vec::new();
        if let Some(c) = cpe22.and_then(cpe23) {
            q.push(("virtualMatchString", c));
        }
        if !keyword.trim().is_empty() {
            q.push(("keywordSearch", keyword.trim().to_string()));
        }
        q
    };
    if queries.is_empty() {
        return Ok(Vec::new());
    }

    let mut last_err = None;
    for (param, value) in queries {
        let key = format!("{param}={value}");
        if let Some(hits) = lock_unponion(&CACHE)
            .get_or_insert_with(HashMap::new)
            .get(&key)
        {
            if !hits.is_empty() {
                return Ok(hits.clone());
            }
            continue;
        }
        let (p, v) = (param, value.clone());
        let res = tokio::task::spawn_blocking(move || query_nvd_blocking(p, &v))
            .await
            .map_err(|e| e.to_string())?;
        match res {
            Ok(hits) => {
                lock_unponion(&CACHE)
                    .get_or_insert_with(HashMap::new)
                    .insert(key, hits.clone());
                if !hits.is_empty() {
                    return Ok(hits);
                }
            }
            Err(e) => last_err = Some(e), // not cached: may succeed next time
        }
    }
    match last_err {
        Some(e) => Err(e),
        None => Ok(Vec::new()),
    }
}

/// Plain-text lines for a script/report body.
pub fn format_lines(hits: &[CveHit]) -> Vec<String> {
    let mut out = Vec::new();
    for h in hits {
        let score = h
            .score
            .map(|s| format!("{s:.1}"))
            .unwrap_or_else(|| "?".into());
        out.push(format!("{} [{} {}] {}", h.id, h.severity, score, h.summary));
        out.push(format!("  https://nvd.nist.gov/vuln/detail/{}", h.id));
    }
    if !hits.is_empty() {
        out.push(
            "(leads only — NVD matching is fuzzy; verify manually. No exploit code included.)"
                .to_string(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "vulnerabilities": [
        {"cve": {"id": "CVE-2011-2523",
          "descriptions": [{"lang": "en", "value": "vsftpd 2.3.4 contains a backdoor."}],
          "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
        {"cve": {"id": "CVE-2000-0001",
          "descriptions": [{"lang": "en", "value": "minor"}],
          "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 2.1}}]}}}
      ]}"#;

    #[test]
    fn parses_and_sorts_by_score() {
        let hits = parse_response(SAMPLE).unwrap();
        assert_eq!(hits[0].id, "CVE-2011-2523");
        assert_eq!(hits[0].score, Some(9.8));
        assert_eq!(hits[1].severity, "LOW"); // derived from the v2 score
    }

    #[test]
    fn malformed_json_is_an_error_not_silence() {
        assert!(parse_response("not json").is_err());
    }

    #[test]
    fn keyword_extraction_ignores_http_and_versionless_text() {
        assert_eq!(
            extract_keyword("220 (vsFTPd 2.3.4)").as_deref(),
            Some("vsFTPd 2.3.4")
        );
        assert_eq!(
            extract_keyword("SSH-2.0-OpenSSH_7.4").as_deref(),
            Some("OpenSSH_7.4")
        );
        assert_eq!(extract_keyword("HTTP/1.0 200 OK"), None);
        assert_eq!(extract_keyword("ab"), None);
        assert_eq!(extract_keyword("Welcome to the server"), None);
    }

    #[test]
    fn cpe_22_to_23_conversion() {
        assert_eq!(
            cpe23("cpe:/a:openbsd:openssh:9.6p1").as_deref(),
            Some("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*")
        );
        assert_eq!(
            cpe23("cpe:/a:apache:http_server:2.4.49").as_deref(),
            Some("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        );
        assert_eq!(cpe23("cpe:/a:redis:redis"), None);
    }
}
