
// scripts.rs
// -----------------------------------------------------------------------------
// Script engine for -sC / --script. (nmap's NSE is Lua; Crown's scripts are
// plain Rust functions registered in SCRIPTS below — no interpreter, same idea:
// "run this check against every port it applies to, attach the output to the
// port".)
//
// SELECTION
//   (none)          the four classic Crown stages, honouring --no-http/--no-tls/
//                   --no-webtech/--no-dirs   (http-headers http-tech ssl-cert http-enum)
//   -sC             the above + every script in category "default"
//   --script a,b,c  ONLY those: script ids, or categories (default safe
//                   discovery), or "all"
//
// ADD A SCRIPT: write `async fn my_script(c: &Ctx) -> Option<String>`, add a
// Def line to SCRIPTS and a match arm in run(). Return None for "nothing to say".
// -----------------------------------------------------------------------------

use crate::args::Args;
use crate::report::{PortRecord, PortState, Proto, ScriptOutput};
use futures::stream::{self, StreamExt};
use std::net::IpAddr;

pub struct Ctx<'a> {
    pub ip: IpAddr,
    pub host: &'a str,
    pub port: u16,
    pub tls: bool,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub worldlist_level: Option<u8>, // [ADDED] bawa pilihan worldlist (-w1 / -w2 / etc.) ke skrip
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Applies {
    Web,
    Tls,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Legacy {
    Http,
    Webtech,
    Tls,
    Dirs,
    None,
}

pub struct Def {
    pub id: &'static str,
    cats: &'static [&'static str],
    applies: Applies,
    legacy: Legacy,
}

pub const SCRIPTS: &[Def] = &[
    Def { id: "http-headers", cats: &["default", "safe"], applies: Applies::Web, legacy: Legacy::Http },
    Def { id: "http-tech", cats: &["default", "safe"], applies: Applies::Web, legacy: Legacy::Webtech },
    Def { id: "ssl-cert", cats: &["default", "safe"], applies: Applies::Tls, legacy: Legacy::Tls },
    Def { id: "http-enum", cats: &["discovery"], applies: Applies::Web, legacy: Legacy::Dirs },
    Def { id: "http-title", cats: &["default", "safe"], applies: Applies::Web, legacy: Legacy::None },
    Def { id: "http-methods", cats: &["default", "safe"], applies: Applies::Web, legacy: Legacy::None },
    Def { id: "http-robots", cats: &["default", "safe"], applies: Applies::Web, legacy: Legacy::None },
    Def { id: "tls-info", cats: &["default", "safe"], applies: Applies::Tls, legacy: Legacy::None },
];

fn legacy_enabled(args: &Args, l: Legacy) -> bool {
    match l {
        Legacy::Http => args.http,
        Legacy::Webtech => args.webtech,
        Legacy::Tls => args.tls,
        Legacy::Dirs => args.dirs,
        Legacy::None => false,
    }
}

/// Which scripts to run for these CLI options.
pub fn select(args: &Args) -> Vec<&'static Def> {
    let mut out: Vec<&'static Def> = Vec::new();
    let add = |d: &'static Def, out: &mut Vec<&'static Def>| {
        if !out.iter().any(|x| x.id == d.id) {
            out.push(d);
        }
    };
    if !args.scripts.is_empty() {
        for tok in &args.scripts {
            let mut hit = false;
            for d in SCRIPTS {
                if tok == "all" || d.id == tok || d.cats.contains(&tok.as_str()) {
                    add(d, &mut out);
                    hit = true;
                }
            }
            if !hit {
                eprintln!("Warning: unknown script or category '{tok}' (available: {})", SCRIPTS.iter().map(|d| d.id).collect::<Vec<_>>().join(", "));
            }
        }
        return out;
    }
    for d in SCRIPTS {
        if legacy_enabled(args, d.legacy) {
            add(d, &mut out);
        }
    }
    if args.scripts_default {
        for d in SCRIPTS.iter().filter(|d| d.cats.contains(&"default")) {
            add(d, &mut out);
        }
    }
    out
}

/// (is_web, is_tls) for an open port, from -sV info when we have it,
/// otherwise from the well-known port numbers (the old hard-coded behaviour).
pub fn port_kind(rec: &PortRecord) -> (bool, bool) {
    if let Some(svc) = &rec.service {
        if svc.method == "probed" {
            return (svc.name == "http", svc.tls);
        }
    }
    match rec.port {
        80 | 81 | 8000 | 8008 | 8080 | 8888 => (true, false),
        443 | 8443 => (true, true),
        _ => (false, false),
    }
}

fn join(lines: Vec<String>) -> Option<String> {
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let gt = lower[start..].find('>')? + start + 1;
    let end = lower[gt..].find("</title")? + gt;
    let t = collapse_ws(&body[gt..end]);
    if t.is_empty() {
        None
    } else {
        Some(t.chars().take(100).collect())
    }
}

pub fn robots_entries(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|l| {
            let l = l.trim();
            let low = l.to_ascii_lowercase();
            if low.starts_with("disallow:") || low.starts_with("allow:") {
                let v = l.split_once(':')?.1.trim();
                if v.is_empty() { None } else { Some(v.to_string()) }
            } else {
                None
            }
        })
        .collect()
}

async fn run(def: &Def, c: &Ctx<'_>) -> Option<String> {
    use crate::http_client::request;
    match def.id {
        "http-headers" => {
            let r = crate::http_recon::fetch(c.ip, c.host, c.port, c.tls, c.timeout_ms).await?;
            join(crate::http_recon::lines(&r))
        }
        "http-tech" => join(crate::webtech::detect(c.ip, c.host, c.port, c.tls, c.timeout_ms).await),
        "ssl-cert" => {
            let (cert, _) = crate::tls_recon::inspect(c.ip, c.host, c.port, c.timeout_ms).await?;
            join(crate::tls_recon::cert_lines(&cert))
        }
        "tls-info" => {
            let (_, meta) = crate::tls_recon::inspect(c.ip, c.host, c.port, c.timeout_ms).await?;
            let mut v = vec![format!("Version: {}", meta.version), format!("Cipher: {}", meta.cipher)];
            if let Some(a) = meta.alpn {
                v.push(format!("ALPN: {a}"));
            }
            join(v)
        }
        "http-enum" => {
            // [CHANGED] salurkan `c.worldlist_level` ke `dirs::probe(...)` supaya guna worldlist yang dipilih
            let hits = crate::dirs::probe(
                c.ip,
                c.host,
                c.port,
                c.tls,
                c.timeout_ms,
                c.concurrency.min(50),
                c.worldlist_level,
            )
            .await;
            join(crate::dirs::lines(&hits))
        }
        "http-title" => {
            let r = request(c.ip, c.host, c.port, c.tls, "GET", "/", c.timeout_ms, 64 * 1024).await?;
            let t = extract_title(&r.body_text())?;
            Some(t)
        }
        "http-methods" => {
            let r = request(c.ip, c.host, c.port, c.tls, "OPTIONS", "/", c.timeout_ms, 1024).await?;
            let allow = r.header("allow").or_else(|| r.header("public"));
            match allow {
                Some(a) => {
                    let methods: Vec<String> = a.split(',').map(|m| m.trim().to_ascii_uppercase()).collect();
                    let risky: Vec<&String> = methods.iter().filter(|m| matches!(m.as_str(), "PUT" | "DELETE" | "TRACE" | "CONNECT" | "PATCH")).collect();
                    let mut v = vec![format!("Supported: {}", methods.join(" "))];
                    if !risky.is_empty() {
                        v.push(format!("Potentially risky: {}", risky.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ")));
                    }
                    join(v)
                }
                None => Some(format!("no Allow header (status {})", r.status)),
            }
        }
        "http-robots" => {
            let r = request(c.ip, c.host, c.port, c.tls, "GET", "/robots.txt", c.timeout_ms, 16 * 1024).await?;
            if r.status != 200 {
                return None;
            }
            let entries = robots_entries(&r.body_text());
            if entries.is_empty() {
                return None;
            }
            let mut v: Vec<String> = entries.iter().take(10).cloned().collect();
            if entries.len() > 10 {
                v.push(format!("... and {} more entries", entries.len() - 10));
            }
            v.insert(0, format!("{} entries", entries.len()));
            join(v)
        }
        _ => None,
    }
}

/// Runs `defs` against every open TCP port they apply to and attaches results.
// [CHANGED] tambah `worldlist_level: Option<u8>` supaya `run_all` boleh isikan dalam `Ctx`
pub async fn run_all(ip: IpAddr, host: &str, ports: &mut [PortRecord], defs: &[&'static Def], timeout_ms: u64, concurrency: usize, worldlist_level: Option<u8>) {
    let mut jobs: Vec<(usize, &'static Def, u16, bool)> = Vec::new();
    for (i, rec) in ports.iter().enumerate() {
        if rec.proto != Proto::Tcp || rec.state != PortState::Open {
            continue;
        }
        let (web, tls) = port_kind(rec);
        for d in defs {
            let ok = match d.applies {
                Applies::Web => web,
                Applies::Tls => tls,
            };
            if ok {
                jobs.push((i, d, rec.port, tls));
            }
        }
    }
    let results: Vec<(usize, &'static str, Option<String>)> = stream::iter(jobs)
        .map(|(i, d, port, tls)| async move {
            let ctx = Ctx { ip, host, port, tls, timeout_ms, concurrency, worldlist_level }; // [CHANGED]
            crate::output::vlog(2, format!("[*] script {} on {}/tcp", d.id, port));
            (i, d.id, run(d, &ctx).await)
        })
        .buffer_unordered(8)
        .collect()
        .await;
    for (i, id, out) in results {
        if let Some(output) = out {
            ports[i].scripts.push(ScriptOutput { id: id.to_string(), output });
        }
    }
    for p in ports.iter_mut() {
        p.scripts.sort_by(|a, b| a.id.cmp(&b.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_extraction_handles_case_and_whitespace() {
        assert_eq!(extract_title("<html><TITLE>\n  Hello   World \n</TITLE>").as_deref(), Some("Hello World"));
        assert_eq!(extract_title("<html></html>"), None);
        assert_eq!(extract_title("<title></title>"), None);
    }

    #[test]
    fn robots_entries_are_parsed() {
        let r = robots_entries("User-agent: *\nDisallow: /admin\nDisallow:\nAllow: /public\n");
        assert_eq!(r, vec!["/admin", "/public"]);
    }

    #[test]
    fn selection_rules() {
        let argv = |a: &[&str]| {
            let mut v = vec!["crown".to_string(), "h".to_string()];
            v.extend(a.iter().map(|s| s.to_string()));
            crate::args::parse_from(&v)
        };
        // default: the four classic stages
        assert_eq!(select(&argv(&[])).len(), 4);
        // --no-dirs drops http-enum
        assert!(!select(&argv(&["--no-dirs"])).iter().any(|d| d.id == "http-enum"));
        // -sC adds the extra default scripts
        let sc = select(&argv(&["-sC"]));
        assert!(sc.iter().any(|d| d.id == "http-title") && sc.iter().any(|d| d.id == "http-enum"));
        // --script replaces the set
        let only = select(&argv(&["--script", "http-title,tls-info"]));
        assert_eq!(only.iter().map(|d| d.id).collect::<Vec<_>>(), vec!["http-title", "tls-info"]);
        assert_eq!(select(&argv(&["--script=all"])).len(), SCRIPTS.len());
    }

    #[test]
    fn port_kind_uses_sv_info_when_present_else_port_numbers() {
        let mut r = PortRecord::new(443, Proto::Tcp, PortState::Open, "syn-ack");
        assert_eq!(port_kind(&r), (true, true));
        let mut svc = crate::report::ServiceInfo::table_guess("http");
        svc.method = "probed";
        r.port = 9000;
        r.service = Some(svc);
        assert_eq!(port_kind(&r), (true, false));
    }
}
