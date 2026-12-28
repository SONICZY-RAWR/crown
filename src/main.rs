// main.rs
// -----------------------------------------------------------------------------
// Crown — a modular, authorized-use recon suite in one binary, with nmap-style
// flags.
//
// PIPELINE (per target host; each stage is skippable, see args.rs):
//   1. DNS recon              -> records + a real AXFR zone-transfer check
//   2. Passive subdomain enum -> Certificate Transparency logs (crt.sh)
//   3. Port discovery         -> connect scan (default) or raw -sS/-sN/-sF/-sX/
//                                -sW/-sM, optional -sA and -sU; IPv4 or IPv6
//   4. Service detection      -> -sV: banner + probes + signatures -> product/
//                                version/CPE (also finds TLS/HTTP on odd ports)
//   5. OS guess               -> -O / --osscan-guess
//   6. Banners                -> basic banner grab when -sV is off
//   7. Scripts                -> http-headers/http-tech/ssl-cert/http-enum, and
//                                with -sC/--script: http-title, http-methods,
//                                http-robots, tls-info (see scripts.rs)
//   8. Live CVE lookup        -> NVD, by CPE when -sV provided one
//   9. Traceroute             -> --traceroute
//  10. Report                 -> terminal / -oN / -oJ / -oX / -oA
//
// LEGAL / ETHICAL NOTE:
//   Only point this at hosts you own or are explicitly authorized to test.
//   Scanning systems without authorization is illegal in most jurisdictions,
//   including Malaysia's Computer Crimes Act 1997.
//
// HOW TO EXTEND:
//   New recon technique -> new module + flag in args.rs + call from scan_host().
//   New script          -> scripts.rs (one Def line + one match arm).
//   New service sig     -> service.rs (one Sig line).
//   New CVE feed        -> advisories.rs.
//   New output format   -> render.rs / xml_out.rs (they read report.rs structs).
// -----------------------------------------------------------------------------

mod advisories;
mod args;
mod banner;
mod dirs;
mod dns_recon;
mod http_client;
mod http_recon;
mod net;
mod os_fingerprint;
mod output;
mod ports;
mod raw_scan;
mod render;
mod report;
mod scanner;
mod scripts;
mod service;
mod subdomains;
mod targets;
mod tls_recon;
mod traceroute;
mod udp_scan;
mod webtech;
mod worldlist; // [ADDED] daftarkan modul worldlist.rs supaya boleh dipakai dalam crate
mod xml_out;

use args::Args;
use colored::*;
use futures::stream::{self, StreamExt};
use output::{log, vlog};
use raw_scan::ScanType;
use report::{HostReport, PortRecord, PortState, Proto, ScriptOutput};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use targets::Target;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_ports(args: &Args, proto: Proto) -> Result<Vec<u16>, String> {
    if let Some(spec) = &args.ports {
        return ports::parse_port_spec(spec);
    }
    let n = match (args.top_ports, args.fast) {
        (Some(n), _) => Some(n),
        (None, true) => Some(100),
        _ => None,
    };
    match n {
        Some(n) => {
            if n == 0 {
                return Err("--top-ports needs a number greater than 0".into());
            }
            let (list, note) = ports::top_ports(n, proto);
            if let Some(note) = note {
                if proto == Proto::Tcp {
                    eprintln!("Note: {note}");
                }
            }
            Ok(list)
        }
        None => Ok(if proto == Proto::Tcp {
            ports::common_ports()
        } else {
            ports::default_udp_ports()
        }),
    }
}

fn scan_label(args: &Args) -> String {
    match args.raw_scan_type {
        Some(s) => s.flag_name().to_lowercase(),
        None => "connect".to_string(),
    }
}

async fn run_raw(
    ip: std::net::IpAddr,
    ports: Vec<u16>,
    st: ScanType,
    timeout_ms: u64,
    retries: u8,
) -> Result<Vec<PortRecord>, String> {
    tokio::task::spawn_blocking(move || {
        raw_scan::scan_blocking(ip, &ports, st, timeout_ms, retries)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// open|filtered TCP ports (NULL/FIN/Xmas/Maimon) can't be followed up as-is;
/// a quick connect() decides whether something is really listening.
async fn confirm_open_filtered(
    ip: std::net::IpAddr,
    recs: &mut [PortRecord],
    timeout_ms: u64,
    concurrency: usize,
) {
    let candidates: Vec<u16> = recs
        .iter()
        .filter(|r| r.proto == Proto::Tcp && r.state == PortState::OpenFiltered)
        .map(|r| r.port)
        .collect();
    if candidates.is_empty() {
        return;
    }
    vlog(
        1,
        format!(
            "[*] confirming {} open|filtered port(s) with connect()",
            candidates.len()
        ),
    );
    let confirmed = scanner::scan_ports(ip, &candidates, timeout_ms, concurrency).await;
    for c in confirmed {
        if let Some(r) = recs
            .iter_mut()
            .find(|r| r.proto == Proto::Tcp && r.port == c.port)
        {
            if matches!(c.state, PortState::Open | PortState::Closed) {
                r.state = c.state;
                r.reason = c.reason;
            }
        }
    }
}

async fn scan_host(
    args: &Args,
    t: &Target,
    tcp_ports: &[u16],
    udp_ports: &[u16],
    concurrency: usize,
) -> HostReport {
    let start = Instant::now();
    let ip = t.ip;
    let host = if t.is_literal {
        String::new()
    } else {
        t.name.clone()
    };
    log(format!("\n{} {}", "Target:".bold(), t.display()));

    // --- Stage 1: DNS ---------------------------------------------------------
    if args.dns {
        let dns_target = if t.is_literal {
            ip.to_string()
        } else {
            t.name.clone()
        };
        let dns = dns_recon::lookup(&dns_target).await;
        dns_recon::print_results(&dns_target, &dns);
        if !dns.ns.is_empty() && !t.is_literal {
            let zt = dns_recon::check_zone_transfer(&dns_target, &dns.ns).await;
            dns_recon::print_zone_transfer(&dns_target, &zt);
        }
    }

    // --- Stage 2: passive subdomains --------------------------------------------
    if args.subdomains && !t.is_literal {
        let subs = subdomains::enumerate(&t.name).await;
        subdomains::print_results(&t.name, &subs);
    }

    // --- Stage 3: port discovery --------------------------------------------------
    let mut ports: Vec<PortRecord> = Vec::new();
    let scan_start = Instant::now();
    if let Some(st) = args.raw_scan_type {
        log(format!(
            "\n{} {} scan: {} ports ({}ms timeout, {} retr{})",
            "Scanning:".bold(),
            st.flag_name(),
            tcp_ports.len(),
            args.timeout_ms,
            args.max_retries,
            if args.max_retries == 1 { "y" } else { "ies" }
        ));
        match run_raw(
            ip,
            tcp_ports.to_vec(),
            st,
            args.timeout_ms,
            args.max_retries,
        )
        .await
        {
            Ok(r) => ports = r,
            Err(e) => log(format!("{} raw scan failed: {e}", "[!]".red())),
        }
    } else {
        log(format!(
            "\n{} {} ports ({} concurrency, {}ms timeout)",
            "Scanning:".bold(),
            tcp_ports.len(),
            concurrency,
            args.timeout_ms
        ));
        ports = scanner::scan_ports(ip, tcp_ports, args.timeout_ms, concurrency).await;
    }
    log(format!(
        "{} scan finished in {:.2}s",
        "[*]".blue(),
        scan_start.elapsed().as_secs_f32()
    ));

    let mut ack_ports = Vec::new();
    if args.ack_scan {
        match run_raw(
            ip,
            tcp_ports.to_vec(),
            ScanType::Ack,
            args.timeout_ms,
            args.max_retries,
        )
        .await
        {
            Ok(r) => ack_ports = r,
            Err(e) => log(format!("{} ACK scan failed: {e}", "[!]".red())),
        }
    }
    if args.udp_scan {
        log(format!(
            "\n{} {} ports",
            "UDP scan:".bold(),
            udp_ports.len()
        ));
        ports.extend(
            udp_scan::scan_ports(
                ip,
                udp_ports,
                args.timeout_ms,
                concurrency,
                args.max_retries,
            )
            .await,
        );
    }

    if args.raw_scan_type.is_some() {
        confirm_open_filtered(ip, &mut ports, args.timeout_ms, concurrency).await;
    }

    let open_tcp: Vec<usize> = ports
        .iter()
        .enumerate()
        .filter(|(_, r)| r.proto == Proto::Tcp && r.state == PortState::Open)
        .map(|(i, _)| i)
        .collect();

    // --- Stage 4: service/version detection ------------------------------------------
    if args.service_version && !open_tcp.is_empty() {
        log(format!("\n{}", "Service detection (-sV)...".cyan().bold()));
        let jobs: Vec<(usize, u16)> = open_tcp.iter().map(|&i| (i, ports[i].port)).collect();
        let host_ref = host.as_str();
        let found: Vec<(usize, report::ServiceInfo)> = stream::iter(jobs)
            .map(|(i, port)| async move {
                (
                    i,
                    service::detect(ip, host_ref, port, args.timeout_ms.max(500)).await,
                )
            })
            .buffer_unordered(32)
            .collect()
            .await;
        for (i, info) in found {
            ports[i].service = Some(info);
        }
    }

    // --- Stage 5: OS guess --------------------------------------------------------------
    let mut os = None;
    if args.os_detect {
        match open_tcp.first().map(|&i| ports[i].port) {
            None => log(format!(
                "{} OS detection needs at least one open TCP port",
                "[OS]".dimmed()
            )),
            Some(port) => {
                let timeout_ms = args.timeout_ms.max(500);
                match tokio::task::spawn_blocking(move || {
                    os_fingerprint::probe_blocking(ip, port, timeout_ms)
                })
                .await
                {
                    Ok(Ok(obs)) => {
                        vlog(2, format!("[*] SYN-ACK: ttl={} window={} df={} opts=[{}] mss={:?} wscale={:?}", obs.ttl, obs.window, obs.df, obs.options, obs.mss, obs.wscale));
                        os = Some(os_fingerprint::analyze(&obs, args.osscan_guess));
                    }
                    Ok(Err(e)) => log(format!("{} OS detection: {e}", "[!]".yellow())),
                    Err(e) => log(format!("{} OS detection task failed: {e}", "[!]".red())),
                }
            }
        }
    }

    // --- Stage 6: basic banners (when -sV is off) ---------------------------------------
    if args.banners && !args.service_version && !open_tcp.is_empty() {
        let jobs: Vec<(usize, u16)> = open_tcp.iter().map(|&i| (i, ports[i].port)).collect();
        let found: Vec<(usize, Option<String>)> =
            stream::iter(jobs)
                .map(|(i, port)| async move {
                    (i, banner::grab_banner(ip, port, args.timeout_ms).await)
                })
                .buffer_unordered(16)
                .collect()
                .await;
        for (i, b) in found {
            if let Some(b) = b {
                ports[i].scripts.push(ScriptOutput {
                    id: "banner".into(),
                    output: b,
                });
            }
        }
    }

    // --- Stage 7: scripts ----------------------------------------------------------------
    let defs = scripts::select(args);
    if !defs.is_empty() && !open_tcp.is_empty() {
        vlog(
            1,
            format!(
                "[*] running scripts: {}",
                defs.iter().map(|d| d.id).collect::<Vec<_>>().join(", ")
            ),
        );
        // [CHANGED] hantar `args.worldlist_level` ke `scripts::run_all` supaya `http-enum` guna worldlist yang dipilih
        scripts::run_all(
            ip,
            &host,
            &mut ports,
            &defs,
            args.timeout_ms.max(500),
            concurrency,
            args.worldlist_level,
        )
        .await;
    }

    // --- Stage 8: CVE lookup ---------------------------------------------------------------
    if args.vuln {
        for &i in &open_tcp {
            let (cpe, keyword) = cve_query_for(args, ip, &host, &ports[i]).await;
            if cpe.is_none() && keyword.is_none() {
                continue;
            }
            vlog(
                1,
                format!(
                    "[*] NVD lookup for {}/tcp ({})",
                    ports[i].port,
                    cpe.clone().or(keyword.clone()).unwrap_or_default()
                ),
            );
            match advisories::lookup(cpe.as_deref(), keyword.as_deref().unwrap_or("")).await {
                Ok(hits) if !hits.is_empty() => {
                    ports[i].scripts.push(ScriptOutput {
                        id: "cve-lookup".into(),
                        output: advisories::format_lines(&hits).join("\n"),
                    });
                }
                Ok(_) => {}
                Err(e) => ports[i].scripts.push(ScriptOutput {
                    id: "cve-lookup".into(),
                    output: format!("lookup failed: {e}"),
                }),
            }
        }
    }

    // --- Stage 9: traceroute ------------------------------------------------------------------
    let mut hops = Vec::new();
    let mut trace_port = None;
    if args.traceroute {
        let port = open_tcp.first().map(|&i| ports[i].port).unwrap_or(80);
        trace_port = Some(port);
        let timeout_ms = args.timeout_ms;
        match tokio::task::spawn_blocking(move || {
            traceroute::trace_blocking(ip, port, 30, timeout_ms)
        })
        .await
        {
            Ok(Ok(h)) => hops = h,
            Ok(Err(e)) => log(format!("{} traceroute: {e}", "[!]".yellow())),
            Err(e) => log(format!("{} traceroute task failed: {e}", "[!]".red())),
        }
        name_hops(&mut hops).await;
    }

    HostReport {
        target: t.name.clone(),
        ip,
        scan_type: scan_label(args),
        ports,
        ack_ports,
        os,
        trace_port,
        hops,
        start_unix: unix_now() - start.elapsed().as_secs(),
        elapsed_secs: start.elapsed().as_secs_f32(),
    }
}

/// What to ask NVD about this port: (cpe, keyword).
async fn cve_query_for(
    args: &Args,
    ip: std::net::IpAddr,
    host: &str,
    rec: &PortRecord,
) -> (Option<String>, Option<String>) {
    // -sV gave us product + version: that is the precise path
    if let Some(svc) = rec.service.as_ref().filter(|s| s.method == "probed") {
        if let (Some(p), Some(v)) = (&svc.product, &svc.version) {
            return (svc.cpe.clone(), Some(format!("{p} {v}")));
        }
        return (None, None);
    }
    // legacy path: banner text, or the HTTP Server header
    if let Some(b) = rec.scripts.iter().find(|s| s.id == "banner") {
        return (None, advisories::extract_keyword(&b.output));
    }
    let (web, tls) = scripts::port_kind(rec);
    if web {
        if let Some(r) = http_recon::fetch(ip, host, rec.port, tls, args.timeout_ms.max(500)).await
        {
            if let Some(server) = r.header("server") {
                return (None, advisories::extract_keyword(server));
            }
        }
    }
    (None, None)
}

async fn name_hops(hops: &mut [report::Hop]) {
    let Ok(resolver) = hickory_resolver::TokioAsyncResolver::tokio_from_system_conf() else {
        return;
    };
    let names: Vec<Option<String>> = futures::future::join_all(hops.iter().map(|h| {
        let resolver = &resolver;
        let ip = h.ip;
        async move {
            let ip = ip?;
            let r = tokio::time::timeout(
                std::time::Duration::from_millis(1500),
                resolver.reverse_lookup(ip),
            )
            .await
            .ok()?
            .ok()?;
            r.iter()
                .next()
                .map(|n| n.to_string().trim_end_matches('.').to_string())
        }
    }))
    .await;
    for (h, n) in hops.iter_mut().zip(names) {
        h.host = n;
    }
}

fn save_outputs(args: &Args, reports: &[HostReport], start_unix: u64, elapsed: f32) {
    let mut normal = args.output_normal.clone();
    let mut json = args.output_json.clone();
    let mut xml = args.output_xml.clone();
    if let Some(base) = &args.output_all {
        normal.get_or_insert(format!("{base}.txt"));
        json.get_or_insert(format!("{base}.json"));
        xml.get_or_insert(format!("{base}.xml"));
    }
    if let Some(p) = &normal {
        match output::save_normal(p) {
            Ok(()) => eprintln!("Saved normal-format report to {p}"),
            Err(e) => eprintln!("Failed to save report to {p}: {e}"),
        }
    }
    if let Some(p) = &json {
        match output::save_json(p, &args.cmdline, reports) {
            Ok(()) => eprintln!("Saved JSON report to {p}"),
            Err(e) => eprintln!("Failed to save report to {p}: {e}"),
        }
    }
    if let Some(p) = &xml {
        match std::fs::write(p, xml_out::render(args, reports, start_unix, elapsed)) {
            Ok(()) => eprintln!("Saved XML report to {p}"),
            Err(e) => eprintln!("Failed to save report to {p}: {e}"),
        }
    }
}

#[tokio::main]
async fn main() {
    let args = args::parse();
    output::set_verbosity(args.verbosity);
    let run_start = Instant::now();
    let start_unix = unix_now();

    let ascii = r#"
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣟⣀⣽⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡀⠀⠀⠀⠀⠀⠀⠈⣿⠁⠀⠀⠀⠀⠀⠀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⣟⣋⡇⠀⠀⠀⠀⠀⢀⠟⡄⠀⠀⠀⠀⠀⣾⣯⣷⠀⠀⠀⠀⠀⠀⠀⠀⠀
⢠⠴⡄⠀⠀⠀⠀⠀⠀⠈⣿⡀⠀⠀⠀⠀⠀⡸⠀⢧⠀⠀⠀⠀⠀⢀⣏⠁⠀⠀⠀⠀⠀⠀⣠⣦⡄
⠘⠓⠻⣤⡀⠀⠀⠀⠀⠀⡏⢣⠀⠀⠀⠀⢀⠇⠀⠸⡄⠀⠀⠀⠀⡜⢸⠀⠀⠀⠀⠀⠀⣠⡾⠟⠃
⠀⠀⠀⢣⠙⠦⡀⠀⠀⢠⠃⠈⢇⠀⠀⠀⡞⠀⠀⠀⢣⠀⠀⠀⡼⠁⢸⡄⠀⠀⢀⡴⠊⡞⠀⠀⠀
⠀⠀⠀⠈⡆⠀⠙⢦⠀⠸⠀⠀⠈⢆⠀⢰⠁⠀⠀⠀⠈⣇⠀⡰⠁⠀⠈⣇⠀⡰⠋⠀⢰⠀⠀⠀⠀
⠀⠀⠀⠀⢁⠀⠀⠀⠱⡇⠀⠀⠀⠈⢦⠇⠀⠀⠀⠀⠀⠘⡶⠁⠀⠀⠀⢸⠞⠀⠀⠀⡾⠀⠀⠀⠀
⠀⠀⠀⠀⢸⠀⠀⢀⣀⣀⣀⣤⣤⣤⣴⣤⣤⣤⣤⣤⣤⣤⣤⣤⣤⣀⣀⣀⣀⠀⠀⠀⡇⠀⠀⠀⠀
⠀⠀⠀⠀⣼⠶⢿⣟⠛⠉⠉⢩⡟⢧⠀⠀⠀⣴⠛⣦⠀⠀⢠⠞⢫⡉⠉⠙⢛⡟⠿⠶⡷⠀⠀⠀⠀
⠀⠀⠀⠀⠹⡄⠸⣽⣃⣀⣀⣈⣿⣯⣤⣤⣤⣬⣾⣥⣤⣤⣬⣷⣯⣀⣀⣀⣻⡼⠀⢰⠃⠀⠀⠀⠀
⠀⠀⠀⠀⢼⠗⠛⠋⠉⠉⠉⠉⠉⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠉⠉⠉⠉⠉⠛⠛⢻⡦⠀⠀⠀⠀
⠀⠀⠀⠀⠈⠉⠑⠒⠒⠤⠤---C-R-O-W-N---⠤⠤⠒⠒⠒⠊⠉⠁
"#;

    let repo_url = "    https://github.com/SONICZY-RAWR";

    log(format!("{}\n{}\n", ascii.yellow().bold(), repo_url.white()));

    // Every in-flight connect() is a file descriptor: raise the limit, and clamp
    // concurrency to what we actually have so nothing fails silently.
    let nofile = net::raise_nofile();
    let mut concurrency = args.concurrency;
    let cap = nofile.saturating_sub(128).max(16) as usize;
    if concurrency > cap {
        log(format!(
            "{} concurrency lowered {} -> {} (open-files limit {}; raise it with `ulimit -n`)",
            "[*]".blue(),
            concurrency,
            cap,
            nofile
        ));
        concurrency = cap;
    }

    // [ADDED] info ringkas kalau user pilih worldlist level (contoh: -w1 / --worldlist1)
    if let Some(lvl) = args.worldlist_level {
        match (worldlist::built_in_path(lvl), worldlist::load_built_in(lvl)) {
            (Some(path), Some(entries)) => {
                log(format!(
                    "{} worldlist level {} loaded from `{}` ({} entries)",
                    "[*]".blue(),
                    lvl,
                    path,
                    entries.len()
                ));
            }
            _ => {
                log(format!(
                    "{} invalid worldlist level {}",
                    "[!]".yellow(),
                    lvl
                ));
            }
        }
    }

    let targets = match targets::build(&args).await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    };
    let tcp_ports = resolve_ports(&args, Proto::Tcp).unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });
    let udp_ports = if args.udp_scan {
        resolve_ports(&args, Proto::Udp).unwrap_or_else(|e| {
            eprintln!("Error: {e}");
            std::process::exit(1);
        })
    } else {
        Vec::new()
    };

    if targets.len() > 1 {
        log(format!("{} {} target(s)", "[*]".blue(), targets.len()));
    }

    let mut reports: Vec<HostReport> = Vec::new();
    for t in &targets {
        let rep = scan_host(&args, t, &tcp_ports, &udp_ports, concurrency).await;
        render::print_host(&args, &rep, &t.display());
        reports.push(rep);
    }

    let elapsed = run_start.elapsed().as_secs_f32();
    log(format!(
        "\n{} {} host(s) scanned in {:.2}s",
        "Done.".bold(),
        reports.len(),
        elapsed
    ));
    save_outputs(&args, &reports, start_unix, elapsed);
}
