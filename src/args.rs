// args.rs
// -----------------------------------------------------------------------------
// Hand-rolled CLI parser, styled after nmap's calling convention:
//   crown <target> [<target>...] [OPTIONS]
// Hand-rolled on purpose: nmap-style multi-letter single-dash flags (-sV, -sS,
// -oN, -Pn ...) don't fit clap's model (it reads "-sV" as "-s -V").
// -----------------------------------------------------------------------------

use crate::raw_scan::ScanType;

pub struct Args {
    // targets
    pub targets: Vec<String>,
    pub input_list: Option<String>,   // -iL
    pub exclude: Vec<String>,         // --exclude
    pub exclude_file: Option<String>, // --excludefile
    pub ipv6: bool,                   // -6

    // ports / timing
    pub ports: Option<String>,
    pub top_ports: Option<usize>, // --top-ports N
    pub fast: bool,               // -F
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub max_retries: u8,

    // recon stage toggles (all on by default, --no-* turns them off)
    pub banners: bool,
    pub http: bool,
    pub vuln: bool,
    pub dns: bool,
    pub subdomains: bool,
    pub tls: bool,
    pub dirs: bool,
    pub webtech: bool,
    pub worldlist_level: Option<u8>, // [ADDED] -w1 / --worldlist1 -> Some(1), -w2 / --worldlist2 -> Some(2)

    // scan techniques
    pub raw_scan_type: Option<ScanType>, // -sS -sN -sF -sX -sW -sM
    pub ack_scan: bool,                  // -sA
    pub udp_scan: bool,                  // -sU
    pub os_detect: bool,                 // -O
    pub osscan_guess: bool,              // --osscan-guess
    pub service_version: bool,           // -sV
    pub scripts_default: bool,           // -sC
    pub scripts: Vec<String>,            // --script a,b,category
    pub traceroute: bool,                // --traceroute
    pub aggressive: bool,                // -A

    // presentation
    pub reason: bool,     // --reason
    pub open_only: bool,  // --open
    pub verbosity: u8,    // -v / -vv

    // output files
    pub output_normal: Option<String>, // -oN
    pub output_json: Option<String>,   // -oJ
    pub output_xml: Option<String>,    // -oX
    pub output_all: Option<String>,    // -oA <basename>

    pub cmdline: String,
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        r#"Crown {VERSION} — authorized-use recon suite with live CVE lookup

USAGE:
  crown <target> [<target>...] [OPTIONS]

TARGET SPECIFICATION:
  <target>                   hostname, IP, CIDR (10.10.10.0/24) or last-octet
                             range (10.10.10.1-20). Several targets allowed.

  -iL <file>                 read targets from a file (whitespace separated,
                             '#' starts a comment).

  --exclude <list>           comma-separated hosts/IPs/CIDRs to skip
  --excludefile <file>       same, one per line.

  -6                         use IPv6 (resolve AAAA, scan over IPv6, IPv6 raw
                             scans, UDP, TLS, HTTP, DNS all supported).

PORT SPECIFICATION:
  -p, --ports <SPEC>         "22,80,443", "1-1000", "-" (all 65535), "-1024",
                             "1024-"   (also written -p22,80 / -p-).

  -F                         fast: top 100 ports.

  --top-ports <N>            the N most commonly open ports (uses nmap's own
                             nmap-services if nmap is installed; see ports.rs)
                             Default (none of the above): Crown's ~90-port list.

SCAN TECHNIQUES (pick at most one of -sS/-sN/-sF/-sX/-sW/-sM; default is a
TCP connect scan, nmap's -sT):
  -sS                        SYN ("half-open") scan.            needs root.

  -sN / -sF / -sX            NULL / FIN / Xmas scans.           needs root.

  -sW                        Window scan: ACK probe, RST window size tells
                             open/closed (only works on some stacks). needs root.

  -sM                        Maimon scan: FIN+ACK probe (mostly historical:
                             modern stacks RST regardless).     needs root.

  -sA                        ACK scan: maps firewall rules (unfiltered/filtered).
                             Runs as an extra informational pass. needs root.

  -sU                        also scan UDP (no root needed).

  -sT                        explicit connect scan (the default).

SERVICE / OS / PATH:
  -sV                        proper service+version detection: waits for a
                             banner, then probes (TLS, HTTP, PostgreSQL, RDP),
                             matches signatures, builds a CPE, and feeds the CVE
                             lookup with it (far more accurate than guessing
                             from banner text). Also finds TLS and web services
                             on non-standard ports.

  -sC                        run Crown's default script set (adds http-title,
                             http-methods, http-robots, tls-info on top of the
                             stages that already run).

  --script <list>            run ONLY these scripts / categories
                             (comma separated; ids or: default safe discovery all).

  -O                         OS detection (TCP stack fingerprint from a SYN-ACK:
                             TTL, window, option order). needs root, IPv4 only.

  --osscan-guess, --fuzzy    show the closest OS matches with accuracy %,
                             even when there is no confident match.

  --traceroute               hop-by-hop path to the target (TCP SYN probes with
                             rising TTL + ICMP time-exceeded). needs root.

  -A                         aggressive: -sV -sC -O --traceroute

TIMING:
  -T<0-4>                    0 paranoid  1 sneaky  2 polite  3 normal [default]  4 aggressive.

      --concurrency <N>      override concurrency.

      --timeout-ms <N>       override per-probe timeout (ms).

      --max-retries <N>      retransmissions for raw/UDP probes (default 1).

OUTPUT / DISPLAY:
  -v, -vv                    verbosity (-v: live "Discovered open port" lines).

  --reason                   show why each port got its state (syn-ack, reset,
                             no-response, port-unreach, admin-prohibited ...).

  --open                     only show open (or possibly open) ports.

  -oN <file>                 normal text report.

  -oJ <file>                 structured JSON report.

  -oX <file>                 nmap-style XML report.

  -oA <base>                 all three: <base>.txt <base>.json <base>.xml.

RECON MODULES (all on by default; disable what you don't need):
--no-banners  
--no-http  
--no-tls  
--no-dns  
--no-subdomains
--no-dirs  
--no-webtech  
--no-vuln

WORLDLISTS (for directory probing):
  -w1, --worldlist1          use built-in worldlist level 1 (worldlist/1.txt).

  -w2, --worldlist2          use built-in worldlist level 2 (worldlist/2.txt).

VULNERABILITY LOOKUP (live, via NVD):
  With -sV Crown queries NVD by CPE (precise); otherwise by banner keyword.
  Public rate limit ~5 req/30s, or ~50 with a free key:
      export CROWN_NVD_API_KEY=your-key-here
  Matches are LEADS to verify manually. Crown contains no exploit code.

EXAMPLES:
  crown 10.10.10.5
  crown scanme.nmap.org -F -sV
  crown 10.10.10.5 -sS -O --osscan-guess --reason
  crown 10.10.10.0/24 --top-ports 100 --open --exclude 10.10.10.1
  crown -iL targets.txt -A -oA scan
  crown ::1 -6 -p22,80 -sV
  crown 10.10.10.5 -p- -T4 -v

WHAT CROWN DELIBERATELY DOES NOT DO:
  im not put (-D),(-S),(-Pn). Because I couldn't find it or don't yet know how to make it—if you happen to know, please help.
  and if you know how to implement them cleanly,
  feel free to open a Pull Request or issue"#
    );
}

fn print_version() {
    println!("Crown {VERSION}");
}

/// Timing template -> (concurrency, timeout_ms).
pub fn timing_template(level: u8) -> (usize, u64) {
    match level {
        0 => (5, 5000),
        1 => (50, 3000),
        2 => (200, 1500),
        3 => (1000, 800),
        4 => (4000, 300),
        _ => (1000, 800),
    }
}

fn die(msg: String) -> ! {
    eprintln!("Error: {msg}\n(see: crown --help)");
    std::process::exit(1);
}

fn value<'a>(argv: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    match argv.get(*i) {
        Some(v) => v.as_str(),
        None => die(format!("{flag} needs a value")),
    }
}

fn number<T: std::str::FromStr>(flag: &str, v: &str) -> T {
    v.parse::<T>().unwrap_or_else(|_| die(format!("{flag}: '{v}' is not a valid number")))
}

/// Parses CLI args, or prints help/an error and exits the process.
pub fn parse() -> Args {
    let argv: Vec<String> = std::env::args().collect();
    parse_from(&argv)
}

pub fn parse_from(argv: &[String]) -> Args {
    let mut a: Args = Args {
        targets: Vec::new(),
        input_list: None,
        exclude: Vec::new(),
        exclude_file: None,
        ipv6: false,
        ports: None,
        top_ports: None,
        fast: false,
        concurrency: 0,
        timeout_ms: 0,
        max_retries: 1,
        banners: true,
        http: true,
        vuln: true,
        dns: true,
        subdomains: true,
        tls: true,
        dirs: true,
        webtech: true,
        worldlist_level: None, // [ADDED] nilai lalai tiada wordlist level dipilih
        raw_scan_type: None,
        ack_scan: false,
        udp_scan: false,
        os_detect: false,
        osscan_guess: false,
        service_version: false,
        scripts_default: false,
        scripts: Vec::new(),
        traceroute: false,
        aggressive: false,
        reason: false,
        open_only: false,
        verbosity: 0,
        output_normal: None,
        output_json: None,
        output_xml: None,
        output_all: None,
        cmdline: argv.join(" "),
    };
    let (mut concurrency, mut timeout_ms) = timing_template(3);
    let mut concurrency_override: Option<usize> = None;
    let mut timeout_override: Option<u64> = None;

    let mut i = 1;
    while i < argv.len() {
        let arg = argv[i].as_str();
        match arg {
            "-p" | "--ports" => a.ports = Some(value(argv, &mut i, arg).to_string()),
            "-F" => a.fast = true,
            "--top-ports" => a.top_ports = Some(number(arg, value(argv, &mut i, arg))),
            "--concurrency" => concurrency_override = Some(number(arg, value(argv, &mut i, arg))),
            "--timeout-ms" => timeout_override = Some(number(arg, value(argv, &mut i, arg))),
            "--max-retries" => a.max_retries = number(arg, value(argv, &mut i, arg)),
            "--no-banners" => a.banners = false,
            "--no-http" => a.http = false,
            "--no-vuln" | "--no-cve" => a.vuln = false,
            "--no-dns" => a.dns = false,
            "--no-subdomains" | "--no-subs" => a.subdomains = false,
            "--no-tls" => a.tls = false,
            "--no-dirs" => a.dirs = false,
            "--no-webtech" => a.webtech = false,
            "-w1" | "--worldlist1" => a.worldlist_level = Some(1), // [ADDED] tangkap flag level 1
            "-w2" | "--worldlist2" => a.worldlist_level = Some(2), // [ADDED] tangkap flag level 2
            "-sT" | "-Pn" => {}
            "-sS" => a.raw_scan_type = Some(ScanType::Syn),
            "-sN" => a.raw_scan_type = Some(ScanType::Null),
            "-sF" => a.raw_scan_type = Some(ScanType::Fin),
            "-sX" => a.raw_scan_type = Some(ScanType::Xmas),
            "-sW" => a.raw_scan_type = Some(ScanType::Window),
            "-sM" => a.raw_scan_type = Some(ScanType::Maimon),
            "-sA" => a.ack_scan = true,
            "-sU" => a.udp_scan = true,
            "-sV" => a.service_version = true,
            "-sC" => a.scripts_default = true,
            "--script" => {
                let v = value(argv, &mut i, arg).to_string();
                a.scripts.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            "-O" => a.os_detect = true,
            "--osscan-guess" | "--fuzzy" => a.osscan_guess = true,
            "--traceroute" => a.traceroute = true,
            "-A" => a.aggressive = true,
            "-6" => a.ipv6 = true,
            "--reason" => a.reason = true,
            "--open" => a.open_only = true,
            "-iL" => a.input_list = Some(value(argv, &mut i, arg).to_string()),
            "--exclude" => a.exclude.push(value(argv, &mut i, arg).to_string()),
            "--excludefile" => a.exclude_file = Some(value(argv, &mut i, arg).to_string()),
            "-oN" => a.output_normal = Some(value(argv, &mut i, arg).to_string()),
            "-oJ" => a.output_json = Some(value(argv, &mut i, arg).to_string()),
            "-oX" => a.output_xml = Some(value(argv, &mut i, arg).to_string()),
            "-oA" => a.output_all = Some(value(argv, &mut i, arg).to_string()),
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                print_version();
                std::process::exit(0);
            }
            "-t" | "--target" => a.targets.push(value(argv, &mut i, arg).to_string()),
            s if s.starts_with("--script=") => {
                a.scripts.extend(s["--script=".len()..].split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()));
            }
            s if s.starts_with("--top-ports=") => a.top_ports = Some(number("--top-ports", &s["--top-ports=".len()..])),
            s if s.starts_with("--exclude=") => a.exclude.push(s["--exclude=".len()..].to_string()),
            // -v, -vv, -vvv
            s if s.len() >= 2 && s.starts_with('-') && s[1..].chars().all(|c| c == 'v') => {
                a.verbosity = a.verbosity.saturating_add((s.len() - 1) as u8);
            }
            // -T0 .. -T4
            s if s.len() == 3 && s.starts_with("-T") => match s[2..].parse::<u8>() {
                Ok(level) if level <= 4 => {
                    let (c, t) = timing_template(level);
                    concurrency = c;
                    timeout_ms = t;
                }
                _ => die(format!("unknown timing template '{s}' (use -T0 .. -T4)")),
            },
            // -p22,80 / -p- (attached form, like nmap)
            s if s.starts_with("-p") && s.len() > 2 => a.ports = Some(s[2..].to_string()),
            s if !s.starts_with('-') || s == "-" => a.targets.push(s.to_string()),
            other => die(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if let Some(c) = concurrency_override {
        concurrency = c.max(1);
    }
    if let Some(t) = timeout_override {
        timeout_ms = t.max(1);
    }
    a.concurrency = concurrency;
    a.timeout_ms = timeout_ms;

    // [ADDED] jika user pilih worldlist level tapi lupa buang `--no-dirs`, beri amaran ringkas
    if a.worldlist_level.is_some() && !a.dirs {
        eprintln!("Note: worldlist flag set while --no-dirs is active; directory probing is disabled.");
    }

    // Strip URL decoration from every target: Crown scans hosts, not URLs.
    for t in a.targets.iter_mut() {
        for prefix in ["https://", "http://"] {
            if let Some(rest) = t.strip_prefix(prefix) {
                let host = rest.split('/').next().unwrap_or(rest).to_string();
                eprintln!("Note: stripping '{prefix}' — Crown scans hosts, not URLs. Using '{host}'.");
                *t = host;
                break;
            }
        }
    }

    if a.aggressive {
        a.service_version = true;
        a.scripts_default = true;
        a.os_detect = true;
        a.traceroute = true;
    }
    if a.osscan_guess {
        a.os_detect = true;
    }
    if a.targets.is_empty() && a.input_list.is_none() {
        eprintln!("Error: no target specified.\n");
        print_help();
        std::process::exit(1);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Args {
        let mut v = vec!["crown".to_string()];
        v.extend(args.iter().map(|s| s.to_string()));
        parse_from(&v)
    }

    #[test]
    fn timing_templates_match_documented_values() {
        assert_eq!(timing_template(0), (5, 5000));
        assert_eq!(timing_template(3), (1000, 800));
        assert_eq!(timing_template(4), (4000, 300));
    }

    #[test]
    fn aggressive_turns_on_the_bundle() {
        let a = p(&["host", "-A"]);
        assert!(a.service_version && a.scripts_default && a.os_detect && a.traceroute);
    }

    #[test]
    fn verbosity_and_attached_port_forms() {
        let a = p(&["host", "-vv", "-p22,80", "--top-ports=50"]);
        assert_eq!(a.verbosity, 2);
        assert_eq!(a.ports.as_deref(), Some("22,80"));
        assert_eq!(a.top_ports, Some(50));
        assert_eq!(p(&["host", "-p-"]).ports.as_deref(), Some("-"));
    }

    #[test]
    fn multiple_targets_exclude_and_script_lists() {
        let a = p(&["a.com", "10.0.0.0/30", "--exclude", "10.0.0.1", "--script=http-title,safe", "-sW"]);
        assert_eq!(a.targets.len(), 2);
        assert_eq!(a.exclude, vec!["10.0.0.1"]);
        assert_eq!(a.scripts, vec!["http-title", "safe"]);
        assert_eq!(a.raw_scan_type, Some(ScanType::Window));
    }

    #[test]
    fn osscan_guess_implies_os_detect_and_url_is_stripped() {
        let a = p(&["https://example.com/x", "--osscan-guess"]);
        assert!(a.os_detect);
        assert_eq!(a.targets, vec!["example.com"]);
    }

    #[test] // [ADDED] semak parsing flag -w1 / --worldlist1 dan -w2 / --worldlist2
    fn worldlist_flags_set_expected_level() {
        assert_eq!(p(&["host", "-w1"]).worldlist_level, Some(1));
        assert_eq!(p(&["host", "--worldlist1"]).worldlist_level, Some(1));
        assert_eq!(p(&["host", "-w2"]).worldlist_level, Some(2));
        assert_eq!(p(&["host", "--worldlist2"]).worldlist_level, Some(2));
    }
}
