<div align="center">

```txt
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
```

# Crown

**A modular, authorized-use recon suite in a single Rust binary, with nmap-style flags.**

![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange?logo=rust&logoColor=white)
![Version](https://img.shields.io/badge/version-1.2.0-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Kali-lightgrey?logo=linux&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)

[Features](#features) ·
[Install](#installation) ·
[Usage](#usage) ·
[Flag reference](#flag-reference) ·
[Extending](#extending-crown) ·
[Contributing](#contributing)

</div>

---

> [!WARNING]
> **Authorized use only.** Only scan systems you own or have explicit written permission to test.
> Unauthorized scanning is illegal in most jurisdictions, including Malaysia's **Computer Crimes Act 1997**.
> The author accepts no responsibility for misuse.

## About

Crown takes the workflow you normally spread over `nmap`, `gobuster`, `whatweb`, `sslscan`, `dig` and a
CVE lookup, and runs it as **one pipeline** from **one command**, using flags you already know from nmap.

```
crown 10.10.10.5 -sV -sC -O --traceroute
```

Results go into a single structured report model, so the same scan can be printed to the terminal,
saved as text, JSON, or **nmap-compatible XML**.

## Features

| Area | What Crown does |
|------|-----------------|
| **Port scanning** | Connect (`-sT`), SYN (`-sS`), NULL, FIN, Xmas, ACK, Window (`-sW`), Maimon (`-sM`) and UDP (`-sU`) scans over IPv4 and IPv6. Receiver thread + retries, so large `-p-` scans stay accurate. |
| **Service detection** | `-sV` waits for a banner, then probes (TLS, HTTP, PostgreSQL, RDP), matches signatures and produces **product / version / CPE**. Finds HTTP and TLS on non-standard ports. |
| **Scripts** | `-sC` / `--script`: Rust-native scripts (`http-title`, `http-methods`, `http-robots`, `tls-info`, `ssl-cert`, ...). |
| **OS detection** | `-O` / `--osscan-guess`: TTL, window size and TCP-option-order fingerprint with an accuracy score. |
| **Traceroute** | `--traceroute`: TCP SYN probes with rising TTL, ICMP time-exceeded parsing, reverse DNS on hops. |
| **DNS recon** | A / AAAA / MX / NS / TXT / CNAME / PTR and a **real AXFR zone-transfer check** (uses the system resolver, so lab / `.htb` names work). |
| **Passive subdomains** | Certificate Transparency logs via crt.sh. Sends **zero packets** to the target. |
| **Web recon** | HTTP headers, technology fingerprinting, TLS certificate inspection and directory discovery with **soft-404 / wildcard detection**, all working over HTTPS. |
| **Wordlists** | Built-in small path list, or switch to bigger lists with `-w1` / `-w2`. |
| **CVE lookup** | Live NVD query. With `-sV` it queries by **CPE** (exact product + version) instead of fuzzy text search. |
| **Targets** | Hostnames, IPs, CIDR, `10.0.0.1-20` ranges, `-iL` input files, `--exclude` / `--excludefile`. |
| **Output** | Terminal table, `-oN` text, `-oJ` JSON, `-oX` nmap-style XML, `-oA` all at once. |

## Installation

### Build from source

```bash
git clone https://github.com/SONICZY-RAWR/crown
cd crown
cargo install --path .        # installs to ~/.cargo/bin/crown
```

Requires a recent Rust toolchain (**1.80+**). If yours is older:

```bash
rustup update stable
```

### Raw-socket features

`-sS -sN -sF -sX -sA -sW -sM`, `-O` and `--traceroute` need raw sockets. Either run with `sudo`, or grant the binary the capability once:

```bash
sudo setcap cap_net_raw+ep $(which crown)
```

Connect scans (`-sT`, the default), `-sU`, `-sV`, scripts and all recon modules need **no** root.

### Run the tests

```bash
cargo test
```

## Usage

```bash
# Default: connect scan of Crown's common-port list + recon modules
crown 10.10.10.5

# Fast scan with service/version detection
crown scanme.nmap.org -F -sV

# Stealth SYN scan with OS guess and reasons
crown 10.10.10.5 -sS -O --osscan-guess --reason

# Aggressive: -sV -sC -O --traceroute
crown 10.10.10.5 -A

# Whole subnet, top 100 ports, open ports only, skip the gateway
crown 10.10.10.0/24 --top-ports 100 --open --exclude 10.10.10.1

# Targets from a file, save everything (.txt .json .xml)
crown -iL targets.txt -A -oA scan

# All ports, aggressive timing, verbose
crown 10.10.10.5 -p- -T4 -v

# IPv6
crown ::1 -6 -p22,80 -sV

# Bigger directory wordlist
crown 10.10.10.5 -w2
```

### Example output

```txt
Crown scan report for 127.0.0.1
PORT       STATE  SERVICE   REASON   VERSION
18080/tcp  open   http      syn-ack  SimpleHTTP 0.6
| http-headers:
|   HTTP/1.0 200 OK
|   Server: SimpleHTTP/0.6 Python/3.12.3
|_  Missing security headers: strict-transport-security, content-security-policy, ...
|_http-title: Directory listing for /
19021/tcp  open   ftp       syn-ack  vsftpd 2.3.4
19022/tcp  open   ssh       syn-ack  OpenSSH 8.9p1 (Ubuntu-3ubuntu0.6; protocol 2.0)
19306/tcp  open   mysql     syn-ack  MySQL 8.0.35 (0ubuntu0.22.04.1)
19443/tcp  open   ssl/http  syn-ack
| ssl-cert:
|   Subject: CN=lab.example, O=Crown Test
|   Self-signed certificate
|_  SANs: lab.example, www.lab.example

OS detection
  TTL 64  window 65483  options [MSS,SACK,TS,NOP,WS]  DF=true
  Linux 3.x - 6.x (90%)

TRACEROUTE (using port 18080/tcp)
HOP  RTT        ADDRESS
1    0.06 ms    localhost (127.0.0.1)
```

## Flag reference

Run `crown --help` for the full text. Summary:

### Targets

| Flag | Description |
|------|-------------|
| `<target>...` | Hostname, IP, CIDR (`10.10.10.0/24`) or last-octet range (`10.10.10.1-20`). Several allowed. |
| `-iL <file>` | Read targets from a file (whitespace separated, `#` starts a comment). |
| `--exclude <list>` | Comma-separated hosts / IPs / CIDRs to skip. |
| `--excludefile <file>` | Same, one per line. |
| `-6` | Use IPv6. |

### Ports

| Flag | Description |
|------|-------------|
| `-p, --ports <spec>` | `22,80,443`, `1-1000`, `-` (all), `-1024`, `1024-`. Also `-p22,80` / `-p-`. |
| `-F` | Fast: top 100 ports. |
| `--top-ports <N>` | The N most commonly open ports. Uses nmap's `nmap-services` if installed (or `CROWN_NMAP_SERVICES=/path`), otherwise a built-in top-100 list. |

### Scan techniques

| Flag | Description | Root? |
|------|-------------|:-----:|
| `-sT` | TCP connect scan (default) | no |
| `-sS` | SYN ("half-open") scan | yes |
| `-sN` / `-sF` / `-sX` | NULL / FIN / Xmas scans | yes |
| `-sW` | Window scan (ACK probe, reads RST window) | yes |
| `-sM` | Maimon scan (FIN+ACK probe) | yes |
| `-sA` | ACK scan, maps firewall rules (extra pass) | yes |
| `-sU` | UDP scan, with real probes for DNS, NTP, SNMP, NetBIOS, SSDP | no |

Pick at most one of `-sS / -sN / -sF / -sX / -sW / -sM`.

### Detection

| Flag | Description | Root? |
|------|-------------|:-----:|
| `-sV` | Service + version detection, builds CPEs | no |
| `-sC` | Default script set (adds `http-title`, `http-methods`, `http-robots`, `tls-info`) | no |
| `--script <list>` | Run **only** these scripts / categories (`default safe discovery all`) | no |
| `-O` | OS detection (IPv4 only) | yes |
| `--osscan-guess`, `--fuzzy` | Show the nearest OS matches with accuracy % | yes |
| `--traceroute` | Hop-by-hop path to the target | yes |
| `-A` | Aggressive: `-sV -sC -O --traceroute` | yes |

### Timing

| Flag | Description |
|------|-------------|
| `-T0` … `-T4` | Paranoid, sneaky, polite, normal (default), aggressive |
| `--concurrency <N>` | Override concurrency |
| `--timeout-ms <N>` | Override per-probe timeout |
| `--max-retries <N>` | Retransmissions for raw / UDP probes (default 1) |

### Output

| Flag | Description |
|------|-------------|
| `-v`, `-vv` | Verbosity (`-v` prints "Discovered open port" live) |
| `--reason` | Show why each port got its state (`syn-ack`, `reset`, `no-response`, `admin-prohibited`, ...) |
| `--open` | Only show open (or possibly open) ports |
| `-oN <file>` | Normal text report |
| `-oJ <file>` | Structured JSON report |
| `-oX <file>` | nmap-style XML report |
| `-oA <base>` | All three: `<base>.txt`, `<base>.json`, `<base>.xml` |

### Recon modules and wordlists

All modules are **on by default**; switch off what you don't need:

`--no-banners` `--no-http` `--no-tls` `--no-dns` `--no-subdomains` `--no-dirs` `--no-webtech` `--no-vuln`

| Flag | Description |
|------|-------------|
| `-w1`, `--worldlist1` | Directory probing with `worldlist/1.txt` (common paths) |
| `-w2`, `--worldlist2` | Directory probing with `worldlist/2.txt` (big list) |

## How it works

```
 targets ─► DNS ─► subdomains ─► port scan ─► -sV ─► OS ─► banners ─► scripts ─► CVE ─► traceroute ─► report
 (CIDR,     │        (crt.sh)     (connect/     │      │                │          │                      │
  -iL,    AXFR                     raw/UDP,     CPE    TTL/window/      http-*,    NVD by CPE             text / JSON / XML
 --exclude)                        IPv4/IPv6)          options          ssl-cert
```

- **`-sV`** waits for a banner, otherwise probes (TLS, HTTP, PostgreSQL, RDP), matches signatures in `src/service.rs` and builds a CPE. The CPE drives an exact NVD query. Unknown services stay `name?` (guessed from the port number).
- **Scripts** are Rust functions registered in `src/scripts.rs`. With no flag, the four classic stages run (`http-headers`, `http-tech`, `ssl-cert`, `http-enum`). `-sC` adds the extra default scripts. `--script x,y` runs only those. Without `-sV`, web / TLS scripts run on the usual ports (80, 81, 8000, 8008, 8080, 8888, 443, 8443). With `-sV` they run on whatever port was detected as HTTP or TLS.
- **Raw scans** use a receiver thread that drains the socket while probes are sent, plus retries, so replies are not dropped on big scans. A second raw ICMP socket gives accurate `--reason` values.
- **CVE lookup** queries NVD by CPE, falls back to keyword search, sorts by CVSS and never caches failures as "no CVEs".

## Project layout

```
crown
├── Cargo.lock
├── Cargo.toml
├── README.md
├── src
│   ├── advisories.rs
│   ├── args.rs
│   ├── banner.rs
│   ├── dirs.rs
│   ├── dns_recon.rs
│   ├── http_client.rs
│   ├── http_recon.rs
│   ├── main.rs
│   ├── net.rs
│   ├── os_fingerprint.rs
│   ├── output.rs
│   ├── ports.rs
│   ├── raw_scan.rs
│   ├── render.rs
│   ├── report.rs
│   ├── scanner.rs
│   ├── scripts.rs
│   ├── service.rs
│   ├── subdomains.rs
│   ├── targets.rs
│   ├── tls_recon.rs
│   ├── traceroute.rs
│   ├── udp_scan.rs
│   ├── webtech.rs
│   ├── worldlist.rs
│   └── xml_out.rs
└── worldlist
    ├── 1.txt
    └── 2.txt

3 directories, 31 files

```

## Configuration

| Variable | Purpose |
|----------|---------|
| `CROWN_NVD_API_KEY` | Free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key). Raises the rate limit from ~5 to ~50 requests per 30 s. |
| `CROWN_NMAP_SERVICES` | Path to an `nmap-services` file for `--top-ports`. |

```bash
export CROWN_NVD_API_KEY=your-key-here
```

CVE matches are **leads to verify manually**. Crown contains no exploit code and never attempts exploitation.

## Known limitations

- **IPv6 (`-6`) and live NVD lookups have had limited real-world testing.** Packet building/parsing, CPE conversion and response parsing are unit-tested. Bug reports from real networks are very welcome.
- `-sW` and `-sM` rely on old TCP-stack quirks. Modern Linux answers "closed" for everything, so they are only meaningful against some targets.
- The `-sV` signature table and the OS fingerprint table are small and curated, **not** nmap's multi-thousand-entry databases. Unknown services show as `name?`.
- OS detection is IPv4 only (raw IPv6 sockets do not expose the hop limit).
- Not implemented: `-D` (decoy scanning), `-S` (source address spoofing) and `-Pn` / host discovery.

# 🚀 Crown v1.2.0: Wordlists Are Here

Crown just got a lot more powerful at finding what's hiding on a web server.

Until now, directory discovery used a small built-in list of high-value paths.
It was fast, but limited. **v1.2.0 introduces built-in wordlists**, so you can go
from a quick sanity check to a deep, thorough sweep with a single flag.

## ✨ What's new

### 📂 Wordlist levels for directory discovery

| Flag | Wordlist | Best for |
|------|----------|----------|
| *(none)* | Built-in short list | Quick checks, CTFs, fast recon |
| `-w1`, `--worldlist1` | Common paths | Everyday scans |
| `-w2`, `--worldlist2` | Big list | Deep, thorough discovery |

```bash
# quick check
crown 10.10.10.5

# common wordlist
crown 10.10.10.5 -w1

# go deep
crown 10.10.10.5 -sV -sC -w2
```

### 🧠 Smarter, not just bigger

A bigger wordlist usually means more noise. Crown's discovery engine includes
**soft-404 / wildcard detection**: it first requests a path that cannot exist,
learns how the server answers "not found", and filters out fake hits. You get
real results, not thousands of false positives.

It also works over **HTTPS**, so TLS-only targets are covered too.

### 🔗 Part of the full pipeline

Wordlist discovery runs alongside everything else Crown already does, in one command:

- Port scanning (connect, SYN, UDP, IPv4 and IPv6)
- Service and version detection with CPE (`-sV`)
- Scripts, OS detection and traceroute (`-sC`, `-O`, `--traceroute`)
- Live CVE lookup through NVD
- nmap-compatible XML, JSON and text reports

```bash
crown 10.10.10.5 -A -w2 -oA full-scan
```

## 🤝 Help make Crown better

Crown is built by a student, in the open. The wordlists, signatures and scripts
are all data-driven, so **adding something is often a one-line pull request**.
Found a bug, got a better wordlist, or want a new feature? Open an issue or PR.

⭐ If Crown saves you time, a star means a lot.

## Contributing

Crown started as a solo student project, so there is plenty of room to improve. If you are more experienced and want to help, **pull requests, issues and suggestions are all welcome.**

1. Fork the repository
2. Create a branch: `git checkout -b feature/my-change`
3. Make your change and run `cargo test`
4. Commit and push, then open a Pull Request

Good first contributions: new service signatures, new web-tech fingerprints, new scripts, and test reports from real networks.

## Acknowledgements

- [nmap](https://nmap.org): the flags, terminology and output conventions Crown follows
- [NVD](https://nvd.nist.gov): vulnerability data
- [crt.sh](https://crt.sh): Certificate Transparency search

## License

Released under the [MIT License](LICENSE).

---

<div align="center">

Built with Rust by [SONICZY-RAWR](https://github.com/SONICZY-RAWR). 

⭐ If Crown help you and saves you time, a star means a lot.

</div>
