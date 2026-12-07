# Crown 0.5.0

Modular, authorized-use recon suite in one Rust binary, with nmap-style flags.
Only scan hosts you own or are explicitly authorized to test (Malaysia: Computer Crimes Act 1997).

## Install

    git clone https://github.com/SONICZY-RAWR/crown
    cd crown
    cargo install --path .          # installs to ~/.cargo/bin/crown
    # needs a recent Rust (1.80+):  rustup update stable

Raw-socket features (-sS -sN -sF -sX -sA -sW -sM, -O, --traceroute) need root, or:

    sudo setcap cap_net_raw+ep $(which crown)

## Flags added in 0.5.0

    -sV  -sC  --script <ids|categories>  -A
    -F  --top-ports <N>  -p22,80 / -p-  (also -1024 and 1024- forms)
    -6  --traceroute  -sW  -sM  -O  --osscan-guess
    --reason  --open  -v / -vv
    -iL <file>  --exclude <list>  --excludefile <file>   (CIDR and 10.0.0.1-20 ranges too)
    -oN  -oJ  -oX  -oA <base>  --max-retries <N>

Everything from 0.4 still works (-sS -sN -sF -sX -sA -sU -T0..4 --no-* ...).
`crown --help` has the full list.

## how to use 

   crown -h

## How the new pieces work

* **-sV**: waits for a banner, else probes (TLS, HTTP, PostgreSQL, RDP), matches
  signatures in `src/service.rs` -> product / version / CPE. The CPE drives an exact
  NVD query. Unknown services stay `name?` (guessed from the port number).
* **-sC / --script**: scripts are Rust functions registered in `src/scripts.rs`.
  No flag = the four classic stages (http-headers, http-tech, ssl-cert, http-enum).
  `-sC` adds http-title, http-methods, http-robots, tls-info. `--script x,y` runs only those.
  Without -sV, web/TLS scripts only run on the usual ports (80/81/8000/8008/8080/8888,
  443/8443); with -sV they run on whatever port was detected as HTTP/TLS.
* **--top-ports / -F**: uses nmap's own `nmap-services` if nmap is installed
  (or `CROWN_NMAP_SERVICES=/path`), otherwise a built-in top-100 list.
* **-O / --osscan-guess**: scored TTL / window / TCP-option-order match against a small
  table (`OS_SIGS` in `src/os_fingerprint.rs`). A hint, not nmap's database.
* **-oX**: nmap-structured XML built from the data model (`src/report.rs`).

## Honest limits

* Tested live on Linux loopback: connect / SYN / NULL / Xmas / ACK / UDP scans, -p- over
  all 65535 ports, -sV (SSH, FTP, MySQL, HTTP, TLS on a non-standard port), scripts,
  -O, --traceroute, -oN/-oJ/-oX, -iL, --exclude, CIDR. 79 unit tests.
* **IPv6 (-6) was NOT tested live** (the build sandbox kernel has no IPv6). Packet
  building/parsing and CIDR logic are unit-tested. Try `crown ::1 -6 -p22 -sS` on your Kali.
* **NVD lookups were not tested live** (no route to nvd.nist.gov in the sandbox). Request
  building, CPE conversion and response parsing are unit-tested.
* -sW / -sM rely on old TCP-stack quirks; modern Linux answers "closed" for everything.
* The service-signature and OS tables are small and curated. Extend them (one line each).

## Contributing

This tool was built solo as a student project — there's still a lot of room to improve.

If you're more experienced and want to help, PRs, issues, and suggestions are all welcome.

Areas that still need work:
- Service signature table (`-sV`) is still small
- OS fingerprint table is basic compared to nmap's database
- IPv6 not fully tested on a live network
- Script engine can be expanded further

**Fork it, improve it, open a PR.** Every contribution is appreciated.
