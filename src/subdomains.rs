// subdomains.rs
// -----------------------------------------------------------------------------
// Passive subdomain enumeration via Certificate Transparency logs, queried
// through crt.sh. Sends ZERO packets to the target — Crown only talks to crt.sh.
//
// Every publicly trusted TLS certificate is logged in public, append-only CT
// logs (a CA/Browser Forum requirement). crt.sh indexes them; we take the
// common_name / name_value fields, split, dedupe, and keep names under the
// domain. Nothing here connects to the discovered names.
//
// Fix: crt.sh is flaky (frequent 502/timeouts). The old code turned any failure
// into "No subdomains found", which looks like a result but is really an error.
// Now failures are reported as failures, and we retry once.
// -----------------------------------------------------------------------------

use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct CrtShEntry {
    name_value: String,
    common_name: String,
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.contains('.')
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

pub async fn enumerate(domain: &str) -> Result<Vec<String>, String> {
    let domain = domain.trim().to_ascii_lowercase();
    if !valid_domain(&domain) {
        return Err(format!("'{domain}' is not a plain domain name"));
    }
    tokio::task::spawn_blocking(move || enumerate_blocking(&domain))
        .await
        .map_err(|e| e.to_string())?
}

fn enumerate_blocking(domain: &str) -> Result<Vec<String>, String> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let mut last_err = String::new();
    for _ in 0..2 {
        match ureq::get(&url).timeout(std::time::Duration::from_secs(20)).call() {
            Ok(resp) => {
                let body = resp.into_string().map_err(|e| format!("crt.sh read error: {e}"))?;
                return parse(&body, domain);
            }
            Err(e) => last_err = format!("crt.sh request failed: {e}"),
        }
    }
    Err(last_err)
}

fn parse(body: &str, domain: &str) -> Result<Vec<String>, String> {
    let entries: Vec<CrtShEntry> = serde_json::from_str(body).map_err(|e| format!("unexpected crt.sh response: {e}"))?;
    let mut found: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        for name in entry.name_value.split('\n') {
            add_if_relevant(&mut found, name, domain);
        }
        add_if_relevant(&mut found, &entry.common_name, domain);
    }
    Ok(found.into_iter().collect())
}

/// Keeps a name only if it is `domain` or a subdomain of it; "*.example.com"
/// becomes "example.com".
fn add_if_relevant(set: &mut BTreeSet<String>, raw_name: &str, domain: &str) {
    let name = raw_name.trim().trim_start_matches("*.").to_lowercase();
    if name.is_empty() {
        return;
    }
    let d = domain.to_lowercase();
    if name == d || name.ends_with(&format!(".{d}")) {
        set.insert(name);
    }
}

pub fn print_results(domain: &str, result: &Result<Vec<String>, String>) {
    use crate::output::log;
    use colored::*;
    log(format!("\n{} {domain}", "[SUBDOMAINS]".cyan().bold()));
    match result {
        Err(e) => log(format!("  {} {e}", "lookup failed:".yellow())),
        Ok(subs) if subs.is_empty() => {
            log(format!("  {}", "No subdomains found in Certificate Transparency logs.".dimmed()))
        }
        Ok(subs) => {
            log(format!("  {} found via Certificate Transparency logs (passive, zero packets sent to target):", subs.len()));
            for sub in subs {
                log(format!("    {sub}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_out_unrelated_names_and_wildcards() {
        let mut set = BTreeSet::new();
        add_if_relevant(&mut set, "*.example.com", "example.com");
        add_if_relevant(&mut set, "api.example.com", "example.com");
        add_if_relevant(&mut set, "totally-unrelated.org", "example.com");
        add_if_relevant(&mut set, "evilexample.com", "example.com");
        add_if_relevant(&mut set, "  WWW.EXAMPLE.COM  ", "example.com");
        assert_eq!(set.into_iter().collect::<Vec<_>>(), vec!["api.example.com", "example.com", "www.example.com"]);
    }

    #[test]
    fn domain_validation_blocks_url_injection() {
        assert!(valid_domain("example.com"));
        assert!(!valid_domain("example.com&foo=bar"));
        assert!(!valid_domain("localhost"));
    }

    #[test]
    fn parse_reports_bad_json_as_error() {
        assert!(parse("<html>502</html>", "example.com").is_err());
        assert_eq!(parse("[]", "example.com").unwrap().len(), 0);
    }
}
