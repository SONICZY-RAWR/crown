// output.rs
// -----------------------------------------------------------------------------
// Output logging — every line Crown prints goes through `log()` so it can ALSO
// be saved to a file (-oN), plus a global verbosity level (-v / -vv).
//
//   log(line)        always printed, always saved
//   vlog(n, line)    printed/saved only if verbosity >= n
//
// Saved -oN text has ANSI colour codes stripped. -oJ / -oX are NOT built from
// this buffer any more: they are rendered from the structured HostReport
// (see report.rs, xml_out.rs).
// -----------------------------------------------------------------------------

use crate::report::HostReport;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

static LOG_BUFFER: Mutex<Vec<String>> = Mutex::new(Vec::new());
static VERBOSITY: AtomicU8 = AtomicU8::new(0);

pub fn set_verbosity(level: u8) {
    VERBOSITY.store(level, Ordering::Relaxed);
}

pub fn verbosity() -> u8 {
    VERBOSITY.load(Ordering::Relaxed)
}

/// Prints a line to the terminal (colours and all) and records a
/// colour-stripped copy for later saving to a file.
pub fn log(line: impl AsRef<str>) {
    let line = line.as_ref();
    println!("{line}");
    if let Ok(mut buf) = LOG_BUFFER.lock() {
        buf.push(strip_ansi(line));
    }
}

/// Like `log`, but only when the verbosity level is at least `level`.
pub fn vlog(level: u8, line: impl AsRef<str>) {
    if verbosity() >= level {
        log(line);
    }
}

/// Removes ANSI SGR escape sequences (the `colored` crate's colour codes).
fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for skip in chars.by_ref() {
                if skip == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// -oN: the whole terminal transcript as plain text.
pub fn save_normal(path: &str) -> std::io::Result<()> {
    let buffer = LOG_BUFFER.lock().unwrap();
    std::fs::write(path, buffer.join("\n") + "\n")
}

/// -oJ: structured JSON built from the HostReports.
pub fn save_json(path: &str, cmdline: &str, reports: &[HostReport]) -> std::io::Result<()> {
    let doc = serde_json::json!({
        "scanner": "crown",
        "version": env!("CARGO_PKG_VERSION"),
        "args": cmdline,
        "hosts": reports,
    });
    std::fs::write(path, serde_json::to_string_pretty(&doc)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_color_codes_but_keeps_text() {
        assert_eq!(strip_ansi("\u{1b}[32mOpen ports:\u{1b}[0m"), "Open ports:");
    }

    #[test]
    fn strip_ansi_leaves_plain_text_untouched() {
        assert_eq!(strip_ansi("no colour here"), "no colour here");
    }
}
