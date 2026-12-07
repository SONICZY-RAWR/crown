// report.rs
// -----------------------------------------------------------------------------
// Central data model. Every scan stage FILLS these structs; printers
// (render.rs for the terminal / -oN, xml_out.rs for -oX, serde for -oJ) READ
// them. This is what makes --reason, --open, -oX and -sV possible without each
// module having to know about output formats.
// -----------------------------------------------------------------------------

use serde::Serialize;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum PortState {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "closed")]
    Closed,
    #[serde(rename = "filtered")]
    Filtered,
    #[serde(rename = "open|filtered")]
    OpenFiltered,
    #[serde(rename = "unfiltered")]
    Unfiltered,
}

impl PortState {
    pub fn label(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
            PortState::Unfiltered => "unfiltered",
        }
    }

    /// What `--open` keeps (same idea as nmap: open, or *possibly* open).
    pub fn is_open_ish(self) -> bool {
        matches!(self, PortState::Open | PortState::OpenFiltered | PortState::Unfiltered)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ServiceInfo {
    pub name: String,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extra: Option<String>,
    /// CPE in the 2.2 URI form nmap prints, e.g. `cpe:/a:openbsd:openssh:9.6p1`
    pub cpe: Option<String>,
    /// Service is wrapped in TLS ("ssl/http" in nmap terms)
    pub tls: bool,
    /// "probed" = matched a real response; "table" = only a guess from the port number
    pub method: &'static str,
    pub banner: Option<String>,
}

impl ServiceInfo {
    pub fn table_guess(name: &str) -> Self {
        ServiceInfo {
            name: name.to_string(),
            product: None,
            version: None,
            extra: None,
            cpe: None,
            tls: false,
            method: "table",
            banner: None,
        }
    }

    pub fn display_name(&self) -> String {
        let base = if self.tls { format!("ssl/{}", self.name) } else { self.name.clone() };
        if self.method == "table" {
            format!("{base}?")
        } else {
            base
        }
    }

    /// "OpenSSH 9.6p1 (protocol 2.0)" style text for the VERSION column.
    pub fn version_text(&self) -> String {
        let mut s = String::new();
        if let Some(p) = &self.product {
            s.push_str(p);
        }
        if let Some(v) = &self.version {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(v);
        }
        if let Some(e) = &self.extra {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push('(');
            s.push_str(e);
            s.push(')');
        }
        s
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ScriptOutput {
    pub id: String,
    pub output: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PortRecord {
    pub port: u16,
    pub proto: Proto,
    pub state: PortState,
    pub reason: &'static str,
    pub service: Option<ServiceInfo>,
    pub scripts: Vec<ScriptOutput>,
}

impl PortRecord {
    pub fn new(port: u16, proto: Proto, state: PortState, reason: &'static str) -> Self {
        PortRecord { port, proto, state, reason, service: None, scripts: Vec::new() }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct OsMatch {
    pub name: String,
    pub accuracy: u8,
}

#[derive(Clone, Debug, Serialize)]
pub struct OsInfo {
    pub ttl: u8,
    pub window: u16,
    pub options: String,
    pub df: bool,
    pub family: String,
    pub matches: Vec<OsMatch>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Hop {
    pub ttl: u8,
    pub ip: Option<IpAddr>,
    pub rtt_ms: Option<f32>,
    pub host: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostReport {
    pub target: String,
    pub ip: IpAddr,
    pub scan_type: String,
    pub ports: Vec<PortRecord>,
    /// -sA results: informational firewall map, not mixed into `ports`
    pub ack_ports: Vec<PortRecord>,
    pub os: Option<OsInfo>,
    pub trace_port: Option<u16>,
    pub hops: Vec<Hop>,
    pub start_unix: u64,
    pub elapsed_secs: f32,
}
