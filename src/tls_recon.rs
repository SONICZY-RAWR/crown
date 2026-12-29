// tls_recon.rs
// -----------------------------------------------------------------------------
// TLS certificate inspection — connects, performs a TLS handshake, and reads the
// server's certificate: issuer, subject, SANs (other hostnames the cert covers),
// validity window, self-signed / expired flags — plus the negotiated TLS version
// and cipher suite.
//
// IMPORTANT: this module deliberately accepts ANY certificate (expired,
// self-signed, unknown CA). The goal is to READ whatever the server presents,
// not to make a trust decision like a browser would. The same permissive
// connector is reused by http_client.rs and service.rs so Crown can talk
// HTTP/other protocols over TLS to lab hosts with junk certificates.
//
// Changes: IP-or-hostname target (IpAddr), expiry is now actually checked (the
// old header promised it but never did), TLS version + cipher reported.
// -----------------------------------------------------------------------------

use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use x509_parser::prelude::*;

pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub san: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub is_self_signed: bool,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub days_left: Option<i64>,
}

pub struct TlsMeta {
    pub version: String,
    pub cipher: String,
    pub alpn: Option<String>,
}

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::ECDSA_SHA1_Legacy,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// Shared "accept anything" TLS connector (built once per process).
pub fn connector() -> tokio_rustls::TlsConnector {
    static CONN: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONN.get_or_init(|| {
        #[allow(deprecated)]
        // ring avoids aws-lc-rs C build dependency; PQ not needed to read a cert
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut config = rustls::ClientConfig::builder()
            .dangerous() // intentional, recon-only: see AcceptAnyCert
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(config))
    })
    .clone()
}

/// SNI name: the hostname if we have one, otherwise the IP literal.
pub fn server_name(host: &str, ip: IpAddr) -> ServerName<'static> {
    ServerName::try_from(host.to_string())
        .or_else(|_| ServerName::try_from(ip.to_string()))
        .unwrap_or_else(|_| ServerName::try_from("localhost".to_string()).unwrap())
}

/// Connects, handshakes, returns the leaf cert info plus TLS parameters.
pub async fn inspect(
    ip: IpAddr,
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Option<(CertInfo, TlsMeta)> {
    let tcp = match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(SocketAddr::new(ip, port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            crate::output::vlog(2, format!("[*] TLS connect failed on {ip}:{port}: {e}"));
            return None;
        }
        Err(_) => {
            crate::output::vlog(2, format!("[*] TLS connect timed out on {ip}:{port}"));
            return None;
        }
    };

    let tls = match tokio::time::timeout(
        Duration::from_millis(timeout_ms * 2),
        connector().connect(server_name(host, ip), tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            crate::output::vlog(2, format!("[*] TLS handshake failed on {ip}:{port}: {e}"));
            return None;
        }
        Err(_) => {
            crate::output::vlog(2, format!("[*] TLS handshake timed out on {ip}:{port}"));
            return None;
        }
    };

    let (_, conn) = tls.get_ref();
    let meta = TlsMeta {
        version: conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "?".into()),
        cipher: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "?".into()),
        alpn: conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).to_string()),
    };
    let certs = conn.peer_certificates()?;
    let leaf = certs.first()?;
    Some((parse_cert(leaf.as_ref())?, meta))
}

fn parse_cert(der_bytes: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der_bytes).ok()?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let is_self_signed = subject == issuer;

    let san = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(dns.to_string()),
                    GeneralName::IPAddress(ip_bytes) => match ip_bytes.len() {
                        4 => Some(
                            std::net::Ipv4Addr::new(
                                ip_bytes[0],
                                ip_bytes[1],
                                ip_bytes[2],
                                ip_bytes[3],
                            )
                            .to_string(),
                        ),
                        16 => {
                            let arr: [u8; 16] = (*ip_bytes).try_into().ok()?;
                            Some(std::net::Ipv6Addr::from(arr).to_string())
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let validity = cert.validity();
    let now = ASN1Time::now();
    let expired = now > validity.not_after;
    let not_yet_valid = now < validity.not_before;
    let days_left = Some((validity.not_after.timestamp() - now.timestamp()) / 86400);

    Some(CertInfo {
        subject,
        issuer,
        san,
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        is_self_signed,
        expired,
        not_yet_valid,
        days_left,
    })
}

/// Text lines for the `ssl-cert` script output.
pub fn cert_lines(info: &CertInfo) -> Vec<String> {
    let mut v = vec![
        format!("Subject: {}", info.subject),
        format!("Issuer: {}", info.issuer),
    ];
    if info.is_self_signed {
        v.push("Self-signed certificate".to_string());
    }
    v.push(format!("Valid: {} -> {}", info.not_before, info.not_after));
    if info.expired {
        v.push("EXPIRED certificate".to_string());
    } else if info.not_yet_valid {
        v.push("Certificate is not yet valid".to_string());
    } else if let Some(d) = info.days_left {
        if d < 30 {
            v.push(format!("Expires soon: {d} day(s) left"));
        }
    }
    if !info.san.is_empty() {
        v.push(format!("SANs: {}", info.san.join(", ")));
    }
    v
}

///helper
#[allow(dead_code)]
pub fn meta_summary(meta: &TlsMeta) -> String {
    let mut line = format!("TLS: {} / {}", meta.version, meta.cipher);
    if let Some(alpn) = &meta.alpn {
        line.push_str(&format!(" (ALPN: {alpn})"));
    }
    if meta.version.contains("TLSv1_0") || meta.version.contains("TLSv1_1") {
        line.push_str(" [DEPRECATED]");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_falls_back_to_ip_literal() {
        let n = server_name("10.0.0.1", "10.0.0.1".parse().unwrap());
        assert!(matches!(n, ServerName::IpAddress(_)));
        let n = server_name("example.com", "10.0.0.1".parse().unwrap());
        assert!(matches!(n, ServerName::DnsName(_)));
    }

    #[test]
    fn cert_lines_flags_expired_and_selfsigned() {
        let info = CertInfo {
            subject: "CN=a".into(),
            issuer: "CN=a".into(),
            san: vec!["a.example".into()],
            not_before: "x".into(),
            not_after: "y".into(),
            is_self_signed: true,
            expired: true,
            not_yet_valid: false,
            days_left: Some(-5),
        };
        let l = cert_lines(&info).join("\n");
        assert!(l.contains("Self-signed") && l.contains("EXPIRED") && l.contains("SANs"));
    }
}
