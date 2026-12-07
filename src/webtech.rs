// webtech.rs
// -----------------------------------------------------------------------------
// Web technology fingerprinting (WhatWeb/Wappalyzer idea): fetch the homepage
// once and match headers, cookies and HTML against a list of signatures.
//
// PASSIVE: one plain GET, same as a browser visiting the page. Nothing is
// submitted, guessed or modified.
//
// Fixes: header signatures now look at a SPECIFIC header (the old code searched
// the whole header block, so "apache" inside a Location header matched), generic
// body needles like "jquery"/"bootstrap" are tightened to asset names, and the
// <meta name="generator"> tag (which usually carries the exact CMS version) is
// reported. Works over HTTPS.
//
// EXTEND THIS: add a Signature line. That's it.
// -----------------------------------------------------------------------------

use crate::http_client::{self, Response};
use std::collections::BTreeSet;
use std::net::IpAddr;

enum Source {
    /// value of this (lower-case) header contains the needle
    Header(&'static str),
    /// this header merely exists (needle ignored)
    HeaderPresent(&'static str),
    Body,
    SetCookie,
}

struct Signature {
    name: &'static str,
    source: Source,
    needle: &'static str,
}

const fn s(name: &'static str, source: Source, needle: &'static str) -> Signature {
    Signature { name, source, needle }
}

const SIGNATURES: &[Signature] = &[
    // --- CMS platforms ---
    s("WordPress", Source::Body, "wp-content"),
    s("WordPress", Source::Body, "wp-includes"),
    s("WordPress", Source::HeaderPresent("x-pingback"), ""),
    s("Drupal", Source::Body, "drupal.settings"),
    s("Drupal", Source::Body, "/sites/default/files"),
    s("Drupal", Source::HeaderPresent("x-drupal-cache"), ""),
    s("Joomla", Source::Body, "/media/system/js/"),
    s("Joomla", Source::Body, "content=\"joomla"),
    s("Magento", Source::Body, "mage/cookies"),
    s("Shopify", Source::Body, "cdn.shopify.com"),
    s("Ghost", Source::HeaderPresent("x-ghost-cache"), ""),
    // --- Backend frameworks ---
    s("Laravel", Source::SetCookie, "laravel_session"),
    s("Django", Source::Body, "csrfmiddlewaretoken"),
    s("Ruby on Rails", Source::SetCookie, "_rails_session"),
    s("Express (Node.js)", Source::SetCookie, "connect.sid"),
    s("Express (Node.js)", Source::Header("x-powered-by"), "express"),
    s("ASP.NET", Source::SetCookie, "asp.net_sessionid"),
    s("ASP.NET", Source::HeaderPresent("x-aspnet-version"), ""),
    s("PHP", Source::SetCookie, "phpsessid"),
    s("PHP", Source::Header("x-powered-by"), "php"),
    s("Java / Tomcat", Source::SetCookie, "jsessionid"),
    s("Next.js", Source::Body, "__next_data__"),
    s("Nuxt.js", Source::Body, "__nuxt"),
    // --- Frontend ---
    s("React", Source::Body, "data-reactroot"),
    s("Angular", Source::Body, "ng-version"),
    s("Vue.js", Source::Body, "data-v-"),
    s("jQuery", Source::Body, "jquery.min.js"),
    s("jQuery", Source::Body, "jquery.js"),
    s("jQuery", Source::Body, "jquery-"),
    s("Bootstrap", Source::Body, "bootstrap.min."),
    s("Bootstrap", Source::Body, "bootstrap.bundle"),
    s("Bootstrap", Source::Body, "bootstrap.css"),
    s("Tailwind CSS", Source::Body, "cdn.tailwindcss.com"),
    s("Tailwind CSS", Source::Body, "tailwind.css"),
    // --- Servers / infra / CDN ---
    s("Nginx", Source::Header("server"), "nginx"),
    s("Apache", Source::Header("server"), "apache"),
    s("Microsoft IIS", Source::Header("server"), "microsoft-iis"),
    s("Cloudflare", Source::Header("server"), "cloudflare"),
    s("Cloudflare", Source::HeaderPresent("cf-ray"), ""),
    s("Varnish Cache", Source::HeaderPresent("x-varnish"), ""),
    s("Varnish Cache", Source::Header("via"), "varnish"),
    s("Google Analytics", Source::Body, "google-analytics.com"),
    s("Google Tag Manager", Source::Body, "googletagmanager.com"),
    s("reCAPTCHA", Source::Body, "google.com/recaptcha"),
];

struct Page {
    headers: Vec<(String, String)>, // names lower-case, values lower-case
    set_cookie: String,
    body: String, // lower-case
}

impl Page {
    fn from_response(r: &Response) -> Page {
        Page {
            headers: r.headers.iter().map(|(n, v)| (n.clone(), v.to_lowercase())).collect(),
            set_cookie: r.headers_all("set-cookie").join(" ").to_lowercase(),
            body: String::from_utf8_lossy(&r.body).to_lowercase(),
        }
    }
}

fn matches(page: &Page) -> BTreeSet<&'static str> {
    SIGNATURES
        .iter()
        .filter(|sig| match &sig.source {
            Source::Header(h) => page.headers.iter().any(|(n, v)| n == h && v.contains(sig.needle)),
            Source::HeaderPresent(h) => page.headers.iter().any(|(n, _)| n == h),
            Source::Body => page.body.contains(sig.needle),
            Source::SetCookie => page.set_cookie.contains(sig.needle),
        })
        .map(|sig| sig.name)
        .collect()
}

/// `<meta name="generator" content="WordPress 6.4.2">` -> "WordPress 6.4.2"
/// (the original capitalisation comes from `raw_body`).
fn generator(raw_body: &str) -> Option<String> {
    let lower = raw_body.to_ascii_lowercase(); // ASCII-only: byte offsets stay valid
    let mut from = 0;
    while let Some(i) = lower[from..].find("<meta") {
        let start = from + i;
        let end = lower[start..].find('>').map(|e| start + e)?;
        let tag = &lower[start..end];
        if tag.contains("name=\"generator\"") || tag.contains("name='generator'") {
            let ci = tag.find("content=")?;
            let rest = &raw_body[start + ci + 8..end];
            let quote = rest.chars().next()?;
            if quote == '"' || quote == '\'' {
                let inner = &rest[1..];
                let close = inner.find(quote)?;
                return Some(inner[..close].trim().to_string());
            }
        }
        from = end;
    }
    None
}

pub async fn detect(ip: IpAddr, host: &str, port: u16, tls: bool, timeout_ms: u64) -> Vec<String> {
    let Some(resp) = http_client::request(ip, host, port, tls, "GET", "/", timeout_ms, 200 * 1024).await else {
        return Vec::new();
    };
    let page = Page::from_response(&resp);
    let mut out: Vec<String> = matches(&page).into_iter().map(String::from).collect();
    if let Some(g) = generator(&resp.body_text()) {
        out.push(format!("Generator: {g}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::parse_response;

    fn page(raw: &str) -> Page {
        Page::from_response(&parse_response(raw.as_bytes()).unwrap())
    }

    #[test]
    fn detects_wordpress_and_nginx() {
        let p = page("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<link href='/wp-content/themes/x/style.css'>");
        let f = matches(&p);
        assert!(f.contains("WordPress") && f.contains("Nginx"));
    }

    #[test]
    fn header_signature_ignores_other_headers() {
        let p = page("HTTP/1.1 301 Moved\r\nLocation: https://apache.org/\r\n\r\n");
        assert!(!matches(&p).contains("Apache"));
    }

    #[test]
    fn detects_nothing_from_empty_page() {
        assert!(matches(&page("HTTP/1.0 200 OK\r\n\r\n")).is_empty());
    }

    #[test]
    fn extracts_generator_with_original_case() {
        let body = "<html><head><META name=\"generator\" content=\"WordPress 6.4.2\"></head>";
        assert_eq!(generator(body).as_deref(), Some("WordPress 6.4.2"));
        assert_eq!(generator("<html></html>"), None);
    }
}
