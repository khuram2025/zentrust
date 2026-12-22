//! A small HTTPS client for talking to identity providers and webhooks.
//!
//! HTTPS only, TLS through rustls with the system's CA bundle plus any CA
//! the administrator configured (on-premises IdPs often use a private CA),
//! ten-second timeout and a 1 MiB response cap.

use anyhow::{Context, Result, anyhow, bail};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::Arc;
use std::time::Duration;

const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
];
const MAX_BODY: usize = 1024 * 1024;

/// Trust anchors: the system bundle and `extra_pem`.
pub fn roots(extra_pem: Option<&str>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for path in SYSTEM_BUNDLES {
        if let Ok(pem) = std::fs::read(path) {
            for c in CertificateDer::pem_slice_iter(&pem).flatten() {
                let _ = roots.add(c);
            }
            break;
        }
    }
    if let Some(pem) = extra_pem {
        for c in CertificateDer::pem_slice_iter(pem.as_bytes()).flatten() {
            let _ = roots.add(c);
        }
    }
    roots
}

/// Splits `https://host[:port]/path?query`.
fn split(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("{url}: only https:// URLs are allowed"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        bail!("{url}: bad host");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse().context("port")?,
        ),
        _ => (authority.trim_matches(['[', ']']).to_string(), 443),
    };
    Ok((host, port, path.to_string()))
}

/// A response.
pub struct Response {
    pub status: u16,
    pub body: Bytes,
}

/// Sends a GET, or a POST with a form body, and returns the response.
pub async fn send(
    url: &str,
    form: Option<&[(&str, &str)]>,
    basic_auth: Option<(&str, &str)>,
    extra_ca: Option<&str>,
) -> Result<Response> {
    let body = form.map(|f| {
        let text = f
            .iter()
            .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
            .collect::<Vec<_>>()
            .join("&");
        ("application/x-www-form-urlencoded", text)
    });
    request(url, body, basic_auth, extra_ca).await
}

/// Sends a POST with a JSON body.
pub async fn post_json(
    url: &str,
    body: &serde_json::Value,
    extra_ca: Option<&str>,
) -> Result<Response> {
    request(
        url,
        Some(("application/json", body.to_string())),
        None,
        extra_ca,
    )
    .await
}

/// Whether the URL is one this client can use.
pub fn check_url(url: &str) -> Result<()> {
    let (host, _, path) = split(url)?;
    ServerName::try_from(host).map_err(|_| anyhow!("bad host"))?;
    path.parse::<hyper::Uri>().context("bad path")?;
    Ok(())
}

/// A GET, or a POST of a body with its content type.
async fn request(
    url: &str,
    body: Option<(&str, String)>,
    basic_auth: Option<(&str, &str)>,
    extra_ca: Option<&str>,
) -> Result<Response> {
    let (host, port, path) = split(url)?;
    let tls = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots(extra_ca))
        .with_no_client_auth();
    let name = ServerName::try_from(host.clone()).map_err(|_| anyhow!("bad host {host}"))?;
    let fut = async {
        let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, tcp)
            .await?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(conn);
        let mut req = hyper::Request::builder()
            .uri(path)
            .header(
                hyper::header::HOST,
                if port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                },
            )
            .header(hyper::header::ACCEPT, "application/json")
            .header(hyper::header::USER_AGENT, "zentrust-controller");
        if let Some((u, p)) = basic_auth {
            use base64::Engine as _;
            let enc = |s: &str| form_urlencode(s);
            let v =
                base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(u), enc(p)));
            req = req.header(hyper::header::AUTHORIZATION, format!("Basic {v}"));
        }
        let body = match body {
            Some((kind, text)) => {
                req = req.method("POST").header(hyper::header::CONTENT_TYPE, kind);
                text
            }
            None => {
                req = req.method("GET");
                String::new()
            }
        };
        let res = tx
            .send_request(req.body(Full::new(Bytes::from(body)))?)
            .await?;
        let status = res.status().as_u16();
        let body = Limited::new(res.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|e| anyhow!("reading response: {e}"))?
            .to_bytes();
        Ok::<_, anyhow::Error>(Response { status, body })
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| anyhow!("{host}: timed out"))?
}

/// `application/x-www-form-urlencoded` encoding of one value.
pub fn form_urlencode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                o.push(b as char)
            }
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// Percent-encoding for a URL query value.
pub fn query_encode(s: &str) -> String {
    form_urlencode(s).replace('+', "%20")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            split("https://idp.example/realms/x/.well-known").unwrap(),
            ("idp.example".into(), 443, "/realms/x/.well-known".into())
        );
        assert_eq!(
            split("https://127.0.0.1:8443").unwrap(),
            ("127.0.0.1".into(), 8443, "/".into())
        );
        assert!(split("http://idp.example").is_err());
        assert!(split("https://user@idp.example/").is_err());
        assert_eq!(form_urlencode("a b&c=d/é"), "a+b%26c%3Dd%2F%C3%A9");
        assert_eq!(query_encode("openid email"), "openid%20email");
    }
}
