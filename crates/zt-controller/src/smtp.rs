//! Sends mail through the organization's mail server (RFC 5321).
//!
//! One message per connection, over TLS from the start or upgraded with
//! STARTTLS before anything else is said. Without TLS nothing secret may be
//! configured, for relays inside the network that need no sign-in. The
//! message is plain text in UTF-8.

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// How the connection is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// TLS from the first byte (usually port 465).
    Tls,
    /// Upgraded to TLS before signing in (usually port 587).
    Starttls,
    /// None, for a relay inside the network (usually port 25).
    None,
}

/// The mail server and who writes to whom.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Email {
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// Empty: the server needs no sign-in.
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    /// CA certificates of the mail server, if it uses a private CA.
    #[serde(default)]
    pub ca_pem: Option<String>,
}

/// An address that is safe between `<` and `>` in a command and a header.
fn valid_address(a: &str) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !b"<>()[]\\,;:\"@".contains(&b))
    };
    a.len() <= 254
        && a.rsplit_once('@')
            .is_some_and(|(user, host)| plain(user) && plain(host))
}

impl Email {
    pub fn validate(&self) -> Result<(), String> {
        if self.host.is_empty()
            || self.host.len() > 253
            || !self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:_".contains(&b))
            || self.port == 0
        {
            return Err("the mail server's host name and port are required".into());
        }
        if !valid_address(&self.from) {
            return Err("the sender is not an email address".into());
        }
        if self.to.is_empty() || self.to.len() > 20 {
            return Err("name 1 to 20 recipients".into());
        }
        if let Some(a) = self.to.iter().find(|a| !valid_address(a)) {
            return Err(format!("{a} is not an email address"));
        }
        if self.username.is_empty() != self.password.is_empty() {
            return Err("a sign-in needs a username and a password".into());
        }
        if self.security == Security::None && !self.password.is_empty() {
            return Err("a password is only sent over TLS or STARTTLS".into());
        }
        Ok(())
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Conn = BufReader<Box<dyn Io>>;

/// Longest reply taken from a server.
const MAX_REPLY: u64 = 64 * 1024;

/// Reads one reply: its code and its lines.
async fn reply(c: &mut Conn) -> Result<(u16, Vec<String>)> {
    let mut lines = Vec::new();
    let mut limited = c.take(MAX_REPLY);
    loop {
        let mut line = String::new();
        ensure!(
            limited.read_line(&mut line).await? > 0,
            "the mail server closed the connection"
        );
        let line = line.trim_end();
        let code: u16 = line
            .get(..3)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| anyhow!("the mail server's answer is not SMTP"))?;
        lines.push(line.get(4..).unwrap_or_default().to_string());
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok((code, lines));
        }
    }
}

/// Sends a command and expects a reply that starts with `want`. `what` is
/// said instead of the command, which may hold a password.
async fn command(c: &mut Conn, line: &str, want: u16, what: &str) -> Result<Vec<String>> {
    c.write_all(format!("{line}\r\n").as_bytes()).await?;
    c.flush().await?;
    expect(c, want, what).await
}

async fn expect(c: &mut Conn, want: u16, what: &str) -> Result<Vec<String>> {
    let (code, lines) = reply(c).await?;
    if code / 100 != want / 100 {
        let said: String = lines
            .join(" ")
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        bail!("the mail server refused {what}: {code} {said}");
    }
    Ok(lines)
}

async fn secure(stream: Box<dyn Io>, cfg: &Email) -> Result<Box<dyn Io>> {
    let tls = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(crate::httpc::roots(cfg.ca_pem.as_deref()))
        .with_no_client_auth();
    let name =
        ServerName::try_from(cfg.host.clone()).map_err(|_| anyhow!("bad mail server name"))?;
    Ok(Box::new(
        tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, stream)
            .await
            .context("TLS with the mail server")?,
    ))
}

/// A header value: as it is when plain ASCII, otherwise as encoded words
/// (RFC 2047). Control characters, line breaks among them, are dropped.
fn header(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.is_ascii() && s.len() <= 200 {
        return s;
    }
    let mut words = Vec::new();
    let mut part = String::new();
    for c in s.chars() {
        if part.len() + c.len_utf8() > 45 {
            words.push(std::mem::take(&mut part));
        }
        part.push(c);
    }
    words.push(part);
    words
        .iter()
        .map(|w| format!("=?UTF-8?B?{}?=", STANDARD.encode(w)))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// The message as it goes after `DATA`, without the final dot.
fn message(cfg: &Email, subject: &str, body: &str, at: i64, id: &str) -> String {
    let date = jiff::Timestamp::from_second(at)
        .map(|t| t.strftime("%a, %d %b %Y %H:%M:%S +0000").to_string())
        .unwrap_or_default();
    // base64 lines never start with a dot, so nothing needs stuffing
    let body = STANDARD.encode(body.replace("\r\n", "\n").replace('\n', "\r\n"));
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect();
    format!(
        "Date: {date}\r\nFrom: ZenTrust <{}>\r\nTo: {}\r\nSubject: {}\r\nMessage-ID: <{id}@{}>\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        cfg.from,
        cfg.to
            .iter()
            .map(|a| format!("<{a}>"))
            .collect::<Vec<_>>()
            .join(",\r\n "),
        header(subject),
        cfg.from.rsplit('@').next().unwrap_or("zentrust"),
        lines.join("\r\n"),
    )
}

async fn talk(cfg: &Email, subject: &str, body: &str) -> Result<()> {
    let tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .context("connecting to the mail server")?;
    let mut stream: Box<dyn Io> = Box::new(tcp);
    if cfg.security == Security::Tls {
        stream = secure(stream, cfg).await?;
    }
    let mut c: Conn = BufReader::new(stream);
    expect(&mut c, 220, "the connection").await?;
    const HELLO: &str = "EHLO zentrust-controller";
    let mut offers = command(&mut c, HELLO, 250, "the greeting").await?;
    if cfg.security == Security::Starttls {
        ensure!(
            offers.iter().any(|o| o.eq_ignore_ascii_case("STARTTLS")),
            "the mail server does not offer STARTTLS"
        );
        command(&mut c, "STARTTLS", 220, "STARTTLS").await?;
        // what came in before TLS would be read as if it were protected
        ensure!(
            c.buffer().is_empty(),
            "the mail server spoke before TLS was up"
        );
        c = BufReader::new(secure(c.into_inner(), cfg).await?);
        offers = command(&mut c, HELLO, 250, "the greeting").await?;
    }
    if !cfg.username.is_empty() {
        let methods: Vec<String> = offers
            .iter()
            .filter(|o| o.to_ascii_uppercase().starts_with("AUTH "))
            .flat_map(|o| o.split_whitespace().skip(1))
            .map(str::to_ascii_uppercase)
            .collect();
        if methods.iter().any(|m| m == "PLAIN") {
            let secret = STANDARD.encode(format!("\0{}\0{}", cfg.username, cfg.password));
            command(&mut c, &format!("AUTH PLAIN {secret}"), 235, "the sign-in").await?;
        } else if methods.iter().any(|m| m == "LOGIN") {
            command(&mut c, "AUTH LOGIN", 334, "the sign-in").await?;
            let user = STANDARD.encode(&cfg.username);
            command(&mut c, &user, 334, "the sign-in").await?;
            let password = STANDARD.encode(&cfg.password);
            command(&mut c, &password, 235, "the sign-in").await?;
        } else {
            bail!("the mail server offers no password sign-in");
        }
    }
    let from = format!("MAIL FROM:<{}>", cfg.from);
    command(&mut c, &from, 250, "the sender").await?;
    for to in &cfg.to {
        let line = format!("RCPT TO:<{to}>");
        command(&mut c, &line, 250, &format!("the recipient {to}")).await?;
    }
    command(&mut c, "DATA", 354, "the message").await?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let text = message(cfg, subject, body, crate::util::now(), &id);
    command(&mut c, &format!("{text}."), 250, "the message").await?;
    // the message is accepted; how the goodbye goes changes nothing
    let _ = c.write_all(b"QUIT\r\n").await;
    let _ = c.flush().await;
    Ok(())
}

/// Sends one message to every recipient.
pub async fn send(cfg: &Email, subject: &str, body: &str) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), talk(cfg, subject, body))
        .await
        .map_err(|_| anyhow!("the mail server did not answer in time"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(port: u16) -> Email {
        Email {
            host: "127.0.0.1".into(),
            port,
            security: Security::None,
            username: String::new(),
            password: String::new(),
            from: "zentrust@example.com".into(),
            to: vec!["ops@example.com".into(), "night@example.com".into()],
            ca_pem: None,
        }
    }

    #[test]
    fn what_is_accepted() {
        cfg(25).validate().unwrap();
        let bad = |f: fn(&mut Email)| {
            let mut c = cfg(25);
            f(&mut c);
            c.validate().unwrap_err()
        };
        assert!(bad(|c| c.to = vec!["a@b>\r\nRCPT TO:<x@y".into()]).contains("not an email"));
        assert!(bad(|c| c.from = "nobody".into()).contains("sender"));
        assert!(bad(|c| c.host = "mail\r\n".into()).contains("host"));
        assert!(bad(|c| c.username = "u".into()).contains("password"));
        assert!(
            bad(|c| {
                c.username = "u".into();
                c.password = "p".into();
            })
            .contains("TLS")
        );
    }

    #[test]
    fn headers_stay_on_their_line() {
        assert_eq!(
            header("Gateway\r\nBcc: x@y is down"),
            "GatewayBcc: x@y is down"
        );
        let h = header("Büro-Gateway ist nicht erreichbar, seit fünf Minuten schon");
        assert!(h.starts_with("=?UTF-8?B?") && h.is_ascii(), "{h}");
        assert!(h.split("\r\n ").all(|w| w.len() <= 75), "{h}");
    }

    /// Plays a mail server that accepts everything and returns what it was
    /// told. `refuse`: the command it answers with 550.
    async fn server(refuse: Option<&'static str>) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut c = BufReader::new(s);
            c.write_all(b"220 test\r\n").await.unwrap();
            let mut told = Vec::new();
            let mut data = false;
            loop {
                let mut line = String::new();
                if c.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return told;
                }
                let line = line.trim_end().to_string();
                told.push(line.clone());
                let out: &[u8] = if data {
                    if line != "." {
                        continue;
                    }
                    data = false;
                    b"250 queued\r\n"
                } else if refuse.is_some_and(|r| line.starts_with(r)) {
                    b"550 no\r\n"
                } else if line.starts_with("EHLO") {
                    b"250-test\r\n250 SIZE 1000\r\n"
                } else if line == "DATA" {
                    data = true;
                    b"354 go\r\n"
                } else {
                    b"250 ok\r\n"
                };
                c.write_all(out).await.unwrap();
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn a_message_reaches_every_recipient() {
        let (port, task) = server(None).await;
        send(
            &cfg(port),
            "One gateway is down",
            "Office is down.\n.\nSee the console.",
        )
        .await
        .unwrap();
        let told = task.await.unwrap();
        assert!(told.contains(&"RCPT TO:<ops@example.com>".to_string()));
        assert!(told.contains(&"RCPT TO:<night@example.com>".to_string()));
        assert!(told.contains(&"Subject: One gateway is down".to_string()));
        let blank = told.iter().position(|l| l.is_empty()).unwrap();
        let body = STANDARD.decode(&told[blank + 1]).unwrap();
        assert_eq!(body, b"Office is down.\r\n.\r\nSee the console.");
        assert_eq!(told.last().unwrap(), "QUIT");
    }

    #[tokio::test]
    async fn a_refusal_says_what_was_refused() {
        let (port, _task) = server(Some("RCPT TO:<night")).await;
        let e = send(&cfg(port), "s", "b").await.unwrap_err().to_string();
        assert!(e.contains("night@example.com") && e.contains("550"), "{e}");
        let (port, task) = server(None).await;
        let mut c = cfg(port);
        c.security = Security::Starttls;
        let e = send(&c, "s", "b").await.unwrap_err().to_string();
        assert!(e.contains("does not offer STARTTLS"), "{e}");
        assert!(!task.await.unwrap().iter().any(|l| l.starts_with("MAIL")));
    }
}
