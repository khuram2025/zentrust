//! Verify the device channel without enrolling or sending any application data.
use std::{net::TcpStream, sync::Arc, time::Duration};
use zt_tls::rustls::{ClientConnection, ProtocolVersion, pki_types::ServerName};
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut input = std::io::stdin().lines();
    let endpoint = input.next().ok_or("expected endpoint")??;
    let pin = input.next().ok_or("expected pin")??;
    let mut seed = [0; 32];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| "random source unavailable")?;
    let cfg = zt_tls::device_client_config(&pin, &seed)?;
    let mut tls =
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("controller.invalid")?)?;
    let timeout = Duration::from_secs(6);
    let mut sock = TcpStream::connect_timeout(&endpoint.parse()?, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    tls.complete_io(&mut sock)?;
    if tls.is_handshaking() || tls.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("device channel not ready".into());
    }
    println!("Hybrid TLS 1.3 and controller pin verified");
    tls.send_close_notify();
    tls.complete_io(&mut sock)?;
    Ok(())
}
