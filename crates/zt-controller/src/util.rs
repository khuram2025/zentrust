use std::time::{SystemTime, UNIX_EPOCH};

/// Unix seconds.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Random bytes from the OS.
pub fn random<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// IPv4 address to and from the BIGINT column form.
pub fn ip_to_db(ip: std::net::Ipv4Addr) -> i64 {
    i64::from(u32::from(ip))
}

/// See [`ip_to_db`].
pub fn ip_from_db(v: i64) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from(v as u32)
}

/// A name an administrator or device chose: 1 to 64 printable characters.
pub fn valid_display_name(s: &str) -> bool {
    let n = s.chars().count();
    (1..=64).contains(&n) && s.chars().all(|c| !c.is_control()) && s.trim() == s
}

/// A DNS domain of letters, digits and dashes, such as `zt.internal`.
pub fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}
