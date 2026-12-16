//! Per-key token buckets for sign-in and enrolment attempts.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

/// `burst` attempts at once, refilled at `per_minute`.
pub struct Limiter<K> {
    burst: f64,
    per_sec: f64,
    buckets: Mutex<HashMap<K, (f64, Instant)>>,
}

impl<K: Hash + Eq + Clone> Limiter<K> {
    pub fn new(burst: u32, per_minute: u32) -> Self {
        Self {
            burst: f64::from(burst),
            per_sec: f64::from(per_minute) / 60.0,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `key`. False when the bucket is empty.
    pub fn allow(&self, key: &K) -> bool {
        let now = Instant::now();
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if b.len() > 100_000 {
            let full = self.burst;
            let rate = self.per_sec;
            b.retain(|_, (t, at)| *t + now.duration_since(*at).as_secs_f64() * rate < full);
        }
        let (tokens, at) = b.entry(key.clone()).or_insert((self.burst, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * self.per_sec).min(self.burst);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The key a client address is limited under. An IPv6 host usually holds a
/// whole /64 and can pick a new address for every request, so IPv6 clients
/// share one bucket per /64; IPv4-mapped IPv6 addresses count as the IPv4
/// address they carry.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

impl Limiter<IpAddr> {
    /// Takes one token for the client at `ip` (see [`client_key`]).
    pub fn allow_ip(&self, ip: IpAddr) -> bool {
        self.allow(&client_key(ip))
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let l = super::Limiter::<IpAddr>::new(2, 1);
        // a fresh address in the same /64 for every attempt
        assert!(l.allow_ip("2001:db8:1:2::1".parse().unwrap()));
        assert!(l.allow_ip("2001:db8:1:2:aaaa::7".parse().unwrap()));
        assert!(!l.allow_ip("2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap()));
        // another /64 is another client
        assert!(l.allow_ip("2001:db8:1:3::1".parse().unwrap()));
        // an IPv4 client is the same whether or not the socket maps it
        assert!(l.allow_ip("192.0.2.7".parse().unwrap()));
        assert!(l.allow_ip("::ffff:192.0.2.7".parse().unwrap()));
        assert!(!l.allow_ip("192.0.2.7".parse().unwrap()));
    }

    #[test]
    fn burst_then_refuse() {
        let l = super::Limiter::new(3, 1);
        assert!(l.allow(&1) && l.allow(&1) && l.allow(&1));
        assert!(!l.allow(&1));
        assert!(l.allow(&2));
    }
}
