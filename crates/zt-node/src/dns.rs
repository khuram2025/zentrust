//! Private DNS inside the mesh.
//!
//! Each node answers DNS on [`DNS_IP`] port 53 itself, inside its own tunnel
//! interface; the packets never leave the device. It knows only the names in
//! its network map: its own and its peers'. Every other name in the mesh
//! domain does not exist, so a device cannot even look up devices it may not
//! reach. The operating system sends only the mesh domain here (split DNS);
//! anything else is refused.

use std::net::Ipv4Addr;
use zt_wire::control::{DNS_IP, DnsConfig};

const TTL: u32 = 60;

fn read_name(q: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    loop {
        let len = usize::from(*q.get(i)?);
        i += 1;
        if len == 0 {
            break;
        }
        // compression pointers do not belong in a question
        if len & 0xC0 != 0 || name.len() + len > 253 {
            return None;
        }
        let label = q.get(i..i + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        for b in label {
            name.push(char::from(b.to_ascii_lowercase()));
        }
        i += len;
    }
    Some((name, i))
}

/// Answers a DNS query (the UDP payload). `None` for anything that is not a
/// standard query with one question.
pub fn answer(q: &[u8], cfg: &DnsConfig) -> Option<Vec<u8>> {
    if q.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([q[2], q[3]]);
    let qd = u16::from_be_bytes([q[4], q[5]]);
    // a response, or not a standard query
    if flags & 0x8000 != 0 || (flags >> 11) & 0xF != 0 || qd != 1 {
        return None;
    }
    let (name, end) = read_name(q, 12)?;
    let qtype = u16::from_be_bytes([*q.get(end)?, *q.get(end + 1)?]);
    let qclass = u16::from_be_bytes([*q.get(end + 2)?, *q.get(end + 3)?]);
    let question = &q[12..end + 4];
    let domain = cfg.domain.to_ascii_lowercase();
    let ours = name == domain || name.ends_with(&format!(".{domain}"));
    let record = cfg
        .records
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(&name));
    // rcode: 0 no error, 3 no such name, 5 refused
    let (rcode, ip): (u16, Option<Ipv4Addr>) = if !ours {
        (5, None)
    } else if name == domain {
        (0, None)
    } else {
        match record {
            Some(r) if qtype == 1 && qclass == 1 => (0, Some(r.ip)),
            // the name exists but has no record of that type
            Some(_) => (0, None),
            None => (3, None),
        }
    };
    let mut r = Vec::with_capacity(question.len() + 28);
    r.extend_from_slice(&q[0..2]);
    let rd = flags & 0x0100;
    // QR, AA (when ours), RD copied
    let out_flags = 0x8000 | if ours { 0x0400 } else { 0 } | rd | rcode;
    r.extend_from_slice(&out_flags.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&u16::from(ip.is_some()).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(question);
    if let Some(ip) = ip {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        r.extend_from_slice(&TTL.to_be_bytes());
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&ip.octets());
    }
    Some(r)
}

pub(crate) fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in data.chunks(2) {
        let w = if c.len() == 2 {
            u16::from_be_bytes([c[0], c[1]])
        } else {
            u16::from_be_bytes([c[0], 0])
        };
        sum += u32::from(w);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// If `pkt` is an IPv4 UDP query to the mesh resolver, the IPv4 reply.
pub fn handle_packet(pkt: &[u8], cfg: &DnsConfig) -> Option<Vec<u8>> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF;
    if dst != DNS_IP || ihl < 20 || pkt.len() < ihl + 8 || frag != 0 {
        return None;
    }
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let udp = &pkt[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let ulen = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if dport != 53 || ulen < 8 || ulen > udp.len() {
        return None;
    }
    let reply = answer(&udp[8..ulen], cfg)?;
    let total = 20 + 8 + reply.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    out.extend_from_slice(&DNS_IP.octets());
    out.extend_from_slice(&src.octets());
    let c = checksum(&out[..20]);
    out[10..12].copy_from_slice(&c.to_be_bytes());
    out.extend_from_slice(&53u16.to_be_bytes());
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&((8 + reply.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&reply);
    // UDP checksum over the pseudo header
    let mut pseudo = Vec::with_capacity(12 + 8 + reply.len());
    pseudo.extend_from_slice(&DNS_IP.octets());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&((8 + reply.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&out[20..]);
    let c = match checksum(&pseudo) {
        0 => 0xFFFF,
        c => c,
    };
    out[26..28].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zt_wire::control::DnsRecord;

    fn cfg() -> DnsConfig {
        DnsConfig {
            domain: "zt.internal".into(),
            records: vec![DnsRecord {
                name: "db.zt.internal".into(),
                ip: Ipv4Addr::new(100, 64, 0, 3),
            }],
        }
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    fn rcode(r: &[u8]) -> u16 {
        u16::from_be_bytes([r[2], r[3]]) & 0xF
    }

    #[test]
    fn answers_known_names_only() {
        let r = answer(&query("DB.zt.internal", 1), &cfg()).unwrap();
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(rcode(&r), 0);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "one answer");
        assert_eq!(&r[r.len() - 4..], &[100, 64, 0, 3]);

        let r = answer(&query("other.zt.internal", 1), &cfg()).unwrap();
        assert_eq!(rcode(&r), 3, "a device it may not reach does not exist");
        let r = answer(&query("db.zt.internal", 28), &cfg()).unwrap();
        assert_eq!((rcode(&r), r[7]), (0, 0), "no AAAA");
        let r = answer(&query("example.com", 1), &cfg()).unwrap();
        assert_eq!(rcode(&r), 5, "not ours");
        assert!(answer(&[0u8; 5], &cfg()).is_none());
        let mut resp = query("db.zt.internal", 1);
        resp[2] |= 0x80;
        assert!(answer(&resp, &cfg()).is_none(), "responses are ignored");
    }

    #[test]
    fn wraps_in_ipv4_udp() {
        let q = query("db.zt.internal", 1);
        let src = Ipv4Addr::new(100, 64, 0, 1);
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&DNS_IP.octets());
        p.extend_from_slice(&5353u16.to_be_bytes());
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&((8 + q.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&q);
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        let r = handle_packet(&p, &cfg()).unwrap();
        assert_eq!(checksum(&r[..20]), 0, "IP header checksum");
        assert_eq!(&r[12..16], &DNS_IP.octets());
        assert_eq!(&r[16..20], &src.octets());
        assert_eq!(u16::from_be_bytes([r[22], r[23]]), 5353);
        assert_eq!(&r[r.len() - 4..], &[100, 64, 0, 3]);
        // to another address: not ours
        p[19] = 99;
        assert!(handle_packet(&p, &cfg()).is_none());
    }
}
