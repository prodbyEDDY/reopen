//! Minimal UDP DNS client (RFC 1035) used to ask the ISP/router resolver directly whether it
//! lies about a blocked domain (NXDOMAIN, empty answer or a stub/bogon address). This works even
//! while Safe DNS is active on the adapter, because we query the original resolver explicitly.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswer {
    Addresses(Vec<Ipv4Addr>),
    NxDomain,
    Empty,
    Refused(u8),
}

fn encode_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Some(q)
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
}

fn parse_response(id: u16, buf: &[u8]) -> Option<DnsAnswer> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = (flags & 0x000F) as u8;
    if rcode == 3 {
        return Some(DnsAnswer::NxDomain);
    }
    if rcode != 0 {
        return Some(DnsAnswer::Refused(rcode));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
    }
    let mut addrs = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let rtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(pos + 8)?, *buf.get(pos + 9)?]) as usize;
        pos += 10;
        if rtype == 1 && rdlen == 4 {
            let b = buf.get(pos..pos + 4)?;
            addrs.push(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
        }
        pos += rdlen;
    }
    if addrs.is_empty() {
        Some(DnsAnswer::Empty)
    } else {
        Some(DnsAnswer::Addresses(addrs))
    }
}

/// Queries `resolver:53` for the A record of `name`. `None` = no answer (timeout/unreachable).
pub async fn query_a(resolver: IpAddr, name: &str, wait: Duration) -> Option<DnsAnswer> {
    let id: u16 = (std::process::id() as u16) ^ (chrono::Utc::now().timestamp_subsec_nanos() as u16);
    let query = encode_query(id, name)?;
    let bind = if resolver.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(SocketAddr::new(resolver, 53)).await.ok()?;
    for _ in 0..2 {
        sock.send(&query).await.ok()?;
        let mut buf = [0u8; 1500];
        if let Ok(Ok(n)) = tokio::time::timeout(wait, sock.recv(&mut buf)).await {
            if let Some(ans) = parse_response(id, &buf[..n]) {
                return Some(ans);
            }
        }
    }
    None
}

/// True for addresses a lying resolver typically returns instead of the real IP.
pub fn is_bogon(ip: &Ipv4Addr) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_parses_a_and_nxdomain() {
        let q = encode_query(0x1234, "store.steampowered.com").unwrap();
        assert_eq!(&q[12..18], b"\x05store");
        // Build a response: header + question copy + one A answer with name pointer.
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80; // QR, RD, RA, rcode 0
        resp[7] = 1; // ANCOUNT
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 23, 45, 67, 89]);
        assert_eq!(
            parse_response(0x1234, &resp),
            Some(DnsAnswer::Addresses(vec![Ipv4Addr::new(23, 45, 67, 89)]))
        );
        let mut nx = q.clone();
        nx[2] = 0x81;
        nx[3] = 0x83;
        assert_eq!(parse_response(0x1234, &nx), Some(DnsAnswer::NxDomain));
        assert_eq!(parse_response(0x9999, &nx), None);
        assert!(encode_query(1, "bad..name").is_none());
    }

    #[test]
    fn bogons() {
        assert!(is_bogon(&Ipv4Addr::new(0, 0, 0, 0)));
        assert!(is_bogon(&Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_bogon(&Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!is_bogon(&Ipv4Addr::new(23, 45, 67, 89)));
    }
}
