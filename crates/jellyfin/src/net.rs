// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who is asking: the client address, and cookies.

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use ipnet::IpNet;

/// The client's address. Only the reverse proxy (`trusted_proxies`) is believed about it, in one
/// `X-Real-IP`; anybody else speaks for themselves. None: the proxy did not say, so nobody knows.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted_proxies: &[IpNet]) -> Option<IpAddr> {
    let peer_ip = peer.ip().to_canonical();
    if !contains(trusted_proxies, peer_ip) {
        return Some(peer_ip);
    }
    let mut said = headers.get_all("x-real-ip").iter();
    let ip: IpAddr = said.next()?.to_str().ok()?.trim().parse().ok()?;
    said.next().is_none().then(|| ip.to_canonical())
}

/// One home: an IPv4 address, or an IPv6 /64 (devices change the rest at will).
pub fn home(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
    }
}

/// What one guesser can have: a provider hands out a whole IPv6 /48, and an IPv4 /24 is one neighbourhood.
pub fn block(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & !0xff).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 80 << 80).into()),
    }
}

pub fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&ip))
}

/// The value of cookie `name` from the request's `Cookie` headers.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_ip_only_from_trusted_peers() {
        let trusted: Vec<IpNet> = vec!["172.31.0.0/16".parse().unwrap()];
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "192.168.1.5".parse().unwrap());
        assert_eq!(
            client_ip("172.31.0.1:1".parse().unwrap(), &h, &trusted),
            "192.168.1.5".parse::<IpAddr>().ok()
        );
        assert_eq!(
            client_ip("203.0.113.9:1".parse().unwrap(), &h, &trusted),
            "203.0.113.9".parse::<IpAddr>().ok()
        );
        assert_eq!(
            client_ip("[::ffff:172.31.0.1]:1".parse().unwrap(), &h, &trusted),
            "192.168.1.5".parse::<IpAddr>().ok()
        );
        let ask = |h: &HeaderMap| client_ip("172.31.0.1:1".parse().unwrap(), h, &trusted);
        assert_eq!(ask(&HeaderMap::new()), None);
        h.append("x-real-ip", "192.168.1.6".parse().unwrap());
        assert_eq!(ask(&h), None, "two answers are none");
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert("cookie", "a=1; porter=abc; b=".parse().unwrap());
        assert_eq!(cookie(&h, "porter").as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "b"), None);
        assert_eq!(cookie(&h, "zz"), None);
    }
}
