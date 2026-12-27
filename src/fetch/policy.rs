use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use ipnet::IpNet;
use reqwest::Url;
use tokio::time::timeout;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationError {
    BadUrl,
    NotAllowed,
}

#[derive(Debug, Clone)]
pub struct DestinationPolicy {
    pub allowed_ports: Vec<u16>,
    pub deny_networks: Vec<IpNet>,
    own_hosts: Vec<String>,
    own_literals: Vec<IpAddr>,
    own_ports: Vec<(String, u16)>,
    #[cfg(test)]
    allow_loopback_for_test: bool,
}

impl DestinationPolicy {
    pub fn new(
        allowed_ports: Vec<u16>,
        deny_networks: Vec<IpNet>,
        public_origin: &str,
        staff_origin: Option<&str>,
    ) -> Self {
        let mut own_hosts = Vec::new();
        let mut own_literals = Vec::new();
        let mut own_ports = Vec::new();
        for origin in std::iter::once(public_origin).chain(staff_origin) {
            if let Ok(url) = Url::parse(origin)
                && let Some(host) = url.host_str()
            {
                let norm = normalize_host(host);
                if let Ok(ip) = norm
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                {
                    own_literals.push(ip.to_canonical());
                } else if !norm.is_empty() {
                    if !own_hosts.contains(&norm) {
                        own_hosts.push(norm.clone());
                    }
                    if let Some(port) = url.port_or_known_default() {
                        own_ports.push((norm, port));
                    }
                }
            }
        }
        Self {
            allowed_ports,
            deny_networks,
            own_hosts,
            own_literals,
            own_ports,
            #[cfg(test)]
            allow_loopback_for_test: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn allow_loopback_for_test(mut self) -> Self {
        self.allow_loopback_for_test = true;
        self
    }

    pub fn allow_ip(&self, ip: IpAddr, extra_denied: &HashSet<IpAddr>) -> bool {
        let canonical = ip.to_canonical();
        if self.own_literals.contains(&canonical) || extra_denied.contains(&canonical) {
            return false;
        }
        if self
            .deny_networks
            .iter()
            .any(|net| net.contains(&canonical))
        {
            return false;
        }
        #[cfg(test)]
        if self.allow_loopback_for_test && canonical.is_loopback() {
            return true;
        }
        is_public_ip(canonical)
    }

    /// Validates `url` and resolves its destination addresses once under `connect_timeout`.
    pub async fn validate_and_resolve(
        &self,
        url: &Url,
        prev_was_https: bool,
        connect_timeout: Duration,
    ) -> Result<(String, u16, Vec<SocketAddr>), DestinationError> {
        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https") {
            return Err(DestinationError::NotAllowed);
        }
        if prev_was_https && scheme != "https" {
            return Err(DestinationError::NotAllowed);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(DestinationError::NotAllowed);
        }
        let port = url
            .port_or_known_default()
            .ok_or(DestinationError::NotAllowed)?;
        if !self.allowed_ports.contains(&port) {
            return Err(DestinationError::NotAllowed);
        }

        let raw_host = url.host_str().ok_or(DestinationError::BadUrl)?;
        if raw_host.is_empty() || raw_host.ends_with("..") {
            return Err(DestinationError::NotAllowed);
        }
        let norm_host = normalize_host(raw_host);
        if norm_host.is_empty() {
            return Err(DestinationError::NotAllowed);
        }
        if self.own_hosts.iter().any(|own| own == &norm_host) {
            return Err(DestinationError::NotAllowed);
        }

        let checked = if let Some(ip) = parse_host_ip(raw_host) {
            let own_resolved = timeout(connect_timeout, self.resolve_own_ips())
                .await
                .map_err(|_| DestinationError::NotAllowed)?;
            if !self.allow_ip(ip, &own_resolved) {
                return Err(DestinationError::NotAllowed);
            }
            vec![SocketAddr::new(ip, port)]
        } else {
            let lookup_host = raw_host.strip_suffix('.').unwrap_or(raw_host).to_owned();
            let (own_resolved, resolved) = timeout(connect_timeout, async {
                tokio::join!(
                    self.resolve_own_ips(),
                    tokio::net::lookup_host((lookup_host.as_str(), port))
                )
            })
            .await
            .map_err(|_| DestinationError::NotAllowed)?;
            let addrs: Vec<SocketAddr> = resolved
                .map_err(|_| DestinationError::NotAllowed)?
                .collect();
            if addrs.is_empty() {
                return Err(DestinationError::NotAllowed);
            }
            for addr in &addrs {
                if !self.allow_ip(addr.ip(), &own_resolved) {
                    return Err(DestinationError::NotAllowed);
                }
            }
            addrs
        };

        Ok((raw_host.to_owned(), port, checked))
    }

    async fn resolve_own_ips(&self) -> HashSet<IpAddr> {
        let mut own = HashSet::new();
        for (host, port) in &self.own_ports {
            if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), *port)).await {
                for addr in addrs {
                    own.insert(addr.ip().to_canonical());
                }
            }
        }
        own
    }
}

fn parse_host_ip(raw_host: &str) -> Option<IpAddr> {
    if let Some(inner) = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    raw_host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

pub fn normalize_host(host: &str) -> String {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    trimmed.to_ascii_lowercase()
}

/// Parses an initially supplied URL string before any network contact.
pub fn parse_initial_url(raw: &str) -> Result<Url, DestinationError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DestinationError::BadUrl);
    }
    let url = Url::parse(raw).map_err(|_| DestinationError::BadUrl)?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err(DestinationError::BadUrl);
    }
    Ok(url)
}

/// Returns `true` only if `ip` is a globally routable public IP address outside all
/// special-purpose and translation ranges in the IANA IPv4 and IPv6 Special-Purpose
/// Address Registries (reviewed against IANA registries, May 2025, RFC 6890 & RFC 9637).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => !is_special_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_special_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    // 0.0.0.0/8 ("This network", RFC 1122 / RFC 6890)
    a == 0
        // 10.0.0.0/8 (Private-Use, RFC 1918)
        || a == 10
        // 100.64.0.0/10 (Shared Address Space / CGNAT, RFC 6598)
        || (a == 100 && (b & 0xc0) == 64)
        // 127.0.0.0/8 (Loopback, RFC 1122)
        || a == 127
        // 169.254.0.0/16 (Link-Local, RFC 3927)
        || (a == 169 && b == 254)
        // 172.16.0.0/12 (Private-Use, RFC 1918)
        || (a == 172 && (b & 0xf0) == 16)
        // 192.0.0.0/24 (IETF Protocol Assignments, RFC 6890)
        || (a == 192 && b == 0 && c == 0)
        // 192.0.2.0/24 (Documentation TEST-NET-1, RFC 5737)
        || (a == 192 && b == 0 && c == 2)
        // 192.88.99.0/24 (Deprecated 6to4 Relay Anycast, RFC 7526)
        || (a == 192 && b == 88 && c == 99)
        // 192.168.0.0/16 (Private-Use, RFC 1918)
        || (a == 192 && b == 168)
        // 198.18.0.0/15 (Benchmarking, RFC 2544)
        || (a == 198 && (b & 0xfe) == 18)
        // 198.51.100.0/24 (Documentation TEST-NET-2, RFC 5737)
        || (a == 198 && b == 51 && c == 100)
        // 203.0.113.0/24 (Documentation TEST-NET-3, RFC 5737)
        || (a == 203 && b == 0 && c == 113)
        // 224.0.0.0/4 (Multicast, RFC 5771) and 240.0.0.0/4 (Reserved / Broadcast, RFC 919)
        || a >= 224
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // Must lie in Global Unicast 2000::/3 (excludes ::/128, ::1/128, ::ffff:0:0/96,
    // 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 100:0:0:1::/64, 5f00::/16, fc00::/7, fe80::/10, ff00::/8).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 2001::/23 (IETF Protocol Assignments: Teredo 2001::/32, Benchmarking 2001:2::/48, AMT, ORCHID, etc.)
    if seg[0] == 0x2001 && (seg[1] & 0xfe00) == 0 {
        return false;
    }
    // 2001:db8::/32 (Documentation, RFC 3849)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 (6to4 translation, RFC 3056)
    if seg[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 (Documentation, RFC 9637)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_boundary_table() {
        let cases = [
            // 0.0.0.0/8
            ("0.0.0.0", false),
            ("0.255.255.255", false),
            ("1.0.0.0", true),
            // 10.0.0.0/8
            ("9.255.255.255", true),
            ("10.0.0.0", false),
            ("10.255.255.255", false),
            ("11.0.0.0", true),
            // 100.64.0.0/10
            ("100.63.255.255", true),
            ("100.64.0.0", false),
            ("100.127.255.255", false),
            ("100.128.0.0", true),
            // 127.0.0.0/8
            ("126.255.255.255", true),
            ("127.0.0.0", false),
            ("127.255.255.255", false),
            ("128.0.0.0", true),
            // 169.254.0.0/16
            ("169.253.255.255", true),
            ("169.254.0.0", false),
            ("169.254.169.254", false),
            ("169.254.255.255", false),
            ("169.255.0.0", true),
            // 172.16.0.0/12
            ("172.15.255.255", true),
            ("172.16.0.0", false),
            ("172.31.255.255", false),
            ("172.32.0.0", true),
            // 192.0.0.0/24
            ("191.255.255.255", true),
            ("192.0.0.0", false),
            ("192.0.0.255", false),
            ("192.0.1.0", true),
            // 192.0.2.0/24
            ("192.0.1.255", true),
            ("192.0.2.0", false),
            ("192.0.2.255", false),
            ("192.0.3.0", true),
            // 192.88.99.0/24
            ("192.88.98.255", true),
            ("192.88.99.0", false),
            ("192.88.99.255", false),
            ("192.88.100.0", true),
            // 192.168.0.0/16
            ("192.167.255.255", true),
            ("192.168.0.0", false),
            ("192.168.255.255", false),
            ("192.169.0.0", true),
            // 198.18.0.0/15
            ("198.17.255.255", true),
            ("198.18.0.0", false),
            ("198.19.255.255", false),
            ("198.20.0.0", true),
            // 198.51.100.0/24
            ("198.51.99.255", true),
            ("198.51.100.0", false),
            ("198.51.100.255", false),
            ("198.51.101.0", true),
            // 203.0.113.0/24
            ("203.0.112.255", true),
            ("203.0.113.0", false),
            ("203.0.113.255", false),
            ("203.0.114.0", true),
            // 224.0.0.0/4 and 240.0.0.0/4
            ("223.255.255.255", true),
            ("224.0.0.0", false),
            ("239.255.255.255", false),
            ("240.0.0.0", false),
            ("255.255.255.255", false),
        ];
        for (addr, expected) in cases {
            let ip: IpAddr = addr.parse().unwrap();
            assert_eq!(is_public_ip(ip), expected, "v4 {addr}");
            // IPv4-mapped IPv6 behaves identically.
            let IpAddr::V4(v4) = ip else { unreachable!() };
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            assert_eq!(is_public_ip(mapped), expected, "mapped {mapped}");
        }
    }

    #[test]
    fn ipv6_boundary_table() {
        let cases = [
            ("::", false),
            ("::1", false),
            ("::ffff:127.0.0.1", false),
            ("::ffff:8.8.8.8", true),
            ("64:ff9b::1", false),
            ("64:ff9b:1::1", false),
            ("100::1", false),
            ("100:0:0:1::1", false),
            ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2000::1", true),
            // 2001::/23
            ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2001::", false),
            ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:200::1", true),
            // 2001:db8::/32
            ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2001:db8::", false),
            ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:db9::1", true),
            // 2002::/16 (6to4)
            ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2002::", false),
            ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2003::1", true),
            // 3fff::/20
            ("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("3fff::", false),
            ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("3fff:1000::1", true),
            // Upper end of 2000::/3
            ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("4000::", false),
            ("fc00::1", false),
            ("fd00::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
        ];
        for (addr, expected) in cases {
            let ip: IpAddr = addr.parse().unwrap();
            assert_eq!(is_public_ip(ip), expected, "v6 {addr}");
        }
    }

    #[tokio::test]
    async fn url_ipv4_spellings_own_host_ports_and_deny_networks() {
        let policy = DestinationPolicy::new(
            vec![80, 443],
            vec!["93.184.216.0/24".parse().unwrap()],
            "https://Files.Example.org",
            Some("https://staff.example.org:8443"),
        );

        // Alternative IPv4 spellings must all parse to 127.0.0.1 and be refused.
        for spelling in [
            "http://0x7f000001/a.txt",
            "http://2130706433/a.txt",
            "http://0177.0.0.1/a.txt",
            "http://127.1/a.txt",
            "http://127.0.1/a.txt",
            "http://[::ffff:127.0.0.1]/a.txt",
            "http://[::ffff:7f00:1]/a.txt",
        ] {
            let url = parse_initial_url(spelling).unwrap();
            assert_eq!(
                policy
                    .validate_and_resolve(&url, false, Duration::from_secs(1))
                    .await,
                Err(DestinationError::NotAllowed),
                "{spelling}"
            );
        }

        // Own hosts (ignoring case, trailing dot, and port), userinfo, bad port, bad scheme, downgrade.
        for refused in [
            "https://files.example.org/a",
            "https://FILES.EXAMPLE.ORG./a",
            "http://files.example.org:80/a",
            "https://staff.example.org/a",
            "https://user:pass@93.184.216.1/a",
            "https://user@8.8.8.8/a",
            "https://8.8.8.8:8443/a",
            "ftp://8.8.8.8/a",
            "http://93.184.216.34/a",
        ] {
            let url = parse_initial_url(refused).unwrap();
            assert_eq!(
                policy
                    .validate_and_resolve(&url, false, Duration::from_secs(1))
                    .await,
                Err(DestinationError::NotAllowed),
                "{refused}"
            );
        }

        // HTTPS -> HTTP downgrade refused even for a public IP.
        let http_public = parse_initial_url("http://8.8.8.8/a").unwrap();
        assert_eq!(
            policy
                .validate_and_resolve(&http_public, true, Duration::from_secs(1))
                .await,
            Err(DestinationError::NotAllowed)
        );
        assert!(
            policy
                .validate_and_resolve(&http_public, false, Duration::from_secs(1))
                .await
                .is_ok()
        );
    }
}
