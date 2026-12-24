//! Resolves the client address of a request at the listener boundary.
//!
//! The TCP peer is the only identity that cannot be forged. `X-Forwarded-For` is honoured
//! only when the peer itself is a configured trusted proxy, and then only the part of the
//! chain appended by trusted hops (right to left). Forwarded `Host` and scheme headers are
//! deliberately never consulted: TLS terminates on the private proxy.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, Request, State, rejection::ExtensionRejection},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use ipnet::IpNet;

/// Maximum number of `X-Forwarded-For` entries accepted across all fields.
pub const MAX_HOPS: usize = 16;
/// Maximum total `X-Forwarded-For` bytes accepted across all fields.
pub const MAX_HEADER_BYTES: usize = 1024;

const FORWARDED_FOR: &str = "x-forwarded-for";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    Malformed,
    TooLong,
}

impl IntoResponse for ClientError {
    fn into_response(self) -> Response {
        no_store(StatusCode::BAD_REQUEST)
    }
}

/// Resolved client address, inserted into request extensions by [`layer`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

impl fmt::Debug for ClientIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientIp([REDACTED])")
    }
}

fn no_store(status: StatusCode) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

fn is_trusted(ip: IpAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|net| net.contains(&ip))
}

fn parse_entry(token: &str) -> Result<IpAddr, ClientError> {
    token
        .parse::<IpAddr>()
        .or_else(|_| token.parse::<SocketAddr>().map(|socket| socket.ip()))
        .map(|ip| ip.to_canonical())
        .map_err(|_| ClientError::Malformed)
}

fn parse_chain(headers: &HeaderMap) -> Result<Vec<IpAddr>, ClientError> {
    let mut bytes = 0usize;
    for value in headers.get_all(FORWARDED_FOR) {
        bytes = bytes.saturating_add(value.as_bytes().len());
        if bytes > MAX_HEADER_BYTES {
            return Err(ClientError::TooLong);
        }
    }
    let mut chain = Vec::new();
    for value in headers.get_all(FORWARDED_FOR) {
        let text = value.to_str().map_err(|_| ClientError::Malformed)?;
        for token in text.split(',') {
            if chain.len() == MAX_HOPS {
                return Err(ClientError::TooLong);
            }
            chain.push(parse_entry(token.trim_matches([' ', '\t']))?);
        }
    }
    Ok(chain)
}

/// Returns the client address for a request received from `peer`.
///
/// Untrusted peers are never allowed to influence the result, even with malformed headers.
pub fn resolve(
    peer: SocketAddr,
    headers: &HeaderMap,
    trusted: &[IpNet],
) -> Result<IpAddr, ClientError> {
    let peer = peer.ip().to_canonical();
    if !is_trusted(peer, trusted) {
        return Ok(peer);
    }
    let chain = parse_chain(headers)?;
    Ok(chain
        .iter()
        .rev()
        .copied()
        .find(|ip| !is_trusted(*ip, trusted))
        .or_else(|| chain.first().copied())
        .unwrap_or(peer))
}

/// Throttling bucket for an address: a single IPv4 host or an IPv6 /64.
#[cfg(test)]
pub fn rate_network(ip: IpAddr) -> IpNet {
    zero_host::limits::rate_network(ip)
}

/// Middleware that requires the socket identity and records the resolved client address.
pub async fn layer(
    State(trusted): State<Arc<[IpNet]>>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    mut request: Request,
    next: Next,
) -> Response {
    let Ok(ConnectInfo(peer)) = peer else {
        return no_store(StatusCode::INTERNAL_SERVER_ERROR);
    };
    match resolve(peer, request.headers(), &trusted) {
        Ok(ip) => {
            request.extensions_mut().insert(ClientIp(ip));
            next.run(request).await
        }
        Err(error) => error.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use ipnet::IpNet;

    use super::{ClientError, MAX_HEADER_BYTES, MAX_HOPS, rate_network, resolve};

    const XFF: HeaderName = HeaderName::from_static("x-forwarded-for");

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn addr(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn peer(text: &str) -> SocketAddr {
        SocketAddr::new(addr(text), 40000)
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append(XFF, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn private() -> Vec<IpNet> {
        vec![net("10.0.0.0/8")]
    }

    #[test]
    fn client_address_is_redacted_from_debug() {
        let shown = format!("{:?}", super::ClientIp(addr("198.51.100.7")));
        assert_eq!(shown, "ClientIp([REDACTED])");
    }

    #[test]
    fn untrusted_ignores_xff() {
        let trusted = private();
        for value in [
            "198.51.100.1",
            "not-an-ip",
            ",,,",
            "",
            "10.0.0.1, 10.0.0.2",
            &"1.1.1.1, ".repeat(MAX_HOPS + 10),
        ] {
            assert_eq!(
                resolve(peer("203.0.113.7"), &headers(&[value]), &trusted),
                Ok(addr("203.0.113.7")),
                "{value:?}"
            );
        }
        let mut invalid_utf8 = HeaderMap::new();
        invalid_utf8.insert(XFF, HeaderValue::from_bytes(b"\xff\xfe").unwrap());
        assert_eq!(
            resolve(peer("203.0.113.7"), &invalid_utf8, &trusted),
            Ok(addr("203.0.113.7"))
        );
        // No trusted proxies configured: nothing is ever honoured.
        assert_eq!(
            resolve(peer("10.0.0.2"), &headers(&["192.0.2.9"]), &[]),
            Ok(addr("10.0.0.2"))
        );
    }

    #[test]
    fn trusted_chain() {
        let trusted = private();
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["192.0.2.9, 203.0.113.4, 10.0.0.1"]),
                &trusted
            ),
            Ok(addr("203.0.113.4"))
        );
    }

    #[test]
    fn spoofed_leftmost_is_never_trusted() {
        // The proxy appended the real peer to an attacker-supplied chain.
        let trusted = private();
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["10.9.9.9, 198.51.100.5"]),
                &trusted
            ),
            Ok(addr("198.51.100.5"))
        );
    }

    #[test]
    fn no_header_uses_peer() {
        assert_eq!(
            resolve(peer("10.0.0.2"), &HeaderMap::new(), &private()),
            Ok(addr("10.0.0.2"))
        );
    }

    #[test]
    fn repeated_fields_keep_wire_order() {
        let trusted = private();
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["192.0.2.9", "203.0.113.4, 10.0.0.1"]),
                &trusted
            ),
            Ok(addr("203.0.113.4"))
        );
        // Reordered fields change the answer, proving order is the wire order.
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["203.0.113.4, 10.0.0.1", "192.0.2.9"]),
                &trusted
            ),
            Ok(addr("192.0.2.9"))
        );
    }

    #[test]
    fn all_trusted_chain_uses_leftmost() {
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["10.1.1.1, 10.2.2.2, 10.3.3.3"]),
                &private()
            ),
            Ok(addr("10.1.1.1"))
        );
    }

    #[test]
    fn malformed_chain_from_trusted_peer_is_rejected() {
        let trusted = private();
        for value in [
            "",
            ",",
            "192.0.2.9,",
            ",192.0.2.9",
            "192.0.2.9,,10.0.0.1",
            "192.0.2.9, ,10.0.0.1",
            "unknown",
            "192.0.2.256",
            "192.0.2.9 extra",
            "fe80::1%eth0",
            "[2001:db8::1]",
            "192.0.2.9:0x50",
            "192.0.2.9:",
            "2001:db8::1:80:80:80:80:80:80",
        ] {
            assert_eq!(
                resolve(peer("10.0.0.2"), &headers(&[value]), &trusted),
                Err(ClientError::Malformed),
                "{value:?}"
            );
        }
        // One bad entry in a later field poisons the whole chain.
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["203.0.113.4", "bad"]),
                &trusted
            ),
            Err(ClientError::Malformed)
        );
        let mut invalid_utf8 = HeaderMap::new();
        invalid_utf8.insert(XFF, HeaderValue::from_bytes(b"203.0.113.4, \xff").unwrap());
        assert_eq!(
            resolve(peer("10.0.0.2"), &invalid_utf8, &trusted),
            Err(ClientError::Malformed)
        );
    }

    #[test]
    fn whitespace_and_ports_are_accepted() {
        let trusted = private();
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["  192.0.2.9 ,\t203.0.113.4:5050 ,10.0.0.1"]),
                &trusted
            ),
            Ok(addr("203.0.113.4"))
        );
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["[2001:db8::7]:443, 10.0.0.1"]),
                &trusted
            ),
            Ok(addr("2001:db8::7"))
        );
    }

    #[test]
    fn mapped_addresses_are_normalized_before_trust() {
        let trusted = private();
        // IPv4-mapped peer crosses the IPv4 CIDR boundary.
        assert_eq!(
            resolve(
                peer("::ffff:10.0.0.2"),
                &headers(&["203.0.113.4"]),
                &trusted
            ),
            Ok(addr("203.0.113.4"))
        );
        // Mapped chain entries are trusted hops and mapped clients become IPv4.
        assert_eq!(
            resolve(
                peer("10.0.0.2"),
                &headers(&["::ffff:203.0.113.4, ::ffff:10.0.0.1"]),
                &trusted
            ),
            Ok(addr("203.0.113.4"))
        );
        // An untrusted mapped peer is reported in its IPv4 form.
        assert_eq!(
            resolve(peer("::ffff:192.0.2.1"), &HeaderMap::new(), &trusted),
            Ok(addr("192.0.2.1"))
        );
        // A mapped address outside the trusted range does not slip in.
        assert_eq!(
            resolve(
                peer("::ffff:11.0.0.2"),
                &headers(&["203.0.113.4"]),
                &trusted
            ),
            Ok(addr("11.0.0.2"))
        );
    }

    #[test]
    fn ipv6_trust_and_chain() {
        let trusted = vec![net("2001:db8:ffff::/48")];
        assert_eq!(
            resolve(
                peer("2001:db8:ffff::1"),
                &headers(&["2001:db8:1::5, 2001:db8:ffff::9"]),
                &trusted
            ),
            Ok(addr("2001:db8:1::5"))
        );
        assert_eq!(
            resolve(peer("2001:db8:fffe::1"), &headers(&["192.0.2.9"]), &trusted),
            Ok(addr("2001:db8:fffe::1"))
        );
    }

    #[test]
    fn oversized_chains_are_rejected() {
        let trusted = private();
        let at_limit = vec!["192.0.2.9"; MAX_HOPS].join(", ");
        assert!(at_limit.len() <= MAX_HEADER_BYTES);
        assert_eq!(
            resolve(peer("10.0.0.2"), &headers(&[&at_limit]), &trusted),
            Ok(addr("192.0.2.9"))
        );
        let too_many = vec!["192.0.2.9"; MAX_HOPS + 1].join(",");
        assert_eq!(
            resolve(peer("10.0.0.2"), &headers(&[&too_many]), &trusted),
            Err(ClientError::TooLong)
        );
        // Hops are counted across repeated fields.
        let half = ["192.0.2.9"; MAX_HOPS / 2 + 1].join(",");
        assert_eq!(
            resolve(peer("10.0.0.2"), &headers(&[&half, &half]), &trusted),
            Err(ClientError::TooLong)
        );
        let long_value = format!("{}1", " ".repeat(MAX_HEADER_BYTES));
        assert_eq!(
            resolve(peer("10.0.0.2"), &headers(&[&long_value]), &trusted),
            Err(ClientError::TooLong)
        );
        // Header bytes are counted across repeated fields.
        let chunk = "1".repeat(MAX_HEADER_BYTES / 2 + 1);
        assert_eq!(
            resolve(peer("10.0.0.2"), &headers(&[&chunk, &chunk]), &trusted),
            Err(ClientError::TooLong)
        );
    }

    #[test]
    fn rate_network_truncates_only_ipv6() {
        assert_eq!(rate_network(addr("192.0.2.77")), net("192.0.2.77/32"));
        assert_eq!(
            rate_network(addr("::ffff:192.0.2.77")),
            net("192.0.2.77/32")
        );
        assert_eq!(
            rate_network(addr("2001:db8:1:2:3:4:5:6")),
            net("2001:db8:1:2::/64")
        );
        assert_eq!(
            rate_network(addr("2001:db8:1:2:ffff::1")),
            rate_network(addr("2001:db8:1:2::9"))
        );
        assert_ne!(
            rate_network(addr("2001:db8:1:3::1")),
            rate_network(addr("2001:db8:1:2::1"))
        );
    }
}
