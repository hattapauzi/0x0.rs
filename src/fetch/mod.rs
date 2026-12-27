pub mod policy;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use reqwest::{
    StatusCode, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, LOCATION, TRANSFER_ENCODING},
    redirect,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, timeout},
};

use crate::{
    catalog::{Catalog, Error as CatalogError, Limits, Staged},
    limits::{LimitError, Permit},
    storage::{ByteStream, StoreError},
};

use policy::{DestinationError, DestinationPolicy, parse_initial_url};

const CHANNEL_DEPTH: usize = 2;
const SLICE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub max_bytes: u64,
    pub total_timeout: Duration,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_redirects: u32,
    pub verified_lease_ms: i64,
    pub policy: DestinationPolicy,
}

#[derive(Debug)]
pub enum FetchError {
    BadUrl,
    UrlNotAllowed,
    BadGateway,
    GatewayTimeout,
    TooLarge,
    Empty,
    Limit(LimitError),
    Restricted,
    Unavailable,
}

#[derive(Clone)]
struct PinnedResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let matches = name.as_str().eq_ignore_ascii_case(&self.expected_host);
        let addrs = if matches {
            Some(self.addrs.clone())
        } else {
            None
        };
        Box::pin(async move {
            match addrs {
                Some(list) => Ok(Box::new(list.into_iter()) as Addrs),
                None => Err("dns lookup disabled".into()),
            }
        })
    }
}

/// Extracts and percent-decodes the last path segment of the originally typed URL.
pub fn original_url_filename(url: &Url) -> Option<Vec<u8>> {
    let segment = url.path_segments()?.next_back()?;
    if segment.is_empty() {
        return None;
    }
    Some(percent_decode_bytes(segment))
}

fn percent_decode_bytes(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub async fn fetch_to_catalog(
    raw_url: &str,
    options: &FetchOptions,
    catalog: &Catalog,
    permit: &mut Permit,
) -> Result<(Staged, Option<Vec<u8>>), FetchError> {
    let initial_url = parse_initial_url(raw_url).map_err(|_| FetchError::BadUrl)?;
    let raw_filename = original_url_filename(&initial_url);

    let started = Instant::now();
    let deadline = started
        .checked_add(options.total_timeout)
        .ok_or(FetchError::Unavailable)?;

    let mut url = initial_url;
    let mut prev_was_https = false;
    let mut redirects = 0u32;

    let (mut response, declared_len) = loop {
        let remaining_before_lookup = deadline.saturating_duration_since(Instant::now());
        if remaining_before_lookup.is_zero() {
            return Err(if redirects > 0 {
                FetchError::GatewayTimeout
            } else {
                FetchError::UrlNotAllowed
            });
        }
        let lookup_budget = options.connect_timeout.min(remaining_before_lookup);
        let (host, _port, checked_addrs) = options
            .policy
            .validate_and_resolve(&url, prev_was_https, lookup_budget)
            .await
            .map_err(|err| match err {
                DestinationError::BadUrl => FetchError::BadUrl,
                DestinationError::NotAllowed => FetchError::UrlNotAllowed,
            })?;

        let was_https = url.scheme() == "https";
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(FetchError::GatewayTimeout);
        }
        let connect_budget = options.connect_timeout.min(remaining);
        let idle_budget = options.idle_timeout.min(remaining);

        let resolver = PinnedResolver {
            expected_host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            addrs: checked_addrs.clone(),
        };
        let client = reqwest::Client::builder()
            .http1_only()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .user_agent(concat!("0x0/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(connect_budget)
            .read_timeout(idle_budget)
            .dns_resolver(resolver)
            .build()
            .map_err(|_| FetchError::Unavailable)?;

        let send_fut = client
            .get(url.as_str())
            .header(ACCEPT_ENCODING, "identity")
            .send();
        let resp = match timeout(remaining, send_fut).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                return Err(if err.is_timeout() {
                    FetchError::GatewayTimeout
                } else {
                    FetchError::BadGateway
                });
            }
            Err(_) => return Err(FetchError::GatewayTimeout),
        };

        let Some(peer) = resp.remote_addr() else {
            return Err(FetchError::BadGateway);
        };
        let peer_ip = peer.ip().to_canonical();
        if !checked_addrs
            .iter()
            .any(|a| a.ip().to_canonical() == peer_ip && a.port() == peer.port())
        {
            return Err(FetchError::BadGateway);
        }

        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if redirects >= options.max_redirects {
                return Err(FetchError::BadGateway);
            }
            let loc = single_header_str(resp.headers(), LOCATION).ok_or(FetchError::BadGateway)?;
            let next_url = url.join(loc).map_err(|_| FetchError::BadGateway)?;
            redirects += 1;
            prev_was_https = was_https;
            url = next_url;
            continue;
        }

        if status != StatusCode::OK {
            return Err(FetchError::BadGateway);
        }

        let declared_len = validate_response_headers(resp.headers(), options.max_bytes)?;
        break (resp, declared_len);
    };

    let stage_total = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    let stage_limits = Limits {
        bytes: options.max_bytes,
        idle: options.idle_timeout,
        total: stage_total,
    };

    let (tx, rx) = mpsc::channel::<Bytes>(CHANNEL_DEPTH);
    let eof_ok = Arc::new(AtomicBool::new(false));
    let (start_tx, start_rx) = oneshot::channel::<()>();

    let stage_eof_ok = Arc::clone(&eof_ok);
    let verified_lease_ms = options.verified_lease_ms;
    let stage_fut = async move {
        if start_rx.await.is_err() {
            return None;
        }
        let input: ByteStream = stream::unfold((rx, stage_eof_ok), |(mut rx, eof_ok)| async move {
            match rx.recv().await {
                Some(chunk) => Some((Ok(chunk), (rx, eof_ok))),
                None if eof_ok.load(Ordering::Acquire) => None,
                None => Some((Err(StoreError::Unavailable), (rx, eof_ok))),
            }
        })
        .boxed();
        Some(
            catalog
                .stage_with(input, stage_limits, verified_lease_ms)
                .await,
        )
    };

    let stream_fut = stream_response_body(
        &mut response,
        declared_len,
        options.max_bytes,
        options.idle_timeout,
        deadline,
        permit,
        tx,
        start_tx,
        &eof_ok,
    );

    tokio::pin!(stage_fut);
    tokio::pin!(stream_fut);

    let stream_res = tokio::select! {
        res = &mut stream_fut => res,
        stage_res = &mut stage_fut => {
            return match stage_res {
                Some(Err(err)) => Err(map_stage_error(err)),
                Some(Ok(_)) | None => Err(FetchError::Unavailable),
            };
        }
    };

    match stream_res {
        Ok(()) => match stage_fut.await {
            Some(Ok(staged)) => Ok((staged, raw_filename)),
            Some(Err(err)) => Err(map_stage_error(err)),
            None => Err(FetchError::Empty),
        },
        Err(err) => {
            let _ = stage_fut.await;
            Err(err)
        }
    }
}

fn single_header_str(
    headers: &reqwest::header::HeaderMap,
    name: reqwest::header::HeaderName,
) -> Option<&str> {
    let mut vals = headers.get_all(name).iter();
    let val = vals.next()?;
    if vals.next().is_some() {
        return None;
    }
    val.to_str().ok()
}

fn validate_response_headers(
    headers: &reqwest::header::HeaderMap,
    max_bytes: u64,
) -> Result<Option<u64>, FetchError> {
    for val in headers.get_all(CONTENT_ENCODING) {
        let Ok(text) = val.to_str() else {
            return Err(FetchError::BadGateway);
        };
        if !text.trim().eq_ignore_ascii_case("identity") {
            return Err(FetchError::BadGateway);
        }
    }

    let mut te_tokens = Vec::new();
    for val in headers.get_all(TRANSFER_ENCODING) {
        let Ok(text) = val.to_str() else {
            return Err(FetchError::BadGateway);
        };
        for tok in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            te_tokens.push(tok);
        }
    }
    let is_chunked = if te_tokens.is_empty() {
        false
    } else if te_tokens.len() == 1 && te_tokens[0].eq_ignore_ascii_case("chunked") {
        true
    } else {
        return Err(FetchError::BadGateway);
    };

    let mut declared_len: Option<u64> = None;
    for val in headers.get_all(CONTENT_LENGTH) {
        if declared_len.is_some() {
            return Err(FetchError::BadGateway);
        }
        let Ok(text) = val.to_str() else {
            return Err(FetchError::BadGateway);
        };
        let trimmed = text.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FetchError::BadGateway);
        }
        let len: u64 = trimmed.parse().map_err(|_| FetchError::BadGateway)?;
        declared_len = Some(len);
    }

    if is_chunked && declared_len.is_some() {
        return Err(FetchError::BadGateway);
    }
    if let Some(len) = declared_len {
        if len > max_bytes {
            return Err(FetchError::TooLarge);
        }
        if len == 0 {
            return Err(FetchError::Empty);
        }
    } else if !is_chunked {
        return Err(FetchError::BadGateway);
    }

    Ok(declared_len)
}

#[allow(clippy::too_many_arguments)]
async fn stream_response_body(
    response: &mut reqwest::Response,
    declared_len: Option<u64>,
    max_bytes: u64,
    idle_timeout: Duration,
    deadline: Instant,
    permit: &mut Permit,
    tx: mpsc::Sender<Bytes>,
    start_tx: oneshot::Sender<()>,
    eof_ok: &AtomicBool,
) -> Result<(), FetchError> {
    let mut start_tx = Some(start_tx);
    let mut total: u64 = 0;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(FetchError::GatewayTimeout);
        }
        let wait = remaining.min(idle_timeout);
        let chunk = match timeout(wait, response.chunk()).await {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => break,
            Ok(Err(err)) => {
                return Err(if err.is_timeout() {
                    FetchError::GatewayTimeout
                } else {
                    FetchError::BadGateway
                });
            }
            Err(_) => return Err(FetchError::GatewayTimeout),
        };
        if chunk.is_empty() {
            continue;
        }
        total = total
            .checked_add(chunk.len() as u64)
            .filter(|&n| n <= max_bytes)
            .ok_or(FetchError::TooLarge)?;
        if let Some(expected) = declared_len
            && total > expected
        {
            return Err(FetchError::BadGateway);
        }

        permit
            .charge(chunk.len() as u64)
            .await
            .map_err(FetchError::Limit)?;

        if let Some(tx_start) = start_tx.take() {
            let _ = tx_start.send(());
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            let slice = if rest.len() > SLICE_LIMIT {
                rest.split_to(SLICE_LIMIT)
            } else {
                std::mem::take(&mut rest)
            };
            tx.send(slice).await.map_err(|_| FetchError::Unavailable)?;
        }
    }

    if total == 0 {
        return Err(FetchError::Empty);
    }
    if let Some(expected) = declared_len
        && total != expected
    {
        return Err(FetchError::BadGateway);
    }

    eof_ok.store(true, Ordering::Release);
    drop(tx);
    Ok(())
}

fn map_stage_error(err: CatalogError) -> FetchError {
    match err {
        CatalogError::Empty => FetchError::Empty,
        CatalogError::TooLarge => FetchError::TooLarge,
        CatalogError::Timeout => FetchError::GatewayTimeout,
        CatalogError::Restricted => FetchError::Restricted,
        _ => FetchError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use sqlx::PgPool;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use uuid::Uuid;

    use super::*;
    use crate::{
        limits::{Class, LimitConfig, Limiter, RateKey},
        storage::Store,
    };

    fn test_policy(public_origin: &str) -> DestinationPolicy {
        DestinationPolicy::new(vec![], vec![], public_origin, None).allow_loopback_for_test()
    }

    fn test_catalog(pool: &PgPool) -> (tempfile::TempDir, Catalog) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path()).unwrap();
        let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        (dir, catalog)
    }

    async fn spawn_raw_server(
        handler: impl Fn(tokio::net::TcpStream) -> futures_util::future::BoxFuture<'static, ()>
        + Send
        + Sync
        + 'static,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = Arc::clone(&handler);
                tokio::spawn(async move { h(stream).await });
            }
        });
        (addr, task)
    }

    async fn read_req(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = [0u8; 2048];
        let mut out = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if out.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn opts(port: u16, max_bytes: u64) -> FetchOptions {
        let mut policy = test_policy("https://files.example.test");
        policy.allowed_ports = vec![port];
        FetchOptions {
            max_bytes,
            total_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(2),
            max_redirects: 3,
            verified_lease_ms: 900_000,
            policy,
        }
    }

    #[sqlx::test]
    async fn fetches_content_length_and_chunked_and_preserves_original_name(pool: PgPool) {
        let (_dir, catalog) = test_catalog(&pool);
        let limiter = Limiter::new(pool.clone(), LimitConfig::default());
        let mut permit = limiter
            .reserve(RateKey::token(Uuid::new_v4()), Class::Fetch)
            .await
            .unwrap();

        let saw_headers = Arc::new(std::sync::Mutex::new(String::new()));
        let saw_clone = Arc::clone(&saw_headers);
        let (addr, _srv) = spawn_raw_server(move |mut s| {
            let saw = Arc::clone(&saw_clone);
            Box::pin(async move {
                let req = read_req(&mut s).await;
                if req.starts_with("GET /dir/report%201.pdf") {
                    *saw.lock().unwrap() = req;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/blob\r\nContent-Length: 0\r\n\r\n",
                        s.local_addr().unwrap().port()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Disposition: attachment; filename=\"evil.exe\"\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            })
        })
        .await;

        let url = format!("http://127.0.0.1:{}/dir/report%201.pdf?dl=1", addr.port());
        let (staged, filename) =
            fetch_to_catalog(&url, &opts(addr.port(), 1024), &catalog, &mut permit)
                .await
                .unwrap();
        assert_eq!(staged.size(), 5);
        assert_eq!(filename.as_deref(), Some(b"report 1.pdf".as_slice()));

        let first_req = saw_headers.lock().unwrap().to_ascii_lowercase();
        assert!(
            first_req.contains("accept-encoding: identity"),
            "{first_req}"
        );
        assert!(
            first_req.contains(&format!("user-agent: 0x0/{}", env!("CARGO_PKG_VERSION"))),
            "{first_req}"
        );
        assert!(!first_req.contains("authorization:"), "{first_req}");
    }

    #[sqlx::test]
    async fn refuses_unknown_length_cut_off_encoded_falsely_declared_non200_and_redirect_excess(
        pool: PgPool,
    ) {
        let (_dir, catalog) = test_catalog(&pool);
        let limiter = Limiter::new(pool.clone(), LimitConfig::default());

        let (addr, _srv) = spawn_raw_server(|mut s| {
            Box::pin(async move {
                let req = read_req(&mut s).await;
                let port = s.local_addr().unwrap().port();
                let resp: &[u8] = if req.contains("/unknown") {
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello"
                } else if req.contains("/cut-cl") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello"
                } else if req.contains("/cut-chunk") {
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
                } else if req.contains("/encoded") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Encoding: gzip\r\n\r\nhello"
                } else if req.contains("/huge-cl") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\nhello"
                } else if req.contains("/endless-chunk") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n200\r\n")
                        .await;
                    let _ = s.write_all(&[b'a'; 512]).await;
                    return;
                } else if req.contains("/404") {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno"
                } else if req.contains("/redir") {
                    let r = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/redir\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                    return;
                } else if req.contains("/idle") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi")
                        .await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                };
                let _ = s.write_all(resp).await;
            })
        })
        .await;

        let mut opt = opts(addr.port(), 256);
        opt.idle_timeout = Duration::from_millis(250);
        opt.total_timeout = Duration::from_millis(600);

        for (path, expect) in [
            ("/unknown", "BadGateway"),
            ("/cut-cl", "BadGateway"),
            ("/cut-chunk", "BadGateway"),
            ("/encoded", "BadGateway"),
            ("/huge-cl", "TooLarge"),
            ("/endless-chunk", "TooLarge"),
            ("/404", "BadGateway"),
            ("/redir", "BadGateway"),
            ("/idle", "GatewayTimeout"),
        ] {
            let mut permit = limiter
                .reserve(RateKey::token(Uuid::new_v4()), Class::Fetch)
                .await
                .unwrap();
            let Err(err) = fetch_to_catalog(
                &format!("http://127.0.0.1:{}{path}", addr.port()),
                &opt,
                &catalog,
                &mut permit,
            )
            .await
            else {
                panic!("expected fetch failure for {path}");
            };
            assert_eq!(format!("{err:?}"), expect, "{path}");
        }
    }

    #[sqlx::test]
    async fn mixed_dns_and_rebinding_are_prevented(pool: PgPool) {
        // Mixed answers: one public + one private -> refused.
        let policy = DestinationPolicy::new(vec![80], vec![], "https://files.example.test", None);
        let mixed = ["8.8.8.8".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        let extra = std::collections::HashSet::new();
        assert!(!mixed.iter().all(|ip| policy.allow_ip(*ip, &extra)));

        // PinnedResolver only ever yields the checked address and ignores host rebinding.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);
        let (addr, _srv) = spawn_raw_server(move |mut s| {
            let calls = Arc::clone(&calls_srv);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = read_req(&mut s).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest")
                    .await;
            })
        })
        .await;

        let resolver = PinnedResolver {
            expected_host: "rebinding.example".into(),
            addrs: vec![addr],
        };
        let resolved = resolver
            .resolve("rebinding.example".parse().unwrap())
            .await
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(resolved, vec![addr]);
        assert!(
            resolver
                .resolve("other.example".parse().unwrap())
                .await
                .is_err()
        );

        let (_dir, catalog) = test_catalog(&pool);
        let limiter = Limiter::new(pool, LimitConfig::default());
        let mut permit = limiter
            .reserve(RateKey::token(Uuid::new_v4()), Class::Fetch)
            .await
            .unwrap();
        let (staged, _) = fetch_to_catalog(
            &format!("http://127.0.0.1:{}/ok.txt", addr.port()),
            &opts(addr.port(), 256),
            &catalog,
            &mut permit,
        )
        .await
        .unwrap();
        assert_eq!(staged.size(), 4);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[sqlx::test]
    async fn refuses_redirects_to_disallowed_destinations(pool: PgPool) {
        let (_dir, catalog) = test_catalog(&pool);
        let limiter = Limiter::new(pool, LimitConfig::default());

        let (addr, _srv) = spawn_raw_server(|mut s| {
            Box::pin(async move {
                let req = read_req(&mut s).await;
                let port = s.local_addr().unwrap().port();
                let target = if req.contains("/to-deny") {
                    format!("http://127.0.0.10:{port}/blocked.txt")
                } else if req.contains("/to-port") {
                    "http://127.0.0.1:8080/blocked.txt".to_owned()
                } else if req.contains("/to-scheme") {
                    "ftp://127.0.0.1/blocked.txt".to_owned()
                } else if req.contains("/to-own") {
                    format!("http://files.example.test:{port}/blocked.txt")
                } else {
                    "https://127.0.0.1/ok".to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            })
        })
        .await;

        let mut opt = opts(addr.port(), 256);
        opt.policy = DestinationPolicy::new(
            vec![addr.port()],
            vec!["127.0.0.10/32".parse().unwrap()],
            "https://files.example.test",
            None,
        );

        for path in ["/to-deny", "/to-port", "/to-scheme", "/to-own"] {
            let mut permit = limiter
                .reserve(RateKey::token(Uuid::new_v4()), Class::Fetch)
                .await
                .unwrap();
            let err = fetch_to_catalog(
                &format!("http://127.0.0.1:{}{path}", addr.port()),
                &opt,
                &catalog,
                &mut permit,
            )
            .await
            .err()
            .unwrap();
            assert!(matches!(err, FetchError::UrlNotAllowed), "{path}: {err:?}");
        }
    }
}
