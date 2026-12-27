//! The dashboard's built files, served on the staff listener.

use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderName, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};

use super::{StaffState, check_request_boundary};

/// One file of the built dashboard. `path` is the address it was built for.
pub struct PageFile {
    path: &'static str,
    content_type: &'static str,
    bytes: &'static [u8],
}

// `FILES`: what `build.rs` found in `dashboard/dist`.
include!(concat!(env!("OUT_DIR"), "/pages.rs"));

const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

const ENTRY_ROUTES: [&str; 12] = [
    "/",
    "/review",
    "/review/{list}",
    "/review/{list}/{subject}",
    "/files",
    "/files/{subject}",
    "/networks",
    "/networks/{id}",
    "/audit",
    "/status",
    "/accounts",
    "/tokens",
];

const NO_DASHBOARD: &str = r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>0x0 staff</title>
<h1>This build has no dashboard</h1>
<p>To make one, run these in the source folder with Node.js 24, then start the new program.</p>
<pre>npm ci --ignore-scripts --prefix dashboard
npm run build --prefix dashboard
cargo build --locked --release</pre>
"#;

pub fn router(state: StaffState, files: &'static [PageFile]) -> Router {
    let entry = get(move || async move {
        find(files, "/index.html").unwrap_or_else(|| {
            let html = [(header::CONTENT_TYPE, "text/html; charset=utf-8")];
            (html, NO_DASHBOARD).into_response()
        })
    });
    let mut router = Router::new();
    for route in ENTRY_ROUTES {
        router = router.route(route, entry.clone());
    }
    router
        .route(
            "/licenses.txt",
            get(move || async move { find(files, "/licenses.txt").unwrap_or_else(not_found) }),
        )
        .route(
            "/assets/{*name}",
            get(move |uri: Uri| async move {
                let Some(mut response) = find(files, uri.path()) else {
                    return not_found();
                };
                // The name carries a hash of the content.
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                );
                response
            }),
        )
        .fallback(|| async { not_found() })
        .layer(middleware::from_fn_with_state(state, page_boundary))
}

fn find(files: &'static [PageFile], path: &str) -> Option<Response> {
    let file = files.iter().find(|file| file.path == path)?;
    Some(([(header::CONTENT_TYPE, file.content_type)], file.bytes).into_response())
}

fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The API's host check, with headers that let the pages load their own files.
async fn page_boundary(State(state): State<StaffState>, req: Request, next: Next) -> Response {
    let mut response = if state.shutdown.is_stopping() {
        super::StaffHttpError::Unavailable(1).into_response()
    } else {
        match check_request_boundary(&state, req.method(), req.uri(), req.headers()) {
            Ok(()) => next.run(req).await,
            Err(error) => error.into_response(),
        }
    };
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PAGE_CSP),
    );
    response
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc};

    use axum::{
        body::{Body, to_bytes},
        extract::connect_info::MockConnectInfo,
        http::{Method, Request, StatusCode, header},
        response::Response,
    };
    use sqlx::PgPool;
    use tower::ServiceExt;
    use zero_host::{
        catalog::Catalog,
        csv::CsvCache,
        limits::Limiter,
        media::PosterCache,
        staff::{Staff, preview::Previews},
        storage::Store,
    };

    use super::{super::Derivatives, *};
    use crate::config::AccessSettings;

    const HOST: &str = "staff.example.test";
    const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
        img-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; \
        frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

    static FILES: &[PageFile] = &[
        PageFile {
            path: "/assets/index-abc.js",
            content_type: "text/javascript; charset=utf-8",
            bytes: b"script",
        },
        PageFile {
            path: "/index.html",
            content_type: "text/html; charset=utf-8",
            bytes: b"entry",
        },
        PageFile {
            path: "/licenses.txt",
            content_type: "text/plain; charset=utf-8",
            bytes: b"licences",
        },
    ];

    const ENTRY: [&str; 12] = [
        "/",
        "/review",
        "/review/flagged",
        "/review/flagged/0192f0c1",
        "/files",
        "/files/0192f0c1",
        "/networks",
        "/networks/0192f0c1",
        "/audit",
        "/status",
        "/accounts",
        "/tokens",
    ];

    fn state(pool: &PgPool) -> (StaffState, tempfile::TempDir) {
        let access = AccessSettings::default();
        let root = tempfile::tempdir().unwrap();
        let catalog = Catalog::new(
            pool.clone(),
            Store::local(root.path()).unwrap(),
            zero_host::catalog::Limits::default(),
        )
        .unwrap();
        let state = StaffState::new(
            Staff::new(pool.clone()),
            catalog,
            Limiter::new(pool.clone(), access.limit_config()),
            Derivatives {
                csv: Arc::new(CsvCache::new(root.path().to_path_buf())),
                posters: PosterCache::default(),
            },
            Arc::from([]),
            "https://staff.example.test",
            access.attribution_days,
            Previews::new(1, 1, 1, access.preview_sandbox(root.path())),
        )
        .unwrap();
        (state, root)
    }

    async fn send(app: &Router, method: Method, path: &str, hosts: &[&str]) -> Response {
        let mut request = Request::builder().method(method).uri(path);
        for host in hosts {
            request = request.header(header::HOST, *host);
        }
        app.clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn get(app: &Router, path: &str) -> Response {
        send(app, Method::GET, path, &[HOST]).await
    }

    async fn text(response: Response) -> String {
        String::from_utf8(to_bytes(response.into_body(), 4096).await.unwrap().to_vec()).unwrap()
    }

    fn assert_headers(response: &Response, cache: &str, what: &str) {
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], cache, "{what}");
        assert_eq!(headers["x-content-type-options"], "nosniff", "{what}");
        assert_eq!(headers["referrer-policy"], "no-referrer", "{what}");
        assert_eq!(headers["content-security-policy"], POLICY, "{what}");
    }

    #[sqlx::test]
    async fn every_page_address_answers_the_entry_page(pool: PgPool) {
        let (state, _root) = state(&pool);
        let app = router(state, FILES);
        for path in ENTRY {
            for method in [Method::GET, Method::HEAD] {
                let response = send(&app, method.clone(), path, &[HOST]).await;
                assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
                assert_headers(&response, "no-store", path);
                assert_eq!(
                    response.headers()[header::CONTENT_TYPE],
                    "text/html; charset=utf-8"
                );
                assert_eq!(response.headers()[header::CONTENT_LENGTH], "5");
                let body = if method == Method::GET { "entry" } else { "" };
                assert_eq!(text(response).await, body, "{method} {path}");
            }
        }
        let licences = get(&app, "/licenses.txt").await;
        assert_headers(&licences, "no-store", "licences");
        assert_eq!(text(licences).await, "licences");
    }

    #[sqlx::test]
    async fn assets_are_kept_and_unknown_addresses_are_plain_404s(pool: PgPool) {
        let (state, _root) = state(&pool);
        let app = router(state, FILES);
        let asset = get(&app, "/assets/index-abc.js").await;
        assert_eq!(asset.status(), StatusCode::OK);
        assert_headers(&asset, "public, max-age=31536000, immutable", "asset");
        assert_eq!(
            asset.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(text(asset).await, "script");

        for path in [
            "/assets/index-old.js",
            "/assets/",
            "/index.html",
            "/review/a/b/c",
            "/files/a/b",
            "/accounts/a",
            "/nothing",
        ] {
            let response = get(&app, path).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert_headers(&response, "no-store", path);
            assert_eq!(text(response).await, "", "{path}");
        }
        let post = send(&app, Method::POST, "/files", &[HOST]).await;
        assert!(post.status().is_client_error());
        assert_headers(&post, "no-store", "post");
    }

    #[sqlx::test]
    async fn a_build_without_a_dashboard_says_so(pool: PgPool) {
        let (state, _root) = state(&pool);
        let app = router(state, &[]);
        let response = get(&app, "/").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_headers(&response, "no-store", "short page");
        let page = text(response).await;
        assert!(page.contains("This build has no dashboard"), "{page}");
        assert!(page.contains("npm run build --prefix dashboard"), "{page}");
        assert!(
            !page.contains("<script") && !page.contains("style"),
            "{page}"
        );
        for path in ["/licenses.txt", "/assets/index-abc.js"] {
            assert_eq!(get(&app, path).await.status(), StatusCode::NOT_FOUND);
        }
    }

    #[sqlx::test]
    async fn a_wrong_missing_or_double_host_is_refused(pool: PgPool) {
        let (state, _root) = state(&pool);
        let full = router(state.clone(), FILES);
        let short = router(state, &[]);
        for (app, path) in [
            (&full, "/"),
            (&full, "/assets/index-abc.js"),
            (&full, "/nothing"),
            (&short, "/"),
        ] {
            for (hosts, status) in [
                (&["evil.example.test"][..], StatusCode::FORBIDDEN),
                (&[], StatusCode::BAD_REQUEST),
                (&[HOST, HOST], StatusCode::BAD_REQUEST),
            ] {
                let response = send(app, Method::GET, path, hosts).await;
                assert_eq!(response.status(), status, "{path} {hosts:?}");
                assert_headers(&response, "no-store", path);
                assert!(!text(response).await.contains("entry"));
            }
        }
    }

    #[sqlx::test]
    async fn only_the_staff_listener_serves_the_pages(pool: PgPool) {
        let (state, _root) = state(&pool);
        // The API resolves the client address; the pages and probes do not.
        let app = crate::http::internal_with_staff(pool.clone(), Some(state))
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 2], 4000))));
        // The built pages or the short one, depending on how this test was built.
        let page = get(&app, "/").await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_headers(&page, "no-store", "staff listener");
        for path in ["/healthz", "/readyz"] {
            let probe = send(&app, Method::GET, path, &["anything"]).await;
            assert_eq!(probe.status(), StatusCode::OK, "{path}");
            assert!(!probe.headers().contains_key("content-security-policy"));
        }
        let api = get(&app, "/api/v1/nothing").await;
        assert_eq!(api.status(), StatusCode::NOT_FOUND);
        assert_eq!(api.headers()[header::CONTENT_TYPE], "application/json");

        let without_staff = crate::http::internal(pool);
        assert_eq!(
            get(&without_staff, "/").await.status(),
            StatusCode::NOT_FOUND
        );
    }
}
