use std::sync::Arc;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use sqlx::PgPool;
use tower::ServiceExt;
use zero_host::retention::Retention;

use super::{PublicState, home, public_for_test};
use crate::config::{PublicSettings, StorageSettings};

fn test_state(
    pool: &PgPool,
    origin: &str,
    ui: bool,
    max_bytes: u64,
    retention: Retention,
) -> (PublicState, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let settings = PublicSettings {
        origin: origin.into(),
        ui,
        max_bytes,
        retention,
        storage: StorageSettings::Local {
            root: data,
            scratch: dir.path().join("scratch"),
        },
    };
    let catalog = settings.catalog(pool.clone()).unwrap();
    (PublicState::for_test(catalog, Arc::new(settings)), dir)
}

#[sqlx::test]
async fn accept_matrix(pool: PgPool) {
    let cases = [
        (None, false),
        (Some(""), false),
        (Some("not-a-media-type"), false),
        (Some("text/html;q=invalid"), false),
        (Some("text/html;q=2.0"), false),
        (Some("*/html"), false),
        (Some("*/*"), false),
        (Some("text/*"), false),
        (Some("text/html;q=0"), false),
        (Some("text/html;q=0.0"), false),
        (Some("text/html;q=0, */*;q=0.8"), false),
        (Some("text/html;q=0.5, text/plain;q=0.5"), false),
        (Some("text/html;q=0.5, text/plain;q=0.9"), false),
        (Some("text/html;q=0.5, */*;q=0.8"), false),
        (Some("text/html;q=0.5, text/*;q=0.8"), false),
        (Some("text/plain, text/html"), false),
        (Some("*/*;q=0.9, */*;q=0.1, text/html;q=0.5"), false),
        (Some("text/html"), true),
        (Some("TEXT/HTML"), true),
        (Some("text/html;q=0.9, text/plain;q=0.5"), true),
        (Some("text/html;q=0.9, */*;q=0.1"), true),
        (Some("text/html;q=0.8, text/*;q=0.2"), true),
        (
            Some("application/xhtml+xml, text/html;q=0.9, */*;q=0.8"),
            true,
        ),
    ];

    for (accept, expected_html) in cases {
        let hv = accept.map(|v| HeaderValue::from_str(v).unwrap());
        assert_eq!(
            home::prefers_html(hv.as_ref()),
            expected_html,
            "prefers_html({accept:?})"
        );
    }

    let (ui_on, _dir_on) = test_state(
        &pool,
        "https://files.example.test",
        true,
        12_345_678,
        Retention::Dynamic {
            min_days: 30,
            max_days: 365,
        },
    );
    let (ui_off, _dir_off) = test_state(
        &pool,
        "https://files.example.test",
        false,
        12_345_678,
        Retention::Dynamic {
            min_days: 30,
            max_days: 365,
        },
    );

    for (accept, expected_html) in cases {
        let mut builder = Request::builder().method(Method::GET).uri("/");
        if let Some(value) = accept {
            builder = builder.header(header::ACCEPT, value);
        }
        let resp = public_for_test(ui_on.clone())
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{accept:?}");
        assert_eq!(resp.headers()[header::VARY], "Accept", "{accept:?}");
        let expected_ct = if expected_html {
            "text/html; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            expected_ct,
            "{accept:?}"
        );
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
        assert_eq!(resp.headers()["x-robots-tag"], "noindex");
        if expected_html {
            assert_eq!(
                resp.headers()[header::CONTENT_SECURITY_POLICY],
                "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
            );
        } else {
            assert!(!resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
        }
    }

    // With UI disabled, even explicit text/html returns plain text instructions.
    let resp = public_for_test(ui_off)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(resp.headers()[header::VARY], "Accept");
    assert!(!resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    let body = String::from_utf8(
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("https://files.example.test"));
    assert!(body.contains("curl -F 'file=@example.pdf' https://files.example.test/"));
    assert!(body.contains("cmd | curl -F 'file=@-' https://files.example.test/"));
    assert!(body.contains("12345678"));
}

#[sqlx::test]
async fn home_instructions_and_retention_modes(pool: PgPool) {
    let cases = [
        (
            Retention::Dynamic {
                min_days: 7,
                max_days: 90,
            },
            "dynamic",
            "7",
            "90",
        ),
        (Retention::Fixed { days: 14 }, "fixed", "14", "14"),
        (Retention::Permanent, "permanent", "permanent", "expire"),
    ];

    for (retention, expected_mode, extra_a, extra_b) in cases {
        let (state, _dir) = test_state(&pool, "http://localhost:8080", true, 524_288, retention);
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(resp.headers()[header::VARY], "Accept");
        let text = String::from_utf8(
            to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("http://localhost:8080"), "{text}");
        assert!(text.contains("524288"), "{text}");
        assert!(
            text.contains("curl -F 'file=@example.pdf' http://localhost:8080/"),
            "{text}"
        );
        assert!(
            text.contains("cmd | curl -F 'file=@-' http://localhost:8080/"),
            "{text}"
        );
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains(expected_mode), "{text}");
        assert!(lower.contains(extra_a), "{text}");
        assert!(lower.contains(extra_b), "{text}");

        // HTML also reflects the retention description and curl commands.
        let html_resp = public_for_test(state)
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .header(header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            to_bytes(html_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let html_lower = html.to_ascii_lowercase();
        assert!(html_lower.contains(expected_mode), "{html}");
        assert!(html.contains("524288"), "{html}");
        assert!(html.contains("http://localhost:8080"), "{html}");
    }
}

#[sqlx::test]
async fn home_html_escapes_origin_and_has_accessible_form(pool: PgPool) {
    let evil_origin = "https://example.test/\"><script>alert(1)</script>";
    let (mut state, _dir) = test_state(
        &pool,
        "https://example.test",
        true,
        1024,
        Retention::Permanent,
    );
    let mut settings = (*state.settings).clone();
    settings.origin = evil_origin.into();
    state.settings = Arc::new(settings);
    let resp = public_for_test(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
            || html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
        "expected escaped script tag in HTML: {html}"
    );
    assert!(html.contains("method=\"POST\""));
    assert!(html.contains("action=\"/\""));
    assert!(html.contains("enctype=\"multipart/form-data\""));
    assert!(html.contains("name=\"file\""));
    assert!(html.contains("href=\"/assets/public.css\""));
    assert!(html.contains("src=\"/assets/upload.js\""));
    assert!(html.contains("role=\"status\""));
    assert!(html.contains("role=\"alert\""));
    // No remote URLs or inline scripts/styles.
    assert!(!html.contains("<style"));
    assert!(!html.contains("cdn."));
    assert!(!html.contains("fonts."));
}

#[sqlx::test]
async fn home_head_options_and_embedded_assets(pool: PgPool) {
    let (state, _dir) = test_state(
        &pool,
        "https://files.example.test",
        true,
        1024,
        Retention::Permanent,
    );

    let get_resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let head_resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status(), get_resp.status());
    assert_eq!(
        head_resp.headers()[header::CONTENT_TYPE],
        get_resp.headers()[header::CONTENT_TYPE]
    );
    assert_eq!(
        head_resp.headers()[header::VARY],
        get_resp.headers()[header::VARY]
    );
    assert_eq!(
        head_resp.headers()[header::CONTENT_LENGTH],
        get_resp.headers()[header::CONTENT_LENGTH]
    );
    assert_eq!(
        head_resp.headers()[header::CONTENT_SECURITY_POLICY],
        get_resp.headers()[header::CONTENT_SECURITY_POLICY]
    );
    let head_body = to_bytes(head_resp.into_body(), usize::MAX).await.unwrap();
    assert!(head_body.is_empty());

    let opt_resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        opt_resp.status() == StatusCode::NO_CONTENT || opt_resp.status() == StatusCode::OK,
        "unexpected OPTIONS status: {}",
        opt_resp.status()
    );
    let allow = opt_resp.headers()[header::ALLOW].to_str().unwrap();
    for m in ["GET", "HEAD", "POST", "OPTIONS"] {
        assert!(allow.contains(m), "Allow missing {m}: {allow}");
    }

    // Embedded static assets only; no traversal.
    for (path, expected_ct) in [
        ("/assets/public.css", "text/css; charset=utf-8"),
        ("/assets/upload.js", "text/javascript; charset=utf-8"),
    ] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(resp.headers()[header::CONTENT_TYPE], expected_ct, "{path}");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-cache");
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(!bytes.is_empty(), "{path}");
    }

    for bad in [
        "/assets/missing.css",
        "/assets/../Cargo.toml",
        "/assets/%2e%2e/Cargo.toml",
        "/assets/",
    ] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(bad)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{bad}");
    }

    // Internal routes remain 404 on public listener.
    for path in ["/healthz", "/readyz", "/metrics", "/admin"] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[sqlx::test]
async fn root_method_not_allowed_headers_and_negotiation(pool: PgPool) {
    let (state, _dir) = test_state(
        &pool,
        "https://files.example.test",
        true,
        1024,
        Retention::Permanent,
    );

    for method in [Method::DELETE, Method::PUT, Method::PATCH] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(
            resp.headers()[header::ALLOW],
            "GET, HEAD, POST, OPTIONS",
            "{method}"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
        assert_eq!(resp.headers()["x-robots-tag"], "noindex");
        assert_eq!(resp.headers()[header::VARY], "Accept");
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
    }

    let html_405 = public_for_test(state)
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_405.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        html_405.headers()[header::ALLOW],
        "GET, HEAD, POST, OPTIONS"
    );
    assert_eq!(html_405.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        html_405.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(
        html_405.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    );
}

#[sqlx::test]
async fn plain_instructions_include_url_line_when_fetch_enabled(pool: PgPool) {
    let (mut state, _dir) = test_state(
        &pool,
        "https://files.example.test",
        false,
        1024,
        Retention::Permanent,
    );

    let off = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let off_body =
        String::from_utf8(to_bytes(off.into_body(), 4096).await.unwrap().to_vec()).unwrap();
    assert!(!off_body.contains("url="), "{off_body}");

    let mut fetch = (*state.fetch).clone();
    fetch.enabled = true;
    state.fetch = Arc::new(fetch);

    let on = public_for_test(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let on_body =
        String::from_utf8(to_bytes(on.into_body(), 4096).await.unwrap().to_vec()).unwrap();
    assert!(
        on_body.contains("Authorization: Bearer <token>")
            && on_body.contains("url=https://example.org/file"),
        "{on_body}"
    );
}
