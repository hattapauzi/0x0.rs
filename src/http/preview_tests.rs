use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use object_store::{ClientOptions, RetryConfig, aws::AmazonS3Builder};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zero_host::{
    catalog::{ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Limits, Link, MediaFacts},
    retention::Retention,
    storage::Store,
};

use crate::{
    config::{PublicSettings, StorageSettings},
    http::{
        PublicState,
        files::{
            preview::{self, Representation},
            text::{self, PreviewError, TextKind},
        },
        public_for_test,
    },
};

fn test_settings(root: std::path::PathBuf, scratch: std::path::PathBuf) -> Arc<PublicSettings> {
    Arc::new(PublicSettings {
        origin: "http://127.0.0.1:8080".into(),
        ui: true,
        max_bytes: 536_870_912,
        retention: Retention::default(),
        storage: StorageSettings::Local { root, scratch },
    })
}

async fn setup_catalog(pool: &PgPool) -> (tempfile::TempDir, Catalog, Arc<PublicSettings>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let settings = test_settings(root, dir.path().join("scratch"));
    (dir, catalog, settings)
}

async fn publish_with_facts(
    catalog: &Catalog,
    bytes: Vec<u8>,
    filename: &str,
    ext: &str,
    facts: FileFacts,
) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from(bytes))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    catalog
        .publish_inspected(
            staged,
            CanonicalName::new(filename, ext),
            facts,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap()
}

fn verified_text_facts() -> FileFacts {
    FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    }
}

fn extract_csp_nonce(csp: &str) -> String {
    let marker = "'nonce-";
    let start = csp
        .find(marker)
        .unwrap_or_else(|| panic!("missing nonce in CSP: {csp}"))
        + marker.len();
    let end = csp[start..]
        .find('\'')
        .unwrap_or_else(|| panic!("unterminated nonce in CSP: {csp}"));
    csp[start..start + end].to_owned()
}

#[sqlx::test]
async fn preview_choose_enforces_verified_text_and_safe_extensions(pool: PgPool) {
    let (_dir, catalog, _settings) = setup_catalog(&pool).await;

    let cases: Vec<(&[u8], &str, &str, FileFacts, Representation)> = vec![
        (
            b"hello world",
            "note.txt",
            ".txt",
            verified_text_facts(),
            Representation::Text,
        ),
        (
            b"hello world",
            "NOTE.TXT",
            ".TXT",
            verified_text_facts(),
            Representation::Text,
        ),
        (
            b"hello world",
            "README",
            "",
            verified_text_facts(),
            Representation::Text,
        ),
        (
            b"# Title\n",
            "readme.md",
            ".md",
            verified_text_facts(),
            Representation::Markdown,
        ),
        (
            b"# Title\n",
            "DOC.MARKDOWN",
            ".MARKDOWN",
            verified_text_facts(),
            Representation::Markdown,
        ),
        (
            b"a,b\n1,2\n",
            "data.csv",
            ".csv",
            verified_text_facts(),
            Representation::Csv,
        ),
        // Active markup/document/script/style/feed extensions stay attachments even with ByteClass::Text.
        (
            b"hello",
            "page.html",
            ".html",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "page.HTM",
            ".HTM",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "page.xhtml",
            ".xhtml",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "img.svg",
            ".svg",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "img.svgz",
            ".svgz",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "doc.xml",
            ".xml",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "style.css",
            ".css",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "app.js",
            ".js",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "app.mjs",
            ".mjs",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "app.cjs",
            ".cjs",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "app.ts",
            ".ts",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "script.sh",
            ".sh",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "feed.rss",
            ".rss",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "feed.atom",
            ".atom",
            verified_text_facts(),
            Representation::Attachment,
        ),
        (
            b"hello",
            "doc.pdf",
            ".pdf",
            verified_text_facts(),
            Representation::Attachment,
        ),
        // Disguised HTML/SVG/XML/PDF/Binary with .txt/.md/.csv stay attachments.
        (
            b"<html><script>alert(1)</script></html>",
            "evil.txt",
            ".txt",
            FileFacts {
                kind: ByteKind::Text,
                class: ByteClass::Format("html".into()),
                revision: Some(1),
                media: None,
            },
            Representation::Attachment,
        ),
        (
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
            "evil.md",
            ".md",
            FileFacts {
                kind: ByteKind::Text,
                class: ByteClass::Format("svg".into()),
                revision: Some(1),
                media: None,
            },
            Representation::Attachment,
        ),
        (
            b"<?xml version='1.0'?><x/>",
            "evil.csv",
            ".csv",
            FileFacts {
                kind: ByteKind::Text,
                class: ByteClass::Format("xml".into()),
                revision: Some(1),
                media: None,
            },
            Representation::Attachment,
        ),
        (
            b"%PDF-1.7\n",
            "evil.txt",
            ".txt",
            FileFacts {
                kind: ByteKind::Binary,
                class: ByteClass::Format("pdf".into()),
                revision: Some(1),
                media: None,
            },
            Representation::Attachment,
        ),
        (
            b"\x00\x01\x02\x03",
            "bin.txt",
            ".txt",
            FileFacts {
                kind: ByteKind::Binary,
                class: ByteClass::Binary,
                revision: Some(1),
                media: None,
            },
            Representation::Attachment,
        ),
    ];

    for (idx, (bytes, name, ext, facts, expected)) in cases.into_iter().enumerate() {
        let mut unique = bytes.to_vec();
        unique.extend_from_slice(format!("\n#case-{idx}").as_bytes());
        let link = publish_with_facts(&catalog, unique, name, ext, facts).await;
        let path = format!("{}{}", link.id, link.extension);
        let resolved = catalog.resolve(&path).await.unwrap();
        assert_eq!(preview::choose(&resolved), expected, "case {idx}: {name}");
    }

    // Legacy record (no generation_facts) with .txt is ALWAYS Attachment.
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"legacy plain"))]).boxed())
        .await
        .unwrap();
    let legacy_link = catalog
        .publish(
            staged,
            CanonicalName::new("legacy.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    let legacy_resolved = catalog
        .resolve(&format!("{}{}", legacy_link.id, legacy_link.extension))
        .await
        .unwrap();
    assert_eq!(
        preview::choose(&legacy_resolved),
        Representation::Attachment
    );
}

#[sqlx::test]
async fn text_boundary_input_output_and_invalid_utf8(pool: PgPool) {
    let (_dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    // 1. Exact 2 MiB plain ASCII input renders HTML preview.
    let exact_in = vec![b'a'; text::MAX_INPUT_BYTES];
    let link_ok = publish_with_facts(
        &catalog,
        exact_in,
        "exact2m.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let resp_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link_ok.id, link_ok.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert!(
        resp_ok.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(resp_ok.headers().get(header::ETAG).is_none());

    // 2. 2 MiB + 1 byte falls back to attachment download.
    let over_in = vec![b'b'; text::MAX_INPUT_BYTES + 1];
    let link_over = publish_with_facts(
        &catalog,
        over_in,
        "over2m.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let resolved_over = catalog
        .resolve(&format!("{}{}", link_over.id, link_over.extension))
        .await
        .unwrap();
    assert_eq!(
        text::render(&resolved_over, &catalog).await,
        Err(PreviewError::TooLarge)
    );
    let resp_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link_over.id, link_over.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_over.status(), StatusCode::OK);
    assert_eq!(
        resp_over.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert!(
        resp_over.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(
        resp_over.headers()[header::CONTENT_SECURITY_POLICY],
        "sandbox; default-src 'none'"
    );
    assert_eq!(
        resp_over.headers()[header::CONTENT_LENGTH],
        (text::MAX_INPUT_BYTES + 1).to_string()
    );

    // HEAD on oversized file matches fallback attachment headers with empty body.
    let head_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/{}{}", link_over.id, link_over.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_over.status(), StatusCode::OK);
    assert_eq!(
        head_over.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(
        head_over.headers()[header::CONTENT_LENGTH],
        (text::MAX_INPUT_BYTES + 1).to_string()
    );
    assert!(
        to_bytes(head_over.into_body(), usize::MAX)
            .await
            .unwrap()
            .is_empty()
    );

    // 3. Exact 8 MiB escaped output (2 MiB of '<' -> 8 MiB of '&lt;') renders!
    let exact_out = vec![b'<'; text::MAX_INPUT_BYTES];
    let link_out_ok = publish_with_facts(
        &catalog,
        exact_out,
        "exact8m.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let resolved_out_ok = catalog
        .resolve(&format!("{}{}", link_out_ok.id, link_out_ok.extension))
        .await
        .unwrap();
    let safe_exact = text::render(&resolved_out_ok, &catalog).await.unwrap();
    assert_eq!(safe_exact.kind(), TextKind::Plain);
    assert_eq!(safe_exact.as_html().len(), text::MAX_OUTPUT_BYTES);

    // 4. 8 MiB + 1 byte output (1_398_101 * '"' -> 8_388_606 + "abc" -> 8_388_609) falls back to attachment!
    let mut over_out = vec![b'"'; 1_398_101];
    over_out.extend_from_slice(b"abc");
    assert!(over_out.len() < text::MAX_INPUT_BYTES);
    let link_out_over = publish_with_facts(
        &catalog,
        over_out,
        "over8m.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let resolved_out_over = catalog
        .resolve(&format!("{}{}", link_out_over.id, link_out_over.extension))
        .await
        .unwrap();
    assert_eq!(
        text::render(&resolved_out_over, &catalog).await,
        Err(PreviewError::TooLarge)
    );
    let resp_out_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link_out_over.id, link_out_over.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_out_over.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert!(
        resp_out_over.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );

    // 5. Invalid UTF-8 marked as verified ByteClass::Text falls back to attachment.
    let invalid_utf8 = vec![0xff, 0xfe, 0x80, b'h', b'i'];
    let link_utf8 = publish_with_facts(
        &catalog,
        invalid_utf8,
        "badutf8.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let resolved_utf8 = catalog
        .resolve(&format!("{}{}", link_utf8.id, link_utf8.extension))
        .await
        .unwrap();
    assert_eq!(
        text::render(&resolved_utf8, &catalog).await,
        Err(PreviewError::InvalidUtf8)
    );
    let resp_utf8 = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link_utf8.id, link_utf8.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_utf8.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert!(
        resp_utf8.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
}

#[tokio::test]
async fn text_boundary_markdown_sanitization_and_budget() {
    let deadline = Instant::now() + Duration::from_secs(2);
    let md = "\
# Heading

| Col A | Col B |
| ----- | ----- |
| 1     | 2     |

<script>alert('block')</script>

Inline <script>alert('inline')</script> and <img src=x onerror=alert(1)> and <iframe src=\"https://evil.example\"></iframe> and <object data=\"x\"></object> and <embed src=\"x\"> and <form action=\"https://evil.example\"><input></form> and <style>body{display:none}</style>.

![remote alt](https://evil.example/tracker.png)

[js](javascript:alert(1))
[js-ent](&#106;avascript:alert(1))
[js-tab](java\tscript:alert(1))
[vbs](vbscript:msgbox(1))
[data](data:text/html,<script>alert(1)</script>)
[proto-rel](//evil.example/x)
[rel](/relative/path)
[ok-https](https://example.com/a?b=1&c=2)
[ok-http](http://example.com)
[ok-mail](mailto:user@example.com)
[ok-frag](#heading)
";
    let safe = text::render_markdown_with_limits(md, text::MAX_OUTPUT_BYTES, deadline)
        .await
        .unwrap();
    assert_eq!(safe.kind(), TextKind::Markdown);
    let html = safe.as_html();

    // Tables and headings render.
    assert!(html.contains("<h1>Heading</h1>"), "missing heading: {html}");
    assert!(html.contains("<table>"), "missing table: {html}");
    assert!(html.contains("<th>Col A</th>"), "missing th: {html}");
    assert!(html.contains("<td>1</td>"), "missing td: {html}");

    // Raw HTML, scripts, iframes, objects, embeds, forms, styles, remote images stripped.
    let lower = html.to_ascii_lowercase();
    for forbidden in [
        "<script",
        "<iframe",
        "<object",
        "<embed",
        "<form",
        "<input",
        "<style",
        "<img",
        "onerror=",
        "evil.example",
        "javascript:",
        "vbscript:",
        "data:",
        "href=\"//",
        "href=\"/relative",
    ] {
        assert!(
            !lower.contains(forbidden),
            "found forbidden {forbidden:?} in: {html}"
        );
    }

    assert!(
        !lower.contains("alert('inline')"),
        "inline script text should be dropped: {html}"
    );
    assert!(
        !lower.contains("alert('block')"),
        "block script text should be dropped: {html}"
    );

    // Alt text for stripped image is preserved safely without the URL.
    assert!(html.contains("remote alt"), "missing alt text: {html}");

    // Allowed URL schemes render with safe rel attribute.
    assert!(html.contains("href=\"https://example.com/a?b=1&amp;c=2\""));
    assert!(html.contains("href=\"http://example.com\""));
    assert!(html.contains("href=\"mailto:user@example.com\""));
    assert!(html.contains("href=\"#heading\""));
    assert!(html.contains("rel=\"nofollow noopener noreferrer\""));

    // Markdown output cap exact and one-over.
    let exact = text::render_markdown_with_limits("hello", "<p>hello</p>\n".len(), deadline)
        .await
        .expect("exact output cap should succeed");
    assert_eq!(exact.as_html(), "<p>hello</p>\n");
    assert_eq!(
        text::render_markdown_with_limits("hello", "<p>hello</p>\n".len() - 1, deadline).await,
        Err(PreviewError::TooLarge)
    );

    // Plain output cap exact and one-over.
    let plain_exact = text::render_plain_with_limits("<a>", "&lt;a&gt;".len(), deadline)
        .await
        .unwrap();
    assert_eq!(plain_exact.as_html(), "&lt;a&gt;");
    assert_eq!(
        text::render_plain_with_limits("<a>", "&lt;a&gt;".len() - 1, deadline).await,
        Err(PreviewError::TooLarge)
    );

    // Cooperative timeout checked immediately on elapsed deadline.
    let expired = Instant::now() - Duration::from_millis(1);
    assert_eq!(
        text::render_markdown_with_limits("# hi\n\nparagraph", text::MAX_OUTPUT_BYTES, expired)
            .await,
        Err(PreviewError::Timeout)
    );
    assert_eq!(
        text::render_plain_with_limits("hello", text::MAX_OUTPUT_BYTES, expired).await,
        Err(PreviewError::Timeout)
    );
}

#[tokio::test]
async fn markdown_raw_html_does_not_desync_tag_state() {
    let deadline = Instant::now() + Duration::from_secs(2);

    // 1. Raw <script> opened inside a link and closed after: <a> must close cleanly
    // and trailing paragraph must render normally.
    let link_case = "[a <script>](https://example.com) b </script>\n\nafter-link";
    let link_html = text::render_markdown_with_limits(link_case, text::MAX_OUTPUT_BYTES, deadline)
        .await
        .unwrap();
    let lh = link_html.as_html();
    assert!(lh.contains("<a href=\"https://example.com\""), "{lh}");
    assert!(lh.contains("</a>"), "unclosed <a> in: {lh}");
    assert!(lh.contains("<p>after-link</p>"), "lost trailing text: {lh}");
    assert!(!lh.to_ascii_lowercase().contains("<script"), "{lh}");

    // 2. Raw <script> opened inside an image alt and closed after: image_depth must
    // return to 0 so trailing content is not swallowed.
    let img_case = "![alt <script>](https://evil.example/x)</script>\n\nafter-image";
    let img_html = text::render_markdown_with_limits(img_case, text::MAX_OUTPUT_BYTES, deadline)
        .await
        .unwrap();
    let ih = img_html.as_html();
    assert!(!ih.to_ascii_lowercase().contains("<img"), "{ih}");
    assert!(!ih.to_ascii_lowercase().contains("<script"), "{ih}");
    assert!(!ih.contains("evil.example"), "{ih}");
    assert!(
        ih.contains("<p>after-image</p>"),
        "swallowed trailing text: {ih}"
    );

    // 3. Raw <script> opened inside a table cell and closed after: <table>/<thead>/<tbody>/<th>
    // must all close cleanly and trailing content must render normally.
    let table_case = "| <script> | 2 |\n| - | - |\n| 1 | 2 |\n</script>\n\nafter-table";
    let table_html =
        text::render_markdown_with_limits(table_case, text::MAX_OUTPUT_BYTES, deadline)
            .await
            .unwrap();
    let th = table_html.as_html();
    assert!(!th.to_ascii_lowercase().contains("<script"), "{th}");
    assert_eq!(
        th.matches("<table>").count(),
        th.matches("</table>").count(),
        "{th}"
    );
    assert_eq!(
        th.matches("<thead>").count(),
        th.matches("</thead>").count(),
        "{th}"
    );
    assert_eq!(
        th.matches("<tbody>").count(),
        th.matches("</tbody>").count(),
        "{th}"
    );
    assert_eq!(
        th.matches("<tr>").count(),
        th.matches("</tr>").count(),
        "{th}"
    );
    assert_eq!(
        th.matches("<th>").count(),
        th.matches("</th>").count(),
        "{th}"
    );
    assert_eq!(
        th.matches("<td>").count(),
        th.matches("</td>").count(),
        "{th}"
    );
    assert!(
        th.contains("<p>after-table</p>"),
        "lost trailing text: {th}"
    );
}

#[sqlx::test]
async fn preview_csp_nonce_no_304_head_and_filename_escaping(pool: PgPool) {
    let (_dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    let evil_name = "<script>alert(\"name\")</script>.txt";
    let link = publish_with_facts(
        &catalog,
        b"hello <script>alert('body')</script>".to_vec(),
        evil_name,
        ".txt",
        verified_text_facts(),
    )
    .await;
    let uri = format!("/{}{}", link.id, link.extension);

    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let csp1 = r1.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    let nonce1 = extract_csp_nonce(&csp1);
    assert!(csp1.starts_with("default-src 'none'; "));
    assert!(csp1.contains(&format!("style-src 'self' 'nonce-{nonce1}'")));
    assert!(csp1.contains(&format!("script-src 'self' 'nonce-{nonce1}'")));
    assert!(csp1.contains("img-src 'self'"));
    assert!(csp1.contains("media-src 'self'"));
    assert!(csp1.contains("object-src 'none'"));
    assert!(csp1.contains("base-uri 'none'"));
    assert!(csp1.contains("form-action 'none'"));
    assert!(csp1.contains("connect-src 'none'"));
    assert!(csp1.contains("frame-ancestors 'none'"));
    assert!(r1.headers().get(header::ETAG).is_none());
    assert_eq!(r1.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(r1.headers()["referrer-policy"], "no-referrer");
    assert_eq!(r1.headers()["x-robots-tag"], "noindex");
    let body1 = to_bytes(r1.into_body(), usize::MAX).await.unwrap();
    let html1 = std::str::from_utf8(&body1).unwrap();
    assert!(html1.contains(&format!("nonce=\"{nonce1}\"")));
    assert!(html1.contains(&format!("/download/{}{}", link.id, link.extension)));
    assert!(!html1.contains("<script>"), "unescaped script tag: {html1}");
    assert!(
        html1.contains("&lt;script&gt;alert(&#34;name&#34;)&lt;/script&gt;.txt")
            || html1.contains("&lt;script&gt;alert(&quot;name&quot;)&lt;/script&gt;.txt")
            || html1.contains("&#60;script&#62;alert(&#34;name&#34;)&#60;/script&#62;.txt"),
        "expected escaped filename in HTML: {html1}"
    );
    assert!(html1.contains("hello &lt;script&gt;alert(&#39;body&#39;)&lt;/script&gt;"));
    let style_start = html1.find(&format!("<style nonce=\"{nonce1}\">")).unwrap();
    let style_end = html1[style_start..].find("</style>").unwrap() + style_start;
    let style_block = &html1[style_start..style_end];
    assert!(
        !style_block.contains("&gt;") && !style_block.contains("&lt;"),
        "style block must not be HTML-escaped: {style_block}"
    );

    // Second request gets a fresh nonce and never returns 304 even with If-None-Match: *.
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&uri)
                .header(header::IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let nonce2 = extract_csp_nonce(
        r2.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap(),
    );
    assert_ne!(nonce1, nonce2);
    assert!(r2.headers().get(header::ETAG).is_none());

    // HEAD returns matching status, Content-Type, CSP, non-zero Content-Length, and empty body.
    let head = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(&uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        head.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert!(head.headers().get(header::ETAG).is_none());
    let head_len: usize = head.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(head_len, html1.len());
    let head_body = to_bytes(head.into_body(), usize::MAX).await.unwrap();
    assert!(head_body.is_empty());

    // Canonical Markdown preview renders sanitized article HTML with strict CSP and no ETag.
    let md_link = publish_with_facts(
        &catalog,
        b"# Hi\n\n| A | B |\n| - | - |\n| 1 | 2 |\n\n<script>x()</script>\n\n![alt](https://evil.example/a.png)\n".to_vec(),
        "doc.md",
        ".md",
        verified_text_facts(),
    )
    .await;
    let md_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", md_link.id, md_link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(md_resp.status(), StatusCode::OK);
    assert_eq!(
        md_resp.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert!(md_resp.headers().get(header::ETAG).is_none());
    let md_body = to_bytes(md_resp.into_body(), usize::MAX).await.unwrap();
    let md_html = std::str::from_utf8(&md_body).unwrap();
    assert!(md_html.contains("<article class=\"preview-markdown\">"));
    assert!(md_html.contains("<table>"));
    assert!(!md_html.contains("<script>"));
    assert!(!md_html.contains("<img"));
    assert!(!md_html.contains("evil.example"));
}

/// A format inspection names only so that it needs an NSFW score is served as before.
#[sqlx::test]
async fn pictures_without_a_served_format_remain_attachments(pool: PgPool) {
    let (_dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));
    let mut bitmap = b"BM".to_vec();
    bitmap.resize(14, 0);
    bitmap.extend_from_slice(&40u32.to_le_bytes());
    bitmap.resize(70, 0);

    for ext in [".txt", ".bmp"] {
        let staged = catalog
            .stage(stream::iter([Ok(Bytes::from(bitmap.clone()))]).boxed())
            .await
            .unwrap();
        let facts = catalog.inspect(&staged).await.unwrap();
        assert_eq!(facts.class, ByteClass::Format("bmp".into()));
        let link = catalog
            .publish_inspected(
                staged,
                CanonicalName::new("picture", ext),
                facts,
                Retention::Fixed { days: 1 },
            )
            .await
            .unwrap();
        let get = |prefix: &str| {
            let request = Request::builder()
                .uri(format!("{prefix}/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        };
        for prefix in ["", "/download"] {
            let resp = get(prefix).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{prefix} {ext}");
            assert_eq!(
                resp.headers()[header::CONTENT_TYPE],
                "application/octet-stream"
            );
            assert!(
                resp.headers()[header::CONTENT_DISPOSITION]
                    .to_str()
                    .unwrap()
                    .starts_with("attachment;")
            );
            assert_eq!(
                resp.headers()[header::CONTENT_SECURITY_POLICY],
                "sandbox; default-src 'none'"
            );
        }
        assert_eq!(get("/raw").await.unwrap().status(), StatusCode::NOT_FOUND);
    }
}

#[sqlx::test]
async fn disguised_active_documents_remain_attachments_on_both_routes(pool: PgPool) {
    let (_dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    let cases: &[(&[u8], &str, &str, FileFacts)] = &[
        (
            b"<html><script>alert(1)</script></html>",
            "page.txt",
            ".txt",
            FileFacts {
                kind: ByteKind::Text,
                class: ByteClass::Format("html".into()),
                revision: Some(1),
                media: None,
            },
        ),
        (
            b"<svg onload=alert(1)/>",
            "pic.md",
            ".md",
            FileFacts {
                kind: ByteKind::Text,
                class: ByteClass::Format("svg".into()),
                revision: Some(1),
                media: None,
            },
        ),
        (
            b"%PDF-1.7\n1 0 obj<<>>endobj\n",
            "doc.txt",
            ".txt",
            FileFacts {
                kind: ByteKind::Binary,
                class: ByteClass::Format("pdf".into()),
                revision: Some(1),
                media: None,
            },
        ),
        (b"alert(1)", "evil.js", ".js", verified_text_facts()),
        (
            b"body{color:red}",
            "evil.css",
            ".css",
            verified_text_facts(),
        ),
        (
            b"<svg/>",
            "evil.svgz",
            ".svgz",
            FileFacts {
                kind: ByteKind::Binary,
                class: ByteClass::Binary,
                revision: Some(1),
                media: None,
            },
        ),
    ];

    for (bytes, name, ext, facts) in cases {
        let link = publish_with_facts(&catalog, bytes.to_vec(), name, ext, facts.clone()).await;
        for prefix in ["", "/download"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("{prefix}/{}{}", link.id, link.extension))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{prefix} {name}");
            assert_eq!(
                resp.headers()[header::CONTENT_TYPE],
                "application/octet-stream",
                "{prefix} {name}"
            );
            assert!(
                resp.headers()[header::CONTENT_DISPOSITION]
                    .to_str()
                    .unwrap()
                    .starts_with("attachment;"),
                "{prefix} {name}"
            );
            assert_eq!(
                resp.headers()[header::CONTENT_SECURITY_POLICY],
                "sandbox; default-src 'none'",
                "{prefix} {name}"
            );
        }
    }
}

#[tokio::test]
async fn multibyte_utf8_over_yield_interval_does_not_panic() {
    let deadline = Instant::now() + Duration::from_secs(5);
    for ch in ['é', '日', '😀'] {
        let input: String = std::iter::repeat_n(ch, 70_000).collect();
        let plain = text::render_plain_with_limits(&input, text::MAX_OUTPUT_BYTES, deadline)
            .await
            .expect("plain multibyte render");
        assert_eq!(plain.as_html(), input);

        let md = text::render_markdown_with_limits(&input, text::MAX_OUTPUT_BYTES, deadline)
            .await
            .expect("markdown multibyte render");
        assert_eq!(md.as_html(), format!("<p>{input}</p>\n"));
    }
}

#[sqlx::test]
async fn slow_stream_hits_cooperative_budget_and_falls_back(pool: PgPool) {
    let payload = b"hello slow world";
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
    let s3_server = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |req: Request<Body>| async move {
            if req.method() == Method::HEAD {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, payload.len().to_string())
                    .header(header::ETAG, "\"mock-etag\"")
                    .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                    .body(Body::empty())
                    .unwrap();
            }
            let content_range = format!("bytes 0-{}/{}", payload.len() - 1, payload.len());
            let slow = stream::unfold(0u8, move |step| async move {
                match step {
                    0 => {
                        tokio::time::sleep(Duration::from_millis(2300)).await;
                        Some((Ok::<Bytes, std::io::Error>(Bytes::from_static(payload)), 1))
                    }
                    _ => None,
                }
            });
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_LENGTH, payload.len().to_string())
                .header(header::CONTENT_RANGE, content_range)
                .header(header::ETAG, "\"mock-etag\"")
                .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                .body(Body::from_stream(slow))
                .unwrap()
        }));
        axum::serve(s3_listener, app).await.unwrap();
    });

    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(&endpoint)
            .with_bucket_name("test-bucket")
            .with_disable_bulk_delete(true)
            .with_region("us-east-1")
            .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(5)))
            .with_allow_http(true)
            .with_skip_signature(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            }),
    )
    .unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    let generation = uuid::Uuid::new_v4();
    let digest = [9u8; 32];
    let id = "d".repeat(64);
    sqlx::query("INSERT INTO fhost.payloads (digest, size, kind) VALUES ($1, $2, 'text')")
        .bind(digest.as_slice())
        .bind(payload.len() as i64)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
    )
    .bind(generation)
    .bind(digest.as_slice())
    .bind(payload.len() as i64)
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
        .bind(generation)
        .bind(digest.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
         VALUES ($1, 1, 'text', 'text')",
    )
    .bind(generation)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.links (id, extension, digest, canonical_name, state)
         VALUES ($1, '.txt', $2, 'slow.txt', 'active')",
    )
    .bind(&id)
    .bind(digest.as_slice())
    .execute(&pool)
    .await
    .unwrap();

    let resolved = catalog.resolve(&format!("{id}.txt")).await.unwrap();
    assert_eq!(
        text::render(&resolved, &catalog).await,
        Err(PreviewError::Timeout)
    );
    s3_server.abort();
}

#[sqlx::test]
async fn render_reauthorizes_restricted_link(pool: PgPool) {
    let (_dir, catalog, _settings) = setup_catalog(&pool).await;
    let link = publish_with_facts(
        &catalog,
        b"secret".to_vec(),
        "secret.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let resolved = catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .unwrap();

    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1 AND extension = $2")
        .bind(&link.id)
        .bind(&link.extension)
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        text::render(&resolved, &catalog).await,
        Err(PreviewError::Restricted)
    );
}

#[sqlx::test]
async fn render_rechecks_auth_and_generation_after_streaming(pool: PgPool) {
    use tokio::sync::Notify;

    let mut slow = 0;
    let mut cases = std::collections::VecDeque::from([
        (
            ".txt",
            b"secret-plain".as_slice(),
            "restrict",
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ),
        (
            ".txt",
            b"secret-plain".as_slice(),
            "expire",
            StatusCode::NOT_FOUND,
        ),
        (
            ".txt",
            b"secret-plain".as_slice(),
            "replace",
            StatusCode::NOT_FOUND,
        ),
        (
            ".md",
            b"# secret-md\n".as_slice(),
            "restrict",
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ),
        (
            ".md",
            b"# secret-md\n".as_slice(),
            "expire",
            StatusCode::NOT_FOUND,
        ),
        (
            ".md",
            b"# secret-md\n".as_slice(),
            "replace",
            StatusCode::NOT_FOUND,
        ),
        (
            ".mmd",
            b"flowchart TD\nA-->B\n".as_slice(),
            "restrict",
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ),
        (
            ".mmd",
            b"flowchart TD\nA-->B\n".as_slice(),
            "expire",
            StatusCode::NOT_FOUND,
        ),
        (
            ".mmd",
            b"flowchart TD\nA-->B\n".as_slice(),
            "replace",
            StatusCode::NOT_FOUND,
        ),
    ]);
    while let Some(case) = cases.pop_front() {
        let (ext, payload, mutation, expected_status) = case;
        let mid_stream = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let mid_srv = Arc::clone(&mid_stream);
        let res_srv = Arc::clone(&resume);

        let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
        let s3_server = tokio::spawn(async move {
            let app = Router::new().fallback(any(move |req: Request<Body>| {
                let mid = Arc::clone(&mid_srv);
                let res = Arc::clone(&res_srv);
                async move {
                    if req.method() == Method::HEAD {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, payload.len().to_string())
                            .header(header::ETAG, "\"mock-etag\"")
                            .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                            .body(Body::empty())
                            .unwrap();
                    }
                    let split = payload.len() / 2;
                    let content_range = format!("bytes 0-{}/{}", payload.len() - 1, payload.len());
                    let body = stream::unfold(0u8, move |step| {
                        let mid = Arc::clone(&mid);
                        let res = Arc::clone(&res);
                        async move {
                            match step {
                                0 => Some((
                                    Ok::<Bytes, std::io::Error>(Bytes::from_static(
                                        &payload[..split],
                                    )),
                                    1,
                                )),
                                1 => {
                                    mid.notify_one();
                                    res.notified().await;
                                    Some((
                                        Ok::<Bytes, std::io::Error>(Bytes::from_static(
                                            &payload[split..],
                                        )),
                                        2,
                                    ))
                                }
                                _ => None,
                            }
                        }
                    });
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from_stream(body))
                        .unwrap()
                }
            }));
            axum::serve(s3_listener, app).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Store::s3(
            AmazonS3Builder::new()
                .with_endpoint(&endpoint)
                .with_bucket_name("test-bucket")
                .with_disable_bulk_delete(true)
                .with_region("us-east-1")
                .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(5)))
                .with_allow_http(true)
                .with_skip_signature(true)
                .with_retry(RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                }),
        )
        .unwrap();
        let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        let settings = test_settings(dir.path().join("data"), dir.path().join("scratch"));
        let app = public_for_test(PublicState::for_test(catalog, settings));

        let generation = uuid::Uuid::new_v4();
        let mut hasher_id = uuid::Uuid::new_v4().simple().to_string();
        hasher_id.push_str(&uuid::Uuid::new_v4().simple().to_string());
        let id = hasher_id;
        let digest = *uuid::Uuid::new_v4().as_bytes();
        let mut digest32 = [0u8; 32];
        digest32[..16].copy_from_slice(&digest);
        digest32[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        sqlx::query("INSERT INTO fhost.payloads (digest, size, kind) VALUES ($1, $2, 'text')")
            .bind(digest32.as_slice())
            .bind(payload.len() as i64)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
        )
        .bind(generation)
        .bind(digest32.as_slice())
        .bind(payload.len() as i64)
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
            .bind(generation)
            .bind(digest32.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
             VALUES ($1, 1, 'text', 'text')",
        )
        .bind(generation)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO fhost.links (id, extension, digest, canonical_name, state)
             VALUES ($1, $2, $3, 'doc' || $2, 'active')",
        )
        .bind(&id)
        .bind(ext)
        .bind(digest32.as_slice())
        .execute(&pool)
        .await
        .unwrap();

        let uri = format!("/{id}{ext}");
        let started = std::time::Instant::now();
        let req_task = tokio::spawn(async move {
            app.oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        });

        // Wait deterministically until the stream has paused mid-body.
        tokio::time::timeout(Duration::from_secs(5), mid_stream.notified())
            .await
            .expect("stream never paused mid-body");

        match mutation {
            "restrict" => {
                sqlx::query(
                    "UPDATE fhost.links SET restricted = true WHERE id = $1 AND extension = $2",
                )
                .bind(&id)
                .bind(ext)
                .execute(&pool)
                .await
                .unwrap();
            }
            "expire" => {
                sqlx::query(
                    "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1 AND extension = $2",
                )
                .bind(&id)
                .bind(ext)
                .execute(&pool)
                .await
                .unwrap();
            }
            "replace" => {
                let new_gen = uuid::Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
                     VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
                )
                .bind(new_gen)
                .bind(digest32.as_slice())
                .bind(payload.len() as i64)
                .bind(uuid::Uuid::new_v4())
                .execute(&pool)
                .await
                .unwrap();
                sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
                    .bind(new_gen)
                    .bind(digest32.as_slice())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }

        // Past its budget the render gives up before the mutation, so the case proves nothing.
        if started.elapsed() >= text::RENDER_BUDGET {
            slow += 1;
            assert!(slow < 10, "the machine is too slow for this test");
            req_task.abort();
            s3_server.abort();
            cases.push_back(case);
            continue;
        }

        resume.notify_one();
        let resp = req_task.await.unwrap();
        assert_eq!(
            resp.status(),
            expected_status,
            "ext={ext} mutation={mutation}"
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body_str = String::from_utf8_lossy(&body);
        assert!(
            !body_str.contains("secret-plain")
                && !body_str.contains("secret-md")
                && !body_str.contains("A-->B"),
            "leaked rendered content for ext={ext} mutation={mutation}: {body_str}"
        );
        s3_server.abort();
    }
}

#[sqlx::test]
async fn media_html_shell_verifies_backing_object(pool: PgPool) {
    let (dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    let png_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("png".into()),
        revision: Some(1),
        media: Some(zero_host::catalog::MediaFacts::Image {
            width: 1,
            height: 1,
        }),
    };
    let link = publish_with_facts(
        &catalog,
        b"fake-png-bytes-for-shell".to_vec(),
        "pic.png",
        ".png",
        png_facts,
    )
    .await;
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let obj_path = dir.path().join("data").join(&key);

    // Healthy backing object returns 200 HTML shell.
    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(
        ok.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );

    // Size mismatch returns 500 Internal Server Error.
    std::fs::write(&obj_path, b"short").unwrap();
    let mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Confirmed absent backing object returns 404 Not Found.
    std::fs::remove_file(&obj_path).unwrap();
    let absent = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(absent.status(), StatusCode::NOT_FOUND);
    assert_eq!(absent.headers()[header::CACHE_CONTROL], "no-store");
}

#[sqlx::test]
async fn denial_matrix_preview_fallback_and_shells(pool: PgPool) {
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    let payload = [
        0xff, 0xfe, 0x80, b'S', b'E', b'C', b'R', b'E', b'T', b'_', b'B', b'A', b'D', b'_', b'U',
        b'T', b'F', b'8',
    ];
    let head_entered = Arc::new(Notify::new());
    let head_resume = Arc::new(Notify::new());
    let pause_head = Arc::new(AtomicBool::new(false));
    let get_entered = Arc::new(Notify::new());
    let get_resume = Arc::new(Notify::new());
    let pause_get = Arc::new(AtomicBool::new(false));

    let hent = Arc::clone(&head_entered);
    let hres = Arc::clone(&head_resume);
    let phead = Arc::clone(&pause_head);
    let gent = Arc::clone(&get_entered);
    let gres = Arc::clone(&get_resume);
    let pget = Arc::clone(&pause_get);

    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
    let s3_server = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |req: Request<Body>| {
            let hent = Arc::clone(&hent);
            let hres = Arc::clone(&hres);
            let phead = Arc::clone(&phead);
            let gent = Arc::clone(&gent);
            let gres = Arc::clone(&gres);
            let pget = Arc::clone(&pget);
            async move {
                if req.method() == Method::HEAD {
                    if phead.swap(false, Ordering::SeqCst) {
                        hent.notify_one();
                        hres.notified().await;
                    }
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::empty())
                        .unwrap();
                }
                if pget.swap(false, Ordering::SeqCst) {
                    gent.notify_one();
                    gres.notified().await;
                }
                let content_range = format!("bytes 0-{}/{}", payload.len() - 1, payload.len());
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_LENGTH, payload.len().to_string())
                    .header(header::CONTENT_RANGE, content_range)
                    .header(header::ETAG, "\"mock-etag\"")
                    .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                    .body(Body::from(payload.to_vec()))
                    .unwrap()
            }
        }));
        axum::serve(s3_listener, app).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(&endpoint)
            .with_bucket_name("test-bucket")
            .with_disable_bulk_delete(true)
            .with_region("us-east-1")
            .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(5)))
            .with_allow_http(true)
            .with_skip_signature(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            }),
    )
    .unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let settings = test_settings(dir.path().join("data"), dir.path().join("scratch"));
    let app = public_for_test(PublicState::for_test(catalog, settings));
    let other_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();

    let generation = uuid::Uuid::new_v4();
    let id = "e".repeat(64);
    let digest = [11u8; 32];
    sqlx::query("INSERT INTO fhost.payloads (digest, size, kind) VALUES ($1, $2, 'text')")
        .bind(digest.as_slice())
        .bind(payload.len() as i64)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
    )
    .bind(generation)
    .bind(digest.as_slice())
    .bind(payload.len() as i64)
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
        .bind(generation)
        .bind(digest.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
         VALUES ($1, 1, 'text', 'text')",
    )
    .bind(generation)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.links (id, extension, digest, canonical_name, state)
         VALUES ($1, '.txt', $2, 'bad.txt', 'active')",
    )
    .bind(&id)
    .bind(digest.as_slice())
    .execute(&pool)
    .await
    .unwrap();

    // Invalid UTF-8 .txt falls back to attachment: pause on the fallback verify_resolved HEAD
    // (after text::render's open_resolved GET has read the invalid UTF-8 bytes) -> must return 451!
    let app_c = app.clone();
    let uri = format!("/{id}.txt");
    let pause_head_c = Arc::clone(&pause_head);
    let task = tokio::spawn(async move {
        app_c
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    // Wait for text::render's GET to read the invalid UTF-8 bytes, then arm pause_head for fallback verify_resolved.
    pause_get.store(true, Ordering::SeqCst);
    let _ = tokio::time::timeout(Duration::from_secs(5), get_entered.notified()).await;
    pause_head_c.store(true, Ordering::SeqCst);
    get_resume.notify_one();

    tokio::time::timeout(Duration::from_secs(5), head_entered.notified())
        .await
        .expect("fallback HEAD never paused");
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&id)
        .execute(&other_pool)
        .await
        .unwrap();
    head_resume.notify_one();
    let resp = task.await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    assert!(resp.headers().get(header::ETAG).is_none());

    s3_server.abort();
}

async fn ask(app: &Router, method: Method, uri: &str, agent: &str) -> (StatusCode, Response) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::USER_AGENT, agent)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    (response.status(), response)
}

#[sqlx::test]
async fn short_links_carry_a_preview_and_lead_to_the_long_link(pool: PgPool) {
    const CHAT: &str = "WhatsApp/2.23.20.0";
    let (_dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));
    let text = |bytes: &str, name: &str, ext: &str| {
        let (catalog, bytes) = (catalog.clone(), bytes.as_bytes().to_vec());
        let (name, ext) = (name.to_owned(), ext.to_owned());
        async move { publish_with_facts(&catalog, bytes, &name, &ext, verified_text_facts()).await }
    };
    let html = async |link: &Link| {
        let (status, response) =
            ask(&app, Method::GET, &format!("/{}", link.short_name()), CHAT).await;
        assert_eq!(status, StatusCode::OK);
        for (name, value) in [
            ("cache-control", "no-store"),
            ("vary", "User-Agent"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("x-robots-tag", "noindex"),
            ("content-type", "text/html; charset=utf-8"),
        ] {
            assert_eq!(response.headers()[name], value);
        }
        let body = to_bytes(response.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    };

    // The type is lower case whatever the name says, and `csv` is no data route here.
    for (name, ext, kind, icon) in [
        ("Note.TXT", ".TXT", "txt", "text"),
        ("t.csv", ".csv", "csv", "sheet"),
        ("x.raw", ".raw", "raw", "file"),
        ("x.api", ".api", "api", "file"),
        ("x.tar.gz", ".tar.gz", "tar.gz", "archive"),
    ] {
        let link = text("a,b\n1,2\n", name, ext).await;
        let code = link.short_code.clone().unwrap();
        assert_eq!(link.short_name(), format!("{kind}/{code}"));
        let long = format!("/{}{ext}", link.id);
        let page = html(&link).await;
        assert!(page.contains(&format!(r#"http-equiv="refresh" content="0;url={long}""#)));
        assert!(
            page.contains(&format!(r#"og:title" content="{name}""#)),
            "{page}"
        );
        let about = format!(r#"og:description" content="{} · 8 B""#, kind.to_uppercase());
        assert!(page.contains(&about), "{page}");
        assert!(
            page.contains(&format!(
                r#"og:image" content="http://127.0.0.1:8080/assets/types/{icon}.png""#
            )) && page.contains(r#"twitter:card" content="summary""#),
            "{page}"
        );
        // Nothing says which long link it is but the way there.
        assert!(!page.contains("og:url"));
        for agent in ["curl/8.24.0", "Wget/1.25", "Wget2/2.2"] {
            for method in [Method::GET, Method::HEAD] {
                let (status, response) = ask(&app, method, &format!("/{kind}/{code}"), agent).await;
                assert_eq!(status, StatusCode::FOUND);
                assert_eq!(response.headers()[header::LOCATION], long.as_str());
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
        }
        // Only the right type, spelled as it was given out.
        for wrong in [
            format!("/bin/{code}"),
            format!("/{}/{code}", kind.to_uppercase()),
        ] {
            assert_eq!(
                ask(&app, Method::GET, &wrong, CHAT).await.0,
                StatusCode::NOT_FOUND
            );
        }
        assert_eq!(
            ask(&app, Method::POST, &format!("/{kind}/{code}"), CHAT)
                .await
                .0,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
    assert_eq!(
        ask(&app, Method::GET, "/txt/AAAAAAAAAAA", CHAT).await.0,
        StatusCode::NOT_FOUND
    );

    // A name cannot leave its attribute.
    let hostile = text("x", r#"a"><script>x</script>.txt"#, ".txt").await;
    let page = html(&hostile).await;
    assert!(
        !page.contains("<script") && !page.contains(r#"a"><"#),
        "{page}"
    );

    let mut facts = verified_text_facts();
    facts.kind = ByteKind::Binary;
    facts.class = ByteClass::Format("mp4".into());
    facts.media = Some(MediaFacts::Video {
        width: 1080,
        height: 1920,
        duration_ms: Some(69_000),
    });
    let video = publish_with_facts(&catalog, b"\0video".to_vec(), "v.mp4", ".mp4", facts).await;
    let page = html(&video).await;
    for tag in [
        r#"og:description" content="6 B · 1:09 · 1080×1920""#.to_owned(),
        format!(
            r#"og:video" content="http://127.0.0.1:8080/raw/{}.mp4""#,
            video.id
        ),
        format!(
            r#"og:image" content="http://127.0.0.1:8080/thumb/{}.mp4/poster.jpg""#,
            video.id
        ),
    ] {
        assert!(page.contains(&tag), "{tag}: {page}");
    }

    // The same file keeps its code, and an older link gets one when it is uploaded again.
    let first = text("same", "same.txt", ".txt").await;
    let same = text("same", "same.txt", ".txt").await;
    assert_eq!(
        (same.id, &same.short_code),
        (first.id.clone(), &first.short_code)
    );
    assert_ne!(
        text("same", "other.txt", ".txt").await.short_code,
        first.short_code
    );
    sqlx::query("UPDATE fhost.links SET short_code = NULL WHERE id = $1")
        .bind(&first.id)
        .execute(&pool)
        .await
        .unwrap();
    let old = catalog.resolve(&format!("{}.txt", first.id)).await.unwrap();
    assert_eq!(old.link.short_name(), format!("{}.txt", first.id));
    let again = text("same", "same.txt", ".txt").await;
    assert_eq!(again.id, first.id);
    assert!(again.short_code.is_some());

    // It ends with its long link, and a block outlasts the expiry.
    for (change, expected) in [
        (
            "expires_at = clock_timestamp() - interval '1 second'",
            StatusCode::NOT_FOUND,
        ),
        (
            "restricted = true",
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ),
    ] {
        sqlx::query(&format!("UPDATE fhost.links SET {change} WHERE id = $1"))
            .bind(&again.id)
            .execute(&pool)
            .await
            .unwrap();
        for agent in [CHAT, "curl/8"] {
            let (status, _) = ask(
                &app,
                Method::GET,
                &format!("/{}", again.short_name()),
                agent,
            )
            .await;
            assert_eq!(status, expected, "{change}");
        }
    }
}

#[sqlx::test]
async fn pdfs_open_in_the_browser_and_have_a_picture_either_way(pool: PgPool) {
    let (_dir, catalog, settings) = setup_catalog(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));
    let facts = || FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("pdf".into()),
        revision: Some(1),
        media: None,
    };
    let bytes = b"%PDF-1.4 broken".to_vec();
    let pdf = publish_with_facts(&catalog, bytes.clone(), "Plan.pdf", ".pdf", facts()).await;
    let get = async |uri: String, name: header::HeaderName, value: &str| {
        let request = Request::builder()
            .uri(uri)
            .header(name, value)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    };
    let long = format!("/{}.pdf", pdf.id);

    let whole = get(long.clone(), header::ACCEPT, "*/*").await;
    assert_eq!(whole.status(), StatusCode::OK);
    assert_eq!(whole.headers()[header::CONTENT_TYPE], "application/pdf");
    let disposition = whole.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap();
    assert!(disposition.starts_with("inline;") && disposition.contains("Plan.pdf"));
    assert_eq!(whole.headers()[header::ACCEPT_RANGES], "bytes");
    let csp = whole.headers()[header::CONTENT_SECURITY_POLICY].clone();
    assert!(!csp.to_str().unwrap().contains("sandbox"));
    let etag = whole.headers()[header::ETAG].to_str().unwrap().to_owned();

    let unchanged = get(long.clone(), header::IF_NONE_MATCH, &etag).await;
    assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(unchanged.headers()[header::CONTENT_SECURITY_POLICY], csp);
    let part = get(long.clone(), header::RANGE, "bytes=1-3").await;
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.headers()[header::CONTENT_TYPE], "application/pdf");
    assert_eq!(&to_bytes(part.into_body(), 99).await.unwrap()[..], b"PDF");

    let download = get(format!("/download{long}"), header::ACCEPT, "*/*").await;
    assert_eq!(
        download.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    // A PDF by its bytes alone stays a download.
    let other = publish_with_facts(&catalog, bytes, "Plan.bin", ".bin", facts()).await;
    let plain = get(format!("/{}.bin", other.id), header::ACCEPT, "*/*").await;
    assert_eq!(
        plain.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );

    // No page can be drawn of this one, so its picture is the one for all PDFs.
    let picture = get(
        format!("/thumb/{}.pdf/poster.jpg", pdf.id),
        header::ACCEPT,
        "*/*",
    )
    .await;
    assert_eq!(picture.status(), StatusCode::OK);
    assert_eq!(picture.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(picture.headers()[header::CACHE_CONTROL], "no-store");

    for (pages, about) in [(1, "PDF · 15 B · 1 page"), (25, "PDF · 15 B · 25 pages")] {
        catalog.save_pages(&pdf, pages).await.unwrap();
        let (_, response) = ask(&app, Method::GET, &format!("/{}", pdf.short_name()), "x").await;
        let page = to_bytes(response.into_body(), 1 << 16).await.unwrap();
        let page = String::from_utf8(page.to_vec()).unwrap();
        for tag in [
            format!(r#"og:description" content="{about}""#),
            format!(
                r#"og:image" content="http://127.0.0.1:8080/thumb/{}.pdf/poster.jpg""#,
                pdf.id
            ),
        ] {
            assert!(page.contains(&tag), "{tag}: {page}");
        }
    }

    let (_, response) = ask(&app, Method::GET, &format!("/{}", other.short_name()), "x").await;
    let page = to_bytes(response.into_body(), 1 << 16).await.unwrap();
    let page = String::from_utf8(page.to_vec()).unwrap();
    assert!(
        page.contains(r#"og:description" content="BIN · 15 B""#),
        "{page}"
    );

    for (name, status) in [
        ("pdf.png", StatusCode::OK),
        ("pdf", StatusCode::NOT_FOUND),
        ("..%2Fgrid.js", StatusCode::NOT_FOUND),
    ] {
        let found = get(format!("/assets/types/{name}"), header::ACCEPT, "*/*").await;
        assert_eq!(found.status(), status, "{name}");
    }
}
