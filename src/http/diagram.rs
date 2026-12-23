use askama::Template;
use axum::{
    body::Body,
    extract::State,
    http::{StatusCode, header},
    response::Response,
};

use super::super::PublicState;

pub const MAX_DIAGRAM_BYTES: usize = 64 * 1024;

const DIAGRAM_HOST_JS: &[u8] = include_bytes!("../../assets/diagram.js");
const DIAGRAM_FRAME_JS: &[u8] = include_bytes!("../../assets/diagram-frame.js");
const MERMAID_MIN_JS: &[u8] = include_bytes!("../../assets/vendor/mermaid/mermaid.min.js");

#[derive(Template)]
#[template(path = "diagram.html")]
struct DiagramFrameTemplate<'a> {
    origin: &'a str,
    nonce: &'a str,
}

/// Returns `true` only when `source` is non-empty, strictly within
/// `MAX_DIAGRAM_BYTES`, and contains no Mermaid `%%{...}%%` directives or
/// leading YAML frontmatter that could attempt to override renderer security
/// settings.
pub fn eligible(source: &str) -> bool {
    if source.trim().is_empty() || source.len() > MAX_DIAGRAM_BYTES {
        return false;
    }
    !contains_directive(source)
}

fn contains_directive(source: &str) -> bool {
    // Reject leading YAML frontmatter (`---` on the first non-empty line,
    // allowing an optional UTF-8 BOM).
    let trimmed = source.trim_start_matches('\u{feff}').trim_start();
    if let Some(first_line) = trimmed.lines().next()
        && first_line.trim_end() == "---"
    {
        return true;
    }

    // Reject `%%{` directives even with horizontal whitespace between `%%` and `{`.
    let bytes = source.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'%' && bytes[i + 1] == b'%' {
            let mut j = i + 2;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'{' {
                return true;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    false
}

fn generate_nonce() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("CSPRNG failure generating CSP nonce");
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub async fn host_js() -> Response {
    static_js(DIAGRAM_HOST_JS)
}

pub async fn frame_js() -> Response {
    static_js(DIAGRAM_FRAME_JS)
}

pub async fn mermaid_js() -> Response {
    static_js(MERMAID_MIN_JS)
}

fn static_js(bytes: &'static [u8]) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/javascript; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, bytes.len().to_string())
        .body(Body::from(bytes))
        .expect("valid diagram asset response")
}

/// Serve the dedicated opaque-origin iframe document for Mermaid rendering.
/// Because the embedding `<iframe sandbox="allow-scripts">` has an opaque
/// origin (`null`), its `script-src` explicitly allows only the two pinned
/// same-service script URLs under the configured origin with a fresh per-response
/// nonce. Never emits an `ETag`.
pub async fn frame_html(State(state): State<PublicState>) -> Response {
    let origin = state.settings.origin.trim_end_matches('/');
    let nonce = generate_nonce();
    let html = match (DiagramFrameTemplate {
        origin,
        nonce: &nonce,
    })
    .render()
    {
        Ok(html) => html,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(header::CACHE_CONTROL, "no-store")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'self'",
                )
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header("referrer-policy", "no-referrer")
                .header("x-robots-tag", "noindex")
                .body(Body::empty())
                .expect("valid frame error response");
        }
    };

    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}' {origin}/assets/vendor/mermaid/mermaid.min.js {origin}/assets/diagram-frame.js; style-src 'nonce-{nonce}'; style-src-attr 'unsafe-inline'; img-src 'none'; font-src 'none'; connect-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'"
    );
    let content_len = html.len();

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .header("origin-agent-cluster", "?1")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(Body::from(html))
        .expect("valid diagram frame response")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::{StatusCode, header};
    use sqlx::PgPool;

    use super::*;
    use crate::config::{PublicSettings, StorageSettings};

    #[test]
    fn eligible_enforces_exact_64_kib_limit_and_non_empty() {
        assert!(!eligible(""));
        assert!(!eligible("   \n\t  "));

        let prefix = "flowchart LR\n  A --> B\n  %% ";
        let exact = format!("{prefix}{}", "x".repeat(MAX_DIAGRAM_BYTES - prefix.len()));
        assert_eq!(exact.len(), MAX_DIAGRAM_BYTES);
        assert!(eligible(&exact));

        let one_over = format!("{exact}x");
        assert_eq!(one_over.len(), MAX_DIAGRAM_BYTES + 1);
        assert!(!eligible(&one_over));

        // Multi-byte UTF-8 boundary check: "é" is 2 bytes.
        let mut utf8_exact = "flowchart LR\n  A --> B\n  %% ".to_owned();
        let rem = MAX_DIAGRAM_BYTES - utf8_exact.len();
        assert_eq!(rem % 2, 0);
        utf8_exact.push_str(&"é".repeat(rem / 2));
        assert_eq!(utf8_exact.len(), MAX_DIAGRAM_BYTES);
        assert!(eligible(&utf8_exact));

        let mut utf8_over = utf8_exact;
        utf8_over.push('x');
        assert_eq!(utf8_over.len(), MAX_DIAGRAM_BYTES + 1);
        assert!(!eligible(&utf8_over));
    }

    #[test]
    fn eligible_rejects_directives_and_frontmatter_but_allows_comments_and_edges() {
        assert!(eligible("flowchart LR\n  %% plain comment\n  A --- B\n"));
        assert!(eligible("sequenceDiagram\n  Alice->>Bob: 100% done\n"));
        assert!(!eligible(
            "%%{init:{\"securityLevel\":\"loose\"}}%%\nflowchart LR\n  A --> B\n"
        ));
        assert!(!eligible(
            "%%%{init:{\"securityLevel\":\"loose\"}}%%\nflowchart LR\n  A --> B\n"
        ));
        assert!(!eligible(
            "%%%%%  {init:{\"securityLevel\":\"loose\"}}%%\nflowchart LR\n  A --> B\n"
        ));
        assert!(!eligible(
            "%%  {init:{\"themeCSS\":\"body{}\"}}%%\nflowchart LR\n  A --> B\n"
        ));
        assert!(!eligible("%%{\n  config: { securityLevel: loose }\n}%%\n"));
        assert!(!eligible(
            "---\nconfig:\n  securityLevel: loose\n---\nflowchart LR\n  A --> B\n"
        ));
        assert!(!eligible(
            "\u{feff}\n---\nconfig:\n  securityLevel: loose\n---\nflowchart LR\n  A --> B\n"
        ));
    }

    #[sqlx::test]
    async fn frame_html_sets_dedicated_strict_csp_and_no_etag(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let settings = PublicSettings {
            origin: "https://files.example.test".into(),
            ui: true,
            max_bytes: 1024 * 1024,
            retention: zero_host::retention::Retention::default(),
            storage: StorageSettings::Local {
                root: data,
                scratch: dir.path().join("scratch"),
            },
        };
        let state = PublicState {
            catalog: settings.catalog(pool).unwrap(),
            settings: Arc::new(settings),
        };

        let r1 = frame_html(State(state.clone())).await;
        let r2 = frame_html(State(state)).await;
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r2.status(), StatusCode::OK);
        assert!(r1.headers().get(header::ETAG).is_none());
        assert_eq!(r1.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(r1.headers()["origin-agent-cluster"], "?1");
        assert_eq!(r1.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(r1.headers()["referrer-policy"], "no-referrer");
        assert_eq!(r1.headers()["x-robots-tag"], "noindex");

        let csp1 = r1.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        let csp2 = r2.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert_ne!(csp1, csp2, "nonce must vary per response");
        assert!(csp1.starts_with("default-src 'none'; "));
        assert!(csp1.contains("https://files.example.test/assets/vendor/mermaid/mermaid.min.js"));
        assert!(csp1.contains("https://files.example.test/assets/diagram-frame.js"));
        assert!(csp1.contains("img-src 'none'"));
        assert!(csp1.contains("font-src 'none'"));
        assert!(csp1.contains("connect-src 'none'"));
        assert!(csp1.contains("object-src 'none'"));
        assert!(csp1.contains("form-action 'none'"));
        assert!(csp1.contains("base-uri 'none'"));
        assert!(csp1.contains("frame-ancestors 'self'"));
    }

    #[tokio::test]
    async fn markdown_and_standalone_diagram_rendering_escape_and_gate_hosts() {
        use std::time::{Duration, Instant};

        use super::super::text;

        let deadline = Instant::now() + Duration::from_secs(2);

        // Standalone valid diagram escapes source and enables isolated host.
        let valid_mmd = "flowchart LR\n  A[<script>x</script>] --> B[ok]\n";
        let rendered =
            text::render_diagram_with_limits(valid_mmd, text::MAX_OUTPUT_BYTES, deadline)
                .await
                .unwrap();
        assert_eq!(rendered.kind(), text::TextKind::Diagram);
        assert!(rendered.has_diagram());
        assert!(!rendered.as_html().contains("<script>"));
        assert!(rendered.as_html().contains("&lt;script&gt;"));

        // Standalone directive diagram disables host and keeps escaped fallback.
        let directive_mmd = "%%{init:{\"securityLevel\":\"loose\"}}%%\nflowchart LR\n  A --> B\n";
        let rendered_dir =
            text::render_diagram_with_limits(directive_mmd, text::MAX_OUTPUT_BYTES, deadline)
                .await
                .unwrap();
        assert!(!rendered_dir.has_diagram());

        // Markdown with eligible fenced mermaid block enables host and escapes content.
        let md_ok = "# Title\n\n```mermaid\nflowchart LR\n  A[<b>1</b>] --> B[2]\n```\n";
        let md_safe = text::render_markdown_with_limits(md_ok, text::MAX_OUTPUT_BYTES, deadline)
            .await
            .unwrap();
        assert!(md_safe.has_diagram());
        assert!(md_safe.as_html().contains("data-diagram-host"));
        assert!(!md_safe.as_html().contains("<b>1</b>"));
        assert!(md_safe.as_html().contains("&lt;b&gt;1&lt;/b&gt;"));

        // Markdown with directive fenced mermaid block disables host.
        let md_bad =
            "```mermaid\n%%{init:{\"securityLevel\":\"loose\"}}%%\nflowchart LR\n  A --> B\n```\n";
        let md_bad_safe =
            text::render_markdown_with_limits(md_bad, text::MAX_OUTPUT_BYTES, deadline)
                .await
                .unwrap();
        assert!(!md_bad_safe.has_diagram());
        assert!(!md_bad_safe.as_html().contains("data-diagram-host"));

        // Markdown with 65,537-byte fenced mermaid block disables host.
        let big_src = format!(
            "flowchart LR\n  A --> B\n  %% {}",
            "z".repeat(MAX_DIAGRAM_BYTES + 1 - "flowchart LR\n  A --> B\n  %% ".len())
        );
        assert_eq!(big_src.len(), MAX_DIAGRAM_BYTES + 1);
        let md_big = format!("```mermaid\n{big_src}\n```\n");
        let md_big_safe =
            text::render_markdown_with_limits(&md_big, text::MAX_OUTPUT_BYTES, deadline)
                .await
                .unwrap();
        assert!(!md_big_safe.has_diagram());
        assert!(!md_big_safe.as_html().contains("data-diagram-host"));
    }
}
