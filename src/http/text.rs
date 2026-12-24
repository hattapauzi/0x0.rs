use std::time::{Duration, Instant};

use futures_util::StreamExt;
use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};
use zero_host::{
    catalog::{Catalog, Error as CatalogError, Resolved},
    storage::{ByteStream, StoreError},
};

use super::{
    diagram,
    preview::{self, Representation},
};

pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const RENDER_BUDGET: Duration = Duration::from_secs(2);

const YIELD_INTERVAL_BYTES: usize = 64 * 1024;
const YIELD_INTERVAL_EVENTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKind {
    Plain,
    Markdown,
    Diagram,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeText {
    kind: TextKind,
    html: String,
    has_diagram: bool,
}

impl SafeText {
    pub fn kind(&self) -> TextKind {
        self.kind
    }

    pub fn as_html(&self) -> &str {
        &self.html
    }

    pub fn has_diagram(&self) -> bool {
        self.has_diagram
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewError {
    TooLarge,
    Timeout,
    InvalidUtf8,
    Unsupported,
    Restricted,
    NotFound,
    Unavailable,
    Integrity,
}

pub async fn render(file: &Resolved, catalog: &Catalog) -> Result<SafeText, PreviewError> {
    let kind = match preview::choose(file) {
        Representation::Text => TextKind::Plain,
        Representation::Markdown => TextKind::Markdown,
        Representation::Diagram => TextKind::Diagram,
        Representation::Attachment
        | Representation::Csv
        | Representation::Raster
        | Representation::Video => return Err(PreviewError::Unsupported),
    };

    let deadline = Instant::now() + RENDER_BUDGET;

    // Avoid opening huge object streams unnecessarily while still reauthorizing
    // and confirming object existence/size before returning TooLarge.
    if file.size > MAX_INPUT_BYTES as u64 {
        catalog
            .verify_resolved(file)
            .await
            .map_err(map_catalog_error)?;
        return Err(PreviewError::TooLarge);
    }

    // Reauthorize pinned generation and stream bytes under the cooperative budget.
    let mut opened = catalog
        .open_resolved(file, None)
        .await
        .map_err(map_catalog_error)?;

    let input = read_bounded(&mut opened.stream, file.size, MAX_INPUT_BYTES, deadline).await?;

    let safe = match kind {
        TextKind::Plain => render_plain_with_limits(&input, MAX_OUTPUT_BYTES, deadline).await?,
        TextKind::Markdown => {
            render_markdown_with_limits(&input, MAX_OUTPUT_BYTES, deadline).await?
        }
        TextKind::Diagram => render_diagram_with_limits(&input, MAX_OUTPUT_BYTES, deadline).await?,
    };

    // Re-authorize and confirm the same generation immediately after rendering
    // so mid-stream restriction, expiry, or replacement never leaks derived HTML.
    catalog
        .verify_resolved(file)
        .await
        .map_err(map_catalog_error)?;

    Ok(safe)
}

fn map_catalog_error(err: CatalogError) -> PreviewError {
    match err {
        CatalogError::Restricted => PreviewError::Restricted,
        CatalogError::NotFound | CatalogError::Absent => PreviewError::NotFound,
        CatalogError::Unavailable
        | CatalogError::Conflict
        | CatalogError::Stale
        | CatalogError::Timeout
        | CatalogError::Unscanned => PreviewError::Unavailable,
        CatalogError::Integrity
        | CatalogError::Unsatisfiable { .. }
        | CatalogError::Empty
        | CatalogError::TooLarge
        | CatalogError::Input
        | CatalogError::InvalidPolicy => PreviewError::Integrity,
    }
}

async fn read_bounded(
    stream: &mut ByteStream,
    expected_size: u64,
    max_bytes: usize,
    deadline: Instant,
) -> Result<String, PreviewError> {
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(PreviewError::Timeout)?;

        let next = tokio::time::timeout(remaining, stream.next())
            .await
            .map_err(|_| PreviewError::Timeout)?;

        if Instant::now() >= deadline {
            return Err(PreviewError::Timeout);
        }

        match next {
            None => break,
            Some(Err(StoreError::Absent)) => return Err(PreviewError::NotFound),
            Some(Err(StoreError::Integrity)) => return Err(PreviewError::Integrity),
            Some(Err(_)) => return Err(PreviewError::Unavailable),
            Some(Ok(chunk)) => {
                let next_len = bytes
                    .len()
                    .checked_add(chunk.len())
                    .ok_or(PreviewError::TooLarge)?;
                if next_len > max_bytes {
                    return Err(PreviewError::TooLarge);
                }
                if next_len as u64 > expected_size {
                    return Err(PreviewError::Integrity);
                }
                bytes.extend_from_slice(&chunk);
            }
        }
    }

    if bytes.len() as u64 != expected_size {
        return Err(PreviewError::Integrity);
    }

    String::from_utf8(bytes).map_err(|_| PreviewError::InvalidUtf8)
}

struct BoundedOutput {
    buf: String,
    limit: usize,
    deadline: Instant,
    bytes_since_yield: usize,
}

impl BoundedOutput {
    fn new(limit: usize, deadline: Instant) -> Self {
        Self {
            buf: String::new(),
            limit,
            deadline,
            bytes_since_yield: 0,
        }
    }

    #[inline]
    fn check_deadline(&self) -> Result<(), PreviewError> {
        if Instant::now() >= self.deadline {
            return Err(PreviewError::Timeout);
        }
        Ok(())
    }

    fn push_str(&mut self, s: &str) -> Result<(), PreviewError> {
        self.check_deadline()?;
        if self
            .buf
            .len()
            .checked_add(s.len())
            .is_none_or(|n| n > self.limit)
        {
            return Err(PreviewError::TooLarge);
        }
        self.buf.push_str(s);
        self.bytes_since_yield = self.bytes_since_yield.saturating_add(s.len());
        Ok(())
    }

    async fn maybe_yield(&mut self) -> Result<(), PreviewError> {
        if self.bytes_since_yield >= YIELD_INTERVAL_BYTES {
            self.bytes_since_yield = 0;
            tokio::task::yield_now().await;
            self.check_deadline()?;
        }
        Ok(())
    }

    async fn push_escaped(&mut self, s: &str) -> Result<(), PreviewError> {
        self.check_deadline()?;
        let bytes = s.as_bytes();
        let mut last = 0;
        for (idx, &b) in bytes.iter().enumerate() {
            let esc = match b {
                b'&' => "&amp;",
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'"' => "&quot;",
                b'\'' => "&#39;",
                _ => {
                    if idx & 0x3fff == 0 {
                        self.check_deadline()?;
                    }
                    if idx - last >= YIELD_INTERVAL_BYTES && s.is_char_boundary(idx) {
                        self.push_str(&s[last..idx])?;
                        last = idx;
                        self.maybe_yield().await?;
                    }
                    continue;
                }
            };
            if last < idx {
                self.push_str(&s[last..idx])?;
            }
            self.push_str(esc)?;
            last = idx + 1;
            self.maybe_yield().await?;
        }
        if last < s.len() {
            self.push_str(&s[last..])?;
        }
        self.maybe_yield().await?;
        Ok(())
    }

    fn into_string(self) -> String {
        self.buf
    }
}

pub(crate) async fn render_plain_with_limits(
    input: &str,
    max_output: usize,
    deadline: Instant,
) -> Result<SafeText, PreviewError> {
    let mut out = BoundedOutput::new(max_output, deadline);
    out.push_escaped(input).await?;
    Ok(SafeText {
        kind: TextKind::Plain,
        html: out.into_string(),
        has_diagram: false,
    })
}

pub(crate) async fn render_diagram_with_limits(
    input: &str,
    max_output: usize,
    deadline: Instant,
) -> Result<SafeText, PreviewError> {
    let mut out = BoundedOutput::new(max_output, deadline);
    out.push_escaped(input).await?;
    let eligible = diagram::eligible(input);
    Ok(SafeText {
        kind: TextKind::Diagram,
        html: out.into_string(),
        has_diagram: eligible,
    })
}

enum EmittedTag {
    None,
    Close(&'static str),
    TableHead,
    Table,
    MermaidBlock,
}

fn is_mermaid_fence(kind: &CodeBlockKind<'_>) -> bool {
    match kind {
        CodeBlockKind::Fenced(info) => info
            .split_whitespace()
            .next()
            .is_some_and(|lang| lang.eq_ignore_ascii_case("mermaid")),
        CodeBlockKind::Indented => false,
    }
}

async fn flush_mermaid_block(
    out: &mut BoundedOutput,
    source: &str,
    has_diagram: &mut bool,
) -> Result<(), PreviewError> {
    if diagram::eligible(source) {
        *has_diagram = true;
        out.push_str(
            "<div class=\"diagram-host\" data-diagram-host><pre class=\"preview-text diagram-source\" data-diagram-source><code>",
        )?;
        out.push_escaped(source).await?;
        out.push_str("</code></pre></div>\n")?;
    } else {
        out.push_str("<pre class=\"preview-text diagram-source\"><code>")?;
        out.push_escaped(source).await?;
        out.push_str("</code></pre>\n")?;
    }
    Ok(())
}

#[derive(Default)]
struct TableState {
    emitted: bool,
    in_head: bool,
    body_open: bool,
}

pub(crate) async fn render_markdown_with_limits(
    input: &str,
    max_output: usize,
    deadline: Instant,
) -> Result<SafeText, PreviewError> {
    let mut out = BoundedOutput::new(max_output, deadline);
    out.check_deadline()?;

    let parser = Parser::new_ext(input, Options::ENABLE_TABLES);

    let mut image_depth: usize = 0;
    let mut metadata_depth: usize = 0;
    let mut html_block_depth: usize = 0;
    let mut raw_drop_stack: Vec<&'static str> = Vec::new();
    let mut open_tags: Vec<EmittedTag> = Vec::new();
    let mut table_stack: Vec<TableState> = Vec::new();
    let mut mermaid_block: Option<String> = None;
    let mut has_diagram = false;
    let mut events_since_yield: usize = 0;

    for event in parser {
        out.check_deadline()?;
        events_since_yield += 1;
        if events_since_yield >= YIELD_INTERVAL_EVENTS {
            events_since_yield = 0;
            tokio::task::yield_now().await;
            out.check_deadline()?;
        }

        let suppressed = metadata_depth > 0
            || html_block_depth > 0
            || !raw_drop_stack.is_empty()
            || image_depth > 0;

        match event {
            Event::Start(tag) => match tag {
                Tag::HtmlBlock => {
                    html_block_depth += 1;
                    open_tags.push(EmittedTag::None);
                }
                Tag::MetadataBlock(_) => {
                    metadata_depth += 1;
                    open_tags.push(EmittedTag::None);
                }
                Tag::Image { .. } => {
                    image_depth += 1;
                    open_tags.push(EmittedTag::None);
                }
                Tag::Table(_) => {
                    let emit = !suppressed;
                    if emit {
                        out.push_str("<table>\n")?;
                        open_tags.push(EmittedTag::Table);
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                    table_stack.push(TableState {
                        emitted: emit,
                        in_head: false,
                        body_open: false,
                    });
                }
                Tag::TableHead => {
                    let emit = !suppressed && table_stack.last().is_some_and(|t| t.emitted);
                    if emit {
                        out.push_str("<thead><tr>")?;
                        if let Some(table) = table_stack.last_mut() {
                            table.in_head = true;
                        }
                        open_tags.push(EmittedTag::TableHead);
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                }
                Tag::TableRow => {
                    let emit = !suppressed && table_stack.last().is_some_and(|t| t.emitted);
                    if emit {
                        out.push_str("<tr>")?;
                        open_tags.push(EmittedTag::Close("</tr>\n"));
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                }
                Tag::TableCell => {
                    let emit = !suppressed && table_stack.last().is_some_and(|t| t.emitted);
                    if emit {
                        if table_stack.last().is_some_and(|t| t.in_head) {
                            out.push_str("<th>")?;
                            open_tags.push(EmittedTag::Close("</th>"));
                        } else {
                            out.push_str("<td>")?;
                            open_tags.push(EmittedTag::Close("</td>"));
                        }
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                }
                Tag::Link { dest_url, .. } => {
                    if !suppressed && is_safe_link_url(&dest_url) {
                        out.push_str("<a href=\"")?;
                        out.push_escaped(&dest_url).await?;
                        out.push_str("\" rel=\"nofollow noopener noreferrer\">")?;
                        open_tags.push(EmittedTag::Close("</a>"));
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                }
                Tag::Paragraph => {
                    push_simple_tag(&mut out, &mut open_tags, !suppressed, "<p>", "</p>\n")?
                }
                Tag::Heading { level, .. } => {
                    if !suppressed {
                        let (open, close) = heading_tags(level);
                        out.push_str(open)?;
                        open_tags.push(EmittedTag::Close(close));
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                }
                Tag::BlockQuote(_) => push_simple_tag(
                    &mut out,
                    &mut open_tags,
                    !suppressed,
                    "<blockquote>\n",
                    "</blockquote>\n",
                )?,
                Tag::CodeBlock(kind) => {
                    if !suppressed && is_mermaid_fence(&kind) {
                        mermaid_block = Some(String::new());
                        open_tags.push(EmittedTag::MermaidBlock);
                    } else {
                        push_simple_tag(
                            &mut out,
                            &mut open_tags,
                            !suppressed,
                            "<pre><code>",
                            "</code></pre>\n",
                        )?;
                    }
                }
                Tag::List(None) => {
                    push_simple_tag(&mut out, &mut open_tags, !suppressed, "<ul>\n", "</ul>\n")?
                }
                Tag::List(Some(1)) => {
                    push_simple_tag(&mut out, &mut open_tags, !suppressed, "<ol>\n", "</ol>\n")?
                }
                Tag::List(Some(start)) => {
                    if !suppressed {
                        let s = format!("<ol start=\"{start}\">\n");
                        out.push_str(&s)?;
                        open_tags.push(EmittedTag::Close("</ol>\n"));
                    } else {
                        open_tags.push(EmittedTag::None);
                    }
                }
                Tag::Item => {
                    push_simple_tag(&mut out, &mut open_tags, !suppressed, "<li>", "</li>\n")?
                }
                Tag::Emphasis => {
                    push_simple_tag(&mut out, &mut open_tags, !suppressed, "<em>", "</em>")?
                }
                Tag::Strong => push_simple_tag(
                    &mut out,
                    &mut open_tags,
                    !suppressed,
                    "<strong>",
                    "</strong>",
                )?,
                Tag::Strikethrough => {
                    push_simple_tag(&mut out, &mut open_tags, !suppressed, "<s>", "</s>")?
                }
                Tag::FootnoteDefinition(_)
                | Tag::Superscript
                | Tag::Subscript
                | Tag::DefinitionList
                | Tag::DefinitionListTitle
                | Tag::DefinitionListDefinition => {
                    open_tags.push(EmittedTag::None);
                }
            },
            Event::End(tag_end) => {
                match tag_end {
                    TagEnd::HtmlBlock => html_block_depth = html_block_depth.saturating_sub(1),
                    TagEnd::MetadataBlock(_) => metadata_depth = metadata_depth.saturating_sub(1),
                    TagEnd::Image => image_depth = image_depth.saturating_sub(1),
                    _ => {}
                }
                // Always pop and close any tag that was actually emitted, even if
                // raw HTML suppression began mid-element.
                match open_tags.pop() {
                    Some(EmittedTag::Close(close)) => out.push_str(close)?,
                    Some(EmittedTag::TableHead) => {
                        if let Some(table) = table_stack.last_mut() {
                            table.in_head = false;
                            table.body_open = true;
                        }
                        out.push_str("</tr></thead>\n<tbody>\n")?;
                    }
                    Some(EmittedTag::Table) => {
                        let body_open = table_stack.pop().is_some_and(|t| t.body_open);
                        if body_open {
                            out.push_str("</tbody>\n</table>\n")?;
                        } else {
                            out.push_str("</table>\n")?;
                        }
                    }
                    Some(EmittedTag::MermaidBlock) => {
                        let buf = mermaid_block.take().unwrap_or_default();
                        flush_mermaid_block(&mut out, &buf, &mut has_diagram).await?;
                    }
                    Some(EmittedTag::None) | None => {
                        if matches!(tag_end, TagEnd::Table) {
                            let _ = table_stack.pop();
                        }
                    }
                }
            }
            Event::Html(_) => continue,
            Event::InlineHtml(raw) => {
                if metadata_depth == 0 && html_block_depth == 0 {
                    update_raw_drop_stack(&mut raw_drop_stack, &raw);
                }
            }
            Event::Text(text) => {
                if let Some(buf) = mermaid_block.as_mut() {
                    if buf
                        .len()
                        .checked_add(text.len())
                        .is_none_or(|n| n > MAX_INPUT_BYTES)
                    {
                        return Err(PreviewError::TooLarge);
                    }
                    buf.push_str(&text);
                } else if metadata_depth == 0 && html_block_depth == 0 && raw_drop_stack.is_empty()
                {
                    out.push_escaped(&text).await?;
                }
            }
            Event::Code(code) => {
                if metadata_depth == 0 && html_block_depth == 0 && raw_drop_stack.is_empty() {
                    if image_depth > 0 {
                        out.push_escaped(&code).await?;
                    } else {
                        out.push_str("<code>")?;
                        out.push_escaped(&code).await?;
                        out.push_str("</code>")?;
                    }
                }
            }
            Event::SoftBreak => {
                if metadata_depth == 0 && html_block_depth == 0 && raw_drop_stack.is_empty() {
                    out.push_str(if image_depth > 0 { " " } else { "\n" })?;
                }
            }
            Event::HardBreak => {
                if metadata_depth == 0 && html_block_depth == 0 && raw_drop_stack.is_empty() {
                    out.push_str(if image_depth > 0 { " " } else { "<br>\n" })?;
                }
            }
            Event::Rule => {
                if !suppressed {
                    out.push_str("<hr>\n")?;
                }
            }
            Event::TaskListMarker(checked) => {
                if !suppressed {
                    out.push_str(if checked { "[x] " } else { "[ ] " })?;
                }
            }
            Event::InlineMath(_) | Event::DisplayMath(_) | Event::FootnoteReference(_) => {}
        }
    }

    // Unwind any still-open emitted tags at EOF for guaranteed balanced markup.
    while let Some(tag) = open_tags.pop() {
        match tag {
            EmittedTag::Close(close) => out.push_str(close)?,
            EmittedTag::TableHead => {
                if let Some(table) = table_stack.last_mut() {
                    table.in_head = false;
                    table.body_open = true;
                }
                out.push_str("</tr></thead>\n<tbody>\n")?;
            }
            EmittedTag::Table => {
                let body_open = table_stack.pop().is_some_and(|t| t.body_open);
                if body_open {
                    out.push_str("</tbody>\n</table>\n")?;
                } else {
                    out.push_str("</table>\n")?;
                }
            }
            EmittedTag::MermaidBlock => {
                let buf = mermaid_block.take().unwrap_or_default();
                flush_mermaid_block(&mut out, &buf, &mut has_diagram).await?;
            }
            EmittedTag::None => {}
        }
    }

    Ok(SafeText {
        kind: TextKind::Markdown,
        html: out.into_string(),
        has_diagram,
    })
}

fn push_simple_tag(
    out: &mut BoundedOutput,
    open_tags: &mut Vec<EmittedTag>,
    emit: bool,
    open: &str,
    close: &'static str,
) -> Result<(), PreviewError> {
    if emit {
        out.push_str(open)?;
        open_tags.push(EmittedTag::Close(close));
    } else {
        open_tags.push(EmittedTag::None);
    }
    Ok(())
}

fn heading_tags(level: pulldown_cmark::HeadingLevel) -> (&'static str, &'static str) {
    match level {
        pulldown_cmark::HeadingLevel::H1 => ("<h1>", "</h1>\n"),
        pulldown_cmark::HeadingLevel::H2 => ("<h2>", "</h2>\n"),
        pulldown_cmark::HeadingLevel::H3 => ("<h3>", "</h3>\n"),
        pulldown_cmark::HeadingLevel::H4 => ("<h4>", "</h4>\n"),
        pulldown_cmark::HeadingLevel::H5 => ("<h5>", "</h5>\n"),
        pulldown_cmark::HeadingLevel::H6 => ("<h6>", "</h6>\n"),
    }
}

fn update_raw_drop_stack(stack: &mut Vec<&'static str>, raw: &str) {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return;
    };
    if let Some(closing) = inner.strip_prefix('/') {
        let name = closing
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if let Some(pos) = stack.iter().rposition(|t| name.eq_ignore_ascii_case(t)) {
            stack.truncate(pos);
        }
        return;
    }
    if inner.ends_with('/') {
        return;
    }
    let name = inner
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("");
    let tag = match name.to_ascii_lowercase().as_str() {
        "script" => "script",
        "style" => "style",
        "iframe" => "iframe",
        "object" => "object",
        "noscript" => "noscript",
        "template" => "template",
        "svg" => "svg",
        "math" => "math",
        _ => return,
    };
    stack.push(tag);
}

fn is_safe_link_url(url: &str) -> bool {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    if url.starts_with('#') {
        return true;
    }
    if url.starts_with("//") {
        return false;
    }
    let Some((scheme, rest)) = url.split_once(':') else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        let Some(after_slashes) = rest.strip_prefix("//") else {
            return false;
        };
        let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
        !authority.is_empty()
    } else if scheme.eq_ignore_ascii_case("mailto") {
        !rest.is_empty()
    } else {
        false
    }
}
