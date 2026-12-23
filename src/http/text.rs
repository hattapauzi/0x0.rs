use std::time::{Duration, Instant};

use futures_util::StreamExt;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use zero_host::{
    catalog::{Catalog, Error as CatalogError, Resolved},
    storage::{ByteStream, StoreError},
};

use super::preview::{self, Representation};

pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const RENDER_BUDGET: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKind {
    Plain,
    Markdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeText {
    kind: TextKind,
    html: String,
}

impl SafeText {
    pub fn kind(&self) -> TextKind {
        self.kind
    }

    pub fn as_html(&self) -> &str {
        &self.html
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

    match kind {
        TextKind::Plain => render_plain_with_limits(&input, MAX_OUTPUT_BYTES, deadline),
        TextKind::Markdown => render_markdown_with_limits(&input, MAX_OUTPUT_BYTES, deadline),
    }
}

fn map_catalog_error(err: CatalogError) -> PreviewError {
    match err {
        CatalogError::Restricted => PreviewError::Restricted,
        CatalogError::NotFound => PreviewError::NotFound,
        CatalogError::Unavailable
        | CatalogError::Conflict
        | CatalogError::Stale
        | CatalogError::Timeout => PreviewError::Unavailable,
        CatalogError::Integrity | CatalogError::Unsatisfiable { .. } => PreviewError::Integrity,
        _ => PreviewError::Integrity,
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
            Some(Err(StoreError::Integrity | StoreError::Absent)) => {
                return Err(PreviewError::Integrity);
            }
            Some(Err(_)) => return Err(PreviewError::Unavailable),
            Some(Ok(chunk)) => {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|n| n > max_bytes)
                {
                    return Err(PreviewError::TooLarge);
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
}

impl BoundedOutput {
    fn new(limit: usize, deadline: Instant) -> Self {
        Self {
            buf: String::new(),
            limit,
            deadline,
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
        Ok(())
    }

    fn push_escaped(&mut self, s: &str) -> Result<(), PreviewError> {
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
                    continue;
                }
            };
            if last < idx {
                self.push_str(&s[last..idx])?;
            }
            self.push_str(esc)?;
            last = idx + 1;
        }
        if last < s.len() {
            self.push_str(&s[last..])?;
        }
        Ok(())
    }

    fn into_string(self) -> String {
        self.buf
    }
}

pub(crate) fn render_plain_with_limits(
    input: &str,
    max_output: usize,
    deadline: Instant,
) -> Result<SafeText, PreviewError> {
    let mut out = BoundedOutput::new(max_output, deadline);
    out.push_escaped(input)?;
    Ok(SafeText {
        kind: TextKind::Plain,
        html: out.into_string(),
    })
}

pub(crate) fn render_markdown_with_limits(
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
    let mut link_stack: Vec<bool> = Vec::new();
    let mut in_table_head = false;
    let mut in_table_body = false;

    for event in parser {
        out.check_deadline()?;

        if metadata_depth > 0 {
            match event {
                Event::Start(Tag::MetadataBlock(_)) => metadata_depth += 1,
                Event::End(TagEnd::MetadataBlock(_)) => metadata_depth -= 1,
                _ => {}
            }
            continue;
        }

        if html_block_depth > 0 {
            match event {
                Event::Start(Tag::HtmlBlock) => html_block_depth += 1,
                Event::End(TagEnd::HtmlBlock) => html_block_depth -= 1,
                _ => {}
            }
            continue;
        }

        match event {
            Event::Html(_) => continue,
            Event::InlineHtml(raw) => {
                update_raw_drop_stack(&mut raw_drop_stack, &raw);
                continue;
            }
            _ => {}
        }

        if !raw_drop_stack.is_empty() {
            continue;
        }

        if image_depth > 0 {
            match event {
                Event::Start(Tag::Image { .. }) => image_depth += 1,
                Event::End(TagEnd::Image) => image_depth -= 1,
                Event::Text(text) | Event::Code(text) => out.push_escaped(&text)?,
                Event::SoftBreak | Event::HardBreak => out.push_str(" ")?,
                _ => {}
            }
            continue;
        }

        match event {
            Event::Start(tag) => match tag {
                Tag::Paragraph => out.push_str("<p>")?,
                Tag::Heading { level, .. } => {
                    out.push_str("<h")?;
                    out.push_str(heading_digit(level))?;
                    out.push_str(">")?;
                }
                Tag::BlockQuote(_) => out.push_str("<blockquote>\n")?,
                Tag::CodeBlock(_) => out.push_str("<pre><code>")?,
                Tag::HtmlBlock => html_block_depth += 1,
                Tag::MetadataBlock(_) => metadata_depth += 1,
                Tag::List(None) => out.push_str("<ul>\n")?,
                Tag::List(Some(1)) => out.push_str("<ol>\n")?,
                Tag::List(Some(start)) => {
                    let s = format!("<ol start=\"{start}\">\n");
                    out.push_str(&s)?;
                }
                Tag::Item => out.push_str("<li>")?,
                Tag::Table(_) => {
                    in_table_body = false;
                    out.push_str("<table>\n")?;
                }
                Tag::TableHead => {
                    in_table_head = true;
                    out.push_str("<thead><tr>")?;
                }
                Tag::TableRow => out.push_str("<tr>")?,
                Tag::TableCell => {
                    if in_table_head {
                        out.push_str("<th>")?;
                    } else {
                        out.push_str("<td>")?;
                    }
                }
                Tag::Emphasis => out.push_str("<em>")?,
                Tag::Strong => out.push_str("<strong>")?,
                Tag::Strikethrough => out.push_str("<s>")?,
                Tag::Link { dest_url, .. } => {
                    if is_safe_link_url(&dest_url) {
                        out.push_str("<a href=\"")?;
                        out.push_escaped(&dest_url)?;
                        out.push_str("\" rel=\"nofollow noopener noreferrer\">")?;
                        link_stack.push(true);
                    } else {
                        link_stack.push(false);
                    }
                }
                Tag::Image { .. } => {
                    image_depth += 1;
                }
                Tag::FootnoteDefinition(_)
                | Tag::Superscript
                | Tag::Subscript
                | Tag::DefinitionList
                | Tag::DefinitionListTitle
                | Tag::DefinitionListDefinition => {}
            },
            Event::End(tag_end) => match tag_end {
                TagEnd::Paragraph => out.push_str("</p>\n")?,
                TagEnd::Heading(level) => {
                    out.push_str("</h")?;
                    out.push_str(heading_digit(level))?;
                    out.push_str(">\n")?;
                }
                TagEnd::BlockQuote(_) => out.push_str("</blockquote>\n")?,
                TagEnd::CodeBlock => out.push_str("</code></pre>\n")?,
                TagEnd::HtmlBlock | TagEnd::MetadataBlock(_) => {}
                TagEnd::List(false) => out.push_str("</ul>\n")?,
                TagEnd::List(true) => out.push_str("</ol>\n")?,
                TagEnd::Item => out.push_str("</li>\n")?,
                TagEnd::Table => {
                    if in_table_body {
                        out.push_str("</tbody>\n")?;
                        in_table_body = false;
                    }
                    out.push_str("</table>\n")?;
                }
                TagEnd::TableHead => {
                    in_table_head = false;
                    in_table_body = true;
                    out.push_str("</tr></thead>\n<tbody>\n")?;
                }
                TagEnd::TableRow => out.push_str("</tr>\n")?,
                TagEnd::TableCell => {
                    if in_table_head {
                        out.push_str("</th>")?;
                    } else {
                        out.push_str("</td>")?;
                    }
                }
                TagEnd::Emphasis => out.push_str("</em>")?,
                TagEnd::Strong => out.push_str("</strong>")?,
                TagEnd::Strikethrough => out.push_str("</s>")?,
                TagEnd::Link => {
                    if link_stack.pop() == Some(true) {
                        out.push_str("</a>")?;
                    }
                }
                TagEnd::Image
                | TagEnd::FootnoteDefinition
                | TagEnd::Superscript
                | TagEnd::Subscript
                | TagEnd::DefinitionList
                | TagEnd::DefinitionListTitle
                | TagEnd::DefinitionListDefinition => {}
            },
            Event::Text(text) => out.push_escaped(&text)?,
            Event::Code(code) => {
                out.push_str("<code>")?;
                out.push_escaped(&code)?;
                out.push_str("</code>")?;
            }
            Event::SoftBreak => out.push_str("\n")?,
            Event::HardBreak => out.push_str("<br>\n")?,
            Event::Rule => out.push_str("<hr>\n")?,
            Event::TaskListMarker(checked) => {
                out.push_str(if checked { "[x] " } else { "[ ] " })?;
            }
            Event::Html(_)
            | Event::InlineHtml(_)
            | Event::InlineMath(_)
            | Event::DisplayMath(_)
            | Event::FootnoteReference(_) => {}
        }
    }

    Ok(SafeText {
        kind: TextKind::Markdown,
        html: out.into_string(),
    })
}

fn heading_digit(level: pulldown_cmark::HeadingLevel) -> &'static str {
    match level {
        pulldown_cmark::HeadingLevel::H1 => "1",
        pulldown_cmark::HeadingLevel::H2 => "2",
        pulldown_cmark::HeadingLevel::H3 => "3",
        pulldown_cmark::HeadingLevel::H4 => "4",
        pulldown_cmark::HeadingLevel::H5 => "5",
        pulldown_cmark::HeadingLevel::H6 => "6",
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
