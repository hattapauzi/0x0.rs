//! Untrusted server text sanitized for terminal display.

use std::fmt;

use ratatui::{style::Style, text::Span};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Clone, PartialEq, Eq, Default)]
pub struct Safe(String);

impl Safe {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }

    pub fn width(&self) -> usize {
        clusters(&self.0).iter().map(|(_, width)| width).sum()
    }

    /// Cut into pieces of at most `columns`; an empty line is one piece.
    pub fn rows(&self, columns: usize) -> Vec<Safe> {
        let mut rows = vec![String::new()];
        let mut used = 0;
        for (cluster, width) in clusters(&self.0) {
            if used + width > columns && used > 0 {
                rows.push(String::new());
                used = 0;
            }
            rows.last_mut().expect("one row").push_str(cluster);
            used += width;
        }
        rows.into_iter().map(Safe).collect()
    }

    /// A server time down to the minute: cutting the middle would lose the date.
    pub fn minute(&self) -> Safe {
        Safe(self.0.chars().take(16).collect())
    }

    pub fn shorten(&self, columns: usize) -> Safe {
        if self.width() <= columns {
            return self.clone();
        }
        if columns == 0 {
            return Safe(String::new());
        }
        if columns == 1 {
            return Safe("…".to_owned());
        }

        let clusters = clusters(&self.0);
        let budget = columns - 1;

        let ext_width = clusters
            .iter()
            .rposition(|(s, _)| *s == ".")
            .filter(|&idx| idx > 0)
            .map(|idx| clusters[idx..].iter().map(|(_, w)| *w).sum::<usize>())
            .filter(|&w| w > 0 && w < budget);

        let suffix_target = match ext_width {
            Some(ext) if budget >= 2 => (budget / 2).max(ext).min(budget - 1),
            Some(ext) => ext,
            None => budget / 2,
        };

        let mut suffix_start = clusters.len();
        let mut suffix_w = 0usize;
        for (idx, (_, w)) in clusters.iter().enumerate().rev() {
            if suffix_w + *w > suffix_target {
                break;
            }
            suffix_w += *w;
            suffix_start = idx;
        }

        let prefix_budget = budget - suffix_w;
        let mut prefix_end = 0usize;
        let mut prefix_w = 0usize;
        for (idx, (_, w)) in clusters[..suffix_start].iter().enumerate() {
            if prefix_w + *w > prefix_budget {
                break;
            }
            prefix_w += *w;
            prefix_end = idx + 1;
        }

        let mut out = String::with_capacity(self.0.len().min(columns * 4));
        for (s, _) in &clusters[..prefix_end] {
            out.push_str(s);
        }
        out.push('…');
        for (s, _) in &clusters[suffix_start..] {
            out.push_str(s);
        }
        Safe(out)
    }
}

impl fmt::Display for Safe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Safe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Safe").field(&self.0).finish()
    }
}

pub fn line(raw: &str) -> Safe {
    sanitize_line(raw, false)
}

pub fn text(raw: &str) -> Vec<Safe> {
    raw.split('\n')
        .map(|part| sanitize_line(part.strip_suffix('\r').unwrap_or(part), true))
        .collect()
}

fn sanitize_line(raw: &str, expand_tabs: bool) -> Safe {
    let mut out = String::with_capacity(raw.len());
    let mut combining_run = 0usize;

    for c in raw.chars() {
        if expand_tabs && c == '\t' {
            out.push_str("    ");
            combining_run = 0;
            continue;
        }
        if is_dangerous(c) {
            push_escape(&mut out, c);
            combining_run = 0;
            continue;
        }
        let w = c.width().unwrap_or(0);
        if w == 0 {
            if combining_run >= 2 {
                push_escape(&mut out, c);
            } else {
                out.push(c);
                combining_run += 1;
            }
        } else {
            out.push(c);
            combining_run = 0;
        }
    }

    Safe(out)
}

fn is_dangerous(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Line and paragraph separators, and Unicode's default-ignorable characters.
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

fn push_escape(out: &mut String, c: char) {
    use fmt::Write;
    let code = u32::from(c);
    if code <= 0xffff {
        let _ = write!(out, "\\u{code:04x}");
    } else {
        let _ = write!(out, "\\u{{{code:x}}}");
    }
}

/// The graphemes and widths that Ratatui draws: a whole string can measure less.
fn clusters(s: &str) -> Vec<(&str, usize)> {
    let mut at = 0;
    Span::raw(s)
        .styled_graphemes(Style::default())
        .map(|grapheme| {
            // No control characters are left, so nothing is skipped and the offsets add up.
            let cluster = &s[at..at + grapheme.symbol.len()];
            at += cluster.len();
            (cluster, cluster.width())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_no_dangerous_chars(s: &str) -> bool {
        !s.chars().any(is_dangerous)
    }

    #[test]
    fn escapes_all_dangerous_codepoints() {
        let cases = [
            ("c0_nul", "a\u{0000}b"),
            ("c0_tab_in_line", "a\tb"),
            ("c0_lf_in_line", "a\nb"),
            ("esc", "a\x1b[31mb"),
            ("del", "a\u{007f}b"),
            ("c1_nel", "a\u{0085}b"),
            ("c1_csi", "a\u{009b}31mb"),
            ("bidi_alm", "a\u{061c}b"),
            ("bidi_lrm", "a\u{200e}b"),
            ("bidi_rlm", "a\u{200f}b"),
            ("bidi_rlo", "a\u{202e}b"),
            ("bidi_lri", "a\u{2066}b"),
            ("bidi_pdi", "a\u{2069}b"),
            ("line_sep", "a\u{2028}b"),
            ("para_sep", "a\u{2029}b"),
            ("zwsp", "a\u{200b}b"),
            ("zwnj", "a\u{200c}b"),
            ("zwj", "a\u{200d}b"),
            ("word_joiner", "a\u{2060}b"),
            ("feff", "a\u{feff}b"),
            ("tag_char", "a\u{e0001}b"),
            ("tag_space", "a\u{e0020}b"),
            ("var_sel", "a\u{fe0f}b"),
            ("var_sel_supp", "a\u{e0100}b"),
        ];
        for (name, raw) in cases {
            let safe = line(raw);
            assert!(
                has_no_dangerous_chars(safe.as_str()),
                "{name}: raw dangerous char left in {:?}",
                safe.as_str()
            );
            assert!(
                safe.as_str().contains("\\u"),
                "{name}: expected escape sequence in {:?}",
                safe.as_str()
            );
        }
    }

    #[test]
    fn limits_combining_marks_to_two_in_a_row() {
        let zalgo = "e\u{0301}\u{0302}\u{0303}\u{0304}\u{0305}\u{0306}";
        let safe = line(zalgo);
        let mut run = 0usize;
        for c in safe.as_str().chars() {
            if c.width() == Some(0) {
                run += 1;
                assert!(
                    run <= 2,
                    "more than 2 combining marks in a row: {:?}",
                    safe.as_str()
                );
            } else {
                run = 0;
            }
        }
        assert!(safe.as_str().starts_with("e\u{0301}\u{0302}"));
        assert!(safe.as_str().contains("\\u0303\\u0304\\u0305\\u0306"));
    }

    #[test]
    fn wide_characters_count_as_two_columns() {
        let s = line("中a文");
        assert_eq!(s.width(), 5);
        assert_eq!(UnicodeWidthStr::width(s.as_str()), 5);
    }

    #[test]
    fn shorten_ascii_and_wide_keeps_extension() {
        let ascii_long = line(&format!("{}.jpg", "a".repeat(196)));
        assert_eq!(ascii_long.as_str().chars().count(), 200);
        let short = ascii_long.shorten(20);
        assert_eq!(short.width(), 20);
        assert_eq!(UnicodeWidthStr::width(short.as_str()), 20);
        assert!(short.as_str().ends_with(".jpg"), "{:?}", short.as_str());

        let wide_long = line(&format!("{}.jpg", "中".repeat(100)));
        let short_wide = wide_long.shorten(20);
        assert!(
            short_wide.width() == 20 || short_wide.width() == 19,
            "width was {}: {:?}",
            short_wide.width(),
            short_wide.as_str()
        );
        assert!(
            short_wide.as_str().ends_with(".jpg"),
            "{:?}",
            short_wide.as_str()
        );
    }

    #[test]
    fn text_expands_tabs_and_splits_lines() {
        let lines = text("one\ttwo\r\nthree\x1b[31m\nfour\u{2028}five");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].as_str(), "one    two");
        assert!(!lines[1].as_str().contains('\x1b'));
        assert!(lines[1].as_str().contains("\\u001b"));
        assert!(!lines[2].as_str().contains('\u{2028}'));
        assert!(lines[2].as_str().contains("\\u2028"));
    }

    #[test]
    fn width_is_what_is_drawn_and_invisible_characters_are_escaped() {
        // Lam-alef is one column to the whole-string count and two when it is drawn.
        let arabic = line(&"\u{644}\u{627}".repeat(20));
        assert_eq!(arabic.width(), 40);
        assert_eq!(arabic.shorten(20).width(), 20);
        for c in [
            '\u{3164}',
            '\u{115f}',
            '\u{1160}',
            '\u{ffa0}',
            '\u{180b}',
            '\u{17b4}',
            '\u{fff0}',
            '\u{1d173}',
        ] {
            let shown = line(&format!("a{c}b"));
            assert!(shown.as_str().starts_with("a\\u"), "{c:?}: {shown}");
        }
    }
}
