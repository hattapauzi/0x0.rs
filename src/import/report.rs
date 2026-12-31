//! The text of a report. No file name, address or unchecked value is part of it.

use std::fmt::Write;

use sqlx::types::chrono::DateTime;

use super::{plan::Plan, run::Outcome};

fn date(ms: Option<i64>) -> String {
    ms.and_then(DateTime::from_timestamp_millis)
        .map_or_else(|| "none".into(), |at| at.date_naive().to_string())
}

fn list<T>(text: &mut String, title: &str, items: &[T], line: impl Fn(&T) -> String) {
    if !items.is_empty() {
        let _ = write!(text, "\n{title}:\n");
        for item in items {
            let _ = writeln!(text, "{}", line(item));
        }
    }
}

/// What `--apply` did, after the counts of its plan.
fn done(text: &mut String, outcome: &Outcome) {
    text.push('\n');
    for (label, count) in [
        ("imported", outcome.published),
        ("led to a link that had the file", outcome.aliased),
        ("found here while importing", outcome.present),
        ("expired while importing", outcome.expired),
        ("blocks written", outcome.blocks),
        ("addresses added to links here", outcome.aliases_added),
        ("refused by checks", outcome.refused.len() as u64),
        ("could not be checked", outcome.unchecked.len() as u64),
    ] {
        let _ = writeln!(text, "{label}: {count}");
    }
    list(text, "refused links", &outcome.refused, String::clone);
    list(text, "unchecked links", &outcome.unchecked, String::clone);
    if let Some(stop) = &outcome.stopped {
        let _ = write!(text, "\nstopped: {}", stop.reason);
        if let Some(at) = &stop.at {
            let _ = write!(text, " at {at}");
        }
        text.push('\n');
    }
}

/// The counts of a plan, its problems, what staff may want to act on, and with `outcome`
/// what became of the plan.
pub fn render(plan: &Plan, outcome: Option<&Outcome>) -> String {
    let c = &plan.counts;
    let mut text = String::new();
    for (label, count) in [
        ("rows in the export", c.rows),
        ("links", c.links),
        ("files", c.files),
        ("bytes", c.bytes),
        ("to import", c.to_import),
        ("already there", c.already_there),
        ("expired", c.expired),
        ("blocked", c.blocked),
        ("blocked with unknown name", c.unknown_name),
        ("blocked here", c.blocked_here),
        ("short links", c.short_links),
        ("aliases of existing links", c.aliases),
        ("excluded", c.excluded),
        ("files without a row", c.without_row),
        (
            "blocked on the old server, open here",
            plan.open_here.len() as u64,
        ),
    ] {
        let _ = writeln!(text, "{label}: {count}");
    }
    let _ = writeln!(text, "earliest expiry: {}", date(c.earliest_ms));
    let _ = writeln!(text, "latest expiry: {}", date(c.latest_ms));
    list(&mut text, "problems", &plan.problems, |(at, problem)| {
        format!("{at}: {problem}")
    });
    list(
        &mut text,
        "blocked on the old server and still open here",
        &plan.open_here,
        String::clone,
    );
    list(
        &mut text,
        "excluded rows that were removed, whose block is not carried over",
        &plan.lost_blocks,
        String::clone,
    );
    match outcome {
        Some(outcome) => done(&mut text, outcome),
        None => text.push_str(
            "\nNothing was written. Malware and NSFW results are known only after --apply. \
             Files whose name is blocked here are also refused only then.\n",
        ),
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::{BlockedLink, CanonicalName, ImportLink},
        import::{
            Problem,
            plan::{Counts, FileImport, Plan},
            run::{Outcome, Stop},
        },
    };

    fn plan() -> Plan {
        let name = CanonicalName::new("s3cret.txt", ".txt");
        let link = "a".repeat(64);
        Plan {
            blocks: vec![BlockedLink {
                id: link.clone(),
                digest: [1; 32],
                name: name.clone(),
                aliases: vec![],
            }],
            files: vec![FileImport {
                digest: [2; 32],
                size: 1,
                name,
                link: ImportLink {
                    id: link.clone(),
                    expires_ms: 0,
                    aliases: vec![],
                },
            }],
            aliases: vec![],
            counts: Counts {
                rows: 101,
                links: 102,
                files: 103,
                bytes: 104,
                to_import: 105,
                already_there: 106,
                expired: 107,
                blocked: 108,
                unknown_name: 109,
                blocked_here: 110,
                short_links: 111,
                aliases: 112,
                excluded: 113,
                without_row: 114,
                // 2027-01-01 00:00:00 and 2027-12-31 23:59:59.999, UTC
                earliest_ms: Some(1_798_761_600_000),
                latest_ms: Some(1_830_297_599_999),
            },
            problems: vec![
                (format!("{link}.txt"), Problem::Missing),
                ("row:7".into(), Problem::BadLink),
            ],
            open_here: vec![format!("{}.txt", "b".repeat(64)), format!("{link}.md")],
            lost_blocks: vec!["row:9".into()],
        }
    }

    #[test]
    fn every_count_is_shown_once_with_its_label() {
        let text = render(&plan(), None);
        for line in [
            "rows in the export: 101",
            "links: 102",
            "files: 103",
            "bytes: 104",
            "to import: 105",
            "already there: 106",
            "expired: 107",
            "blocked: 108",
            "blocked with unknown name: 109",
            "blocked here: 110",
            "short links: 111",
            "aliases of existing links: 112",
            "excluded: 113",
            "files without a row: 114",
            "earliest expiry: 2027-01-01",
            "latest expiry: 2027-12-31",
            "blocked on the old server, open here: 2",
        ] {
            assert_eq!(text.lines().filter(|l| *l == line).count(), 1, "{line}");
        }
    }

    #[test]
    fn problems_and_lists_name_links_and_rows_only() {
        let text = render(&plan(), None);
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        assert!(text.contains(&format!("\n{a}.txt: file missing\n")));
        assert!(text.contains("\nrow:7: malformed link\n"));
        assert!(text.contains(&format!("\n{b}.txt\n{a}.md\n")));
        assert!(text.contains("block is not carried over:\nrow:9\n"));
        assert!(!text.contains("s3cret"));
    }

    #[test]
    fn without_apply_it_says_that_nothing_was_written() {
        let text = render(&plan(), None);
        assert!(text.contains("Nothing was written."));
        assert!(text.contains("Malware and NSFW results are known only after --apply."));
        assert!(text.contains("Files whose name is blocked here are also refused only then."));
    }

    #[test]
    fn a_plan_without_anything_has_no_dates_and_no_lists() {
        let text = render(
            &Plan {
                blocks: vec![],
                files: vec![],
                aliases: vec![],
                counts: Counts::default(),
                problems: vec![],
                open_here: vec![],
                lost_blocks: vec![],
            },
            None,
        );
        assert!(text.contains("\nearliest expiry: none\nlatest expiry: none\n"));
        assert!(!text.contains("problems:"));
        assert!(!text.contains("\nrow:"));
        assert!(text.contains("blocked on the old server, open here: 0\n"));
    }

    fn outcome() -> Outcome {
        Outcome {
            published: 201,
            aliased: 202,
            present: 203,
            expired: 204,
            blocks: 205,
            aliases_added: 206,
            refused: vec![format!("{}.txt", "c".repeat(64))],
            unchecked: vec![
                format!("{}.txt", "d".repeat(64)),
                format!("{}.md", "e".repeat(64)),
            ],
            stopped: Some(Stop {
                reason: "the scanner is away",
                at: Some(format!("{}.txt", "f".repeat(64))),
            }),
        }
    }

    #[test]
    fn after_apply_every_number_is_shown_once_with_its_label() {
        let text = render(&plan(), Some(&outcome()));
        for line in [
            "expired: 107",
            "already there: 106",
            "aliases of existing links: 112",
            "imported: 201",
            "led to a link that had the file: 202",
            "found here while importing: 203",
            "expired while importing: 204",
            "blocks written: 205",
            "addresses added to links here: 206",
            "refused by checks: 1",
            "could not be checked: 2",
        ] {
            assert_eq!(text.lines().filter(|l| *l == line).count(), 1, "{line}");
        }
        assert!(!text.contains("Nothing was written."));
    }

    #[test]
    fn after_apply_it_names_what_has_no_link_and_where_it_stopped() {
        let text = render(&plan(), Some(&outcome()));
        let [c, d, e, f] = ['c', 'd', 'e', 'f'].map(|c| c.to_string().repeat(64));
        assert!(text.contains(&format!("\nrefused links:\n{c}.txt\n")));
        assert!(text.contains(&format!("\nunchecked links:\n{d}.txt\n{e}.md\n")));
        assert!(text.ends_with(&format!("\nstopped: the scanner is away at {f}.txt\n")));
        assert!(!text.contains("s3cret"));

        let done = Outcome::default();
        let text = render(&plan(), Some(&done));
        assert!(!text.contains("stopped:") && !text.contains("refused links:"));
        let nowhere = Outcome {
            stopped: Some(Stop {
                reason: "interrupted",
                at: None,
            }),
            ..Outcome::default()
        };
        assert!(render(&plan(), Some(&nowhere)).ends_with("\nstopped: interrupted\n"));
    }
}
