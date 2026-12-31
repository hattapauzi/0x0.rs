//! Copying the links and files of an exported 0x0-dockerized.

use std::fmt;

pub mod plan;
pub mod report;
pub mod run;
pub mod source;

/// Why an import did not run to its end.
#[derive(Debug)]
pub enum ImportError {
    Source(source::SourceError),
    /// The `--exclude` that names nothing that can be left out.
    Exclude(String),
    Database,
    Files,
    Running,
    Stopped(&'static str),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(error) => error.fmt(f),
            Self::Exclude(named) => {
                write!(
                    f,
                    "--exclude {named:?}: not a link or a row that can be left out"
                )
            }
            Self::Database => f.write_str("the database is unavailable"),
            Self::Files => f.write_str("the files could not be read"),
            Self::Running => f.write_str("another import is running"),
            Self::Stopped(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<source::SourceError> for ImportError {
    fn from(error: source::SourceError) -> Self {
        Self::Source(error)
    }
}

/// Why a row or a link cannot be imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    BadLink,
    BadDigest,
    BadRemoved,
    BadToken,
    BadExtension,
    BadName,
    Prohibited,
    NotInspectable,
    Missing,
    NotAFile,
    Empty,
    Changed,
    TooLarge,
    TwoDigests,
    TwoExtensions,
    TokenReused,
    OtherContent,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadLink => "malformed link",
            Self::BadDigest => "malformed digest",
            Self::BadRemoved => "malformed removed flag",
            Self::BadToken => "malformed token",
            Self::BadExtension => "malformed extension",
            Self::BadName => "file name not allowed",
            Self::Prohibited => "prohibited file type",
            Self::NotInspectable => "content cannot be inspected",
            Self::Missing => "file missing",
            Self::NotAFile => "not a regular file",
            Self::Empty => "file empty",
            Self::Changed => "file does not match its digest",
            Self::TooLarge => "file over the size limit",
            Self::TwoDigests => "one link with two digests",
            Self::TwoExtensions => "one link with two extensions",
            Self::TokenReused => "one token for two links",
            Self::OtherContent => "link exists with other content",
        })
    }
}
