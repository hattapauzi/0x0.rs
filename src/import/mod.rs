//! Copying the links and files of an exported 0x0-dockerized.

use std::fmt;

pub mod source;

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
