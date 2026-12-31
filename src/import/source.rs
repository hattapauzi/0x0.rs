//! Reading an export of 0x0-dockerized: the CSV of its rows and its directory of files.
//! Both are untrusted.

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use csv_core::{ReadRecordResult, Reader};

use super::Problem;
use crate::{
    names,
    staff::sessions::{decode_hex_32, encode_lower_hex},
};

const HEADER: [&str; 8] = [
    "id",
    "sha256",
    "token",
    "link",
    "ext",
    "removed",
    "original_name",
    "revision",
];
const REVISION: &[u8] = b"b2c3d4e5f6a7";
const MAX_ROW_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub id: i64,
    pub digest: [u8; 32],
    pub token: Option<String>,
    pub link: String,
    pub extension: String,
    pub removed: bool,
    /// Not judged here.
    pub name: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BadRow {
    pub id: i64,
    /// `<link><ext>`, when both are valid.
    pub path: Option<String>,
    /// Only for a readable `t`.
    pub removed: bool,
    pub problem: Problem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    Io,
    Header,
    Revision,
    Columns { line: u64 },
    TooLong { line: u64 },
    Id { line: u64 },
    Empty,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io => f.write_str("the export could not be read"),
            Self::Header => f.write_str("the header is not that of an export"),
            Self::Revision => f.write_str("the export is from another schema revision"),
            Self::Columns { line } => write!(f, "line {line}: wrong number of columns"),
            Self::TooLong { line } => write!(f, "line {line}: the row is too long"),
            Self::Id { line } => write!(f, "line {line}: unreadable id"),
            Self::Empty => f.write_str("the export has no rows"),
        }
    }
}

impl std::error::Error for SourceError {}

/// Read the whole export. A row with a bad value is returned as such; anything that puts the
/// file itself in doubt is an error.
pub fn read_rows(input: impl Read) -> Result<Vec<Result<Row, BadRow>>, SourceError> {
    let mut input = BufReader::new(input);
    let mut reader = Reader::new();
    let mut out = vec![0; MAX_ROW_BYTES];
    // one more than a row has, so that a ninth column is seen
    let mut ends = [0; HEADER.len() + 1];
    let mut rows = Vec::new();
    let mut header = true;
    loop {
        let line = reader.line();
        let (mut read, mut written, mut fields) = (0, 0, 0);
        loop {
            let chunk = input.fill_buf().map_err(|_| SourceError::Io)?;
            let (result, nin, nout, nend) =
                reader.read_record(chunk, &mut out[written..], &mut ends[fields..]);
            input.consume(nin);
            read += nin;
            written += nout;
            fields += nend;
            if read > MAX_ROW_BYTES || result == ReadRecordResult::OutputFull {
                return Err(SourceError::TooLong { line });
            }
            match result {
                ReadRecordResult::InputEmpty => {}
                ReadRecordResult::Record => break,
                ReadRecordResult::OutputEndsFull if !header => {
                    return Err(SourceError::Columns { line });
                }
                ReadRecordResult::End if !header => {
                    return if rows.is_empty() {
                        Err(SourceError::Empty)
                    } else {
                        Ok(rows)
                    };
                }
                _ => return Err(SourceError::Header),
            }
        }

        let mut record = [&out[..0]; HEADER.len()];
        if fields != record.len() {
            return Err(if header {
                SourceError::Header
            } else {
                SourceError::Columns { line }
            });
        }
        let mut start = 0;
        for (field, &end) in record.iter_mut().zip(&ends) {
            *field = &out[start..end];
            start = end;
        }
        if header {
            if record != HEADER.map(str::as_bytes) {
                return Err(SourceError::Header);
            }
            header = false;
        } else {
            rows.push(row(record, line)?);
        }
    }
}

fn row(record: [&[u8]; 8], line: u64) -> Result<Result<Row, BadRow>, SourceError> {
    let [id, digest, token, link, extension, removed, name, revision] = record;
    if revision != REVISION {
        return Err(SourceError::Revision);
    }
    let text = |field| std::str::from_utf8(field).ok();
    let id = text(id)
        .and_then(|id| id.parse().ok())
        .ok_or(SourceError::Id { line })?;

    let digest = text(digest).and_then(decode_hex_32);
    let token = match text(token) {
        Some(r"\N") => Ok(None),
        Some(token)
            if (1..=32).contains(&token.len())
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
        {
            Ok(Some(token.to_owned()))
        }
        _ => Err(Problem::BadToken),
    };
    let link = text(link).filter(|link| decode_hex_32(link).is_some());
    let extension = text(extension).filter(|ext| names::is_imported_extension(ext));
    let removed = match removed {
        b"t" => Some(true),
        b"f" => Some(false),
        _ => None,
    };

    let parsed = (|| {
        Ok(Row {
            id,
            digest: digest.ok_or(Problem::BadDigest)?,
            token: token?,
            link: link.ok_or(Problem::BadLink)?.to_owned(),
            extension: extension.ok_or(Problem::BadExtension)?.to_owned(),
            removed: removed.ok_or(Problem::BadRemoved)?,
            name: (!matches!(name, b"" | br"\N")).then(|| name.to_vec()),
        })
    })();
    Ok(parsed.map_err(|problem| BadRow {
        id,
        path: link
            .zip(extension)
            .map(|(link, extension)| format!("{link}{extension}")),
        removed: removed == Some(true),
        problem,
    }))
}

#[derive(Debug)]
pub struct SourceFile {
    pub file: File,
    pub size: u64,
    pub modified_ms: i64,
}

/// Open the file of a digest without following a link or waiting on a pipe. The outer error is
/// for anything that is not about this one file.
pub fn open_file(dir: &Path, digest: &[u8; 32]) -> io::Result<Result<SourceFile, Problem>> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join(encode_lower_hex(digest)));
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Err(Problem::Missing)),
        // a symbolic link, a socket
        Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENXIO)) => {
            return Ok(Err(Problem::NotAFile));
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    Ok(if !metadata.is_file() {
        Err(Problem::NotAFile)
    } else if metadata.len() == 0 {
        Err(Problem::Empty)
    } else {
        Ok(SourceFile {
            file,
            size: metadata.len(),
            modified_ms: metadata
                .mtime()
                .saturating_mul(1000)
                .saturating_add(metadata.mtime_nsec() / 1_000_000),
        })
    })
}

/// How many files in `dir` are named by a digest that is not in `known`.
pub fn count_other_files(dir: &Path, known: &HashSet<[u8; 32]>) -> io::Result<u64> {
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let digest = entry.file_name().to_str().and_then(decode_hex_32);
        if digest.is_some_and(|digest| !known.contains(&digest)) && entry.file_type()?.is_file() {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        ffi::CString,
        fs,
        os::unix::{ffi::OsStrExt, fs::PermissionsExt, fs::symlink, net::UnixListener},
        time::{Duration, UNIX_EPOCH},
    };

    use super::*;

    const HEADER: &str = "id,sha256,token,link,ext,removed,original_name,revision\n";
    const REV: &str = "b2c3d4e5f6a7";

    fn link() -> String {
        "a".repeat(64)
    }

    /// One row, its fields written as they appear in the file.
    fn row(sha256: &str, token: &str, link: &str, ext: &str, removed: &str, name: &str) -> String {
        format!("7,{sha256},{token},{link},{ext},{removed},{name},{REV}\n")
    }

    fn read(rows: &str) -> Vec<Result<Row, BadRow>> {
        read_rows(format!("{HEADER}{rows}").as_bytes()).unwrap()
    }

    fn one(rows: &str) -> Result<Row, BadRow> {
        let mut all = read(rows);
        assert_eq!(all.len(), 1, "{rows:?}");
        all.remove(0)
    }

    fn good(token: &str, ext: &str, name: &str) -> Row {
        one(&row(&"0f".repeat(32), token, &link(), ext, "f", name)).unwrap()
    }

    fn bad(sha256: &str, token: &str, link: &str, ext: &str, removed: &str) -> BadRow {
        one(&row(sha256, token, link, ext, removed, "n")).unwrap_err()
    }

    #[test]
    fn reads_rows_with_and_without_token_and_name() {
        assert_eq!(
            good("Ab_-9", ".txt", "a.txt"),
            Row {
                id: 7,
                digest: [0x0f; 32],
                token: Some("Ab_-9".into()),
                link: link(),
                extension: ".txt".into(),
                removed: false,
                name: Some(b"a.txt".to_vec()),
            }
        );
        assert_eq!(good(r"\N", ".txt", "n").token, None);
        assert_eq!(good(r"\N", ".txt", r"\N").name, None);
        assert_eq!(good(r"\N", ".txt", "").name, None);
        assert_eq!(
            good(r"\N", ".txt", "\"a,\"\"b\"\"\nc\"").name,
            Some(b"a,\"b\"\nc".to_vec())
        );
        // the last line needs no newline
        let all = read(row(&"0f".repeat(32), r"\N", &link(), ".txt", "t", "n").trim_end());
        assert!(all[0].as_ref().unwrap().removed);
    }

    #[test]
    fn a_name_is_passed_on_as_bytes() {
        let mut input =
            format!("{HEADER}7,{},\\N,{},.txt,f,", "0f".repeat(32), link()).into_bytes();
        input.extend_from_slice(b"\xff\xfe,");
        input.extend_from_slice(REV.as_bytes());
        let all = read_rows(&input[..]).unwrap();
        assert_eq!(all[0].as_ref().unwrap().name, Some(b"\xff\xfe".to_vec()));
    }

    #[test]
    fn invalid_utf8_is_its_fields_problem() {
        for (column, problem) in [
            (1, Problem::BadDigest),
            (2, Problem::BadToken),
            (3, Problem::BadLink),
            (4, Problem::BadExtension),
            (5, Problem::BadRemoved),
        ] {
            let line = row(&"0f".repeat(32), "t", &link(), ".txt", "f", "n");
            let mut fields: Vec<&[u8]> = line.trim_end().split(',').map(str::as_bytes).collect();
            fields[column] = b"\xff";
            let input = [HEADER.as_bytes(), &fields.join(&b',')].concat();
            let all = read_rows(&input[..]).unwrap();
            assert_eq!(all[0].as_ref().unwrap_err().problem, problem);
        }
    }

    #[test]
    fn extensions() {
        for ext in ["._abcdefg", ".ab_cd-e", ".tar.gz"] {
            assert_eq!(good(r"\N", ext, "n").extension, ext);
        }
        let digest = "0f".repeat(32);
        for ext in [
            "",
            "txt",
            "./x",
            ".a b",
            ".é",
            ".abcdefghi",
            ".",
            "..",
            ".jar.",
            ".a..b",
            r"\N",
        ] {
            let row = bad(&digest, r"\N", &link(), ext, "f");
            assert_eq!(row.problem, Problem::BadExtension, "{ext:?}");
            assert_eq!(row.path, None);
        }
    }

    #[test]
    fn a_bad_field_is_its_problem() {
        let digest = "0f".repeat(32);
        let link = link();
        let path = Some(format!("{link}.txt"));

        for removed in ["", "true", "T", r"\N"] {
            let row = bad(&digest, r"\N", &link, ".txt", removed);
            assert_eq!(row.problem, Problem::BadRemoved);
            assert_eq!((row.id, row.removed, &row.path), (7, false, &path));
        }
        for wrong in [
            "A".repeat(64),
            "a".repeat(63),
            "//evil.example".into(),
            format!("\"{}\n\"", "a".repeat(63)),
        ] {
            let row = bad(&digest, r"\N", &wrong, ".txt", "t");
            assert_eq!(row.problem, Problem::BadLink, "{wrong:?}");
            assert_eq!((row.removed, row.path), (true, None));
        }
        for wrong in ["A".repeat(64), "a".repeat(63), r"\N".into()] {
            let row = bad(&wrong, r"\N", &link, ".txt", "t");
            assert_eq!(row.problem, Problem::BadDigest, "{wrong:?}");
            assert_eq!((row.removed, &row.path), (true, &path));
        }
        for token in [String::new(), "a b".into(), "a.b".into(), "a".repeat(33)] {
            let row = bad(&digest, &token, &link, ".txt", "f");
            assert_eq!(row.problem, Problem::BadToken, "{token:?}");
        }
        assert!(good(&"a".repeat(32), ".txt", "n").token.is_some());
    }

    #[test]
    fn a_file_that_is_not_an_export_is_refused() {
        let fine = row(&"0f".repeat(32), r"\N", &link(), ".txt", "f", "n");
        let secret = "s3cret";
        let with = |rows: String| format!("{HEADER}{rows}");
        for (input, expected) in [
            (String::new(), SourceError::Header),
            (format!("{secret}\n{fine}"), SourceError::Header),
            (
                format!("{}{fine}", HEADER.replace("sha256", secret)),
                SourceError::Header,
            ),
            (with(String::new()), SourceError::Empty),
            (with(fine.replace(REV, secret)), SourceError::Revision),
            (
                with(format!("{fine}{}", fine.replace(",n,", ","))),
                SourceError::Columns { line: 3 },
            ),
            (
                with(fine.replace(",n,", &format!(",n,{secret},"))),
                SourceError::Columns { line: 2 },
            ),
            (
                with(fine.replace(",n,", &format!(",n,{},", ",".repeat(20)))),
                SourceError::Columns { line: 2 },
            ),
            (
                with(format!(
                    "{}{}",
                    fine.replace(",n,", ",\"a\nb\","),
                    fine.replace("7,", &format!("{secret},"))
                )),
                SourceError::Id { line: 4 },
            ),
            (
                with(fine.replace(",n,", &format!(",{},", "n".repeat(64 * 1024)))),
                SourceError::TooLong { line: 2 },
            ),
            (
                // short once unquoted, too long as written
                with(fine.replace(",n,", &format!(",\"{}\",", "\"\"".repeat(33 * 1024)))),
                SourceError::TooLong { line: 2 },
            ),
        ] {
            let error = read_rows(input.as_bytes()).unwrap_err();
            assert_eq!(error, expected, "{:?}", &input[..input.len().min(300)]);
            assert!(!error.to_string().contains(secret), "{error}");
        }
        let long = with(fine.replace(",n,", &format!(",{},", "n".repeat(60 * 1024))));
        let rows = read_rows(long.as_bytes()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].as_ref().unwrap().name, Some(vec![b'n'; 60 * 1024]));
    }

    #[test]
    fn a_failed_read_is_an_io_error() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("s3cret"))
            }
        }
        assert_eq!(read_rows(Broken).unwrap_err(), SourceError::Io);
    }

    fn name_of(digest: [u8; 32]) -> String {
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn mkfifo(path: &Path) {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    fn problem(dir: &Path, digest: [u8; 32]) -> Problem {
        open_file(dir, &digest).unwrap().unwrap_err()
    }

    #[test]
    fn opens_only_a_regular_file_with_content() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let path = |n: u8| dir.join(name_of([n; 32]));

        fs::write(path(1), b"hello").unwrap();
        fs::File::options()
            .write(true)
            .open(path(1))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_millis(1_234_567))
            .unwrap();
        let found = open_file(dir, &[1; 32]).unwrap().unwrap();
        assert_eq!((found.size, found.modified_ms), (5, 1_234_567));
        assert_eq!(io::read_to_string(found.file).unwrap(), "hello");

        symlink(path(1), path(2)).unwrap();
        fs::create_dir(path(3)).unwrap();
        mkfifo(&path(4));
        fs::write(path(5), b"").unwrap();
        let _socket = UnixListener::bind(path(6)).unwrap();

        assert_eq!(problem(dir, [0; 32]), Problem::Missing);
        for n in [2, 3, 4, 6] {
            assert_eq!(problem(dir, [n; 32]), Problem::NotAFile, "{n}");
        }
        assert_eq!(problem(dir, [5; 32]), Problem::Empty);
    }

    #[test]
    fn a_directory_without_permission_is_not_about_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join(name_of([1; 32])), b"x").unwrap();
        let mode = |m| fs::set_permissions(tmp.path(), fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        let result = open_file(tmp.path(), &[1; 32]);
        mode(0o700);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn counts_the_files_no_row_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for name in [".csv-index", ".video-meta", ".pdf-meta"] {
            fs::create_dir(dir.join(name)).unwrap();
        }
        fs::write(dir.join("x.tmp-1"), b"x").unwrap();
        fs::write(dir.join("A".repeat(64)), b"x").unwrap();
        fs::write(dir.join(name_of([1; 32])), b"x").unwrap();
        fs::write(dir.join(name_of([2; 32])), b"x").unwrap();
        fs::create_dir(dir.join(name_of([3; 32]))).unwrap();
        symlink(dir.join("x.tmp-1"), dir.join(name_of([4; 32]))).unwrap();

        let known = HashSet::from([[1; 32]]);
        assert_eq!(count_other_files(dir, &known).unwrap(), 1);
    }
}
