mod support;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
    routing::{any, get},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::PgPool;
use zero_host::{
    catalog::{ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Limits, Link},
    csv::{
        CsvCache, CsvError, CsvIndex, CsvLimits, CsvQuery, MAX_CELL_BYTES, MAX_COLS,
        MAX_CONCURRENT_INDEXERS, MAX_INDEX_DURATION, MAX_JSON_BYTES, MAX_ROW_BYTES, TILE_COLS,
        TILE_ROWS,
    },
    retention::Retention,
    storage::{ByteStream, StoreError},
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected number, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected array, got {other:?}"),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
}

fn parse_json(input: &[u8]) -> Json {
    struct Parser<'a> {
        s: &'a [u8],
        i: usize,
    }
    impl<'a> Parser<'a> {
        fn ws(&mut self) {
            while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\r' | b'\n') {
                self.i += 1;
            }
        }
        fn peek(&self) -> u8 {
            self.s[self.i]
        }
        fn parse_str(&mut self) -> String {
            assert_eq!(self.s[self.i], b'"');
            self.i += 1;
            let mut out = String::new();
            while self.i < self.s.len() {
                let b = self.s[self.i];
                self.i += 1;
                match b {
                    b'"' => return out,
                    b'\\' => {
                        let esc = self.s[self.i];
                        self.i += 1;
                        match esc {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\x08'),
                            b'f' => out.push('\x0c'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let hex = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                                let code = u32::from_str_radix(hex, 16).unwrap();
                                self.i += 4;
                                if (0xD800..=0xDBFF).contains(&code) {
                                    assert_eq!(&self.s[self.i..self.i + 2], b"\\u");
                                    self.i += 2;
                                    let low_hex =
                                        std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                                    let low = u32::from_str_radix(low_hex, 16).unwrap();
                                    self.i += 4;
                                    let scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                    out.push(char::from_u32(scalar).unwrap());
                                } else {
                                    out.push(char::from_u32(code).unwrap());
                                }
                            }
                            other => panic!("invalid JSON escape: {other:?}"),
                        }
                    }
                    b if b < 0x20 => panic!("unescaped control byte {b} in JSON string"),
                    _ => {
                        self.i -= 1;
                        let rest = std::str::from_utf8(&self.s[self.i..]).unwrap();
                        let ch = rest.chars().next().unwrap();
                        out.push(ch);
                        self.i += ch.len_utf8();
                    }
                }
            }
            panic!("unterminated JSON string");
        }
        fn parse_num(&mut self) -> u64 {
            let start = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            std::str::from_utf8(&self.s[start..self.i])
                .unwrap()
                .parse()
                .unwrap()
        }
        fn parse_val(&mut self) -> Json {
            self.ws();
            match self.peek() {
                b'"' => Json::Str(self.parse_str()),
                b'{' => {
                    self.i += 1;
                    let mut pairs = Vec::new();
                    self.ws();
                    if self.peek() == b'}' {
                        self.i += 1;
                        return Json::Obj(pairs);
                    }
                    loop {
                        self.ws();
                        let key = self.parse_str();
                        self.ws();
                        assert_eq!(self.s[self.i], b':');
                        self.i += 1;
                        let val = self.parse_val();
                        pairs.push((key, val));
                        self.ws();
                        match self.peek() {
                            b',' => self.i += 1,
                            b'}' => {
                                self.i += 1;
                                return Json::Obj(pairs);
                            }
                            other => panic!("unexpected char in object: {}", other as char),
                        }
                    }
                }
                b'[' => {
                    self.i += 1;
                    let mut items = Vec::new();
                    self.ws();
                    if self.peek() == b']' {
                        self.i += 1;
                        return Json::Arr(items);
                    }
                    loop {
                        items.push(self.parse_val());
                        self.ws();
                        match self.peek() {
                            b',' => self.i += 1,
                            b']' => {
                                self.i += 1;
                                return Json::Arr(items);
                            }
                            other => panic!("unexpected char in array: {}", other as char),
                        }
                    }
                }
                b'n' => {
                    assert_eq!(&self.s[self.i..self.i + 4], b"null");
                    self.i += 4;
                    Json::Null
                }
                b't' => {
                    assert_eq!(&self.s[self.i..self.i + 4], b"true");
                    self.i += 4;
                    Json::Bool(true)
                }
                b'f' => {
                    assert_eq!(&self.s[self.i..self.i + 5], b"false");
                    self.i += 5;
                    Json::Bool(false)
                }
                b'0'..=b'9' => Json::Num(self.parse_num()),
                other => panic!("unexpected JSON byte: {other:?}"),
            }
        }
    }
    let mut p = Parser { s: input, i: 0 };
    let val = p.parse_val();
    p.ws();
    assert_eq!(p.i, p.s.len(), "trailing bytes in JSON");
    val
}

fn chunked_stream(data: &[u8], chunk_size: usize) -> ByteStream {
    let chunks: Vec<Result<Bytes, StoreError>> = data
        .chunks(chunk_size)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    stream::iter(chunks).boxed()
}

fn verified_text_facts() -> FileFacts {
    FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    }
}

async fn publish_csv(catalog: &Catalog, data: Vec<u8>) -> Link {
    let facts = verified_text_facts();
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from(data))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    catalog
        .publish_inspected(
            staged,
            CanonicalName::new("data.csv", ".csv"),
            facts,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap()
}

#[derive(Clone, Default)]
struct MockS3 {
    objects: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    ranges: Arc<Mutex<Vec<Option<String>>>>,
}

async fn mock_s3_store(mock: MockS3) -> (zero_host::storage::Store, tokio::task::JoinHandle<()>) {
    async fn handle_object(
        State(mock): State<MockS3>,
        method: Method,
        headers: HeaderMap,
        axum::extract::Path(key): axum::extract::Path<String>,
        body: Bytes,
    ) -> Response {
        match method {
            Method::PUT => {
                mock.objects.lock().unwrap().insert(key, body.to_vec());
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"etag\"")
                    .body(Body::empty())
                    .unwrap()
            }
            Method::HEAD => {
                let objs = mock.objects.lock().unwrap();
                match objs.get(&key) {
                    Some(data) => Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, data.len().to_string())
                        .header(header::ETAG, "\"etag\"")
                        .body(Body::empty())
                        .unwrap(),
                    None => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap(),
                }
            }
            Method::GET => {
                let range_hdr = headers
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                mock.ranges.lock().unwrap().push(range_hdr.clone());
                let objs = mock.objects.lock().unwrap();
                let Some(data) = objs.get(&key) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                if let Some(range) = range_hdr.as_deref().and_then(|r| r.strip_prefix("bytes=")) {
                    let (start_s, end_s) = range.split_once('-').unwrap();
                    let start: usize = start_s.parse().unwrap();
                    let end: usize = end_s.parse::<usize>().unwrap().min(data.len() - 1);
                    let slice = data[start..=end].to_vec();
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {start}-{end}/{}", data.len()),
                        )
                        .header(header::CONTENT_LENGTH, slice.len().to_string())
                        .header(header::ETAG, "\"etag\"")
                        .body(Body::from(slice))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, data.len().to_string())
                        .header(header::ETAG, "\"etag\"")
                        .body(Body::from(data.clone()))
                        .unwrap()
                }
            }
            Method::DELETE => {
                mock.objects.lock().unwrap().remove(&key);
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Body::empty())
                    .unwrap()
            }
            _ => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Body::empty())
                .unwrap(),
        }
    }

    async fn handle_multipart(
        State(mock): State<MockS3>,
        method: Method,
        axum::extract::Path(key): axum::extract::Path<String>,
        axum::extract::RawQuery(query): axum::extract::RawQuery,
        body: Bytes,
    ) -> Response {
        let q = query.unwrap_or_default();
        if method == Method::POST && q.contains("uploads") {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(format!(
                    "<InitiateMultipartUploadResult><Bucket>test-bucket</Bucket><Key>{key}</Key><UploadId>u1</UploadId></InitiateMultipartUploadResult>"
                )))
                .unwrap();
        }
        if method == Method::POST && q.contains("uploadId=") {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(format!(
                    "<CompleteMultipartUploadResult><Bucket>test-bucket</Bucket><Key>{key}</Key><ETag>\"etag\"</ETag></CompleteMultipartUploadResult>"
                )))
                .unwrap();
        }
        if method == Method::PUT && q.contains("partNumber=") {
            mock.objects
                .lock()
                .unwrap()
                .entry(key)
                .or_default()
                .extend_from_slice(&body);
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, "\"part-etag\"")
                .body(Body::empty())
                .unwrap();
        }
        if method == Method::DELETE && q.contains("uploadId=") {
            mock.objects.lock().unwrap().remove(&key);
            return Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Body::empty())
                .unwrap();
        }
        handle_object(
            State(mock),
            method,
            HeaderMap::new(),
            axum::extract::Path(key),
            body,
        )
        .await
    }

    let router = Router::new()
        .route(
            "/{*key}",
            get(handle_object)
                .head(handle_object)
                .delete(handle_object)
                .put(handle_multipart)
                .post(handle_multipart),
        )
        .fallback(any(|| async { StatusCode::NOT_FOUND }))
        .with_state(mock);

    support::s3_endpoint(router).await
}

#[sqlx::test]
async fn seek_tiles(pool: PgPool) {
    let (_data_dir, catalog) = support::catalog(&pool, Limits::default());
    let scratch = tempfile::tempdir().unwrap();

    // Build a complex CSV covering quoted newlines, escaped quotes, CRLF, LF, CR,
    // Unicode split across chunks, ragged rows, empty row, far jump, and no trailing newline.
    let mut csv_bytes = Vec::new();
    // Row 0: quoted newline + escaped quote + Unicode + CRLF
    csv_bytes
        .extend_from_slice("\"line1\nline2\",\"say \"\"hi\"\"\",\"日本語🚀\",tail0\r\n".as_bytes());
    // Row 1: empty line (LF)
    csv_bytes.extend_from_slice(b"\n");
    // Row 2: wide row with 60 columns (spans column tile boundary at 50)
    let wide_row: String = (0..60)
        .map(|c| format!("w{c}"))
        .collect::<Vec<_>>()
        .join(",");
    csv_bytes.extend_from_slice(wide_row.as_bytes());
    csv_bytes.extend_from_slice(b"\r");
    // Row 3: short ragged row (1 column) with CRLF
    csv_bytes.extend_from_slice(b"only-one\r\n");

    // Rows 4..404 (401 more rows; blank line above is skipped per RFC 4180/csv-core,
    // so total is 404 records: 0=quoted/unicode, 1=wide, 2=only-one, 3..=403 are r4..=r404.
    // Last partial tile rb=2 has 4 rows: 400=r401, 401=r402, 402=r403, 403=r404.)
    let mut tracked_tile2_start = 0u64;
    let mut tracked_last_start = 0u64;
    for r in 4..405 {
        let start = csv_bytes.len() as u64;
        if r == 401 {
            tracked_tile2_start = start;
        }
        if r == 404 {
            tracked_last_start = start;
        }
        let term = if r == 404 {
            "" // Final row without trailing newline
        } else if r % 2 == 0 {
            "\r\n"
        } else {
            "\n"
        };
        let line = format!("r{r},\"q\"\"{r}\nend\",café{r},col3{term}");
        csv_bytes.extend_from_slice(line.as_bytes());
    }

    // Index using tiny 3-byte chunks so quoted fields, CRLF, and UTF-8 sequences split across chunks.
    let index = CsvIndex::build(
        chunked_stream(&csv_bytes, 3),
        scratch.path(),
        csv_bytes.len() as u64,
    )
    .await
    .unwrap();
    assert_eq!(index.row_count(), 404);
    assert_eq!(index.max_cols(), 60);

    // Publish to local catalog and read tiles & cells.
    let link = publish_csv(&catalog, csv_bytes.clone()).await;
    let resolved = catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .unwrap();

    // Tile (0, 0)
    let t00 = parse_json(
        &index
            .read(CsvQuery::Tile { rb: 0, cb: 0 }, &resolved, &catalog)
            .await
            .unwrap(),
    );
    assert_eq!(t00.get("row_offset").unwrap().as_u64(), 0);
    assert_eq!(t00.get("col_offset").unwrap().as_u64(), 0);
    assert_eq!(t00.get("total_rows").unwrap().as_u64(), 404);
    assert_eq!(t00.get("total_cols").unwrap().as_u64(), 60);
    let rows = t00.get("rows").unwrap().as_arr();
    assert_eq!(rows.len(), TILE_ROWS as usize);
    assert_eq!(rows[0].as_arr()[0].as_str(), "line1\nline2");
    assert_eq!(rows[0].as_arr()[1].as_str(), "say \"hi\"");
    assert_eq!(rows[0].as_arr()[2].as_str(), "日本語🚀");
    assert_eq!(rows[0].as_arr()[3].as_str(), "tail0");
    assert_eq!(rows[1].as_arr().len(), TILE_COLS as usize);
    assert_eq!(rows[1].as_arr()[49].as_str(), "w49");
    assert_eq!(rows[2].as_arr().len(), 1);
    assert_eq!(rows[2].as_arr()[0].as_str(), "only-one");

    // Tile (0, 1): columns 50..60 (ragged rows return empty arrays for shorter rows)
    let t01 = parse_json(
        &index
            .read(CsvQuery::Tile { rb: 0, cb: 1 }, &resolved, &catalog)
            .await
            .unwrap(),
    );
    assert_eq!(t01.get("col_offset").unwrap().as_u64(), TILE_COLS);
    let rows01 = t01.get("rows").unwrap().as_arr();
    assert_eq!(rows01[0].as_arr().len(), 0);
    assert_eq!(rows01[1].as_arr().len(), 10);
    assert_eq!(rows01[1].as_arr()[0].as_str(), "w50");
    assert_eq!(rows01[1].as_arr()[9].as_str(), "w59");

    // Last partial tile (2, 0): rows 400..404 (only 4 rows)
    let t20 = parse_json(
        &index
            .read(CsvQuery::Tile { rb: 2, cb: 0 }, &resolved, &catalog)
            .await
            .unwrap(),
    );
    let rows20 = t20.get("rows").unwrap().as_arr();
    assert_eq!(rows20.len(), 4);
    assert_eq!(rows20[0].as_arr()[0].as_str(), "r401");
    assert_eq!(rows20[3].as_arr()[0].as_str(), "r404");
    assert_eq!(rows20[3].as_arr()[1].as_str(), "q\"404\nend");
    assert_eq!(rows20[3].as_arr()[2].as_str(), "café404");

    // Cell query on ragged missing column returns null value
    let c_miss = parse_json(
        &index
            .read(CsvQuery::Cell { r: 2, c: 5 }, &resolved, &catalog)
            .await
            .unwrap(),
    );
    assert!(c_miss.get("value").unwrap().is_null());

    // Out-of-bounds valid non-overflowing tile & cell
    let t_oob = parse_json(
        &index
            .read(CsvQuery::Tile { rb: 10, cb: 0 }, &resolved, &catalog)
            .await
            .unwrap(),
    );
    assert!(t_oob.get("rows").unwrap().as_arr().is_empty());

    // Mock S3 proof: seeks MUST send HTTP Range starting strictly at target row offset (> 0)!
    let mock = MockS3::default();
    let (s3_store, _server) = mock_s3_store(mock.clone()).await;
    let s3_catalog = Catalog::new(pool.clone(), s3_store, Limits::default()).unwrap();
    let s3_link = publish_csv(&s3_catalog, csv_bytes.clone()).await;
    let s3_resolved = s3_catalog
        .resolve(&format!("{}{}", s3_link.id, s3_link.extension))
        .await
        .unwrap();
    let s3_opened = s3_catalog.open_resolved(&s3_resolved, None).await.unwrap();
    let s3_index = CsvIndex::build(s3_opened.stream, scratch.path(), csv_bytes.len() as u64)
        .await
        .unwrap();

    // Clear recorded ranges after indexing.
    mock.ranges.lock().unwrap().clear();
    let s3_tile = parse_json(
        &s3_index
            .read(CsvQuery::Tile { rb: 2, cb: 0 }, &s3_resolved, &s3_catalog)
            .await
            .unwrap(),
    );
    assert_eq!(s3_tile.get("rows").unwrap().as_arr().len(), 4);
    let tile_ranges = mock.ranges.lock().unwrap().clone();
    assert_eq!(
        tile_ranges.len(),
        1,
        "expected single ranged S3 GET for tile"
    );
    let expected_tile_range = format!("bytes={tracked_tile2_start}-{}", csv_bytes.len() - 1);
    assert_eq!(
        tile_ranges[0].as_deref(),
        Some(expected_tile_range.as_str()),
        "seek must NOT rescan from byte 0"
    );

    mock.ranges.lock().unwrap().clear();
    let s3_cell = parse_json(
        &s3_index
            .read(CsvQuery::Cell { r: 403, c: 2 }, &s3_resolved, &s3_catalog)
            .await
            .unwrap(),
    );
    assert_eq!(s3_cell.get("value").unwrap().as_str(), "café404");
    let cell_ranges = mock.ranges.lock().unwrap().clone();
    assert_eq!(
        cell_ranges.len(),
        1,
        "expected single ranged S3 GET for cell"
    );
    let expected_cell_range = format!("bytes={tracked_last_start}-{}", csv_bytes.len() - 1);
    assert_eq!(
        cell_ranges[0].as_deref(),
        Some(expected_cell_range.as_str()),
        "cell seek must NOT rescan from byte 0"
    );

    // Revocation on warm S3 index must return Restricted immediately without serving data.
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1 AND extension = $2")
        .bind(&s3_link.id)
        .bind(&s3_link.extension)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        s3_index
            .read(CsvQuery::Tile { rb: 2, cb: 0 }, &s3_resolved, &s3_catalog)
            .await,
        Err(CsvError::Restricted)
    );
    assert_eq!(
        s3_index
            .read(CsvQuery::Tile { rb: 99, cb: 0 }, &s3_resolved, &s3_catalog)
            .await,
        Err(CsvError::Restricted)
    );
}

#[sqlx::test]
async fn csv_limits(pool: PgPool) {
    // Public constants match spec.
    assert_eq!(TILE_ROWS, 200);
    assert_eq!(TILE_COLS, 50);
    assert_eq!(MAX_ROW_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_CELL_BYTES, 1024 * 1024);
    assert_eq!(MAX_COLS, 16_384);
    assert_eq!(MAX_JSON_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_INDEX_DURATION, Duration::from_secs(30));
    assert_eq!(MAX_CONCURRENT_INDEXERS, 2);

    // Strict query parsing.
    assert_eq!(
        CsvQuery::parse(Some("rb=0&cb=0")),
        Ok(CsvQuery::Tile { rb: 0, cb: 0 })
    );
    assert_eq!(
        CsvQuery::parse(Some("cb=3&rb=2")),
        Ok(CsvQuery::Tile { rb: 2, cb: 3 })
    );
    assert_eq!(
        CsvQuery::parse(Some("r=42&c=7")),
        Ok(CsvQuery::Cell { r: 42, c: 7 })
    );
    for bad in [
        None,
        Some(""),
        Some("rb=0"),
        Some("cb=0"),
        Some("r=0"),
        Some("c=0"),
        Some("rb=-1&cb=0"),
        Some("r=0&c=-1"),
        Some("rb=+0&cb=0"),
        Some("rb= 0&cb=0"),
        Some("rb=0x1&cb=0"),
        Some("rb=0&rb=1&cb=0"),
        Some("r=0&r=0&c=0"),
        Some("rb=0&c=0"),
        Some("r=0&cb=0"),
        Some("rb=0&cb=0&r=0"),
        Some("rb=0&cb=0&extra=1"),
        Some("rb=0&cb=0&"),
        Some("rb=92233720368547758&cb=0"),  // overflow rb * 200
        Some("rb=0&cb=368934881474191033"), // overflow cb * 50
        Some("r=18446744073709551616&c=0"), // overflow u64
    ] {
        assert_eq!(
            CsvQuery::parse(bad),
            Err(CsvError::BadQuery),
            "expected BadQuery for {bad:?}"
        );
    }

    let (_data_dir, catalog) = support::catalog(&pool, Limits::default());
    let scratch = tempfile::tempdir().unwrap();

    // Input cap: exact succeeds, +1 fails.
    let small = b"a,b\n1,2\n";
    assert!(
        CsvIndex::build(chunked_stream(small, 4), scratch.path(), small.len() as u64)
            .await
            .is_ok()
    );
    assert_eq!(
        CsvIndex::build(
            chunked_stream(small, 4),
            scratch.path(),
            small.len() as u64 - 1
        )
        .await
        .unwrap_err(),
        CsvError::Unrenderable
    );

    // Cell bytes: exact 1 MiB succeeds, 1 MiB + 1 fails.
    let exact_cell = vec![b'x'; MAX_CELL_BYTES];
    assert!(
        CsvIndex::build(
            chunked_stream(&exact_cell, 65_536),
            scratch.path(),
            (MAX_CELL_BYTES + 16) as u64
        )
        .await
        .is_ok()
    );
    let over_cell = vec![b'x'; MAX_CELL_BYTES + 1];
    assert_eq!(
        CsvIndex::build(
            chunked_stream(&over_cell, 65_536),
            scratch.path(),
            (MAX_CELL_BYTES + 16) as u64
        )
        .await
        .unwrap_err(),
        CsvError::Unrenderable
    );

    // Columns: exact 16,384 succeeds, 16,385 fails.
    let exact_cols = vec![b','; MAX_COLS - 1];
    let col_idx = CsvIndex::build(
        chunked_stream(&exact_cols, 4096),
        scratch.path(),
        (MAX_COLS + 16) as u64,
    )
    .await
    .unwrap();
    assert_eq!(col_idx.max_cols(), MAX_COLS as u64);

    let over_cols = vec![b','; MAX_COLS];
    assert_eq!(
        CsvIndex::build(
            chunked_stream(&over_cols, 4096),
            scratch.path(),
            (MAX_COLS + 16) as u64
        )
        .await
        .unwrap_err(),
        CsvError::Unrenderable
    );

    // Row bytes: exact 16 MiB succeeds (16 * 1 MiB cells separated by commas, trimmed to 16 MiB), +1 fails.
    let mut exact_row = Vec::with_capacity(MAX_ROW_BYTES);
    for i in 0..16 {
        if i > 0 {
            exact_row.push(b',');
        }
        let len = if i == 15 {
            MAX_CELL_BYTES - 15
        } else {
            MAX_CELL_BYTES
        };
        exact_row.resize(exact_row.len() + len, b'a');
    }
    assert_eq!(exact_row.len(), MAX_ROW_BYTES);
    assert!(
        CsvIndex::build(
            chunked_stream(&exact_row, 262_144),
            scratch.path(),
            (MAX_ROW_BYTES + 16) as u64
        )
        .await
        .is_ok()
    );
    let mut over_row = exact_row;
    over_row.push(b'a');
    assert_eq!(over_row.len(), MAX_ROW_BYTES + 1);
    assert_eq!(
        CsvIndex::build(
            chunked_stream(&over_row, 262_144),
            scratch.path(),
            (MAX_ROW_BYTES + 16) as u64
        )
        .await
        .unwrap_err(),
        CsvError::Unrenderable
    );

    // Timeout bound.
    let expired_limits = CsvLimits {
        max_duration: Duration::ZERO,
        ..CsvLimits::new(1024)
    };
    assert_eq!(
        CsvIndex::build_with_limits(chunked_stream(small, 2), scratch.path(), expired_limits)
            .await
            .unwrap_err(),
        CsvError::Timeout
    );

    // Invalid UTF-8 rejected.
    let bad_utf8 = b"ok,\xff\xfe\n";
    assert_eq!(
        CsvIndex::build(chunked_stream(bad_utf8, 2), scratch.path(), 1024)
            .await
            .unwrap_err(),
        CsvError::Unrenderable
    );

    // JSON tile size cap (exact 8 MiB succeeds, 8 MiB + 1 fails).
    let json_row_count = 16usize;
    let mut json_csv = Vec::new();
    // 16 rows of 1 cell of ~524,280 bytes -> total JSON slightly over 8 MiB.
    for _ in 0..json_row_count {
        json_csv.extend_from_slice(&vec![b'z'; 524_300]);
        json_csv.push(b'\n');
    }
    let json_link = publish_csv(&catalog, json_csv.clone()).await;
    let json_resolved = catalog
        .resolve(&format!("{}{}", json_link.id, json_link.extension))
        .await
        .unwrap();
    let json_idx = CsvIndex::build(
        chunked_stream(&json_csv, 65_536),
        scratch.path(),
        json_csv.len() as u64,
    )
    .await
    .unwrap();
    assert_eq!(
        json_idx
            .read(CsvQuery::Tile { rb: 0, cb: 0 }, &json_resolved, &catalog)
            .await,
        Err(CsvError::Unrenderable)
    );

    // Exact MAX_JSON_BYTES check via read_with_limit.
    let sample = b"a,b\n";
    let s_link = publish_csv(&catalog, sample.to_vec()).await;
    let s_resolved = catalog
        .resolve(&format!("{}{}", s_link.id, s_link.extension))
        .await
        .unwrap();
    let s_idx = CsvIndex::build(chunked_stream(sample, 4), scratch.path(), 100)
        .await
        .unwrap();
    let full_json = s_idx
        .read(CsvQuery::Tile { rb: 0, cb: 0 }, &s_resolved, &catalog)
        .await
        .unwrap();
    assert!(
        s_idx
            .read_with_limit(
                CsvQuery::Tile { rb: 0, cb: 0 },
                &s_resolved,
                &catalog,
                full_json.len(),
            )
            .await
            .is_ok()
    );
    assert_eq!(
        s_idx
            .read_with_limit(
                CsvQuery::Tile { rb: 0, cb: 0 },
                &s_resolved,
                &catalog,
                full_json.len() - 1,
            )
            .await,
        Err(CsvError::Unrenderable)
    );

    // Concurrency limit: 2 permits allowed, 3rd returns Busy immediately.
    let cache_dir = tempfile::tempdir().unwrap();
    let cache = CsvCache::with_bounds(cache_dir.path().to_path_buf(), 2, 1024);
    let p1 = cache.try_acquire_indexer().expect("first permit");
    let p2 = cache.try_acquire_indexer().expect("second permit");
    assert!(cache.try_acquire_indexer().is_none(), "third must be busy");
    drop(p1);
    let _p3 = cache.try_acquire_indexer().expect("permit freed");
    drop(p2);

    // Cache eviction removes stale scratch dirs on disk.
    let idx1 = Arc::new(
        CsvIndex::build(chunked_stream(b"a\nb\n", 4), cache_dir.path(), 100)
            .await
            .unwrap(),
    );
    let idx2 = Arc::new(
        CsvIndex::build(chunked_stream(b"c\nd\n", 4), cache_dir.path(), 100)
            .await
            .unwrap(),
    );
    let idx3 = Arc::new(
        CsvIndex::build(chunked_stream(b"e\nf\n", 4), cache_dir.path(), 100)
            .await
            .unwrap(),
    );
    let [k1, k2, k3] = [1, 2, 3].map(uuid::Uuid::from_u128);
    cache.insert(k1, Some(1), idx1);
    cache.insert(k2, Some(1), idx2);
    assert_eq!(cache.entry_count(), 2);
    assert!(cache.get(k1, Some(1)).is_some()); // touch k1 so k2 becomes LRU
    cache.insert(k3, Some(1), idx3);
    assert_eq!(cache.entry_count(), 2);
    assert!(cache.get(k2, Some(1)).is_none(), "LRU k2 must be evicted");
    assert!(cache.get(k1, Some(1)).is_some());
    assert!(cache.get(k3, Some(1)).is_some());
    let disk_entries = std::fs::read_dir(cache_dir.path()).unwrap().count();
    assert_eq!(disk_entries, 2, "evicted scratch dir must be deleted");

    // Revocation on warm cache (local store).
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1 AND extension = $2")
        .bind(&s_link.id)
        .bind(&s_link.extension)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        s_idx
            .read(CsvQuery::Tile { rb: 0, cb: 0 }, &s_resolved, &catalog)
            .await,
        Err(CsvError::Restricted)
    );
}

#[tokio::test]
async fn cached_indexes_retire_by_generation_and_age() {
    let dir = tempfile::tempdir().unwrap();
    let index = async || {
        let input = chunked_stream(b"a\nb\n", 4);
        Arc::new(CsvIndex::build(input, dir.path(), 100).await.unwrap())
    };
    let scratch_dirs = || std::fs::read_dir(dir.path()).unwrap().count();
    let [kept, dropped] = [1, 2].map(uuid::Uuid::from_u128);

    let cache = CsvCache::new(dir.path().to_path_buf());
    cache.insert(kept, Some(1), index().await);
    cache.insert(dropped, Some(1), index().await);
    cache.invalidate(dropped);
    assert_eq!(cache.sweep(), vec![kept]);
    assert_eq!(scratch_dirs(), 1);
    assert!(cache.total_bytes() > 0);

    let aged = CsvCache::new(dir.path().to_path_buf()).with_ttl(Duration::ZERO);
    aged.insert(kept, Some(1), index().await);
    assert!(aged.get(kept, Some(1)).is_none());
    assert!(aged.sweep().is_empty());
    assert_eq!(aged.total_bytes(), 0);
    assert_eq!(
        scratch_dirs(),
        1,
        "only the unexpired index remains on disk"
    );
}
