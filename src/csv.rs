use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{BufWriter, Write},
    os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use csv_core::{ReadFieldResult, Reader, ReaderBuilder, Terminator};
use futures_util::StreamExt;
use tempfile::TempDir;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::{
    catalog::{Catalog, Error as CatalogError, Resolved, purge::DERIVATIVE_TTL},
    storage::{ByteStream, StoreError},
};

pub const TILE_ROWS: u64 = 200;
pub const TILE_COLS: u64 = 50;
pub const MAX_ROW_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
pub const MAX_COLS: usize = 16_384;
pub const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_INDEX_DURATION: Duration = Duration::from_secs(30);
pub const MAX_CONCURRENT_INDEXERS: usize = 2;
pub const DEFAULT_CACHE_ENTRIES: usize = 32;
pub const DEFAULT_CACHE_BYTES: u64 = 64 * 1024 * 1024;

const SCRATCH_BUF_BYTES: usize = 64 * 1024;
const OFFSET_ENTRY_BYTES: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvQuery {
    Tile { rb: u64, cb: u64 },
    Cell { r: u64, c: u64 },
}

impl CsvQuery {
    /// Strictly parse `?rb=<u64>&cb=<u64>` or `?r=<u64>&c=<u64>`.
    /// Rejects missing, duplicate, unknown, negative, signed, whitespace,
    /// non-ASCII-digit, mixed, and overflowed coordinates.
    pub fn parse(raw_query: Option<&str>) -> Result<Self, CsvError> {
        let query = raw_query
            .filter(|q| !q.is_empty())
            .ok_or(CsvError::BadQuery)?;
        let mut rb: Option<u64> = None;
        let mut cb: Option<u64> = None;
        let mut r: Option<u64> = None;
        let mut c: Option<u64> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                return Err(CsvError::BadQuery);
            }
            let (key, value) = pair.split_once('=').ok_or(CsvError::BadQuery)?;
            let parsed = parse_ascii_u64(value)?;
            let slot = match key {
                "rb" => &mut rb,
                "cb" => &mut cb,
                "r" => &mut r,
                "c" => &mut c,
                _ => return Err(CsvError::BadQuery),
            };
            if slot.replace(parsed).is_some() {
                return Err(CsvError::BadQuery);
            }
        }

        match (rb, cb, r, c) {
            (Some(rb), Some(cb), None, None) => {
                if rb
                    .checked_mul(TILE_ROWS)
                    .and_then(|s| s.checked_add(TILE_ROWS))
                    .is_none()
                    || cb
                        .checked_mul(TILE_COLS)
                        .and_then(|s| s.checked_add(TILE_COLS))
                        .is_none()
                {
                    return Err(CsvError::BadQuery);
                }
                Ok(Self::Tile { rb, cb })
            }
            (None, None, Some(r), Some(c)) => Ok(Self::Cell { r, c }),
            _ => Err(CsvError::BadQuery),
        }
    }

    pub fn etag_variant(self) -> String {
        match self {
            Self::Tile { rb, cb } => format!("csv-tile-{rb}-{cb}"),
            Self::Cell { r, c } => format!("csv-cell-{r}-{c}"),
        }
    }
}

fn parse_ascii_u64(raw: &str) -> Result<u64, CsvError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CsvError::BadQuery);
    }
    raw.parse::<u64>().map_err(|_| CsvError::BadQuery)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvError {
    BadQuery,
    Unrenderable,
    Timeout,
    Busy,
    Restricted,
    NotFound,
    Unavailable,
    Integrity,
}

#[derive(Debug, Clone, Copy)]
pub struct CsvLimits {
    pub max_input_bytes: u64,
    pub max_row_bytes: usize,
    pub max_cell_bytes: usize,
    pub max_cols: usize,
    pub max_json_bytes: usize,
    pub max_duration: Duration,
}

impl CsvLimits {
    pub fn new(max_input_bytes: u64) -> Self {
        Self {
            max_input_bytes,
            max_row_bytes: MAX_ROW_BYTES,
            max_cell_bytes: MAX_CELL_BYTES,
            max_cols: MAX_COLS,
            max_json_bytes: MAX_JSON_BYTES,
            max_duration: MAX_INDEX_DURATION,
        }
    }
}

pub struct CsvIndex {
    row_count: u64,
    max_cols: u64,
    total_bytes: u64,
    scratch_bytes: u64,
    limits: CsvLimits,
    offsets_file: File,
    _dir: TempDir,
}

impl std::fmt::Debug for CsvIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsvIndex")
            .field("row_count", &self.row_count)
            .field("max_cols", &self.max_cols)
            .field("total_bytes", &self.total_bytes)
            .field("scratch_bytes", &self.scratch_bytes)
            .finish_non_exhaustive()
    }
}

impl CsvIndex {
    /// Incrementally index parser-confirmed RFC 4180 record byte offsets into a
    /// private `0o700` scratch temp directory.
    pub async fn build(input: ByteStream, root: &Path, limit: u64) -> Result<Self, CsvError> {
        Self::build_with_limits(input, root, CsvLimits::new(limit)).await
    }

    pub async fn build_with_limits(
        mut input: ByteStream,
        root: &Path,
        limits: CsvLimits,
    ) -> Result<Self, CsvError> {
        let deadline = Instant::now()
            .checked_add(limits.max_duration)
            .unwrap_or_else(Instant::now);
        check_deadline(deadline)?;

        ensure_private_dir(root)?;
        let dir = tempfile::Builder::new()
            .prefix("0x0-csv-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .map_err(|_| CsvError::Unavailable)?;
        let offsets_path = dir.path().join("offsets.bin");
        let write_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&offsets_path)
            .map_err(|_| CsvError::Unavailable)?;
        let mut writer = BufWriter::with_capacity(SCRATCH_BUF_BYTES, write_file);

        let mut reader = new_csv_reader();
        let mut tmp = vec![0u8; SCRATCH_BUF_BYTES];
        let mut cell_buf = Vec::new();
        let mut pos: u64 = 0;
        let mut row_count: u64 = 0;
        let mut max_cols: u64 = 0;
        let mut current_row_bytes: usize = 0;
        let mut cols_in_row: usize = 0;
        let mut at_row_start = true;
        let mut bytes_since_yield: usize = 0;

        loop {
            let remaining = remaining_duration(deadline)?;
            let next = tokio::time::timeout(remaining, input.next())
                .await
                .map_err(|_| CsvError::Timeout)?;
            check_deadline(deadline)?;

            let chunk = match next {
                None => break,
                Some(Err(StoreError::Absent)) => return Err(CsvError::NotFound),
                Some(Err(StoreError::Integrity)) => return Err(CsvError::Integrity),
                Some(Err(_)) => return Err(CsvError::Unavailable),
                Some(Ok(chunk)) => chunk,
            };

            if chunk.is_empty() {
                continue;
            }
            let next_total = pos
                .checked_add(chunk.len() as u64)
                .ok_or(CsvError::Unrenderable)?;
            if next_total > limits.max_input_bytes {
                return Err(CsvError::Unrenderable);
            }

            let mut slice = chunk.as_ref();
            while !slice.is_empty() {
                check_deadline(deadline)?;

                // Skip CRLF tails and empty blank lines at record start (matching
                // csv-core's StartRecord/CRLF behavior) so every recorded offset
                // points directly to the first byte of a real record.
                if at_row_start {
                    let skip = slice
                        .iter()
                        .take_while(|&&b| b == b'\r' || b == b'\n')
                        .count();
                    if skip > 0 {
                        let (res, nin, nout) = reader.read_field(&slice[..skip], &mut tmp);
                        debug_assert_eq!(nout, 0);
                        debug_assert!(matches!(res, ReadFieldResult::InputEmpty));
                        if nin == 0 {
                            return Err(CsvError::Integrity);
                        }
                        slice = &slice[nin..];
                        pos += nin as u64;
                        bytes_since_yield = bytes_since_yield.saturating_add(nin);
                        if bytes_since_yield >= SCRATCH_BUF_BYTES {
                            bytes_since_yield = 0;
                            tokio::task::yield_now().await;
                            check_deadline(deadline)?;
                        }
                        continue;
                    }
                }

                if at_row_start {
                    writer
                        .write_all(&pos.to_le_bytes())
                        .map_err(|_| CsvError::Unavailable)?;
                    row_count = row_count.checked_add(1).ok_or(CsvError::Unrenderable)?;
                    current_row_bytes = 0;
                    cols_in_row = 0;
                    at_row_start = false;
                }

                let (res, nin, nout) = reader.read_field(slice, &mut tmp);
                slice = &slice[nin..];
                pos += nin as u64;
                bytes_since_yield = bytes_since_yield.saturating_add(nin);

                current_row_bytes = current_row_bytes
                    .checked_add(nin)
                    .ok_or(CsvError::Unrenderable)?;
                if current_row_bytes > limits.max_row_bytes {
                    return Err(CsvError::Unrenderable);
                }

                append_cell_bounded(&mut cell_buf, &tmp[..nout], limits.max_cell_bytes)?;

                match res {
                    ReadFieldResult::InputEmpty | ReadFieldResult::OutputFull => {
                        if nin == 0 && nout == 0 {
                            return Err(CsvError::Integrity);
                        }
                    }
                    ReadFieldResult::Field { record_end } => {
                        std::str::from_utf8(&cell_buf).map_err(|_| CsvError::Unrenderable)?;
                        cell_buf.clear();
                        cols_in_row = cols_in_row.checked_add(1).ok_or(CsvError::Unrenderable)?;
                        if cols_in_row > limits.max_cols {
                            return Err(CsvError::Unrenderable);
                        }
                        if record_end {
                            max_cols = max_cols.max(cols_in_row as u64);
                            cols_in_row = 0;
                            current_row_bytes = 0;
                            at_row_start = true;
                        }
                    }
                    ReadFieldResult::End => {
                        return Err(CsvError::Integrity);
                    }
                }

                if bytes_since_yield >= SCRATCH_BUF_BYTES {
                    bytes_since_yield = 0;
                    tokio::task::yield_now().await;
                    check_deadline(deadline)?;
                }
            }
        }

        // Flush any final field/record at EOF (e.g., last row without trailing newline
        // or trailing comma).
        if !at_row_start {
            loop {
                check_deadline(deadline)?;
                let (res, _nin, nout) = reader.read_field(&[], &mut tmp);
                append_cell_bounded(&mut cell_buf, &tmp[..nout], limits.max_cell_bytes)?;
                match res {
                    ReadFieldResult::OutputFull => continue,
                    ReadFieldResult::Field { record_end } => {
                        std::str::from_utf8(&cell_buf).map_err(|_| CsvError::Unrenderable)?;
                        cell_buf.clear();
                        cols_in_row = cols_in_row.checked_add(1).ok_or(CsvError::Unrenderable)?;
                        if cols_in_row > limits.max_cols {
                            return Err(CsvError::Unrenderable);
                        }
                        if record_end {
                            max_cols = max_cols.max(cols_in_row as u64);
                        }
                    }
                    ReadFieldResult::InputEmpty | ReadFieldResult::End => break,
                }
            }
        }

        writer.flush().map_err(|_| CsvError::Unavailable)?;
        let offsets_file = writer.into_inner().map_err(|_| CsvError::Unavailable)?;
        let scratch_bytes = row_count
            .checked_mul(OFFSET_ENTRY_BYTES)
            .ok_or(CsvError::Unrenderable)?;

        Ok(Self {
            row_count,
            max_cols,
            total_bytes: pos,
            scratch_bytes,
            limits,
            offsets_file,
            _dir: dir,
        })
    }

    pub fn row_count(&self) -> u64 {
        self.row_count
    }

    pub fn max_cols(&self) -> u64 {
        self.max_cols
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn scratch_bytes(&self) -> u64 {
        self.scratch_bytes
    }

    /// Seek directly to the target row(s) byte span using `catalog.open_resolved`
    /// and encode the result as strict UTF-8 JSON bounded by `MAX_JSON_BYTES`.
    /// Never rescans from byte 0. Always re-authorizes via `catalog` even for
    /// out-of-bounds queries.
    pub async fn read(
        &self,
        query: CsvQuery,
        file: &Resolved,
        catalog: &Catalog,
    ) -> Result<Vec<u8>, CsvError> {
        self.read_with_limit(query, file, catalog, self.limits.max_json_bytes)
            .await
    }

    pub async fn read_with_limit(
        &self,
        query: CsvQuery,
        file: &Resolved,
        catalog: &Catalog,
        max_json_bytes: usize,
    ) -> Result<Vec<u8>, CsvError> {
        if self.total_bytes != file.size {
            catalog
                .verify_resolved(file)
                .await
                .map_err(map_catalog_error)?;
            return Err(CsvError::Integrity);
        }

        match query {
            CsvQuery::Tile { rb, cb } => {
                self.read_tile(rb, cb, file, catalog, max_json_bytes).await
            }
            CsvQuery::Cell { r, c } => self.read_cell(r, c, file, catalog, max_json_bytes).await,
        }
    }

    async fn read_tile(
        &self,
        rb: u64,
        cb: u64,
        file: &Resolved,
        catalog: &Catalog,
        max_json_bytes: usize,
    ) -> Result<Vec<u8>, CsvError> {
        let row_start = rb.checked_mul(TILE_ROWS).ok_or(CsvError::BadQuery)?;
        let col_start = cb.checked_mul(TILE_COLS).ok_or(CsvError::BadQuery)?;
        let col_end = col_start.saturating_add(TILE_COLS);

        let mut json = JsonBuf::new(max_json_bytes);
        if row_start >= self.row_count || col_start >= self.max_cols {
            catalog
                .verify_resolved(file)
                .await
                .map_err(map_catalog_error)?;
            json.push_str("{\"rows\":[],\"row_offset\":")?;
            json.push_u64(row_start)?;
            json.push_str(",\"col_offset\":")?;
            json.push_u64(col_start)?;
            json.push_str(",\"total_rows\":")?;
            json.push_u64(self.row_count)?;
            json.push_str(",\"total_cols\":")?;
            json.push_u64(self.max_cols)?;
            json.push_byte(b'}')?;
            return Ok(json.into_bytes());
        }

        let row_end = row_start.saturating_add(TILE_ROWS).min(self.row_count);
        let target_rows = row_end - row_start;
        let byte_start = self.row_offset(row_start)?;
        let byte_end = if row_end < self.row_count {
            self.row_offset(row_end)?
        } else {
            self.total_bytes
        };
        if byte_start >= byte_end || byte_end > self.total_bytes {
            return Err(CsvError::Integrity);
        }

        let opened = catalog
            .open_resolved(file, Some(byte_start..byte_end))
            .await
            .map_err(map_catalog_error)?;

        json.push_str("{\"rows\":[")?;
        let mut emitted_rows: u64 = 0;
        let deadline = Instant::now()
            .checked_add(self.limits.max_duration)
            .unwrap_or_else(Instant::now);

        parse_span(
            opened.stream,
            self.limits,
            deadline,
            target_rows,
            col_start..col_end,
            &mut |row_cells: &[String]| {
                if emitted_rows > 0 {
                    json.push_byte(b',')?;
                }
                json.push_byte(b'[')?;
                for (i, cell) in row_cells.iter().enumerate() {
                    if i > 0 {
                        json.push_byte(b',')?;
                    }
                    json.push_json_str(cell)?;
                }
                json.push_byte(b']')?;
                emitted_rows += 1;
                Ok(())
            },
        )
        .await?;

        json.push_str("],\"row_offset\":")?;
        json.push_u64(row_start)?;
        json.push_str(",\"col_offset\":")?;
        json.push_u64(col_start)?;
        json.push_str(",\"total_rows\":")?;
        json.push_u64(self.row_count)?;
        json.push_str(",\"total_cols\":")?;
        json.push_u64(self.max_cols)?;
        json.push_byte(b'}')?;
        // Re-authorize and confirm the same generation immediately after building JSON
        // so mid-stream restriction, expiry, or replacement never leaks derived cells.
        catalog
            .verify_resolved(file)
            .await
            .map_err(map_catalog_error)?;
        Ok(json.into_bytes())
    }

    async fn read_cell(
        &self,
        r: u64,
        c: u64,
        file: &Resolved,
        catalog: &Catalog,
        max_json_bytes: usize,
    ) -> Result<Vec<u8>, CsvError> {
        let mut json = JsonBuf::new(max_json_bytes);
        if r >= self.row_count {
            catalog
                .verify_resolved(file)
                .await
                .map_err(map_catalog_error)?;
            json.push_str("{\"row\":")?;
            json.push_u64(r)?;
            json.push_str(",\"col\":")?;
            json.push_u64(c)?;
            json.push_str(",\"value\":null,\"total_rows\":")?;
            json.push_u64(self.row_count)?;
            json.push_str(",\"total_cols\":")?;
            json.push_u64(self.max_cols)?;
            json.push_byte(b'}')?;
            return Ok(json.into_bytes());
        }

        let byte_start = self.row_offset(r)?;
        let byte_end = if r + 1 < self.row_count {
            self.row_offset(r + 1)?
        } else {
            self.total_bytes
        };
        if byte_start >= byte_end || byte_end > self.total_bytes {
            return Err(CsvError::Integrity);
        }

        let opened = catalog
            .open_resolved(file, Some(byte_start..byte_end))
            .await
            .map_err(map_catalog_error)?;

        let deadline = Instant::now()
            .checked_add(self.limits.max_duration)
            .unwrap_or_else(Instant::now);

        let found = extract_single_cell(opened.stream, self.limits, deadline, c).await?;

        json.push_str("{\"row\":")?;
        json.push_u64(r)?;
        json.push_str(",\"col\":")?;
        json.push_u64(c)?;
        json.push_str(",\"value\":")?;
        match found {
            Some(val) => json.push_json_str(&val)?,
            None => json.push_str("null")?,
        }
        json.push_str(",\"total_rows\":")?;
        json.push_u64(self.row_count)?;
        json.push_str(",\"total_cols\":")?;
        json.push_u64(self.max_cols)?;
        json.push_byte(b'}')?;
        // Re-authorize and confirm the same generation immediately after building JSON
        // so mid-stream restriction, expiry, or replacement never leaks derived cell values.
        catalog
            .verify_resolved(file)
            .await
            .map_err(map_catalog_error)?;
        Ok(json.into_bytes())
    }

    fn row_offset(&self, row: u64) -> Result<u64, CsvError> {
        if row >= self.row_count {
            return Err(CsvError::Integrity);
        }
        let pos = row
            .checked_mul(OFFSET_ENTRY_BYTES)
            .ok_or(CsvError::Integrity)?;
        let mut buf = [0u8; 8];
        self.offsets_file
            .read_exact_at(&mut buf, pos)
            .map_err(|_| CsvError::Unavailable)?;
        Ok(u64::from_le_bytes(buf))
    }
}

async fn extract_single_cell(
    mut stream: ByteStream,
    limits: CsvLimits,
    deadline: Instant,
    target_col: u64,
) -> Result<Option<String>, CsvError> {
    let mut reader = new_csv_reader();
    let mut tmp = vec![0u8; SCRATCH_BUF_BYTES];
    let mut cell_buf = Vec::new();
    let mut col_idx: u64 = 0;
    let mut row_bytes: usize = 0;
    let mut found: Option<String> = None;
    let mut done_row = false;

    while !done_row {
        let remaining = remaining_duration(deadline)?;
        let next = tokio::time::timeout(remaining, stream.next())
            .await
            .map_err(|_| CsvError::Timeout)?;
        check_deadline(deadline)?;

        let chunk = match next {
            None => break,
            Some(Err(StoreError::Absent)) => return Err(CsvError::NotFound),
            Some(Err(StoreError::Integrity)) => return Err(CsvError::Integrity),
            Some(Err(_)) => return Err(CsvError::Unavailable),
            Some(Ok(chunk)) => chunk,
        };
        if chunk.is_empty() {
            continue;
        }
        let mut slice = chunk.as_ref();
        while !slice.is_empty() && !done_row {
            check_deadline(deadline)?;
            let (res, nin, nout) = reader.read_field(slice, &mut tmp);
            slice = &slice[nin..];
            row_bytes = row_bytes.checked_add(nin).ok_or(CsvError::Unrenderable)?;
            if row_bytes > limits.max_row_bytes {
                return Err(CsvError::Unrenderable);
            }
            if col_idx == target_col {
                append_cell_bounded(&mut cell_buf, &tmp[..nout], limits.max_cell_bytes)?;
            }
            match res {
                ReadFieldResult::InputEmpty | ReadFieldResult::OutputFull => {
                    if nin == 0 && nout == 0 {
                        return Err(CsvError::Integrity);
                    }
                }
                ReadFieldResult::Field { record_end } => {
                    if col_idx == target_col {
                        let s = String::from_utf8(std::mem::take(&mut cell_buf))
                            .map_err(|_| CsvError::Unrenderable)?;
                        found = Some(s);
                    } else {
                        cell_buf.clear();
                    }
                    col_idx = col_idx.checked_add(1).ok_or(CsvError::Unrenderable)?;
                    if col_idx as usize > limits.max_cols {
                        return Err(CsvError::Unrenderable);
                    }
                    if record_end {
                        done_row = true;
                    }
                }
                ReadFieldResult::End => {
                    done_row = true;
                }
            }
        }
    }

    if !done_row {
        loop {
            check_deadline(deadline)?;
            let (res, _nin, nout) = reader.read_field(&[], &mut tmp);
            if col_idx == target_col {
                append_cell_bounded(&mut cell_buf, &tmp[..nout], limits.max_cell_bytes)?;
            }
            match res {
                ReadFieldResult::OutputFull => continue,
                ReadFieldResult::Field { record_end } => {
                    if col_idx == target_col {
                        let s = String::from_utf8(std::mem::take(&mut cell_buf))
                            .map_err(|_| CsvError::Unrenderable)?;
                        found = Some(s);
                    }
                    col_idx = col_idx.checked_add(1).ok_or(CsvError::Unrenderable)?;
                    if col_idx as usize > limits.max_cols {
                        return Err(CsvError::Unrenderable);
                    }
                    if record_end {
                        break;
                    }
                }
                ReadFieldResult::InputEmpty | ReadFieldResult::End => break,
            }
        }
    }

    Ok(found)
}

async fn parse_span<E>(
    mut stream: ByteStream,
    limits: CsvLimits,
    deadline: Instant,
    target_rows: u64,
    col_range: std::ops::Range<u64>,
    on_row: &mut E,
) -> Result<(), CsvError>
where
    E: FnMut(&[String]) -> Result<(), CsvError>,
{
    let mut reader = new_csv_reader();
    let mut tmp = vec![0u8; SCRATCH_BUF_BYTES];
    let mut cell_buf = Vec::new();
    let mut row_cells: Vec<String> = Vec::with_capacity(TILE_COLS as usize);
    let mut rows_emitted: u64 = 0;
    let mut col_idx: u64 = 0;
    let mut row_bytes: usize = 0;
    let mut at_row_start = true;
    let mut bytes_since_yield: usize = 0;

    while rows_emitted < target_rows {
        let remaining = remaining_duration(deadline)?;
        let next = tokio::time::timeout(remaining, stream.next())
            .await
            .map_err(|_| CsvError::Timeout)?;
        check_deadline(deadline)?;

        let chunk = match next {
            None => break,
            Some(Err(StoreError::Absent)) => return Err(CsvError::NotFound),
            Some(Err(StoreError::Integrity)) => return Err(CsvError::Integrity),
            Some(Err(_)) => return Err(CsvError::Unavailable),
            Some(Ok(chunk)) => chunk,
        };
        if chunk.is_empty() {
            continue;
        }

        let mut slice = chunk.as_ref();
        while !slice.is_empty() && rows_emitted < target_rows {
            check_deadline(deadline)?;

            if at_row_start {
                let skip = slice
                    .iter()
                    .take_while(|&&b| b == b'\r' || b == b'\n')
                    .count();
                if skip > 0 {
                    let (_res, nin, _nout) = reader.read_field(&slice[..skip], &mut tmp);
                    if nin == 0 {
                        return Err(CsvError::Integrity);
                    }
                    slice = &slice[nin..];
                    continue;
                }
            }
            at_row_start = false;

            let (res, nin, nout) = reader.read_field(slice, &mut tmp);
            slice = &slice[nin..];
            bytes_since_yield = bytes_since_yield.saturating_add(nin);

            row_bytes = row_bytes.checked_add(nin).ok_or(CsvError::Unrenderable)?;
            if row_bytes > limits.max_row_bytes {
                return Err(CsvError::Unrenderable);
            }

            if col_range.contains(&col_idx) {
                append_cell_bounded(&mut cell_buf, &tmp[..nout], limits.max_cell_bytes)?;
            }

            match res {
                ReadFieldResult::InputEmpty | ReadFieldResult::OutputFull => {
                    if nin == 0 && nout == 0 {
                        return Err(CsvError::Integrity);
                    }
                }
                ReadFieldResult::Field { record_end } => {
                    if col_range.contains(&col_idx) {
                        let s = String::from_utf8(std::mem::take(&mut cell_buf))
                            .map_err(|_| CsvError::Unrenderable)?;
                        row_cells.push(s);
                    } else {
                        cell_buf.clear();
                    }
                    col_idx = col_idx.checked_add(1).ok_or(CsvError::Unrenderable)?;
                    if col_idx as usize > limits.max_cols {
                        return Err(CsvError::Unrenderable);
                    }
                    if record_end {
                        on_row(&row_cells)?;
                        row_cells.clear();
                        rows_emitted += 1;
                        col_idx = 0;
                        row_bytes = 0;
                        at_row_start = true;
                    }
                }
                ReadFieldResult::End => return Err(CsvError::Integrity),
            }

            if bytes_since_yield >= SCRATCH_BUF_BYTES {
                bytes_since_yield = 0;
                tokio::task::yield_now().await;
                check_deadline(deadline)?;
            }
        }
    }

    if rows_emitted < target_rows && !at_row_start {
        loop {
            check_deadline(deadline)?;
            let (res, _nin, nout) = reader.read_field(&[], &mut tmp);
            if col_range.contains(&col_idx) {
                append_cell_bounded(&mut cell_buf, &tmp[..nout], limits.max_cell_bytes)?;
            }
            match res {
                ReadFieldResult::OutputFull => continue,
                ReadFieldResult::Field { record_end } => {
                    if col_range.contains(&col_idx) {
                        let s = String::from_utf8(std::mem::take(&mut cell_buf))
                            .map_err(|_| CsvError::Unrenderable)?;
                        row_cells.push(s);
                    }
                    col_idx = col_idx.checked_add(1).ok_or(CsvError::Unrenderable)?;
                    if col_idx as usize > limits.max_cols {
                        return Err(CsvError::Unrenderable);
                    }
                    if record_end {
                        on_row(&row_cells)?;
                        row_cells.clear();
                        break;
                    }
                }
                ReadFieldResult::InputEmpty | ReadFieldResult::End => break,
            }
        }
    }

    let _ = rows_emitted;
    Ok(())
}

fn new_csv_reader() -> Reader {
    ReaderBuilder::new()
        .quoting(true)
        .double_quote(true)
        .terminator(Terminator::CRLF)
        .build()
}

fn append_cell_bounded(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), CsvError> {
    if chunk.is_empty() {
        return Ok(());
    }
    let next_len = buf
        .len()
        .checked_add(chunk.len())
        .ok_or(CsvError::Unrenderable)?;
    if next_len > limit {
        return Err(CsvError::Unrenderable);
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

fn ensure_private_dir(root: &Path) -> Result<(), CsvError> {
    if !root.exists() {
        fs::create_dir_all(root).map_err(|_| CsvError::Unavailable)?;
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn check_deadline(deadline: Instant) -> Result<(), CsvError> {
    if Instant::now() >= deadline {
        return Err(CsvError::Timeout);
    }
    Ok(())
}

fn remaining_duration(deadline: Instant) -> Result<Duration, CsvError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(CsvError::Timeout)
}

fn map_catalog_error(err: CatalogError) -> CsvError {
    match err {
        CatalogError::Restricted => CsvError::Restricted,
        CatalogError::NotFound | CatalogError::Absent => CsvError::NotFound,
        CatalogError::Unavailable
        | CatalogError::Conflict
        | CatalogError::Stale
        | CatalogError::Timeout
        | CatalogError::Unscanned => CsvError::Unavailable,
        CatalogError::Integrity
        | CatalogError::Unsatisfiable { .. }
        | CatalogError::Empty
        | CatalogError::TooLarge
        | CatalogError::Input
        | CatalogError::InvalidPolicy => CsvError::Integrity,
    }
}

struct JsonBuf {
    buf: Vec<u8>,
    limit: usize,
}

impl JsonBuf {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }

    fn ensure(&self, add: usize) -> Result<(), CsvError> {
        if self
            .buf
            .len()
            .checked_add(add)
            .is_none_or(|n| n > self.limit)
        {
            return Err(CsvError::Unrenderable);
        }
        Ok(())
    }

    fn push_byte(&mut self, b: u8) -> Result<(), CsvError> {
        self.ensure(1)?;
        self.buf.push(b);
        Ok(())
    }

    fn push_str(&mut self, s: &str) -> Result<(), CsvError> {
        self.ensure(s.len())?;
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn push_u64(&mut self, val: u64) -> Result<(), CsvError> {
        let mut tmp = [0u8; 20];
        let s = fmt_u64(val, &mut tmp);
        self.push_str(s)
    }

    fn push_json_str(&mut self, s: &str) -> Result<(), CsvError> {
        self.push_byte(b'"')?;
        let bytes = s.as_bytes();
        let mut last = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let esc = match b {
                b'"' => b"\\\"".as_slice(),
                b'\\' => b"\\\\".as_slice(),
                0x08 => b"\\b".as_slice(),
                0x0c => b"\\f".as_slice(),
                b'\n' => b"\\n".as_slice(),
                b'\r' => b"\\r".as_slice(),
                b'\t' => b"\\t".as_slice(),
                c if c < 0x20 => {
                    if last < i {
                        self.ensure(i - last)?;
                        self.buf.extend_from_slice(&bytes[last..i]);
                    }
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let u = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(c >> 4) as usize],
                        HEX[(c & 0x0f) as usize],
                    ];
                    self.ensure(u.len())?;
                    self.buf.extend_from_slice(&u);
                    last = i + 1;
                    continue;
                }
                _ => continue,
            };
            if last < i {
                self.ensure(i - last)?;
                self.buf.extend_from_slice(&bytes[last..i]);
            }
            self.ensure(esc.len())?;
            self.buf.extend_from_slice(esc);
            last = i + 1;
        }
        if last < bytes.len() {
            self.ensure(bytes.len() - last)?;
            self.buf.extend_from_slice(&bytes[last..]);
        }
        self.push_byte(b'"')
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

fn fmt_u64(mut val: u64, buf: &mut [u8; 20]) -> &str {
    if val == 0 {
        return "0";
    }
    let mut i = buf.len();
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    std::str::from_utf8(&buf[i..]).expect("ASCII digits")
}

type CacheKey = (Uuid, Option<u32>);

struct CacheEntry {
    index: Arc<CsvIndex>,
    bytes: u64,
    last_used: u64,
    expires: std::time::Instant,
}

struct CacheInner {
    entries: HashMap<CacheKey, CacheEntry>,
    total_bytes: u64,
    clock: u64,
}

/// Bounded scratch-backed LRU cache of `CsvIndex` handles keyed by
/// `(generation, revision)`, each entry living at most [`DERIVATIVE_TTL`], paired with a global per-worker semaphore
/// limiting concurrent indexers to `MAX_CONCURRENT_INDEXERS`.
pub struct CsvCache {
    scratch_root: PathBuf,
    max_entries: usize,
    max_bytes: u64,
    ttl: Duration,
    indexer_permits: Arc<Semaphore>,
    inner: Mutex<CacheInner>,
}

impl CsvCache {
    pub fn new(scratch_root: PathBuf) -> Self {
        Self::with_bounds(scratch_root, DEFAULT_CACHE_ENTRIES, DEFAULT_CACHE_BYTES)
    }

    pub fn with_bounds(scratch_root: PathBuf, max_entries: usize, max_bytes: u64) -> Self {
        Self {
            scratch_root,
            max_entries,
            max_bytes,
            ttl: DERIVATIVE_TTL,
            indexer_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_INDEXERS)),
            inner: Mutex::new(CacheInner {
                entries: HashMap::new(),
                total_bytes: 0,
                clock: 0,
            }),
        }
    }

    /// Shortens the entry lifetime.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl.min(DERIVATIVE_TTL);
        self
    }

    pub fn scratch_root(&self) -> &Path {
        &self.scratch_root
    }

    pub fn try_acquire_indexer(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.indexer_permits).try_acquire_owned().ok()
    }

    pub fn get(&self, generation: Uuid, revision: Option<u32>) -> Option<Arc<CsvIndex>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (generation, revision);
        let clock = inner.clock.wrapping_add(1);
        inner.clock = clock;
        let entry = inner
            .entries
            .get_mut(&key)
            .filter(|entry| entry.expires > std::time::Instant::now())?;
        entry.last_used = clock;
        Some(Arc::clone(&entry.index))
    }

    pub fn insert(&self, generation: Uuid, revision: Option<u32>, index: Arc<CsvIndex>) {
        let bytes = index.scratch_bytes();
        if self.max_entries == 0 || bytes > self.max_bytes {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (generation, revision);
        if let Some(old) = inner.entries.remove(&key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(old.bytes);
        }
        while inner.entries.len() >= self.max_entries
            || inner.total_bytes.saturating_add(bytes) > self.max_bytes
        {
            let Some(lru_key) = inner
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(evicted) = inner.entries.remove(&lru_key) {
                inner.total_bytes = inner.total_bytes.saturating_sub(evicted.bytes);
            }
        }
        inner.clock = inner.clock.wrapping_add(1);
        let clock = inner.clock;
        inner.total_bytes = inner.total_bytes.saturating_add(bytes);
        inner.entries.insert(
            key,
            CacheEntry {
                index,
                bytes,
                last_used: clock,
                expires: std::time::Instant::now() + self.ttl,
            },
        );
    }

    pub fn remove(&self, generation: Uuid, revision: Option<u32>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(removed) = inner.entries.remove(&(generation, revision)) {
            inner.total_bytes = inner.total_bytes.saturating_sub(removed.bytes);
        }
    }

    /// Drops every entry derived from a generation.
    pub fn invalidate(&self, generation: Uuid) {
        self.retain(|key, _| key.0 != generation);
    }

    /// Drops expired entries and returns the generations still cached.
    pub fn sweep(&self) -> Vec<Uuid> {
        let now = std::time::Instant::now();
        self.retain(|_, entry| entry.expires > now)
    }

    fn retain(&self, keep: impl Fn(&CacheKey, &CacheEntry) -> bool) -> Vec<Uuid> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.retain(|key, entry| keep(key, entry));
        inner.total_bytes = inner.entries.values().map(|entry| entry.bytes).sum();
        inner.entries.keys().map(|key| key.0).collect()
    }

    pub fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn total_bytes(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }
}
