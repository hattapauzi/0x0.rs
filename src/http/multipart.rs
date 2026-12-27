use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, HttpBody},
    http::{HeaderMap, header},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use zero_host::{
    catalog::{Catalog, Limits, Staged},
    limits::Permit,
    storage::{ByteStream, StoreError},
};

use super::{PublicState, upload::UploadError};

pub const MAX_PART_HEADERS_BYTES: usize = 16 * 1024;
pub const MAX_FRAMING_BYTES: u64 = 1024 * 1024;
pub const MAX_URL_FIELD_BYTES: u64 = 4096;
const MAX_BOUNDARY_LEN: usize = 70;
const MAX_CONTENT_TYPE_LEN: usize = 4096;
const MAX_HEADER_LINES: usize = 64;
const CHANNEL_DEPTH: usize = 2;
const EMIT_SLICE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MultipartLimits {
    pub max_payload: u64,
    pub max_framing: u64,
    pub max_headers: usize,
    pub idle: Duration,
    pub total: Duration,
}

impl MultipartLimits {
    pub(crate) fn for_state(state: &PublicState) -> Self {
        Self {
            max_payload: state.settings.max_bytes,
            max_framing: MAX_FRAMING_BYTES,
            max_headers: MAX_PART_HEADERS_BYTES,
            idle: Duration::from_secs(u64::from(state.access.upload_idle_seconds)),
            total: Duration::from_secs(u64::from(state.access.upload_seconds)),
        }
    }
}

/// Strictly parse `Content-Type: multipart/form-data; boundary=...`.
pub fn parse_boundary(headers: &HeaderMap) -> Result<String, UploadError> {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let raw = values.next().ok_or(UploadError::BadRequest)?;
    if values.next().is_some() {
        return Err(UploadError::BadRequest);
    }
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONTENT_TYPE_LEN {
        return Err(UploadError::BadRequest);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UploadError::BadRequest)?;
    if text.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7F) {
        return Err(UploadError::BadRequest);
    }

    let (media_type, params) = match text.split_once(';') {
        Some((m, p)) => (m.trim_matches(|c| c == ' ' || c == '\t'), p),
        None => return Err(UploadError::BadRequest),
    };
    if !media_type.eq_ignore_ascii_case("multipart/form-data") {
        return Err(UploadError::BadRequest);
    }

    let mut boundary: Option<String> = None;
    let mut rest = params;
    while !rest.is_empty() {
        let trimmed = trim_ows(rest);
        if trimmed.is_empty() {
            return Err(UploadError::BadRequest);
        }
        let (name, after_eq) = trimmed.split_once('=').ok_or(UploadError::BadRequest)?;
        if !is_http_token(name.as_bytes()) {
            return Err(UploadError::BadRequest);
        }
        let (value, tail) = parse_param_value_str(after_eq)?;
        if name.eq_ignore_ascii_case("boundary") {
            if boundary.is_some() {
                return Err(UploadError::BadRequest);
            }
            if !is_valid_boundary(value.as_bytes()) {
                return Err(UploadError::BadRequest);
            }
            boundary = Some(value);
        } else {
            return Err(UploadError::BadRequest);
        }
        let tail = trim_ows(tail);
        if tail.is_empty() {
            break;
        }
        rest = tail.strip_prefix(';').ok_or(UploadError::BadRequest)?;
    }

    boundary.ok_or(UploadError::BadRequest)
}

/// Stream one complete RFC 7578 multipart request (single `file` part) into the catalog.
///
/// Consumes through the closing `--boundary--` delimiter and epilogue to HTTP EOF before
/// returning `Ok((staged, raw_filename))`. Typed form errors are preserved outside
/// `StoreError` so framing/overflow/empty failures never become opaque `503` responses.
pub async fn receive(
    body: Body,
    boundary: &str,
    state: &PublicState,
    permit: Option<&mut Permit>,
) -> Result<(Staged, Option<Vec<u8>>), UploadError> {
    receive_with_limits_and_lease(
        body,
        boundary,
        &state.catalog,
        MultipartLimits::for_state(state),
        zero_host::catalog::verified_lease_ms(state.scan_wait),
        permit,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn receive_with_limits(
    body: Body,
    boundary: &str,
    catalog: &Catalog,
    limits: MultipartLimits,
) -> Result<(Staged, Option<Vec<u8>>), UploadError> {
    receive_with_limits_and_lease(
        body,
        boundary,
        catalog,
        limits,
        zero_host::catalog::verified_lease_ms(Duration::from_secs(300)),
        None,
    )
    .await
}

pub(crate) async fn receive_with_limits_and_lease(
    body: Body,
    boundary: &str,
    catalog: &Catalog,
    limits: MultipartLimits,
    verified_lease_ms: i64,
    permit: Option<&mut Permit>,
) -> Result<(Staged, Option<Vec<u8>>), UploadError> {
    if !is_valid_boundary(boundary.as_bytes()) {
        return Err(UploadError::BadRequest);
    }
    let deadline = Instant::now()
        .checked_add(limits.total)
        .ok_or(UploadError::Unavailable)?;

    let (tx, rx) = mpsc::channel::<Bytes>(CHANNEL_DEPTH);
    let eof_ok = Arc::new(AtomicBool::new(false));
    let (start_tx, start_rx) = oneshot::channel::<()>();

    let stage_eof_ok = Arc::clone(&eof_ok);
    let stage_limits = Limits {
        bytes: limits.max_payload,
        idle: limits.idle,
        total: limits.total,
    };
    let stage_fut = async move {
        if start_rx.await.is_err() {
            return None;
        }
        let input: ByteStream = stream::unfold((rx, stage_eof_ok), |(mut rx, eof_ok)| async move {
            match rx.recv().await {
                Some(chunk) => Some((Ok(chunk), (rx, eof_ok))),
                None if eof_ok.load(Ordering::Acquire) => None,
                None => Some((Err(StoreError::Unavailable), (rx, eof_ok))),
            }
        })
        .boxed();
        Some(
            catalog
                .stage_with(input, stage_limits, verified_lease_ms)
                .await,
        )
    };

    let parse_fut = parse_single_part(
        body,
        boundary,
        limits,
        deadline,
        ExpectedPart::File,
        Sink::Channel(tx, Some(start_tx)),
        &eof_ok,
        permit,
    );

    tokio::pin!(stage_fut);
    tokio::pin!(parse_fut);

    let parse_res = tokio::select! {
        res = &mut parse_fut => res,
        stage_res = &mut stage_fut => {
            // Stage stopped early (e.g. DB/storage failure or catalog limit).
            // Drop parse_fut to stop reading the body immediately.
            return match stage_res {
                Some(Err(err)) => Err(map_stage_error(err)),
                Some(Ok(_)) | None => Err(UploadError::Unavailable),
            };
        }
    };

    match parse_res {
        Ok(raw_filename) => match stage_fut.await {
            Some(Ok(staged)) => Ok((staged, raw_filename)),
            Some(Err(err)) => Err(map_stage_error(err)),
            None => Err(UploadError::Empty),
        },
        Err(upload_err) => {
            // tx and start_tx have been dropped with eof_ok == false, so stage_fut
            // observes Err(StoreError::Unavailable) and completes bounded abort cleanup.
            let _ = stage_fut.await;
            Err(upload_err)
        }
    }
}

/// Stream one RFC 7578 multipart request containing a single `url` field (<= 4096 bytes).
pub async fn receive_url(
    body: Body,
    boundary: &str,
    limits: MultipartLimits,
) -> Result<String, UploadError> {
    if !is_valid_boundary(boundary.as_bytes()) {
        return Err(UploadError::BadRequest);
    }
    let deadline = Instant::now()
        .checked_add(limits.total)
        .ok_or(UploadError::Unavailable)?;
    let url_limits = MultipartLimits {
        max_payload: MAX_URL_FIELD_BYTES,
        ..limits
    };
    let eof_ok = AtomicBool::new(false);
    let mut out = Vec::new();
    match parse_single_part(
        body,
        boundary,
        url_limits,
        deadline,
        ExpectedPart::Url,
        Sink::Memory(&mut out),
        &eof_ok,
        None,
    )
    .await
    {
        Ok(_) => String::from_utf8(out).map_err(|_| UploadError::BadRequest),
        Err(UploadError::TooLarge | UploadError::Empty | UploadError::UrlField) => {
            Err(UploadError::BadRequest)
        }
        Err(err) => Err(err),
    }
}

fn map_stage_error(err: zero_host::catalog::Error) -> UploadError {
    use zero_host::catalog::Error;
    match err {
        Error::Empty => UploadError::Empty,
        Error::TooLarge => UploadError::TooLarge,
        Error::Timeout => UploadError::Timeout,
        Error::Input => UploadError::BadRequest,
        Error::Restricted => UploadError::Restricted,
        Error::Unavailable
        | Error::Stale
        | Error::Absent
        | Error::Integrity
        | Error::NotFound
        | Error::Unsatisfiable { .. }
        | Error::InvalidPolicy
        | Error::Conflict
        | Error::Unscanned => UploadError::Unavailable,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpectedPart {
    File,
    Url,
}

enum Sink<'a> {
    Channel(mpsc::Sender<Bytes>, Option<oneshot::Sender<()>>),
    Memory(&'a mut Vec<u8>),
}

#[allow(clippy::too_many_arguments)]
async fn parse_single_part(
    body: Body,
    boundary: &str,
    limits: MultipartLimits,
    deadline: Instant,
    expected: ExpectedPart,
    sink: Sink<'_>,
    eof_ok: &AtomicBool,
    permit: Option<&mut Permit>,
) -> Result<Option<Vec<u8>>, UploadError> {
    let mut reader = Parser {
        body,
        limits,
        deadline,
        framing_bytes: 0,
        payload_bytes: 0,
        sink: Some(sink),
        permit,
    };

    let open = format!("--{boundary}").into_bytes();
    let delim = format!("\r\n--{boundary}").into_bytes();

    // 1. Consume optional preamble and opening `--boundary[SP|HTAB]*CRLF`.
    let mut carry = reader.consume_preamble_and_open(&open, &delim).await?;

    // 2. Read and strictly validate the single part's headers (bounded before buffering).
    let raw_headers = reader.read_part_headers(&mut carry).await?;
    let disp = parse_part_headers(&raw_headers)?;
    let raw_filename = match expected {
        ExpectedPart::File => match disp.name.as_slice() {
            b"file" => disp.filename,
            b"url" => return Err(UploadError::UrlField),
            _ => return Err(UploadError::BadRequest),
        },
        ExpectedPart::Url => {
            if disp.name.as_slice() != b"url" || disp.filename.is_some() {
                return Err(UploadError::BadRequest);
            }
            None
        }
    };

    // 3. Stream part payload bytes until `\r\n--boundary`.
    reader.stream_part_payload(&delim, &mut carry).await?;

    // 4. Require closing `--` (reject second part or malformed delimiter), optional
    //    transport padding, optional CRLF + epilogue, and consume to HTTP EOF.
    reader.consume_close_and_epilogue(&mut carry).await?;

    // 5. Reject zero-byte part after validating the entire form syntax and EOF.
    if reader.payload_bytes == 0 {
        return Err(UploadError::Empty);
    }

    eof_ok.store(true, Ordering::Release);
    drop(reader.sink.take());
    Ok(raw_filename)
}

struct Parser<'a> {
    body: Body,
    limits: MultipartLimits,
    deadline: Instant,
    framing_bytes: u64,
    payload_bytes: u64,
    sink: Option<Sink<'a>>,
    permit: Option<&'a mut Permit>,
}

impl Parser<'_> {
    fn add_framing(&mut self, count: usize) -> Result<(), UploadError> {
        self.framing_bytes = self
            .framing_bytes
            .checked_add(count as u64)
            .filter(|&total| total <= self.limits.max_framing)
            .ok_or(UploadError::TooLarge)?;
        Ok(())
    }

    async fn emit_payload(&mut self, mut chunk: Bytes) -> Result<(), UploadError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.payload_bytes = self
            .payload_bytes
            .checked_add(chunk.len() as u64)
            .filter(|&total| total <= self.limits.max_payload)
            .ok_or(UploadError::TooLarge)?;

        if let Some(permit) = self.permit.as_deref_mut() {
            permit
                .charge(chunk.len() as u64)
                .await
                .map_err(super::upload::map_limit_error)?;
        }

        match self.sink.as_mut().ok_or(UploadError::Unavailable)? {
            Sink::Channel(tx, start_tx) => {
                if let Some(start) = start_tx.take() {
                    let _ = start.send(());
                }
                while !chunk.is_empty() {
                    let slice = if chunk.len() > EMIT_SLICE_LIMIT {
                        chunk.split_to(EMIT_SLICE_LIMIT)
                    } else {
                        std::mem::take(&mut chunk)
                    };
                    tx.send(slice).await.map_err(|_| UploadError::Unavailable)?;
                }
            }
            Sink::Memory(buf) => {
                buf.extend_from_slice(&chunk);
            }
        }
        Ok(())
    }

    async fn next_data_chunk(&mut self) -> Result<Option<Bytes>, UploadError> {
        let idle_deadline = Instant::now()
            .checked_add(self.limits.idle)
            .ok_or(UploadError::Unavailable)?;
        let read_deadline = self.deadline.min(idle_deadline);
        loop {
            let frame = tokio::time::timeout_at(
                read_deadline,
                std::future::poll_fn(|cx| Pin::new(&mut self.body).poll_frame(cx)),
            )
            .await
            .map_err(|_| UploadError::Timeout)?;
            match frame {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                        tokio::task::consume_budget().await;
                    }
                }
                Some(Err(_)) => return Err(UploadError::BadRequest),
                None => return Ok(None),
            }
        }
    }

    async fn consume_preamble_and_open(
        &mut self,
        open: &[u8],
        delim: &[u8],
    ) -> Result<Bytes, UploadError> {
        // Fill initial bytes enough to decide whether byte 0 begins with `--boundary`.
        let mut buf: Vec<u8> = Vec::new();
        while buf.len() < open.len() {
            match self.next_data_chunk().await? {
                Some(chunk) => {
                    let need = (open.len() - buf.len()).min(chunk.len());
                    buf.extend_from_slice(&chunk[..need]);
                    if !open.starts_with(&buf) {
                        // Byte 0 is not `--boundary`; transition to preamble scan with all bytes.
                        let mut scan = buf;
                        scan.extend_from_slice(&chunk[need..]);
                        let mut tail = self.scan_preamble_for_delim(scan, delim).await?;
                        return self.consume_open_line_end(&mut tail).await;
                    }
                    if buf.len() == open.len() {
                        self.add_framing(open.len())?;
                        let mut tail = chunk.slice(need..);
                        return self.consume_open_line_end(&mut tail).await;
                    }
                }
                None => return Err(UploadError::BadRequest),
            }
        }
        Err(UploadError::BadRequest)
    }

    async fn scan_preamble_for_delim(
        &mut self,
        initial: Vec<u8>,
        delim: &[u8],
    ) -> Result<Bytes, UploadError> {
        let mut pending = initial;
        let mut current = Bytes::new();
        loop {
            if !pending.is_empty() {
                if !current.is_empty() {
                    let take = current.len().min(delim.len());
                    pending.extend_from_slice(&current[..take]);
                    current = current.slice(take..);
                }
                if let Some(pos) = find_subslice(&pending, delim) {
                    self.add_framing(pos + delim.len())?;
                    let after = &pending[pos + delim.len()..];
                    if after.is_empty() {
                        return Ok(current);
                    }
                    let mut rest = Vec::with_capacity(after.len() + current.len());
                    rest.extend_from_slice(after);
                    rest.extend_from_slice(&current);
                    return Ok(Bytes::from(rest));
                }
                let hold = longest_prefix_suffix(&pending, delim);
                let discard = pending.len() - hold;
                if discard > 0 {
                    self.add_framing(discard)?;
                    pending.drain(..discard);
                }
                if !current.is_empty() {
                    continue;
                }
            } else if !current.is_empty() {
                if let Some(pos) = find_subslice(&current, delim) {
                    self.add_framing(pos + delim.len())?;
                    return Ok(current.slice(pos + delim.len()..));
                }
                let hold = longest_prefix_suffix(&current, delim);
                let discard = current.len() - hold;
                if discard > 0 {
                    self.add_framing(discard)?;
                }
                pending.extend_from_slice(&current[discard..]);
                current.clear();
            }

            let Some(chunk) = self.next_data_chunk().await? else {
                return Err(UploadError::BadRequest);
            };
            current = chunk;
        }
    }

    async fn consume_open_line_end(&mut self, carry: &mut Bytes) -> Result<Bytes, UploadError> {
        let mut saw_cr = false;
        loop {
            if carry.is_empty() {
                match self.next_data_chunk().await? {
                    Some(chunk) => *carry = chunk,
                    None => return Err(UploadError::BadRequest),
                }
            }
            for idx in 0..carry.len() {
                let b = carry[idx];
                if saw_cr {
                    return if b == b'\n' {
                        self.add_framing(idx + 1)?;
                        Ok(carry.slice(idx + 1..))
                    } else {
                        Err(UploadError::BadRequest)
                    };
                }
                match b {
                    b' ' | b'\t' => {}
                    b'\r' => saw_cr = true,
                    // Closing boundary right away (`--boundary--`) means zero parts.
                    _ => return Err(UploadError::BadRequest),
                }
            }
            let len = carry.len();
            self.add_framing(len)?;
            carry.clear();
        }
    }

    async fn read_part_headers(&mut self, carry: &mut Bytes) -> Result<Vec<u8>, UploadError> {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if carry.is_empty() {
                match self.next_data_chunk().await? {
                    Some(chunk) => *carry = chunk,
                    None => return Err(UploadError::BadRequest),
                }
            }
            for idx in 0..carry.len() {
                let b = carry[idx];
                if b == b'\n' && buf.last().copied() != Some(b'\r') {
                    return Err(UploadError::BadRequest);
                }
                if buf.last().copied() == Some(b'\r') && b != b'\n' {
                    return Err(UploadError::BadRequest);
                }
                // Check framing and header limits BEFORE buffering this byte.
                self.add_framing(1)?;
                if buf.len() >= self.limits.max_headers {
                    return Err(UploadError::TooLarge);
                }
                buf.push(b);

                if buf == b"\r\n" {
                    *carry = carry.slice(idx + 1..);
                    return Ok(Vec::new());
                }
                if buf.ends_with(b"\r\n\r\n") {
                    buf.truncate(buf.len() - 4);
                    *carry = carry.slice(idx + 1..);
                    return Ok(buf);
                }
            }
            carry.clear();
        }
    }

    async fn stream_part_payload(
        &mut self,
        delim: &[u8],
        carry: &mut Bytes,
    ) -> Result<(), UploadError> {
        let mut pending: Vec<u8> = Vec::new();
        let mut current = std::mem::take(carry);
        loop {
            if current.is_empty() {
                match self.next_data_chunk().await? {
                    Some(chunk) => current = chunk,
                    None => return Err(UploadError::BadRequest),
                }
            }

            if pending.is_empty() {
                if let Some(pos) = find_subslice(&current, delim) {
                    if pos > 0 {
                        self.emit_payload(current.slice(..pos)).await?;
                    }
                    self.add_framing(delim.len())?;
                    *carry = current.slice(pos + delim.len()..);
                    return Ok(());
                }
                let hold = longest_prefix_suffix(&current, delim);
                let emit_len = current.len() - hold;
                if emit_len > 0 {
                    self.emit_payload(current.slice(..emit_len)).await?;
                }
                if hold > 0 {
                    pending.extend_from_slice(&current[emit_len..]);
                }
                current.clear();
            } else {
                let take = current.len().min(delim.len());
                pending.extend_from_slice(&current[..take]);
                let rest = current.slice(take..);
                if let Some(pos) = find_subslice(&pending, delim) {
                    if pos > 0 {
                        self.emit_payload(Bytes::copy_from_slice(&pending[..pos]))
                            .await?;
                    }
                    self.add_framing(delim.len())?;
                    let after = &pending[pos + delim.len()..];
                    if after.is_empty() {
                        *carry = rest;
                    } else if rest.is_empty() {
                        *carry = Bytes::copy_from_slice(after);
                    } else {
                        let mut out = Vec::with_capacity(after.len() + rest.len());
                        out.extend_from_slice(after);
                        out.extend_from_slice(&rest);
                        *carry = Bytes::from(out);
                    }
                    return Ok(());
                }
                let hold = longest_prefix_suffix(&pending, delim);
                let emit_len = pending.len() - hold;
                if emit_len > 0 {
                    self.emit_payload(Bytes::copy_from_slice(&pending[..emit_len]))
                        .await?;
                    pending.drain(..emit_len);
                }
                current = rest;
            }
        }
    }

    async fn consume_close_and_epilogue(&mut self, carry: &mut Bytes) -> Result<(), UploadError> {
        // Expect exact `--` immediately after `\r\n--boundary`.
        let mut hyphens = [0u8; 2];
        let mut got = 0usize;
        while got < 2 {
            if carry.is_empty() {
                match self.next_data_chunk().await? {
                    Some(chunk) => *carry = chunk,
                    None => return Err(UploadError::BadRequest),
                }
            }
            let take = (2 - got).min(carry.len());
            hyphens[got..got + take].copy_from_slice(&carry[..take]);
            got += take;
            *carry = carry.slice(take..);
        }
        if hyphens != *b"--" {
            return Err(UploadError::BadRequest);
        }
        self.add_framing(2)?;

        // Optional transport padding (`SP` / `HTAB`), then either EOF or `CRLF <epilogue>` to EOF.
        enum TailState {
            Padding,
            ExpectLf,
            Epilogue,
        }
        let mut state = TailState::Padding;
        loop {
            if !carry.is_empty() {
                match state {
                    TailState::Padding => {
                        let mut consumed = 0usize;
                        for &b in carry.iter() {
                            consumed += 1;
                            match b {
                                b' ' | b'\t' => {}
                                b'\r' => {
                                    state = TailState::ExpectLf;
                                    break;
                                }
                                _ => return Err(UploadError::BadRequest),
                            }
                        }
                        self.add_framing(consumed)?;
                        *carry = carry.slice(consumed..);
                        continue;
                    }
                    TailState::ExpectLf => {
                        if carry[0] != b'\n' {
                            return Err(UploadError::BadRequest);
                        }
                        self.add_framing(1)?;
                        *carry = carry.slice(1..);
                        state = TailState::Epilogue;
                        continue;
                    }
                    TailState::Epilogue => {
                        self.add_framing(carry.len())?;
                        carry.clear();
                    }
                }
            }
            match self.next_data_chunk().await? {
                Some(chunk) => *carry = chunk,
                None => {
                    return match state {
                        TailState::ExpectLf => Err(UploadError::BadRequest),
                        TailState::Padding | TailState::Epilogue => Ok(()),
                    };
                }
            }
        }
    }
}

struct PartDisposition {
    name: Vec<u8>,
    filename: Option<Vec<u8>>,
}

fn parse_part_headers(raw: &[u8]) -> Result<PartDisposition, UploadError> {
    if raw.is_empty() {
        return Err(UploadError::BadRequest);
    }
    let mut seen_names: Vec<Vec<u8>> = Vec::new();
    let mut disposition: Option<&[u8]> = None;

    let mut pos = 0;
    let mut lines = 0usize;
    while pos < raw.len() {
        lines += 1;
        if lines > MAX_HEADER_LINES {
            return Err(UploadError::BadRequest);
        }
        let line_end = match raw[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => pos + rel,
            None => raw.len(),
        };
        let line = &raw[pos..line_end];
        pos = if line_end < raw.len() {
            line_end + 2
        } else {
            raw.len()
        };

        // Reject empty lines and obs-fold.
        if line.is_empty() || matches!(line[0], b' ' | b'\t') {
            return Err(UploadError::BadRequest);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(UploadError::BadRequest)?;
        let name = &line[..colon];
        if !is_http_token(name) {
            return Err(UploadError::BadRequest);
        }
        let lower_name: Vec<u8> = name.iter().map(u8::to_ascii_lowercase).collect();
        if seen_names.iter().any(|existing| existing == &lower_name) {
            return Err(UploadError::BadRequest);
        }
        seen_names.push(lower_name.clone());

        let value = trim_ows_bytes(&line[colon + 1..]);
        if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return Err(UploadError::BadRequest);
        }

        if lower_name == b"content-disposition" {
            disposition = Some(value);
        } else if lower_name == b"content-transfer-encoding" {
            // Disallow transfer encodings that alter part byte representation.
            return Err(UploadError::BadRequest);
        }
    }

    let disposition = disposition.ok_or(UploadError::BadRequest)?;
    parse_content_disposition(disposition)
}

/// Strictly parse `Content-Disposition: form-data; name="..."; filename="..."` on raw bytes,
/// preserving non-UTF-8 filename bytes intact for `zero_host::names::canonicalize`.
fn parse_content_disposition(raw: &[u8]) -> Result<PartDisposition, UploadError> {
    let (disp_type, mut rest) = match raw.iter().position(|&b| b == b';') {
        Some(idx) => (&raw[..idx], &raw[idx + 1..]),
        None => return Err(UploadError::BadRequest),
    };
    if !trim_ows_bytes(disp_type).eq_ignore_ascii_case(b"form-data") {
        return Err(UploadError::BadRequest);
    }

    let mut name: Option<Vec<u8>> = None;
    let mut filename: Option<Vec<u8>> = None;
    let mut filename_ext: Option<Vec<u8>> = None;

    loop {
        let trimmed = trim_ows_bytes(rest);
        if trimmed.is_empty() {
            return Err(UploadError::BadRequest);
        }
        let eq = trimmed
            .iter()
            .position(|&b| b == b'=')
            .ok_or(UploadError::BadRequest)?;
        let param_name = &trimmed[..eq];
        if !is_http_token(param_name) {
            return Err(UploadError::BadRequest);
        }
        let (value, tail) = parse_param_value_bytes(&trimmed[eq + 1..])?;

        if param_name.eq_ignore_ascii_case(b"name") {
            if name.is_some() {
                return Err(UploadError::BadRequest);
            }
            name = Some(value);
        } else if param_name.eq_ignore_ascii_case(b"filename") {
            if filename.is_some() {
                return Err(UploadError::BadRequest);
            }
            filename = Some(value);
        } else if param_name.eq_ignore_ascii_case(b"filename*") {
            if filename_ext.is_some() {
                return Err(UploadError::BadRequest);
            }
            filename_ext = Some(decode_rfc5987(&value)?);
        } else {
            return Err(UploadError::BadRequest);
        }

        let tail = trim_ows_bytes(tail);
        if tail.is_empty() {
            break;
        }
        rest = tail.strip_prefix(b";").ok_or(UploadError::BadRequest)?;
    }

    let name = name.ok_or(UploadError::BadRequest)?;
    let filename = match (filename, filename_ext) {
        (Some(plain), Some(ext)) => {
            if plain != ext {
                return Err(UploadError::BadRequest);
            }
            Some(plain)
        }
        (Some(plain), None) => Some(plain),
        (None, Some(ext)) => Some(ext),
        (None, None) => None,
    };
    Ok(PartDisposition { name, filename })
}

fn decode_rfc5987(raw: &[u8]) -> Result<Vec<u8>, UploadError> {
    let first = raw
        .iter()
        .position(|&b| b == b'\'')
        .ok_or(UploadError::BadRequest)?;
    let charset = &raw[..first];
    if !charset.eq_ignore_ascii_case(b"utf-8") {
        return Err(UploadError::BadRequest);
    }
    let after_first = &raw[first + 1..];
    let second = after_first
        .iter()
        .position(|&b| b == b'\'')
        .ok_or(UploadError::BadRequest)?;
    let encoded = &after_first[second + 1..];
    let mut out = Vec::with_capacity(encoded.len());
    let mut i = 0;
    while i < encoded.len() {
        let b = encoded[i];
        if b == b'%' {
            if i + 2 >= encoded.len() {
                return Err(UploadError::BadRequest);
            }
            let hi = hex_val(encoded[i + 1]).ok_or(UploadError::BadRequest)?;
            let lo = hex_val(encoded[i + 2]).ok_or(UploadError::BadRequest)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_param_value_str(input: &str) -> Result<(String, &str), UploadError> {
    let (bytes, tail) = parse_param_value_bytes(input.as_bytes())?;
    let text = String::from_utf8(bytes).map_err(|_| UploadError::BadRequest)?;
    let tail_str = std::str::from_utf8(tail).map_err(|_| UploadError::BadRequest)?;
    Ok((text, tail_str))
}

fn parse_param_value_bytes(input: &[u8]) -> Result<(Vec<u8>, &[u8]), UploadError> {
    if let Some(after_open) = input.strip_prefix(b"\"") {
        let mut out = Vec::new();
        let mut i = 0;
        while i < after_open.len() {
            let b = after_open[i];
            if b == b'\\' {
                if i + 1 >= after_open.len() {
                    return Err(UploadError::BadRequest);
                }
                let next = after_open[i + 1];
                if (next < 0x20 && next != b'\t') || next == 0x7F {
                    return Err(UploadError::BadRequest);
                }
                out.push(next);
                i += 2;
            } else if b == b'"' {
                return Ok((out, &after_open[i + 1..]));
            } else {
                out.push(b);
                i += 1;
            }
        }
        Err(UploadError::BadRequest)
    } else {
        let end = input
            .iter()
            .position(|&b| b == b';' || b == b' ' || b == b'\t')
            .unwrap_or(input.len());
        let token = &input[..end];
        if !is_http_token(token) {
            return Err(UploadError::BadRequest);
        }
        Ok((token.to_vec(), &input[end..]))
    }
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

fn trim_ows_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t') {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if matches!(last, b' ' | b'\t') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn is_http_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_boundary(bytes: &[u8]) -> bool {
    (1..=MAX_BOUNDARY_LEN).contains(&bytes.len())
        && *bytes.last().unwrap() != b' '
        && bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b'_'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                        | b' '
                )
        })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        let rel = haystack[i..=limit].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

fn longest_prefix_suffix(data: &[u8], needle: &[u8]) -> usize {
    let max = data.len().min(needle.len().saturating_sub(1));
    for len in (1..=max).rev() {
        if data.ends_with(&needle[..len]) {
            return len;
        }
    }
    0
}
