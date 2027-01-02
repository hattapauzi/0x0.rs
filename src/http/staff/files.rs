use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zero_host::staff::{
    audit::{self, AuditEntry, MAX_AUDIT_PAGE_LIMIT},
    impact::{
        self, Alias, Block, FileFilter, FileSummary, MAX_FILE_PAGE_LIMIT, RestrictionSummary,
        Unchecked,
    },
};

use super::{
    StaffHttpError, StaffState, authenticate_mutation, authenticate_read, json_response,
    parse_page, parse_page_query, read_json_body, reject_unexpected_query,
};

#[derive(Serialize)]
pub(super) struct AliasView {
    subject: String,
    content_subject: String,
    id: String,
    extension: String,
    canonical_name: String,
    state: String,
    restricted: bool,
    expires_at: Option<String>,
    short: Option<String>,
}

impl From<&Alias> for AliasView {
    fn from(alias: &Alias) -> Self {
        Self {
            subject: alias.subject.to_string(),
            content_subject: alias.content_subject.to_string(),
            id: alias.id.clone(),
            extension: alias.extension.clone(),
            canonical_name: alias.canonical_name.clone(),
            state: alias.state.clone(),
            restricted: alias.restricted,
            expires_at: alias.expires_at.map(|ts| ts.to_rfc3339()),
            short: alias.short.clone(),
        }
    }
}

#[derive(Serialize)]
struct UncheckedView {
    check: &'static str,
    failure: String,
    retry_at: Option<String>,
}

impl From<&Unchecked> for UncheckedView {
    fn from(u: &Unchecked) -> Self {
        Self {
            check: u.check,
            failure: u.failure.clone(),
            retry_at: u.retry_at.map(|ts| ts.to_rfc3339()),
        }
    }
}

#[derive(Serialize)]
struct BlockView {
    kind: String,
    source: String,
    created_at: String,
}

impl From<&Block> for BlockView {
    fn from(b: &Block) -> Self {
        Self {
            kind: b.kind.clone(),
            source: b.source.clone(),
            created_at: b.created_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
struct FileView {
    subject: String,
    name: Option<String>,
    stored_since: Option<String>,
    size: Option<i64>,
    kind: Option<String>,
    #[serde(rename = "type")]
    extension: Option<String>,
    really: Option<&'static str>,
    blocked: bool,
    stored: bool,
    hold_until: Option<String>,
    link_count: i64,
    restriction_count: i64,
    nsfw_score: Option<f32>,
    unchecked: Vec<UncheckedView>,
    block: Option<BlockView>,
}

impl From<&FileSummary> for FileView {
    fn from(file: &FileSummary) -> Self {
        Self {
            subject: file.subject.to_string(),
            name: file.name.clone(),
            stored_since: file.stored_since.map(|ts| ts.to_rfc3339()),
            size: file.size,
            kind: file.kind.clone(),
            extension: file.extension.clone(),
            really: file.really,
            blocked: file.blocked,
            stored: file.stored,
            hold_until: file.hold_until.map(|ts| ts.to_rfc3339()),
            link_count: file.link_count,
            restriction_count: file.restriction_count,
            nsfw_score: file.nsfw_score,
            unchecked: file.unchecked.iter().map(UncheckedView::from).collect(),
            block: file.block.as_ref().map(BlockView::from),
        }
    }
}

#[derive(Serialize)]
struct FileListResponse {
    files: Vec<FileView>,
    next_after: Option<String>,
}

#[derive(Serialize)]
struct AttributionView {
    client_ip: String,
    created_at: String,
    disclosure_until: String,
}

#[derive(Serialize)]
struct LinkView {
    #[serde(flatten)]
    alias: AliasView,
    attribution: Option<AttributionView>,
}

#[derive(Serialize)]
struct RestrictionView {
    id: String,
    scope: String,
    source: String,
    kind: String,
    link_subject: Option<String>,
    reason: String,
    created_at: String,
}

impl From<&RestrictionSummary> for RestrictionView {
    fn from(restriction: &RestrictionSummary) -> Self {
        Self {
            id: restriction.id.to_string(),
            scope: restriction.scope.clone(),
            source: restriction.source.clone(),
            kind: restriction.kind.clone(),
            link_subject: restriction.link_subject.map(|id| id.to_string()),
            reason: restriction.reason.clone(),
            created_at: restriction.created_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
struct MalwareView {
    detection: String,
    detected_at: String,
    deletes_at: Option<String>,
}

#[derive(Serialize)]
struct ScanFailureView {
    failure: String,
    retry_at: Option<String>,
}

#[derive(Serialize)]
struct NsfwView {
    score: Option<f32>,
    threshold: Option<f32>,
    /// Over the threshold in force when scored, not the one above.
    over_threshold_when_scored_ms: Option<Vec<i64>>,
    model: Option<String>,
    allowed_at: Option<String>,
    failure: Option<String>,
    retry_at: Option<String>,
}

#[derive(Serialize)]
struct FileDetailResponse {
    #[serde(flatten)]
    file: FileView,
    links: Vec<LinkView>,
    restrictions: Vec<RestrictionView>,
    malware: Option<MalwareView>,
    scan_failure: Option<ScanFailureView>,
    clean_at: Option<String>,
    nsfw: Option<NsfwView>,
    next_after: Option<String>,
}

#[derive(Serialize)]
struct AuditView {
    seq: i64,
    occurred_at: String,
    actor_kind: String,
    actor_id: Option<String>,
    actor_name: Option<String>,
    subject_id: String,
    action: String,
    reason: String,
}

impl From<&AuditEntry> for AuditView {
    fn from(entry: &AuditEntry) -> Self {
        Self {
            seq: entry.seq,
            occurred_at: entry.occurred_at.to_rfc3339(),
            actor_kind: entry.actor_kind.clone(),
            actor_id: entry.actor_id.map(|id| id.to_string()),
            actor_name: entry.actor_name.clone(),
            subject_id: entry.subject_id.to_string(),
            action: entry.action.clone(),
            reason: entry.reason.clone(),
        }
    }
}

#[derive(Serialize)]
struct AuditListResponse {
    events: Vec<AuditView>,
    next_before: Option<i64>,
}

pub async fn list_files(State(state): State<StaffState>, uri: Uri, headers: HeaderMap) -> Response {
    match handle_list_files(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_list_files(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    // An exact lookup stands alone; any other parameter beside it fails validation.
    if let Some(link) = uri.query().and_then(|query| query.strip_prefix("link=")) {
        let principal = authenticate_read(state, headers).await?;
        let alias = impact::find_file(state.staff.pool(), &principal, link).await?;
        return json_response(StatusCode::OK, &AliasView::from(&alias));
    }
    let (filters, rest): (Vec<&str>, Vec<&str>) =
        uri.query().unwrap_or("").split('&').partition(|pair| {
            matches!(
                *pair,
                "newest=true" | "flagged=true" | "unchecked=true" | "blocked=true" | "recheck=true"
            )
        });
    let filter = match filters[..] {
        [] => FileFilter::All,
        ["newest=true"] => FileFilter::Newest,
        ["flagged=true"] => FileFilter::Flagged,
        ["unchecked=true"] => FileFilter::Unchecked,
        ["blocked=true"] => FileFilter::Blocked,
        ["recheck=true"] => FileFilter::Recheck,
        _ => return Err(StaffHttpError::BadRequest),
    };
    let (after, limit) = parse_page(&rest.join("&"), MAX_FILE_PAGE_LIMIT, MAX_FILE_PAGE_LIMIT)?;
    let principal = authenticate_read(state, headers).await?;
    let page = impact::list_files(state.staff.pool(), &principal, filter, after, limit).await?;
    json_response(
        StatusCode::OK,
        &FileListResponse {
            files: page.files.iter().map(FileView::from).collect(),
            next_after: page.next_after.map(|id| id.to_string()),
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchBody {
    text: String,
}

#[derive(Serialize)]
struct SearchResponse {
    files: Vec<FileView>,
    more: bool,
}

/// A `POST`, so that what is looked for is in no address and no proxy's log.
pub async fn search_files(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_search_files(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_search_files(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    let SearchBody { text } = read_json_body(body).await?;
    let found = impact::search_files(state.staff.pool(), &principal, &text).await?;
    json_response(
        StatusCode::OK,
        &SearchResponse {
            files: found.files.iter().map(FileView::from).collect(),
            more: found.more,
        },
    )
}

pub async fn get_file(
    State(state): State<StaffState>,
    Path(raw_subject): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match handle_get_file(&state, &raw_subject, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_get_file(
    state: &StaffState,
    raw_subject: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let subject = Uuid::parse_str(raw_subject).map_err(|_| StaffHttpError::BadRequest)?;
    let (after, limit) = parse_page_query(uri, MAX_FILE_PAGE_LIMIT, MAX_FILE_PAGE_LIMIT)?;
    let principal = authenticate_read(state, headers).await?;
    let detail = impact::get_file(
        state.staff.pool(),
        &principal,
        subject,
        after,
        limit,
        state.attribution_days,
    )
    .await?;

    let links = detail
        .links
        .iter()
        .map(|(alias, creator)| LinkView {
            alias: AliasView::from(alias),
            attribution: creator.as_ref().map(|a| AttributionView {
                client_ip: a.client_ip.clone(),
                created_at: a.created_at.to_rfc3339(),
                disclosure_until: a.disclosure_until.to_rfc3339(),
            }),
        })
        .collect();
    json_response(
        StatusCode::OK,
        &FileDetailResponse {
            file: FileView::from(&detail.file),
            links,
            restrictions: detail
                .restrictions
                .iter()
                .map(RestrictionView::from)
                .collect(),
            scan_failure: detail.scan_failure.map(|scan| ScanFailureView {
                failure: scan.failure,
                retry_at: scan.retry_at.map(|ts| ts.to_rfc3339()),
            }),
            clean_at: detail.clean_at.map(|ts| ts.to_rfc3339()),
            malware: detail.malware.map(|malware| MalwareView {
                detection: malware.detection,
                detected_at: malware.detected_at.to_rfc3339(),
                deletes_at: malware.deletes_at.map(|ts| ts.to_rfc3339()),
            }),
            nsfw: detail.nsfw.map(|nsfw| NsfwView {
                score: nsfw.score,
                threshold: nsfw.threshold,
                over_threshold_when_scored_ms: nsfw.flagged_ms,
                model: nsfw.model,
                allowed_at: nsfw.allowed_at.map(|ts| ts.to_rfc3339()),
                failure: nsfw.failure,
                retry_at: nsfw.retry_at.map(|ts| ts.to_rfc3339()),
            }),
            next_after: detail.next_after.map(|id| id.to_string()),
        },
    )
}

pub async fn list_audit(State(state): State<StaffState>, uri: Uri, headers: HeaderMap) -> Response {
    match handle_list_audit(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_list_audit(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let (before, subject, limit) = parse_audit_query(uri, true)?;
    let principal = authenticate_read(state, headers).await?;
    let page = audit::list(state.staff.pool(), &principal, before, subject, limit).await?;
    audit_response(&page)
}

pub async fn file_audit(
    State(state): State<StaffState>,
    Path(raw_subject): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match handle_file_audit(&state, &raw_subject, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_file_audit(
    state: &StaffState,
    raw_subject: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let subject = Uuid::parse_str(raw_subject).map_err(|_| StaffHttpError::BadRequest)?;
    let (before, _, limit) = parse_audit_query(uri, false)?;
    let principal = authenticate_read(state, headers).await?;
    let page = audit::file_history(state.staff.pool(), &principal, subject, before, limit).await?;
    audit_response(&page)
}

fn audit_response(page: &audit::AuditPage) -> Result<Response, StaffHttpError> {
    json_response(
        StatusCode::OK,
        &AuditListResponse {
            events: page.events.iter().map(AuditView::from).collect(),
            next_before: page.next_before,
        },
    )
}

type AuditQuery = (Option<i64>, Option<Uuid>, u32);

fn parse_audit_query(uri: &Uri, allow_subject: bool) -> Result<AuditQuery, StaffHttpError> {
    let (mut before, mut subject, mut limit) = (None, None, None);
    for pair in uri.query().unwrap_or("").split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').ok_or(StaffHttpError::BadRequest)?;
        let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
        match key {
            "before" if before.is_none() && digits => {
                before = Some(value.parse().map_err(|_| StaffHttpError::BadRequest)?);
            }
            "subject" if allow_subject && subject.is_none() => {
                subject = Some(Uuid::parse_str(value).map_err(|_| StaffHttpError::BadRequest)?);
            }
            "limit" if limit.is_none() && digits => {
                let parsed: u32 = value.parse().map_err(|_| StaffHttpError::BadRequest)?;
                if parsed == 0 || parsed > MAX_AUDIT_PAGE_LIMIT {
                    return Err(StaffHttpError::BadRequest);
                }
                limit = Some(parsed);
            }
            _ => return Err(StaffHttpError::BadRequest),
        }
    }
    Ok((before, subject, limit.unwrap_or(MAX_AUDIT_PAGE_LIMIT)))
}
