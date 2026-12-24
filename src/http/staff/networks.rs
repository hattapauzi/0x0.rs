use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::types::chrono::{DateTime, Utc};
use uuid::Uuid;
use zero_host::{
    catalog::{
        MAX_NETWORK_LINKS_LIMIT, MAX_NETWORK_PAGE_LIMIT, NetworkAssociatedLink, NetworkBan,
        NetworkError, NetworkExpiry, attribution,
    },
    staff::AuditReason,
};

use super::{
    StaffHttpError, StaffState, authenticate_mutation, authenticate_session, ensure_empty_body,
    json_response, parse_page_query, read_json_body, reject_unexpected_query,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateNetworkRequest {
    network: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    duration_seconds: Option<u64>,
}

#[derive(Serialize)]
struct NetworkBanView {
    id: String,
    network: String,
    reason: &'static str,
    created_by: String,
    created_at: String,
    expires_at: Option<String>,
}

impl From<&NetworkBan> for NetworkBanView {
    fn from(ban: &NetworkBan) -> Self {
        Self {
            id: ban.id.to_string(),
            network: ban.network.to_string(),
            reason: ban.reason.as_str(),
            created_by: ban.created_by.to_string(),
            created_at: ban.created_at.to_rfc3339(),
            expires_at: ban.expires_at.map(|ts| ts.to_rfc3339()),
        }
    }
}

#[derive(Serialize)]
struct NetworkBanListResponse {
    networks: Vec<NetworkBanView>,
    next_after: Option<String>,
}

#[derive(Serialize)]
struct DeleteNetworkResponse {
    id: String,
    removed: bool,
}

#[derive(Serialize)]
struct AssociatedLinkView {
    subject: String,
    content_subject: String,
    id: String,
    extension: String,
    canonical_name: String,
    state: String,
    restricted: bool,
    expires_at: Option<String>,
    created_at: String,
}

impl From<&NetworkAssociatedLink> for AssociatedLinkView {
    fn from(link: &NetworkAssociatedLink) -> Self {
        Self {
            subject: link.subject.to_string(),
            content_subject: link.content_subject.to_string(),
            id: link.id.clone(),
            extension: link.extension.clone(),
            canonical_name: link.canonical_name.clone(),
            state: link.state.clone(),
            restricted: link.restricted,
            expires_at: link.expires_at.map(|ts| ts.to_rfc3339()),
            created_at: link.created_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
struct NetworkLinksResponse {
    network_id: String,
    links: Vec<AssociatedLinkView>,
}

pub async fn create_network(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_create_network(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_create_network(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    let payload: CreateNetworkRequest = read_json_body(body).await?;

    let reason = match payload.reason.as_deref() {
        None => AuditReason::Abuse,
        Some(raw) => AuditReason::try_from(raw)
            .map_err(|_| StaffHttpError::from(NetworkError::InvalidReason))?,
    };
    let expiry = match (payload.expires_at.as_deref(), payload.duration_seconds) {
        (None, None) => NetworkExpiry::Permanent,
        (Some(raw_ts), None) => {
            let parsed = DateTime::parse_from_rfc3339(raw_ts)
                .map_err(|_| StaffHttpError::from(NetworkError::InvalidExpiry))?;
            NetworkExpiry::At(parsed.with_timezone(&Utc))
        }
        (None, Some(secs)) => NetworkExpiry::DurationSeconds(secs),
        (Some(_), Some(_)) => return Err(StaffHttpError::BadRequest),
    };

    let ban = attribution::create_network_ban(
        state.staff.pool(),
        &principal,
        &payload.network,
        reason,
        expiry,
    )
    .await
    .map_err(StaffHttpError::from)?;

    json_response(StatusCode::CREATED, &NetworkBanView::from(&ban))
}

pub async fn delete_network(
    State(state): State<StaffState>,
    Path(raw_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_delete_network(&state, &raw_id, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_delete_network(
    state: &StaffState,
    raw_id: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let ban_id = Uuid::parse_str(raw_id).map_err(|_| StaffHttpError::BadRequest)?;
    let principal = authenticate_mutation(state, headers).await?;
    ensure_empty_body(body).await?;

    attribution::delete_network_ban(state.staff.pool(), &principal, ban_id)
        .await
        .map_err(StaffHttpError::from)?;

    json_response(
        StatusCode::OK,
        &DeleteNetworkResponse {
            id: ban_id.to_string(),
            removed: true,
        },
    )
}

pub async fn list_networks(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match handle_list_networks(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_list_networks(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let (after, limit) = parse_page_query(uri, MAX_NETWORK_PAGE_LIMIT, MAX_NETWORK_PAGE_LIMIT)?;
    let principal = authenticate_session(state, headers).await?;
    let page = attribution::list_network_bans(state.staff.pool(), &principal, after, limit)
        .await
        .map_err(StaffHttpError::from)?;

    let body = NetworkBanListResponse {
        networks: page.networks.iter().map(NetworkBanView::from).collect(),
        next_after: page.next_after.map(|id| id.to_string()),
    };
    json_response(StatusCode::OK, &body)
}

pub async fn list_network_links(
    State(state): State<StaffState>,
    Path(raw_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match handle_list_network_links(&state, &raw_id, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_list_network_links(
    state: &StaffState,
    raw_id: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let ban_id = Uuid::parse_str(raw_id).map_err(|_| StaffHttpError::BadRequest)?;
    let limit = parse_limit_only(uri, MAX_NETWORK_LINKS_LIMIT)?;
    let principal = authenticate_session(state, headers).await?;

    let links = attribution::list_network_links(
        state.staff.pool(),
        &principal,
        ban_id,
        state.attribution_days,
        limit,
    )
    .await
    .map_err(StaffHttpError::from)?;

    let body = NetworkLinksResponse {
        network_id: ban_id.to_string(),
        links: links.iter().map(AssociatedLinkView::from).collect(),
    };
    json_response(StatusCode::OK, &body)
}

fn parse_limit_only(uri: &Uri, max_limit: u32) -> Result<u32, StaffHttpError> {
    let Some(query) = uri.query() else {
        return Ok(max_limit);
    };
    let mut limit: Option<u32> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or(StaffHttpError::BadRequest)?;
        if k != "limit" || limit.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(StaffHttpError::BadRequest);
        }
        let parsed: u32 = v.parse().map_err(|_| StaffHttpError::BadRequest)?;
        if parsed == 0 || parsed > max_limit {
            return Err(StaffHttpError::BadRequest);
        }
        limit = Some(parsed);
    }
    Ok(limit.unwrap_or(max_limit))
}
