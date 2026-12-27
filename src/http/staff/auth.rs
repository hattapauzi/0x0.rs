use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zero_host::staff::{
    MAX_TOKEN_PAGE_LIMIT, SESSION_COOKIE_NAME, SESSION_TTL, Secret, TokenScope, TokenSummary,
};

use super::{
    StaffHttpError, StaffState, authenticate_mutation, authenticate_read, client_ip,
    ensure_empty_body, json_response, parse_page_query, read_json_body, reject_unexpected_query,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    name: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    account_id: String,
    name: String,
    role: &'static str,
    csrf_token: String,
    expires_at: String,
}

#[derive(Serialize)]
struct MeResponse {
    account_id: String,
    name: String,
    role: &'static str,
    csrf_token: String,
    expires_at: String,
    version: &'static str,
}

#[derive(Serialize)]
struct OkResponse {
    ok: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueTokenRequest {
    name: String,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Serialize)]
struct TokenView {
    id: String,
    name: String,
    scope: &'static str,
    created_by: String,
    created_at: String,
    revoked_at: Option<String>,
    revoked_by: Option<String>,
}

impl From<&TokenSummary> for TokenView {
    fn from(t: &TokenSummary) -> Self {
        Self {
            id: t.id.to_string(),
            name: t.name.clone(),
            scope: t.scope.as_str(),
            created_by: t.created_by.to_string(),
            created_at: t.created_at.to_rfc3339(),
            revoked_at: t.revoked_at.map(|ts| ts.to_rfc3339()),
            revoked_by: t.revoked_by.map(|id| id.to_string()),
        }
    }
}

#[derive(Serialize)]
struct IssuedTokenResponse {
    id: String,
    name: String,
    scope: &'static str,
    created_by: String,
    created_at: String,
    revoked_at: Option<String>,
    revoked_by: Option<String>,
    token: String,
}

#[derive(Serialize)]
struct TokenListResponse {
    tokens: Vec<TokenView>,
    next_after: Option<String>,
}

#[derive(Serialize)]
struct RevokeTokenResponse {
    id: String,
    revoked: bool,
}

pub async fn create_session(
    State(state): State<StaffState>,
    uri: Uri,
    req: axum::extract::Request,
) -> Response {
    match handle_create_session(&state, uri, req).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_create_session(
    state: &StaffState,
    uri: Uri,
    req: axum::extract::Request,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(&uri)?;
    let (parts, body) = req.into_parts();
    let ip = client_ip(&parts.extensions)?;
    let payload: LoginRequest = read_json_body(body).await?;

    let login = state
        .staff
        .login(
            &state.limiter,
            ip,
            &payload.name,
            Secret::new(payload.password),
        )
        .await
        .map_err(StaffHttpError::from)?;

    let body = LoginResponse {
        account_id: login.principal.account_id().to_string(),
        name: login.principal.name().to_owned(),
        role: login.principal.role().as_str(),
        csrf_token: login.principal.csrf_token().to_owned(),
        expires_at: login.expires_at.to_rfc3339(),
    };
    let mut resp = json_response(StatusCode::CREATED, &body)?;
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; Max-Age={}; Path=/; HttpOnly; Secure; SameSite=Strict",
        login.session_secret.expose(),
        SESSION_TTL.as_secs()
    );
    let cookie_val = HeaderValue::from_str(&cookie).map_err(|_| StaffHttpError::Unavailable(1))?;
    resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
    Ok(resp)
}

pub async fn me(State(state): State<StaffState>, uri: Uri, headers: HeaderMap) -> Response {
    match handle_me(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_me(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_read(state, headers).await?;
    let body = MeResponse {
        account_id: principal.account_id().to_string(),
        name: principal.name().to_owned(),
        role: principal.role().as_str(),
        csrf_token: principal.csrf_token().to_owned(),
        expires_at: principal.expires_at().to_rfc3339(),
        version: env!("CARGO_PKG_VERSION"),
    };
    json_response(StatusCode::OK, &body)
}

pub async fn delete_current_session(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_delete_current_session(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_delete_current_session(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    ensure_empty_body(body).await?;
    state
        .staff
        .logout(&principal)
        .await
        .map_err(StaffHttpError::from)?;

    let mut resp = json_response(StatusCode::OK, &OkResponse { ok: true })?;
    let clear_cookie =
        format!("{SESSION_COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict");
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear_cookie).map_err(|_| StaffHttpError::Unavailable(1))?,
    );
    Ok(resp)
}

pub async fn issue_token(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_issue_token(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_issue_token(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    let payload: IssueTokenRequest = read_json_body(body).await?;
    let scope = match payload.scope.as_deref() {
        None => TokenScope::Fetch,
        Some(raw) => TokenScope::try_from(raw).map_err(StaffHttpError::from)?,
    };

    let issued = state
        .staff
        .issue_token(&principal, &payload.name, scope)
        .await
        .map_err(StaffHttpError::from)?;

    let body = IssuedTokenResponse {
        id: issued.summary.id.to_string(),
        name: issued.summary.name,
        scope: issued.summary.scope.as_str(),
        created_by: issued.summary.created_by.to_string(),
        created_at: issued.summary.created_at.to_rfc3339(),
        revoked_at: issued.summary.revoked_at.map(|ts| ts.to_rfc3339()),
        revoked_by: issued.summary.revoked_by.map(|id| id.to_string()),
        token: issued.token.expose().to_owned(),
    };
    json_response(StatusCode::CREATED, &body)
}

pub async fn list_tokens(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match handle_list_tokens(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_list_tokens(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let (after, limit) = parse_page_query(uri, MAX_TOKEN_PAGE_LIMIT, MAX_TOKEN_PAGE_LIMIT)?;
    let principal = authenticate_read(state, headers).await?;
    let page = state
        .staff
        .list_tokens(&principal, after, limit)
        .await
        .map_err(StaffHttpError::from)?;

    let body = TokenListResponse {
        tokens: page.tokens.iter().map(TokenView::from).collect(),
        next_after: page.next_after.map(|id| id.to_string()),
    };
    json_response(StatusCode::OK, &body)
}

pub async fn revoke_token(
    State(state): State<StaffState>,
    Path(raw_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_revoke_token(&state, &raw_id, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_revoke_token(
    state: &StaffState,
    raw_id: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let token_id = Uuid::parse_str(raw_id).map_err(|_| StaffHttpError::BadRequest)?;
    let principal = authenticate_mutation(state, headers).await?;
    ensure_empty_body(body).await?;
    state
        .staff
        .revoke_token(&principal, token_id)
        .await
        .map_err(StaffHttpError::from)?;

    json_response(
        StatusCode::OK,
        &RevokeTokenResponse {
            id: token_id.to_string(),
            revoked: true,
        },
    )
}
