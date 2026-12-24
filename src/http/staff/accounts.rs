use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zero_host::staff::{AccountSummary, AccountUpdate, MAX_ACCOUNT_PAGE_LIMIT, Role, Secret};

use super::{
    StaffHttpError, StaffState, authenticate_mutation, authenticate_session, json_response,
    parse_page_query, read_json_body, reject_unexpected_query,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAccountRequest {
    name: String,
    role: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAccountRequest {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Serialize)]
struct AccountView {
    id: String,
    name: String,
    role: &'static str,
    enabled: bool,
}

impl From<&AccountSummary> for AccountView {
    fn from(a: &AccountSummary) -> Self {
        Self {
            id: a.id.to_string(),
            name: a.name.clone(),
            role: a.role.as_str(),
            enabled: a.enabled,
        }
    }
}

#[derive(Serialize)]
struct AccountListResponse {
    accounts: Vec<AccountView>,
    next_after: Option<String>,
}

pub async fn list_accounts(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match handle_list_accounts(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_list_accounts(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    let (after, limit) = parse_page_query(uri, MAX_ACCOUNT_PAGE_LIMIT, MAX_ACCOUNT_PAGE_LIMIT)?;
    let principal = authenticate_session(state, headers).await?;
    let page = state
        .staff
        .list_accounts(&principal, after, limit)
        .await
        .map_err(StaffHttpError::from)?;

    let body = AccountListResponse {
        accounts: page.accounts.iter().map(AccountView::from).collect(),
        next_after: page.next_after.map(|id| id.to_string()),
    };
    json_response(StatusCode::OK, &body)
}

pub async fn create_account(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_create_account(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_create_account(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    let payload: CreateAccountRequest = read_json_body(body).await?;
    let role = Role::try_from(payload.role.as_str()).map_err(StaffHttpError::from)?;

    let created = state
        .staff
        .create_account(
            &principal,
            &payload.name,
            role,
            Secret::new(payload.password),
        )
        .await
        .map_err(StaffHttpError::from)?;

    json_response(StatusCode::CREATED, &AccountView::from(&created))
}

pub async fn update_account(
    State(state): State<StaffState>,
    Path(raw_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_update_account(&state, &raw_id, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_update_account(
    state: &StaffState,
    raw_id: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let target_id = Uuid::parse_str(raw_id).map_err(|_| StaffHttpError::BadRequest)?;
    let principal = authenticate_mutation(state, headers).await?;
    let payload: UpdateAccountRequest = read_json_body(body).await?;

    let role = payload
        .role
        .as_deref()
        .map(Role::try_from)
        .transpose()
        .map_err(StaffHttpError::from)?;
    let update = AccountUpdate {
        role,
        enabled: payload.enabled,
        password: payload.password.map(Secret::new),
    };

    let updated = state
        .staff
        .update_account(&principal, target_id, update)
        .await
        .map_err(StaffHttpError::from)?;

    json_response(StatusCode::OK, &AccountView::from(&updated))
}
