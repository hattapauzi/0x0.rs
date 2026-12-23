use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use zero_host::{
    catalog::{Error as CatalogError, InspectError},
    names::{NameError, canonicalize},
};

use super::{PublicState, multipart};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadError {
    BadRequest,
    Restricted,
    Timeout,
    TooLarge,
    UnsupportedMedia,
    Empty,
    Unavailable,
}

impl IntoResponse for UploadError {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Self::BadRequest => (StatusCode::BAD_REQUEST, "bad request\n"),
            Self::Restricted => (StatusCode::FORBIDDEN, "restricted\n"),
            Self::Timeout => (StatusCode::REQUEST_TIMEOUT, "request timeout\n"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload too large\n"),
            Self::UnsupportedMedia => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported media type\n",
            ),
            Self::Empty => (StatusCode::UNPROCESSABLE_ENTITY, "empty file\n"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "service unavailable\n"),
        };
        let mut response = (
            status,
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response();
        if self == Self::Unavailable {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}

pub async fn upload(State(state): State<PublicState>, request: Request) -> Response {
    match handle_upload(state, request).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn handle_upload(state: PublicState, request: Request) -> Result<Response, UploadError> {
    let boundary = multipart::parse_boundary(request.headers())?;
    let (staged, raw_filename) = multipart::receive(request.into_body(), &boundary, &state).await?;

    let facts = state
        .catalog
        .inspect(&staged)
        .await
        .map_err(|err| match err {
            InspectError::Prohibited => UploadError::UnsupportedMedia,
            InspectError::Unavailable | InspectError::Integrity => UploadError::Unavailable,
        })?;

    let name = canonicalize(raw_filename.as_deref(), &facts).map_err(|err| match err {
        NameError::Invalid => UploadError::BadRequest,
        NameError::Prohibited => UploadError::UnsupportedMedia,
    })?;

    let link = state
        .catalog
        .publish_inspected(staged, name, facts, state.settings.retention)
        .await
        .map_err(|err| match err {
            CatalogError::Empty => UploadError::Empty,
            CatalogError::TooLarge => UploadError::TooLarge,
            CatalogError::Timeout => UploadError::Timeout,
            CatalogError::Input => UploadError::BadRequest,
            CatalogError::Restricted => UploadError::Restricted,
            CatalogError::Unavailable
            | CatalogError::Stale
            | CatalogError::Integrity
            | CatalogError::NotFound
            | CatalogError::Unsatisfiable { .. }
            | CatalogError::InvalidPolicy
            | CatalogError::Conflict => UploadError::Unavailable,
        })?;

    let body = format!("{}/{}{}\n", state.settings.origin, link.id, link.extension);
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response();
    if let Some(expires_ms) = link.expires_ms
        && let Ok(value) = HeaderValue::from_str(&expires_ms.to_string())
    {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("x-expires"), value);
    }
    Ok(response)
}
