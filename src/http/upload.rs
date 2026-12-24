use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use zero_host::{
    catalog::{ByteClass, Error as CatalogError, InspectError},
    media,
    names::{NameError, canonicalize},
    storage::Scratch,
};

use super::{
    PublicState,
    errors::{PublicError, Surface},
    multipart,
};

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

impl UploadError {
    fn into_public(self) -> PublicError {
        match self {
            Self::BadRequest => PublicError::BadRequest("bad request"),
            Self::Restricted => PublicError::Restricted,
            Self::Timeout => PublicError::RequestTimeout("request timeout"),
            Self::TooLarge => PublicError::PayloadTooLarge("payload too large"),
            Self::UnsupportedMedia => PublicError::UnsupportedMediaType("unsupported media type"),
            Self::Empty => PublicError::UnprocessableEntity("empty file"),
            Self::Unavailable => PublicError::Unavailable("service unavailable", 1),
        }
    }
}

pub async fn upload(State(state): State<PublicState>, request: Request) -> Response {
    let accept = request.headers().get(header::ACCEPT).cloned();
    match handle_upload(state, request).await {
        Ok(response) => response,
        Err(err) => err
            .into_public()
            .response(accept.as_ref(), Surface::Canonical),
    }
}

async fn handle_upload(state: PublicState, request: Request) -> Result<Response, UploadError> {
    let boundary = multipart::parse_boundary(request.headers())?;
    let (staged, raw_filename) = multipart::receive(request.into_body(), &boundary, &state).await?;

    let mut facts = state
        .catalog
        .inspect(&staged)
        .await
        .map_err(|err| match err {
            InspectError::Prohibited => UploadError::UnsupportedMedia,
            InspectError::Unavailable | InspectError::Integrity => UploadError::Unavailable,
        })?;

    // Canonicalize and reject prohibited extensions or invalid names BEFORE any
    // media decode or sandbox validation work.
    let name = canonicalize(raw_filename.as_deref(), &facts).map_err(|err| match err {
        NameError::Invalid => UploadError::BadRequest,
        NameError::Prohibited => UploadError::UnsupportedMedia,
    })?;

    // Validate media-signature uploads once before publication; never probe on page view.
    // Skip wasted decode/sandbox work when the canonical extension cannot serve inline media.
    // Failed validation leaves `facts.media = None` so the upload remains a safe attachment
    // and `/raw/` denies it.
    if let ByteClass::Format(token) = &facts.class
        && media::is_media_format_token(token)
        && media::extension_matches_format(name.extension(), token)
        && let Ok(stream) = state.catalog.staged_stream(&staged).await
        && let Ok(mut scratch) = Scratch::materialize(
            state.settings.scratch_dir(),
            stream,
            state.settings.max_bytes,
        )
        .await
    {
        match media::validate_with(&mut scratch, &facts, &state.media_config).await {
            Ok(media_facts) => {
                facts.media = Some(media_facts);
                state
                    .catalog
                    .save_staged_facts(&staged, &facts)
                    .await
                    .map_err(|_| UploadError::Unavailable)?;
            }
            Err(err) => {
                tracing::warn!(format = %token, reason = %err, "media validation failed; storing as attachment only");
            }
        }
    }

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
            | CatalogError::Absent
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
