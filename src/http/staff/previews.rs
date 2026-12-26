use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zero_host::{
    media::Background,
    staff::preview::{Preview, PreviewError, PreviewPicture},
};

use super::{
    StaffHttpError, StaffState, authenticate_mutation, json_response, read_json_body,
    reject_unexpected_query,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyBody {}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum PreviewResponse {
    Pictures {
        complete: bool,
        pictures: Vec<PictureView>,
    },
    Text {
        truncated: bool,
        text: String,
    },
}

#[derive(Serialize)]
struct PictureView {
    at_ms: u64,
    background: Option<&'static str>,
    width: u32,
    height: u32,
    jpeg: String,
}

impl From<PreviewPicture> for PictureView {
    fn from(picture: PreviewPicture) -> Self {
        let background = picture.background.map(|bg| match bg {
            Background::White => "white",
            Background::Black => "black",
        });
        Self {
            at_ms: picture.at_ms,
            background,
            width: picture.width,
            height: picture.height,
            jpeg: picture.jpeg,
        }
    }
}

#[derive(Serialize)]
struct NoPreviewResponse {
    error: &'static str,
    reason: &'static str,
}

pub async fn preview(
    State(state): State<StaffState>,
    Path(subject): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_preview(&state, &subject, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_preview(
    state: &StaffState,
    subject: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let subject = Uuid::parse_str(subject).map_err(|_| StaffHttpError::BadRequest)?;
    let principal = authenticate_mutation(state, headers).await?;
    let _: EmptyBody = read_json_body(body).await?;

    match state
        .previews
        .preview(&state.catalog, &principal, subject)
        .await
    {
        Ok(Preview::Pictures { complete, pictures }) => json_response(
            StatusCode::OK,
            &PreviewResponse::Pictures {
                complete,
                pictures: pictures.into_iter().map(PictureView::from).collect(),
            },
        ),
        Ok(Preview::Text { truncated, text }) => {
            json_response(StatusCode::OK, &PreviewResponse::Text { truncated, text })
        }
        Err(PreviewError::Unauthenticated) => Err(StaffHttpError::Unauthenticated),
        Err(PreviewError::Forbidden) => Err(StaffHttpError::Forbidden),
        Err(PreviewError::NotFound) => Err(StaffHttpError::NotFound),
        Err(PreviewError::Unavailable(secs)) => Err(StaffHttpError::Unavailable(secs)),
        Err(PreviewError::NoPreview(reason)) => json_response(
            StatusCode::CONFLICT,
            &NoPreviewResponse {
                error: "no preview",
                reason: reason.as_str(),
            },
        ),
    }
}
