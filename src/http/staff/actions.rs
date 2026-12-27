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
    catalog::{HoldDeadline, ModerationError, Outcome, PurgeRecord},
    staff::{
        AuditReason,
        impact::{self, ActionError, ActionKind, CONFIRMATION_USED, Impact, Request, Selection},
    },
};

use super::{
    StaffHttpError, StaffState, authenticate_mutation, authenticate_read, files::AliasView,
    json_response, read_json_body, reject_unexpected_query,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionBody {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    subjects: Option<Vec<String>>,
    #[serde(default)]
    network_id: Option<String>,
    #[serde(default)]
    restriction_ids: Option<Vec<String>>,
    #[serde(default)]
    hold_seconds: Option<u64>,
    #[serde(default)]
    hold_until: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    action: ActionBody,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRequest {
    action: ActionBody,
    reason: String,
    confirmation: String,
    #[serde(default)]
    confirm_bulk: bool,
}

fn parse_id(raw: &str) -> Result<Uuid, StaffHttpError> {
    Uuid::parse_str(raw).map_err(|_| StaffHttpError::BadRequest)
}

fn parse_action(body: ActionBody) -> Result<Request, StaffHttpError> {
    // Unknown operations, including ones not yet implemented, are malformed requests.
    let kind = ActionKind::parse(&body.kind).ok_or(StaffHttpError::BadRequest)?;
    let ids = |raw: &[String]| {
        raw.iter()
            .map(|id| parse_id(id))
            .collect::<Result<Vec<_>, _>>()
            .map(Selection::Ids)
    };
    let invalid = StaffHttpError::from(ActionError::InvalidTarget);
    let selection = match (kind, body.subjects, body.network_id, body.restriction_ids) {
        (ActionKind::Restore, None, None, Some(restrictions)) => ids(&restrictions)?,
        (ActionKind::Restore, ..) => return Err(invalid),
        (_, Some(subjects), None, None) => ids(&subjects)?,
        (_, None, Some(network), None) => Selection::Network(parse_id(&network)?),
        _ => return Err(invalid),
    };
    let hold = match (body.hold_seconds, body.hold_until) {
        (None, None) => None,
        (Some(seconds), None) => Some(HoldDeadline::DurationSeconds(seconds)),
        (None, Some(raw)) => Some(HoldDeadline::At(
            DateTime::parse_from_rfc3339(&raw)
                .map_err(|_| StaffHttpError::UnprocessableEntity("invalid hold"))?
                .with_timezone(&Utc),
        )),
        (Some(_), Some(_)) => return Err(invalid),
    };
    Request::new(kind, selection, hold).map_err(StaffHttpError::from)
}

fn parse_reason(raw: &str) -> Result<AuditReason, StaffHttpError> {
    AuditReason::try_from(raw).map_err(|_| StaffHttpError::UnprocessableEntity("invalid reason"))
}

impl From<ActionError> for StaffHttpError {
    fn from(err: ActionError) -> Self {
        match err {
            ActionError::InvalidSelection => {
                Self::UnprocessableEntity("selection must contain 1 to 100 entries")
            }
            ActionError::InvalidTarget => Self::UnprocessableEntity("invalid target for action"),
            ActionError::NothingSelected => Self::UnprocessableEntity("nothing selected"),
            ActionError::ConsentRequired => {
                Self::UnprocessableEntity("bulk action requires confirm_bulk")
            }
            ActionError::Mismatch => Self::Conflict("request does not match confirmation"),
            ActionError::Stale => Self::Conflict("confirmation is stale; preview again"),
            ActionError::Used => Self::Conflict(CONFIRMATION_USED),
            ActionError::Moderation(err) => match err {
                ModerationError::InvalidInput => Self::UnprocessableEntity("invalid hold"),
                ModerationError::Unauthenticated => Self::Unauthenticated,
                ModerationError::Forbidden => Self::Forbidden,
                ModerationError::NotFound => Self::NotFound,
                ModerationError::NoPresentGeneration => Self::Conflict("no stored object to hold"),
                ModerationError::NoActiveHold => Self::Conflict("no active hold to release"),
                ModerationError::PurgePending => Self::Conflict("purge pending"),
                ModerationError::Protected => Self::Conflict(
                    "a hold or protected operation prevents purge; release the hold first",
                ),
                ModerationError::NoScanner => Self::Conflict("no scanner is configured"),
                ModerationError::ScannerUnavailable => Self::Conflict("scanner unavailable"),
                ModerationError::SignaturesStale => {
                    Self::Conflict("scanner signatures are out of date")
                }
                ModerationError::ScanLimit => {
                    Self::Conflict("file exceeds the malware scan limits")
                }
                ModerationError::StillInfected => Self::Conflict("still detected as malware"),
                ModerationError::BytesGone => Self::Conflict("stored bytes are gone"),
                ModerationError::NotMalware => Self::Conflict("content is not blocked as malware"),
                ModerationError::CopyStored => {
                    Self::Conflict("a copy is still stored; restore it instead")
                }
                ModerationError::CopyPending => {
                    Self::Conflict("a copy is being uploaded or removed; try again")
                }
                ModerationError::OtherBlock => Self::Conflict("another block is on this content"),
                ModerationError::NotScored => {
                    Self::Conflict("content has not passed NSFW scoring; allow it first")
                }
                ModerationError::NotUnchecked => {
                    Self::Conflict("content is not in the unchecked list")
                }
                ModerationError::Conflict => Self::Conflict("state conflict"),
                ModerationError::Absent | ModerationError::Integrity => {
                    Self::Conflict("stored object failed verification")
                }
                ModerationError::Unavailable => Self::Unavailable(1),
            },
        }
    }
}

#[derive(Serialize)]
struct AffectedView {
    targets: Vec<String>,
    aliases: Vec<AliasView>,
    alias_count: i64,
    more: bool,
}

#[derive(Serialize)]
struct ContentHoldView {
    subject: String,
    hold_until: Option<String>,
}

#[derive(Serialize)]
struct DeadlinesView {
    hold_until: Option<String>,
    content: Vec<ContentHoldView>,
}

#[derive(Serialize)]
struct ImpactView {
    confirmation: String,
    expires_at: String,
    affected: AffectedView,
    scope: &'static str,
    reversible: bool,
    permanent: bool,
    rename_bypass: bool,
    irreversible: Vec<&'static str>,
    deadlines: DeadlinesView,
    future_uploads: &'static str,
    requires_bulk_consent: bool,
}

impl From<&Impact> for ImpactView {
    fn from(impact: &Impact) -> Self {
        let rfc3339 = |ts: Option<DateTime<Utc>>| ts.map(|ts| ts.to_rfc3339());
        Self {
            confirmation: impact.confirmation.to_string(),
            expires_at: impact.expires_at.to_rfc3339(),
            affected: AffectedView {
                targets: impact
                    .affected
                    .targets
                    .iter()
                    .map(Uuid::to_string)
                    .collect(),
                aliases: impact
                    .affected
                    .aliases
                    .iter()
                    .map(AliasView::from)
                    .collect(),
                alias_count: impact.affected.alias_count,
                more: impact.affected.more,
            },
            scope: impact.scope,
            reversible: impact.reversible,
            permanent: impact.permanent,
            rename_bypass: impact.rename_bypass,
            irreversible: impact.irreversible.clone(),
            deadlines: DeadlinesView {
                hold_until: rfc3339(impact.deadlines.hold_until),
                content: impact
                    .deadlines
                    .content
                    .iter()
                    .map(|(subject, hold)| ContentHoldView {
                        subject: subject.to_string(),
                        hold_until: rfc3339(*hold),
                    })
                    .collect(),
            },
            future_uploads: impact.future_uploads,
            requires_bulk_consent: impact.requires_bulk_consent,
        }
    }
}

#[derive(Serialize)]
struct OutcomeView {
    subject_id: String,
    restriction_id: Option<String>,
    link_restricted: Option<bool>,
    digest_blocked: bool,
    hold_until: Option<String>,
    visible_links_remaining: bool,
}

impl From<&Outcome> for OutcomeView {
    fn from(outcome: &Outcome) -> Self {
        Self {
            subject_id: outcome.subject_id.to_string(),
            restriction_id: outcome.restriction_id.map(|id| id.to_string()),
            link_restricted: outcome.link_restricted,
            digest_blocked: outcome.digest_blocked,
            hold_until: outcome.hold_until.map(|ts| ts.to_rfc3339()),
            visible_links_remaining: outcome.visible_links_remaining,
        }
    }
}

#[derive(Serialize)]
struct ApplyResponse {
    results: Vec<OutcomeView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purge_status: Option<&'static str>,
}

pub async fn preview(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_preview(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_preview(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    let payload: PreviewRequest = read_json_body(body).await?;
    let request = parse_action(payload.action)?;
    let reason = parse_reason(&payload.reason)?;

    let impact = impact::preview(
        &state.catalog,
        &principal,
        &request,
        reason,
        state.attribution_days,
    )
    .await?;
    json_response(StatusCode::OK, &ImpactView::from(&impact))
}

pub async fn apply(
    State(state): State<StaffState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match handle_apply(&state, &uri, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_apply(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_mutation(state, headers).await?;
    let payload: ApplyRequest = read_json_body(body).await?;
    let request = parse_action(payload.action)?;
    let reason = parse_reason(&payload.reason)?;
    let confirmation = parse_id(&payload.confirmation)?;

    let applied = impact::apply(
        &state.catalog,
        &principal,
        &request,
        reason,
        confirmation,
        payload.confirm_bulk,
        state.attribution_days,
    )
    .await?;
    let mut purge_status = None;
    if let Some(confirmed) = applied.purge {
        let status = state.catalog.purge(&principal, confirmed).await;
        retire_derivatives(state).await;
        purge_status = Some(status.map_err(ActionError::from)?.as_str());
    }
    json_response(
        StatusCode::OK,
        &ApplyResponse {
            results: applied.outcomes.iter().map(OutcomeView::from).collect(),
            purge_status,
        },
    )
}

/// Evicts this replica's derivatives at once; other replicas find out on their own sweep.
async fn retire_derivatives(state: &StaffState) {
    state
        .catalog
        .retire_derivatives(&state.derivatives.csv, &state.derivatives.posters)
        .await;
}

#[derive(Serialize)]
struct PurgeView {
    subject: String,
    status: &'static str,
    initiated_at: String,
    completed_at: Option<String>,
}

fn purge_response(record: &PurgeRecord) -> Result<Response, StaffHttpError> {
    json_response(
        StatusCode::OK,
        &PurgeView {
            subject: record.subject.to_string(),
            status: record.status.as_str(),
            initiated_at: record.initiated_at.to_rfc3339(),
            completed_at: record.completed_at.map(|ts| ts.to_rfc3339()),
        },
    )
}

pub async fn purge_status(
    State(state): State<StaffState>,
    Path(subject): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let result = async {
        reject_unexpected_query(&uri)?;
        let principal = authenticate_read(&state, &headers).await?;
        let record = state
            .catalog
            .purge_status(&principal, parse_id(&subject)?)
            .await
            .map_err(ActionError::from)?;
        purge_response(&record)
    }
    .await;
    result.unwrap_or_else(StaffHttpError::into_response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyRequest {}

pub async fn retry_purge(
    State(state): State<StaffState>,
    Path(subject): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let result = async {
        reject_unexpected_query(&uri)?;
        let principal = authenticate_mutation(&state, &headers).await?;
        let EmptyRequest {} = read_json_body(body).await?;
        let record = state
            .catalog
            .retry_purge(&principal, parse_id(&subject)?)
            .await
            .map_err(ActionError::from)?;
        retire_derivatives(&state).await;
        purge_response(&record)
    }
    .await;
    result.unwrap_or_else(StaffHttpError::into_response)
}
