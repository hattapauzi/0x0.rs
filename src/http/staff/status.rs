use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use zero_host::{
    catalog::{nsfw, scan},
    staff::{
        Permission,
        status::{
            ComponentStatus, JobStatus, ListCounts, SettingValue, StatusReport, StorageCounts,
        },
    },
};

use super::{
    StaffHttpError, StaffState, authenticate_read, json_response, reject_unexpected_query,
};

#[derive(Serialize)]
struct MalwareCoverageView {
    revision: i32,
    virus: bool,
    rescan_days: i32,
    clean: i64,
    never_scanned: i64,
    overdue: i64,
    too_large: i64,
    failing: i64,
    infected: i64,
    late: bool,
}

impl From<&scan::Coverage> for MalwareCoverageView {
    fn from(cov: &scan::Coverage) -> Self {
        Self {
            revision: cov.policy.revision,
            virus: cov.policy.virus,
            rescan_days: cov.policy.rescan_days,
            clean: cov.clean,
            never_scanned: cov.never_scanned,
            overdue: cov.overdue,
            too_large: cov.too_large,
            failing: cov.failing,
            infected: cov.infected,
            late: cov.late,
        }
    }
}

#[derive(Serialize)]
struct NsfwCoverageView {
    revision: i32,
    mode: &'static str,
    threshold: f32,
    frame_seconds: u32,
    max_frames: u32,
    max_bytes: u64,
    scored: i64,
    flagged: i64,
    allowed: i64,
    never_scored: i64,
    not_checkable: i64,
    failing: i64,
    failing_here: i64,
    blocked: i64,
    late: bool,
}

impl From<&nsfw::Coverage> for NsfwCoverageView {
    fn from(cov: &nsfw::Coverage) -> Self {
        Self {
            revision: cov.policy.revision,
            mode: cov.policy.mode.as_str(),
            threshold: cov.policy.threshold,
            frame_seconds: cov.policy.sampling.seconds,
            max_frames: cov.policy.sampling.max_frames,
            max_bytes: cov.policy.max_bytes,
            scored: cov.scored,
            flagged: cov.flagged,
            allowed: cov.allowed,
            never_scored: cov.never_scored,
            not_checkable: cov.not_checkable,
            failing: cov.failing,
            failing_here: cov.failing_here,
            blocked: cov.blocked,
            late: cov.late,
        }
    }
}

#[derive(Serialize)]
struct ListsView {
    flagged: Option<i64>,
    unchecked: Option<i64>,
    blocked: Option<i64>,
}

impl From<&ListCounts> for ListsView {
    fn from(lists: &ListCounts) -> Self {
        Self {
            flagged: lists.flagged,
            unchecked: lists.unchecked,
            blocked: lists.blocked,
        }
    }
}

#[derive(Serialize)]
struct StorageView {
    files: i64,
    bytes: i64,
}

impl From<&StorageCounts> for StorageView {
    fn from(storage: &StorageCounts) -> Self {
        Self {
            files: storage.files,
            bytes: storage.bytes,
        }
    }
}

#[derive(Serialize)]
struct JobFailureView {
    at: String,
    failure: String,
}

#[derive(Serialize)]
struct JobView {
    kind: &'static str,
    last_success: Option<String>,
    running: bool,
    waiting_since: Option<String>,
    last_failure: Option<JobFailureView>,
}

impl From<&JobStatus> for JobView {
    fn from(job: &JobStatus) -> Self {
        Self {
            kind: job.kind,
            last_success: job.last_success.map(|ts| ts.to_rfc3339()),
            running: job.running,
            waiting_since: job.waiting_since.map(|ts| ts.to_rfc3339()),
            last_failure: job.last_failure.as_ref().map(|fail| JobFailureView {
                at: fail.at.to_rfc3339(),
                failure: fail.failure.clone(),
            }),
        }
    }
}

#[derive(Serialize)]
struct ComponentView {
    name: &'static str,
    state: &'static str,
    detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_age_seconds: Option<i64>,
}

impl From<&ComponentStatus> for ComponentView {
    fn from(comp: &ComponentStatus) -> Self {
        Self {
            name: comp.name,
            state: comp.state.as_str(),
            detail: comp.detail.clone(),
            signature_age_seconds: comp.signature_age_seconds,
        }
    }
}

#[derive(Serialize)]
struct SettingView {
    name: &'static str,
    value: String,
}

impl From<&SettingValue> for SettingView {
    fn from(setting: &SettingValue) -> Self {
        Self {
            name: setting.name,
            value: setting.value.clone(),
        }
    }
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    counted_at: String,
    healthy: Option<bool>,
    malware: Option<MalwareCoverageView>,
    nsfw: Option<NsfwCoverageView>,
    lists: ListsView,
    storage: Option<StorageView>,
    jobs: Option<Vec<JobView>>,
    components: Vec<ComponentView>,
    settings: Vec<SettingView>,
}

impl From<&StatusReport> for StatusResponse {
    fn from(report: &StatusReport) -> Self {
        Self {
            version: report.version,
            counted_at: report.counts.counted_at.to_rfc3339(),
            healthy: report.counts.healthy,
            malware: report
                .counts
                .malware
                .as_ref()
                .map(MalwareCoverageView::from),
            nsfw: report.counts.nsfw.as_ref().map(NsfwCoverageView::from),
            lists: ListsView::from(&report.counts.lists),
            storage: report.counts.storage.as_ref().map(StorageView::from),
            jobs: report
                .counts
                .jobs
                .as_ref()
                .map(|jobs| jobs.iter().map(JobView::from).collect()),
            components: report.components.iter().map(ComponentView::from).collect(),
            settings: report
                .counts
                .settings
                .iter()
                .map(SettingView::from)
                .collect(),
        }
    }
}

pub async fn get_status(State(state): State<StaffState>, uri: Uri, headers: HeaderMap) -> Response {
    match handle_status(&state, &uri, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_status(
    state: &StaffState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, StaffHttpError> {
    reject_unexpected_query(uri)?;
    let principal = authenticate_read(state, headers).await?;
    if !principal.role().allows(Permission::Moderate) {
        return Err(StaffHttpError::Forbidden);
    }
    let report = state.status.report().await;
    json_response(StatusCode::OK, &StatusResponse::from(&report))
}
