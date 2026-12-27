//! The two ways to sign a request in. What they share stays private here, so that a new route
//! cannot skip the token check.

use axum::http::{HeaderMap, HeaderValue, header};
use zero_host::staff::{Credential, Principal, SESSION_COOKIE_NAME, Secret};

use super::{CSRF_HEADER, StaffHttpError, StaffState};

async fn authenticate_session(
    state: &StaffState,
    headers: &HeaderMap,
) -> Result<Principal, StaffHttpError> {
    // Reject Bearer/Authorization credentials on staff endpoints (no cross-use of fetch tokens).
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(StaffHttpError::Unauthenticated);
    }

    let mut found: Option<&str> = None;
    for header_val in headers.get_all(header::COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            return Err(StaffHttpError::Unauthenticated);
        };
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some((name, value)) = pair.split_once('=')
                && name.trim() == SESSION_COOKIE_NAME
            {
                if found.is_some() {
                    return Err(StaffHttpError::Unauthenticated);
                }
                found = Some(value.trim());
            }
        }
    }

    let Some(secret) = found else {
        return Err(StaffHttpError::Unauthenticated);
    };

    state
        .staff
        .authenticate(Credential::Session(Secret::new(secret.to_owned())))
        .await
        .map_err(StaffHttpError::from)
}

/// For `GET`: a page that sends its token learns when the cookie now names another session.
pub(super) async fn authenticate_read(
    state: &StaffState,
    headers: &HeaderMap,
) -> Result<Principal, StaffHttpError> {
    let principal = authenticate_session(state, headers).await?;
    if headers.contains_key(CSRF_HEADER) {
        verify_csrf(&principal, headers).map_err(|_| StaffHttpError::Unauthenticated)?;
    }
    Ok(principal)
}

fn verify_csrf(principal: &Principal, headers: &HeaderMap) -> Result<(), StaffHttpError> {
    let values: Vec<&HeaderValue> = headers.get_all(CSRF_HEADER).iter().collect();
    if values.len() != 1 {
        return Err(StaffHttpError::Forbidden);
    }
    let candidate = values[0].to_str().map_err(|_| StaffHttpError::Forbidden)?;
    principal
        .verify_csrf(candidate)
        .map_err(StaffHttpError::from)
}

pub(super) async fn authenticate_mutation(
    state: &StaffState,
    headers: &HeaderMap,
) -> Result<Principal, StaffHttpError> {
    let principal = authenticate_session(state, headers).await?;
    verify_csrf(&principal, headers)?;
    Ok(principal)
}
