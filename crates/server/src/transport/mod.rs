use std::sync::Arc;

use chrono::Utc;
use x2rp_proto::MAX_CONNECTOR_SESSIONS;

use crate::api::GlobalState;
use crate::connector_manager::{ConnectorManager, Link};

pub mod quic;
pub mod websocket;

pub(crate) enum RegisterRelayError {
    InvalidToken,
    WssOnly(String),
    SessionLimit(String),
}

/// Authenticate `token` and register the session under the state read lock so a
/// concurrent token rotation or connector deletion (which both revoke under the
/// state write lock) cannot race between token validation and `try_register`.
pub(crate) async fn register_relay_session(
    state: &GlobalState,
    token: &str,
    reject_if_force_wss: bool,
    build_link: impl FnOnce() -> Link,
) -> Result<
    (
        String,
        Arc<ConnectorManager>,
        tokio::sync::futures::OwnedNotified,
    ),
    RegisterRelayError,
> {
    let guard = state.state.read().await;
    if !guard.initialized {
        return Err(RegisterRelayError::InvalidToken);
    }
    let Some(connector) = crate::api::connector_from_token(&guard, token) else {
        return Err(RegisterRelayError::InvalidToken);
    };
    if reject_if_force_wss && connector.force_wss {
        return Err(RegisterRelayError::WssOnly(connector.id.clone()));
    }
    let connector_id = connector.id.clone();
    let manager = Arc::new(ConnectorManager::new(connector_id.clone(), build_link()));
    // Arm before `try_register`: a kick landing before the session loop polls is not lost.
    let shutdown = manager.shutdown_notify().notified_owned();
    if !state
        .proxy_ctx
        .connectors
        .try_register(manager.clone(), MAX_CONNECTOR_SESSIONS)
    {
        return Err(RegisterRelayError::SessionLimit(connector_id));
    }
    Ok((connector_id, manager, shutdown))
}

/// Stamped on connect and disconnect; while connected the API reports "now".
pub(crate) async fn set_last_seen(state: &GlobalState, connector_id: &str) {
    if let Some(connector) = state.state.write().await.connectors.get_mut(connector_id) {
        connector.last_seen = Some(Utc::now());
    }
}
