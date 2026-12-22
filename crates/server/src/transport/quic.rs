//! Connector sessions over QUIC on UDP 443 (protocol: `x2rp_proto` docs). The
//! connector's first stream carries its token; after that the session is the
//! connection itself, and tunnels are streams the `ConnectorManager` opens.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use quinn::{Endpoint, ServerConfig, VarInt};
use tracing::{debug, info, warn};
use x2rp_proto::obfs::ObfuscatedSocket;
use x2rp_proto::{ALPN, MAX_CONNECTOR_SESSIONS, Message, read_frame};

use crate::api::GlobalState;
use crate::connector_manager::Link;
use crate::rate_limit::{ActiveClientLimiter, ActiveClientPermit, client_key};
use crate::transport::{RegisterRelayError, register_relay_session, set_last_seen};

const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap in-flight unauthenticated QUIC handshakes so UDP floods cannot spawn unbounded tasks.
const MAX_CONCURRENT_HANDSHAKES: usize = MAX_CONNECTOR_SESSIONS * 2;
/// Application close code for a rejected token (connector deleted or rotated).
const UNAUTHORIZED: VarInt = VarInt::from_u32(1);

pub const QUIC_PORT: u16 = 443;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The QUIC endpoint on UDP 443. Handshakes draw the certificate from `certs`, so a
/// renewal reaches QUIC without a restart.
pub fn create_quic_endpoint(
    certs: Arc<crate::tls::CertStore>,
    obfuscation_secret: [u8; 32],
) -> std::io::Result<Endpoint> {
    let prefer_chacha = x2rp_proto::tls::prefers_chacha20();
    let provider = Arc::new(x2rp_proto::tls::crypto_provider(prefer_chacha));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.ignore_client_order = prefer_chacha;
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(std::io::Error::other)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(crypto));
    // Connectors only ever initiate one bidi stream (the initial Auth frame).
    server_config.transport_config(Arc::new(x2rp_proto::quic_transport_config(1)));
    server_config.max_incoming(MAX_CONCURRENT_HANDSHAKES);

    let socket = match ObfuscatedSocket::bind(
        (Ipv6Addr::UNSPECIFIED, QUIC_PORT).into(),
        obfuscation_secret,
    ) {
        Ok(socket) => socket,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => return Err(e),
        Err(e) => {
            warn!("IPv6 QUIC bind unavailable ({e}), falling back to 0.0.0.0:{QUIC_PORT}");
            ObfuscatedSocket::bind(
                (Ipv4Addr::UNSPECIFIED, QUIC_PORT).into(),
                obfuscation_secret,
            )?
        }
    };
    Endpoint::new_with_abstract_socket(
        Default::default(),
        Some(server_config),
        Arc::new(socket),
        Arc::new(quinn::TokioRuntime),
    )
}

pub async fn quic_accept_loop(endpoint: Endpoint, state: GlobalState) {
    // Pre-auth global + per-client handshake cap so one IP or leaked obfuscation
    // secret cannot starve authenticated connectors. Require QUIC Retry address
    // validation so spoofed UDP Initials cannot burn TLS/MLKEM CPU or amplify 3x.
    const MAX_HANDSHAKES_PER_CLIENT: usize = 4;
    let handshakes = ActiveClientLimiter::new(MAX_CONCURRENT_HANDSHAKES, MAX_HANDSHAKES_PER_CLIENT);
    while let Some(incoming) = endpoint.accept().await {
        let remote = incoming.remote_address();
        if !incoming.remote_address_validated() && incoming.may_retry() {
            let _ = incoming.retry();
            continue;
        }
        let key = client_key(remote.ip().to_canonical());
        let Some(handshake_permit) = handshakes.try_acquire(key) else {
            debug!("QUIC handshake cap reached; ignoring incoming from {remote}");
            incoming.ignore();
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let auth_deadline = tokio::time::Instant::now() + AUTH_TIMEOUT;
            let connection = match tokio::time::timeout_at(auth_deadline, incoming).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => {
                    debug!("QUIC handshake from {remote} failed: {e}");
                    return;
                }
                Err(_) => {
                    debug!("QUIC handshake from {remote} timed out");
                    return;
                }
            };
            if let Err(e) = run_session(connection, state, handshake_permit, auth_deadline).await {
                warn!("QUIC connector session from {remote}: {e}");
            }
        });
    }
}

async fn run_session(
    connection: quinn::Connection,
    state: GlobalState,
    handshake_permit: ActiveClientPermit,
    auth_deadline: tokio::time::Instant,
) -> Result<(), BoxError> {
    let auth = async {
        let (_, mut control) = connection.accept_bi().await?;
        match read_frame(&mut control).await? {
            Message::Auth { token } => Ok::<_, BoxError>(token),
            _ => Err("first frame was not Auth".into()),
        }
    };
    let token = tokio::time::timeout_at(auth_deadline, auth)
        .await
        .map_err(|_| "auth timed out")??;
    drop(handshake_permit);
    let (connector_id, manager, _shutdown) =
        match register_relay_session(&state, &token, true, || Link::Quic(connection.clone())).await
        {
            Ok(registered) => registered,
            Err(RegisterRelayError::InvalidToken) => {
                connection.close(UNAUTHORIZED, b"unauthorized");
                return Err("invalid token".into());
            }
            Err(RegisterRelayError::WssOnly(id)) => {
                connection.close(0u32.into(), b"wss_only");
                return Err(format!("connector {id}: WebSocket-only mode enabled").into());
            }
            Err(RegisterRelayError::SessionLimit(id)) => {
                connection.close(0u32.into(), b"overloaded");
                return Err(format!("connector {id}: session limit reached").into());
            }
        };
    let registry = &state.proxy_ctx.connectors;
    set_last_seen(&state, &connector_id).await;
    info!(
        "Connector {connector_id} connected via QUIC from {}",
        connection.remote_address()
    );

    let reason = connection.closed().await;
    registry.unregister_manager(&manager);
    set_last_seen(&state, &connector_id).await;
    info!("Connector {connector_id} disconnected: {reason}");
    Ok(())
}
