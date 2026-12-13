//! One connector session's tunnels. Each bridged client connection (a pipe end
//! from the proxy) becomes one tunnel: its own stream on QUIC, muxed as
//! `Message::Data` with per-stream `WindowUpdate` credit on WSS.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use parking_lot::RwLock;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};
use x2rp_proto::{
    MAX_ACTIVE_STREAMS, Message, STREAM_QUEUE_CAPACITY, STREAM_RECV_WINDOW, SendCredit,
    TUNNEL_READ_CHUNK, WINDOW_UPDATE_THRESHOLD, read_frame,
};

/// Budget to open a tunnel: stream open, `Connect`, and the connector's backend
/// connect answered by `ConnectOk` / `ConnectErr`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How the session reaches its connector.
pub enum Link {
    Quic(quinn::Connection),
    /// Outbound queue drained by the WebSocket writer.
    Wss(mpsc::Sender<Message>),
}

/// Active WSS mux stream.
struct ActiveStream {
    /// Sends payloads to the downstream writer. Bounded in both bytes (`recv_outstanding`
    /// <= `STREAM_RECV_WINDOW`) and chunk count (`STREAM_QUEUE_CAPACITY`).
    to_socket: mpsc::Sender<Bytes>,
    /// Upload (client → connector) send credit; replenished by connector
    /// `WindowUpdate`s. Closed on teardown so the upload never leaks.
    send_credit: Arc<SendCredit>,
    /// Download bytes received but not yet written downstream. A connector that
    /// pushes past the window is violating flow control and gets Reset.
    recv_outstanding: Arc<AtomicUsize>,
}

/// Releases a reserved `active_streams` slot when its tunnel finishes (or is dropped),
/// keeping the slot held even after `Message::Close` until buffered download bytes drain.
struct StreamSlotGuard {
    manager: Arc<ConnectorManager>,
    released: bool,
}

impl StreamSlotGuard {
    fn new(manager: Arc<ConnectorManager>) -> Self {
        Self {
            manager,
            released: false,
        }
    }

    fn release(&mut self) {
        if !self.released {
            self.released = true;
            self.manager.release_stream_slot();
        }
    }
}

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct ConnectorManager {
    connector_id: String,
    link: Link,
    closed: AtomicBool,
    active_streams: AtomicU32,
    shutdown_notify: Arc<tokio::sync::Notify>,
    // WSS mux state.
    next_stream_id: AtomicU32,
    /// Bridges waiting for ConnectOk / ConnectErr.
    pending: RwLock<HashMap<u32, oneshot::Sender<Result<(), String>>>>,
    streams: RwLock<HashMap<u32, ActiveStream>>,
}

impl ConnectorManager {
    pub fn new(connector_id: String, link: Link) -> Self {
        Self {
            connector_id,
            link,
            closed: AtomicBool::new(false),
            active_streams: AtomicU32::new(0),
            shutdown_notify: Arc::default(),
            next_stream_id: AtomicU32::new(1),
            pending: RwLock::default(),
            streams: RwLock::default(),
        }
    }

    pub fn shutdown_notify(&self) -> Arc<tokio::sync::Notify> {
        self.shutdown_notify.clone()
    }

    pub fn transport_label(&self) -> &'static str {
        match self.link {
            Link::Quic(_) => "QUIC",
            Link::Wss(_) => "WSS",
        }
    }

    /// End the session: QUIC closes the connection, the WSS writer watches the notify.
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        if let Link::Quic(connection) = &self.link {
            connection.close(0u32.into(), b"shutdown");
        }
        self.shutdown_notify.notify_waiters();
        for (_, pending) in self.pending.write().drain() {
            let _ = pending.send(Err("connector disconnected".to_string()));
        }
        // Close credits so uploads parked on acquire() exit instead of leaking.
        for (_, stream) in self.streams.write().drain() {
            stream.send_credit.close();
        }
        self.active_streams.store(0, Ordering::Release);
    }

    fn try_reserve_stream_slot(&self) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let limit = MAX_ACTIVE_STREAMS as u32;
        self.active_streams
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                (current < limit).then_some(current + 1)
            })
            .is_ok()
    }

    /// `checked_sub` saturates: shutdown may already have zeroed the counter.
    fn release_stream_slot(&self) {
        let _ = self
            .active_streams
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |c| c.checked_sub(1));
    }

    /// Idempotent teardown of one WSS stream: unregisters its channels, wakes its upload,
    /// and fails a still-pending connect so a late ConnectOk cannot start it.
    /// Does not release `active_streams`; [`StreamSlotGuard`] holds the slot until
    /// `wss_tunnel` finishes draining any queued download bytes.
    fn remove_stream(&self, stream_id: u32) {
        if let Some(stream) = self.streams.write().remove(&stream_id) {
            stream.send_credit.close();
        }
        if let Some(pending) = self.pending.write().remove(&stream_id) {
            let _ = pending.send(Err("stream closed".to_string()));
        }
    }

    /// Bridge a connection stream to the connector, aborting the tunnel immediately
    /// when `cancel` resolves (e.g. Pingora drops its end of `RelayPipe`).
    pub fn bridge_cancellable<S>(
        self: &Arc<Self>,
        target: &str,
        stream: S,
        cancel: Option<oneshot::Receiver<()>>,
    ) -> Result<(), String>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        if self.closed.load(Ordering::Acquire) {
            return Err("connector disconnected".to_string());
        }
        if !self.try_reserve_stream_slot() {
            return Err(format!(
                "connector overloaded: active stream cap ({MAX_ACTIVE_STREAMS}) reached"
            ));
        }
        let (this, target) = (self.clone(), target.to_string());
        let mut slot = StreamSlotGuard::new(self.clone());
        tokio::spawn(async move {
            match &this.link {
                Link::Quic(connection) => {
                    if let Err(e) = quic_tunnel(connection, target, stream, cancel).await {
                        warn!("QUIC tunnel for {}: {e}", this.connector_id);
                    }
                    slot.release();
                }
                Link::Wss(tx) => this.wss_tunnel(tx, stream, target, cancel, &mut slot).await,
            }
        });
        Ok(())
    }

    async fn wss_tunnel<S>(
        &self,
        tx: &mpsc::Sender<Message>,
        stream: S,
        target: String,
        cancel: Option<oneshot::Receiver<()>>,
        slot: &mut StreamSlotGuard,
    ) where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // Skip ids still in use (the counter wraps after ~4 billion streams).
        let stream_id = loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if !self.streams.read().contains_key(&id) {
                break id;
            }
        };

        // Register the download channel before Connect: Data can race ahead of ConnectOk.
        let (response_tx, response_rx) = oneshot::channel();
        let (to_socket_tx, mut to_socket_rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        let send_credit = Arc::new(SendCredit::new(STREAM_RECV_WINDOW));
        let recv_outstanding = Arc::new(AtomicUsize::new(0));
        self.streams.write().insert(
            stream_id,
            ActiveStream {
                to_socket: to_socket_tx,
                send_credit: send_credit.clone(),
                recv_outstanding: recv_outstanding.clone(),
            },
        );
        self.pending.write().insert(stream_id, response_tx);
        if self.closed.load(Ordering::Acquire) {
            self.remove_stream(stream_id);
            return;
        }

        // Resolves once the caller drops its pipe handle; pending forever if no cancel was given.
        let cancelled = await_cancel(cancel);
        tokio::pin!(cancelled);

        // Bounded, so a full channel cannot park this bridge forever.
        let connect = Message::Connect { stream_id, target };
        let sent = tokio::time::timeout(Duration::from_secs(5), tx.send(connect));
        if !matches!(sent.await, Ok(Ok(()))) {
            warn!("Stream {stream_id} Connect not sent (connector channel full or closed)");
            self.remove_stream(stream_id);
            slot.release();
            return;
        }

        let (mut rd, mut wr) = tokio::io::split(stream);
        // Pipeline upload behind Connect (1-RTT): credit-gated by STREAM_RECV_WINDOW so
        // a failed connect can never queue unbounded data before ConnectErr returns.
        let upload = async {
            let mut buf = BytesMut::with_capacity(TUNNEL_READ_CHUNK);
            loop {
                if buf.capacity() < 4096 {
                    buf.reserve(TUNNEL_READ_CHUNK);
                }
                match rd.read_buf(&mut buf).await {
                    // Request EOF: the connector half-closes the backend and still streams the response.
                    Ok(0) => {
                        let _ = tx.send(Message::Close { stream_id }).await;
                        return;
                    }
                    // Client/socket error: full abort, not request EOF.
                    Err(_) => {
                        let _ = tx.send(Message::Reset { stream_id }).await;
                        self.remove_stream(stream_id);
                        return;
                    }
                    Ok(_) => {
                        let payload = buf.split().freeze();
                        // Pause here when the backend is slower than the client;
                        // remove_stream closes the credit, so this cannot leak.
                        if !send_credit.acquire(payload.len()).await
                            || tx.send(Message::Data { stream_id, payload }).await.is_err()
                        {
                            return;
                        }
                    }
                }
            }
        };
        // Wait for ConnectOk on the download side, then drain response bytes to the client.
        // Returns true if the connector must be sent a Reset (connect error, timeout, or write error).
        let download = async {
            let failure = match tokio::time::timeout(CONNECT_TIMEOUT, response_rx).await {
                Ok(Ok(Ok(()))) => None,
                Ok(Ok(Err(e))) => Some(format!("connection failed: {e}")),
                Ok(Err(_)) => Some("connection cancelled".to_string()),
                Err(_) => Some(format!(
                    "connection timed out ({}s)",
                    CONNECT_TIMEOUT.as_secs()
                )),
            };
            if let Some(reason) = failure {
                warn!("Stream {stream_id} {reason}");
                return true;
            }

            let mut drained_since_grant = 0usize;
            let mut write_failed = false;
            while let Some(data) = to_socket_rx.recv().await {
                if wr.write_all(&data).await.is_err() {
                    write_failed = true;
                    break;
                }
                recv_outstanding.fetch_sub(data.len(), Ordering::AcqRel);
                // Grant drained bytes back so the connector's credit-gated backend read keeps going.
                drained_since_grant += data.len();
                if drained_since_grant >= WINDOW_UPDATE_THRESHOLD {
                    let bytes = drained_since_grant as u32;
                    drained_since_grant = 0;
                    if tx
                        .send(Message::WindowUpdate { stream_id, bytes })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            let _ = wr.shutdown().await;
            write_failed
        };

        // The stream ends with the download (or failed connect) or downstream drop;
        // a finished upload only half-closes.
        tokio::pin!(download);
        let reset_needed = tokio::select! {
            biased;
            () = &mut cancelled => {
                debug!("Stream {stream_id} downstream closed");
                true
            }
            need_reset = &mut download => need_reset,
            () = upload => tokio::select! {
                biased;
                () = &mut cancelled => true,
                need_reset = &mut download => need_reset,
            },
        };
        self.remove_stream(stream_id);
        slot.release();
        if reset_needed {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tx.send(Message::Reset { stream_id }),
            )
            .await;
        }
    }

    /// Called by the WSS read loop; never blocks it.
    pub fn handle_message(&self, msg: Message) {
        match msg {
            Message::ConnectOk { stream_id } => {
                if let Some(pending) = self.pending.write().remove(&stream_id) {
                    let _ = pending.send(Ok(()));
                }
            }
            Message::ConnectErr { stream_id, error } => {
                if let Some(pending) = self.pending.write().remove(&stream_id) {
                    let _ = pending.send(Err(error));
                }
            }
            Message::Data { stream_id, payload } => {
                let entry = self
                    .streams
                    .read()
                    .get(&stream_id)
                    .map(|s| (s.to_socket.clone(), s.recv_outstanding.clone()));
                let Some((sender, outstanding)) = entry else {
                    return;
                };
                let len = payload.len();
                let after = outstanding.fetch_add(len, Ordering::AcqRel) + len;
                let reset_reason = if after > STREAM_RECV_WINDOW {
                    Some(format!(
                        "exceeded flow-control window ({after} > {STREAM_RECV_WINDOW})"
                    ))
                } else {
                    match sender.try_send(payload) {
                        Ok(()) => None,
                        Err(mpsc::error::TrySendError::Full(_)) => Some(format!(
                            "exceeded message queue cap ({STREAM_QUEUE_CAPACITY})"
                        )),
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            self.remove_stream(stream_id);
                            return;
                        }
                    }
                };
                if let Some(reason) = reset_reason {
                    warn!("Stream {stream_id} {reason}, resetting");
                    self.remove_stream(stream_id);
                    if let Link::Wss(tx) = &self.link
                        && matches!(
                            tx.try_send(Message::Reset { stream_id }),
                            Err(mpsc::error::TrySendError::Full(_))
                        )
                    {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                tx.send(Message::Reset { stream_id }),
                            )
                            .await;
                        });
                    }
                }
            }
            // Connector drained upload bytes: replenish that stream's send credit.
            Message::WindowUpdate { stream_id, bytes } => {
                if let Some(stream) = self.streams.read().get(&stream_id) {
                    stream.send_credit.add(bytes as usize);
                }
            }
            // Dropping the sender stops new data while preserving already-queued payloads.
            Message::Close { stream_id } | Message::Reset { stream_id } => {
                self.remove_stream(stream_id)
            }
            _ => {}
        }
    }
}

async fn await_cancel(cancel: Option<oneshot::Receiver<()>>) {
    match cancel {
        Some(rx) => {
            let _ = rx.await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// One QUIC tunnel: `Connect` and pipelined request bytes out on the first flight,
/// `ConnectOk` / `ConnectErr` and response bytes back on the same RTT.
/// Dropping the streams (or cancelling via `RelayPipe::drop`) resets the tunnel immediately.
async fn quic_tunnel<S>(
    connection: &quinn::Connection,
    target: String,
    stream: S,
    cancel: Option<oneshot::Receiver<()>>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    enum Outcome {
        Cancelled,
        Done(Result<(), String>),
    }

    let cancelled = await_cancel(cancel);
    tokio::pin!(cancelled);
    let connect_deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;

    let (mut send, mut recv) = tokio::select! {
        biased;
        () = &mut cancelled => return Ok(()),
        res = tokio::time::timeout_at(connect_deadline, connection.open_bi()) => {
            res.map_err(|_| format!("connection timed out ({}s)", CONNECT_TIMEOUT.as_secs()))?
                .map_err(|e| e.to_string())?
        }
    };
    let stream_id = send.id().index() as u32;
    let connect = match (Message::Connect { stream_id, target }).frame() {
        Ok(frame) => frame,
        Err(e) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return Err(e.to_string());
        }
    };

    let (mut rd, mut wr) = tokio::io::split(stream);
    let outcome = {
        // Upload: write Connect then immediately pump request bytes into the same QUIC
        // stream (1-RTT pipelining). Starts with a 4 KiB uninitialized slab (fits typical
        // HTTP GETs without zeroing 32 KiB), expanding to TUNNEL_READ_CHUNK on larger bodies,
        // and passes frozen `Bytes` directly to Quinn via `write_chunk` (zero extra copy).
        // QUIC's STREAM_RECV_WINDOW bounds in-flight data if backend connect fails.
        let upload = async {
            match send.write_chunk(Bytes::from(connect)).await {
                Ok(()) => {}
                // RFC 9000 §3.5: STOP_SENDING only closes our send half; let `download`
                // drain any peer response (e.g. ConnectErr or early 413/401/403).
                Err(quinn::WriteError::Stopped(_)) => return Ok::<(), String>(()),
                Err(e) => return Err(format!("QUIC connect write failed: {e}")),
            }
            let mut chunk_cap = 4096;
            let mut buf = BytesMut::with_capacity(chunk_cap);
            loop {
                if buf.capacity() < 1024 {
                    buf.reserve(chunk_cap);
                }
                match rd.read_buf(&mut buf).await {
                    Ok(0) => {
                        let _ = send.finish();
                        return Ok::<(), String>(());
                    }
                    Err(e) => return Err(format!("downstream read failed: {e}")),
                    Ok(n) => {
                        if n >= 4096 {
                            chunk_cap = TUNNEL_READ_CHUNK;
                        }
                        let payload = buf.split().freeze();
                        match send.write_chunk(payload).await {
                            Ok(()) => {}
                            Err(quinn::WriteError::Stopped(_)) => return Ok(()),
                            Err(e) => return Err(format!("QUIC upload write failed: {e}")),
                        }
                    }
                }
            }
        };

        // Download: read ConnectOk/ConnectErr, then pull ordered chunks directly out of
        // Quinn's receive buffer (no scratch allocation or extra copy, up to 32 KiB per read).
        let download = async {
            let reply = tokio::time::timeout_at(connect_deadline, read_frame(&mut recv))
                .await
                .map_err(|_| format!("connection timed out ({}s)", CONNECT_TIMEOUT.as_secs()))?
                .map_err(|e| e.to_string())?;
            match reply {
                Message::ConnectOk { .. } => {}
                Message::ConnectErr { error, .. } => {
                    return Err(format!("connection failed: {error}"));
                }
                other => return Err(format!("unexpected {other:?}")),
            }

            loop {
                match recv.read_chunk(TUNNEL_READ_CHUNK, true).await {
                    Ok(Some(chunk)) => {
                        if let Err(e) = wr.write_all(&chunk.bytes).await {
                            return Err(format!("downstream write failed: {e}"));
                        }
                    }
                    Ok(None) => {
                        let _ = wr.shutdown().await;
                        return Ok(());
                    }
                    Err(e) => {
                        debug!("QUIC tunnel read ended: {e}");
                        return Err(e.to_string());
                    }
                }
            }
        };

        tokio::pin!(download);
        tokio::select! {
            biased;
            () = &mut cancelled => Outcome::Cancelled,
            res = &mut download => Outcome::Done(res),
            res = upload => match res {
                Ok(()) => tokio::select! {
                    biased;
                    () = &mut cancelled => Outcome::Cancelled,
                    res = &mut download => Outcome::Done(res),
                },
                Err(e) => Outcome::Done(Err(e)),
            },
        }
    };

    // Quinn implicitly finishes a dropped SendStream, so explicitly reset/stop on cancel or error.
    match outcome {
        Outcome::Cancelled => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            Ok(())
        }
        Outcome::Done(Ok(())) => {
            let _ = send.finish();
            Ok(())
        }
        Outcome::Done(Err(e)) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            Err(e)
        }
    }
}

#[derive(Default)]
pub struct ConnectorRegistry {
    managers: RwLock<HashMap<String, Arc<ConnectorManager>>>,
}

impl ConnectorRegistry {
    /// True if `connector_id` can be registered without exceeding `max_sessions`
    /// (replacing an already-connected session for the same ID is always allowed).
    pub fn can_register(&self, connector_id: &str, max_sessions: usize) -> bool {
        let map = self.managers.read();
        map.contains_key(connector_id) || map.len() < max_sessions
    }

    /// Register a connector session, enforcing `max_sessions` for new distinct IDs
    /// while always allowing a reconnecting connector to replace its own stale session.
    pub fn try_register(&self, manager: Arc<ConnectorManager>, max_sessions: usize) -> bool {
        let replaced = {
            let mut map = self.managers.write();
            if !map.contains_key(&manager.connector_id) && map.len() >= max_sessions {
                return false;
            }
            map.insert(manager.connector_id.clone(), manager.clone())
        };
        if let Some(previous) = replaced
            && !Arc::ptr_eq(&previous, &manager)
        {
            previous.shutdown();
        }
        true
    }

    /// Unregister on disconnect, only if it is still this instance and never a
    /// newly reconnected replacement.
    pub fn unregister_manager(&self, manager: &Arc<ConnectorManager>) {
        let removed = {
            let mut map = self.managers.write();
            if map
                .get(&manager.connector_id)
                .is_some_and(|registered| Arc::ptr_eq(registered, manager))
            {
                map.remove(&manager.connector_id)
            } else {
                None
            }
        };
        if let Some(removed) = removed {
            removed.shutdown();
        }
    }

    /// Force-disconnect a connector by ID (used when deleting or reconfiguring)
    pub fn unregister(&self, connector_id: &str) {
        let removed = self.managers.write().remove(connector_id);
        if let Some(manager) = removed {
            manager.shutdown();
        }
    }

    pub fn get(&self, connector_id: &str) -> Option<Arc<ConnectorManager>> {
        self.managers.read().get(connector_id).cloned()
    }

    /// The transport the connector is currently connected over, if connected.
    pub fn transport_label(&self, connector_id: &str) -> Option<&'static str> {
        self.managers
            .read()
            .get(connector_id)
            .map(|m| m.transport_label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::duplex;

    /// Manager plus the channel end a transport would own: `to_rx` receives what
    /// the manager sends to the connector.
    fn test_manager(to_capacity: usize) -> (Arc<ConnectorManager>, mpsc::Receiver<Message>) {
        let (to_tx, to_rx) = mpsc::channel(to_capacity);
        let manager = Arc::new(ConnectorManager::new(
            "connector-a".to_string(),
            Link::Wss(to_tx),
        ));
        (manager, to_rx)
    }

    /// Next message the manager sent that matches `pick`, skipping the rest.
    async fn next_matching<T>(
        rx: &mut mpsc::Receiver<Message>,
        pick: impl Fn(Message) -> Option<T>,
    ) -> T {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(found) = pick(rx.recv().await.expect("channel open")) {
                    return found;
                }
            }
        })
        .await
        .expect("expected message should arrive")
    }

    /// Bridge a fresh duplex stream and return its id and the peer end.
    async fn bridged(
        manager: &Arc<ConnectorManager>,
        rx: &mut mpsc::Receiver<Message>,
        buf: usize,
    ) -> (u32, tokio::io::DuplexStream) {
        let (peer_end, stream) = duplex(buf);
        manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect("bridge should start");
        let stream_id = next_matching(rx, |m| match m {
            Message::Connect { stream_id, .. } => Some(stream_id),
            _ => None,
        })
        .await;
        (stream_id, peer_end)
    }

    #[tokio::test]
    async fn shutdown_clears_pending_and_established_streams() {
        let (manager, mut rx) = test_manager(8);
        let (pending_id, _a) = bridged(&manager, &mut rx, 64).await;
        let (open_id, _b) = bridged(&manager, &mut rx, 64).await;
        manager.handle_message(Message::ConnectOk { stream_id: open_id });

        // Pending until ConnectOk; download map is registered early for reordered Data.
        assert!(manager.pending.read().contains_key(&pending_id));
        assert!(!manager.pending.read().contains_key(&open_id));
        assert_eq!(manager.streams.read().len(), 2);
        assert_eq!(manager.active_streams.load(Ordering::Acquire), 2);

        manager.shutdown();
        assert!(manager.pending.read().is_empty());
        assert!(manager.streams.read().is_empty());
        assert_eq!(manager.active_streams.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn early_data_before_connect_ok_is_delivered() {
        let (manager, mut rx) = test_manager(4);
        let (stream_id, mut peer_end) = bridged(&manager, &mut rx, 256).await;

        // Reordering: response Data before ConnectOk.
        manager.handle_message(Message::Data {
            stream_id,
            payload: Bytes::from_static(b"early-body"),
        });
        manager.handle_message(Message::ConnectOk { stream_id });

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(1), peer_end.read(&mut buf))
            .await
            .expect("read should not time out")
            .expect("read should succeed");
        assert_eq!(&buf[..n], b"early-body");
    }

    #[tokio::test]
    async fn downstream_eof_notifies_connector_request_complete() {
        let (manager, mut rx) = test_manager(4);
        let (stream_id, mut peer_end) = bridged(&manager, &mut rx, 64).await;
        manager.handle_message(Message::ConnectOk { stream_id });

        peer_end.shutdown().await.expect("peer shutdown");
        let closed = next_matching(&mut rx, |m| match m {
            Message::Close { stream_id } => Some(stream_id),
            _ => None,
        })
        .await;
        assert_eq!(closed, stream_id);
    }

    /// QUIC frees the pre-opened data stream only on `Reset`, so a failed connect
    /// must still abort it.
    #[tokio::test]
    async fn connect_err_aborts_the_pre_splice_stream() {
        let (manager, mut rx) = test_manager(8);
        let (stream_id, _peer) = bridged(&manager, &mut rx, 64).await;
        manager.handle_message(Message::ConnectErr {
            stream_id,
            error: "backend refused".to_string(),
        });

        let reset = next_matching(&mut rx, |m| match m {
            Message::Reset { stream_id } => Some(stream_id),
            _ => None,
        })
        .await;
        assert_eq!(reset, stream_id);
        assert!(manager.streams.read().is_empty());
        assert_eq!(manager.active_streams.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn download_over_window_without_drain_is_reset_as_violation() {
        let (manager, mut rx) = test_manager(64);
        // Tiny downstream so the writer blocks and nothing meaningfully drains.
        let (stream_id, _peer) = bridged(&manager, &mut rx, 64).await;
        manager.handle_message(Message::ConnectOk { stream_id });

        // An honest connector never exceeds the window; push one byte past it.
        let chunk = Bytes::from(vec![0u8; 64 * 1024]);
        for _ in 0..(STREAM_RECV_WINDOW / chunk.len()) {
            manager.handle_message(Message::Data {
                stream_id,
                payload: chunk.clone(),
            });
        }
        assert!(manager.streams.read().contains_key(&stream_id));
        manager.handle_message(Message::Data {
            stream_id,
            payload: Bytes::from_static(b"x"),
        });
        assert!(!manager.streams.read().contains_key(&stream_id));

        let reset = next_matching(&mut rx, |m| match m {
            Message::Reset { stream_id } => Some(stream_id),
            _ => None,
        })
        .await;
        assert_eq!(reset, stream_id);
    }

    #[tokio::test]
    async fn upload_pauses_at_window_and_resumes_on_window_update() {
        let (manager, mut rx) = test_manager(256);
        let (stream_id, mut peer_end) = bridged(&manager, &mut rx, 2 * STREAM_RECV_WINDOW).await;
        manager.handle_message(Message::ConnectOk { stream_id });

        // More than one window of upload; the upload must stop at the boundary.
        peer_end
            .write_all(&vec![0u8; STREAM_RECV_WINDOW + 128 * 1024])
            .await
            .expect("client upload should be accepted");
        let mut sent = 0usize;
        while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
        {
            if let Message::Data { payload, .. } = msg {
                sent += payload.len();
            }
        }
        assert!(
            sent <= STREAM_RECV_WINDOW,
            "upload exceeded the window (sent {sent})"
        );
        assert!(
            sent > STREAM_RECV_WINDOW - TUNNEL_READ_CHUNK,
            "used ~the whole window (sent {sent})"
        );

        manager.handle_message(Message::WindowUpdate {
            stream_id,
            bytes: 64 * 1024,
        });
        let resumed = next_matching(&mut rx, |m| match m {
            Message::Data { payload, .. } => Some(payload.len()),
            _ => None,
        })
        .await;
        assert!(resumed > 0);
    }

    #[tokio::test]
    async fn bridge_rejects_connections_past_stream_cap() {
        let (manager, _rx) = test_manager(MAX_ACTIVE_STREAMS + 1);
        for _ in 0..MAX_ACTIVE_STREAMS {
            let (_peer_end, stream) = duplex(1);
            assert!(
                manager
                    .bridge_cancellable("http://example.internal", stream, None)
                    .is_ok()
            );
        }
        let (_peer_end, stream) = duplex(1);
        let err = manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect_err("connector should reject streams beyond the cap");
        assert!(err.contains("active stream cap"));
    }

    #[tokio::test]
    async fn wss_close_holds_stream_slot_until_buffered_download_drains() {
        let (manager, mut rx) = test_manager(8);
        // Tiny 64-byte duplex buffer so a 16 KiB response stalls until the client reads.
        let (stream_id, mut peer_end) = bridged(&manager, &mut rx, 64).await;
        manager.handle_message(Message::ConnectOk { stream_id });
        manager.handle_message(Message::Data {
            stream_id,
            payload: Bytes::from(vec![b'a'; 16 * 1024]),
        });
        manager.handle_message(Message::Close { stream_id });

        tokio::task::yield_now().await;
        assert!(manager.streams.read().is_empty());
        assert_eq!(
            manager.active_streams.load(Ordering::Acquire),
            1,
            "slot must stay held while wss_tunnel is still draining queued bytes"
        );

        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), peer_end.read_to_end(&mut out))
            .await
            .expect("drain should complete")
            .expect("read should succeed");
        assert_eq!(out.len(), 16 * 1024);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while manager.active_streams.load(Ordering::Acquire) != 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(manager.active_streams.load(Ordering::Acquire), 0);
    }

    #[test]
    fn unregister_manager_does_not_remove_newer_replacement() {
        let manager = || {
            let (to_tx, _to_rx) = mpsc::channel(4);
            Arc::new(ConnectorManager::new(
                "same-id".to_string(),
                Link::Wss(to_tx),
            ))
        };
        let registry = ConnectorRegistry::default();
        let (old_manager, new_manager) = (manager(), manager());

        assert!(registry.try_register(old_manager.clone(), usize::MAX));
        assert!(registry.try_register(new_manager.clone(), usize::MAX));
        registry.unregister_manager(&old_manager);
        let current = registry.get("same-id").expect("replacement should remain");
        assert!(Arc::ptr_eq(&current, &new_manager));

        registry.unregister_manager(&new_manager);
        assert!(registry.get("same-id").is_none());
        assert!(registry.try_register(old_manager, usize::MAX));
        registry.unregister("same-id");
        assert!(registry.get("same-id").is_none());
    }

    #[test]
    fn try_register_allows_reconnecting_connector_to_replace_at_capacity() {
        let make = |id: &str| {
            let (tx, _rx) = mpsc::channel(2);
            Arc::new(ConnectorManager::new(id.to_string(), Link::Wss(tx)))
        };
        let registry = ConnectorRegistry::default();
        let first_a = make("a");
        assert!(registry.try_register(first_a.clone(), 2));
        assert!(registry.try_register(make("b"), 2));
        assert!(
            !registry.try_register(make("c"), 2),
            "third distinct ID rejected"
        );

        let second_a = make("a");
        assert!(
            registry.try_register(second_a.clone(), 2),
            "reconnecting ID replaces its own slot even at capacity"
        );
        assert!(Arc::ptr_eq(&registry.get("a").unwrap(), &second_a));
    }

    /// Over QUIC a tunnel is `Connect`, `ConnectOk`, then raw bytes on its own stream.
    #[tokio::test]
    async fn quic_tunnel_splices_after_connect_ok() {
        let (server, connector, _endpoints) = quic_pair().await;
        let manager = Arc::new(ConnectorManager::new("c".to_string(), Link::Quic(server)));

        // Fake connector: answer the Connect, then echo. The outer handle keeps the
        // connection open until the echo is read.
        let fake = connector.clone();
        tokio::spawn(async move {
            let (mut send, mut recv) = fake.accept_bi().await.expect("tunnel stream");
            let Message::Connect { stream_id, target } =
                read_frame(&mut recv).await.expect("frame")
            else {
                panic!("expected Connect");
            };
            assert_eq!(target, "http://example.internal");
            let ok = Message::ConnectOk { stream_id }.frame().expect("frame");
            send.write_all(&ok).await.expect("reply");
            let mut buf = [0u8; 5];
            recv.read_exact(&mut buf).await.expect("request");
            send.write_all(&buf).await.expect("echo");
        });

        let (mut client, stream) = duplex(64);
        manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect("bridge should start");
        client.write_all(b"hello").await.expect("write");
        let mut echo = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echo))
            .await
            .expect("echo should arrive")
            .expect("read");
        assert_eq!(&echo, b"hello");
        drop(connector);
    }

    /// 1-RTT QUIC pipelining: request bytes must reach the connector right behind
    /// `Connect`, before the connector has ever sent `ConnectOk`.
    #[tokio::test]
    async fn quic_tunnel_pipelines_request_before_connect_ok() {
        let (server, connector, _endpoints) = quic_pair().await;
        let manager = Arc::new(ConnectorManager::new("c".to_string(), Link::Quic(server)));

        let fake = connector.clone();
        tokio::spawn(async move {
            let (mut send, mut recv) = fake.accept_bi().await.expect("tunnel stream");
            let Message::Connect { stream_id, target } =
                read_frame(&mut recv).await.expect("frame")
            else {
                panic!("expected Connect");
            };
            assert_eq!(target, "http://example.internal");

            // Read the pipelined request BEFORE replying with ConnectOk.
            let mut req = [0u8; 5];
            tokio::time::timeout(Duration::from_secs(2), recv.read_exact(&mut req))
                .await
                .expect("request must be pipelined before ConnectOk")
                .expect("pipelined read");
            assert_eq!(&req, b"1-rtt");

            let ok = Message::ConnectOk { stream_id }.frame().expect("frame");
            send.write_all(&ok).await.expect("reply");
            send.write_all(b"reply").await.expect("body");
            let _ = send.finish();
        });

        let (mut client, stream) = duplex(64);
        client.write_all(b"1-rtt").await.expect("write");
        manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect("bridge should start");

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp))
            .await
            .expect("response should arrive")
            .expect("read");
        assert_eq!(&resp, b"reply");
        drop(connector);
    }

    /// When a backend connect fails after pipelined request bytes were sent, the
    /// server must drop the downstream stream cleanly and release the stream slot.
    #[tokio::test]
    async fn quic_tunnel_connect_err_after_pipelined_upload_frees_slot() {
        let (server, connector, _endpoints) = quic_pair().await;
        let manager = Arc::new(ConnectorManager::new("c".to_string(), Link::Quic(server)));

        let fake = connector.clone();
        tokio::spawn(async move {
            let (mut send, mut recv) = fake.accept_bi().await.expect("tunnel stream");
            let Message::Connect { stream_id, .. } = read_frame(&mut recv).await.expect("frame")
            else {
                panic!("expected Connect");
            };
            let err = Message::ConnectErr {
                stream_id,
                error: "connection refused".to_string(),
            }
            .frame()
            .expect("frame");
            send.write_all(&err).await.expect("reply");
            let _ = send.finish();
        });

        let (mut client, stream) = duplex(64);
        client
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .expect("write");
        manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect("bridge should start");

        let mut resp = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("client must see EOF on ConnectErr")
            .expect("read");
        assert_eq!(n, 0);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while manager.active_streams.load(Ordering::Acquire) != 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(manager.active_streams.load(Ordering::Acquire), 0);
        drop(connector);
    }

    /// Early HTTP error response mid-upload: peer sends STOP_SENDING on `recv`
    /// while `send` still delivers the response; `quic_tunnel` must drain `download`.
    #[tokio::test]
    async fn quic_tunnel_drains_early_response_when_peer_stops_upload() {
        const EARLY_RESP: &[u8] =
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large";
        let (server, connector, _endpoints) = quic_pair().await;
        let manager = Arc::new(ConnectorManager::new("c".to_string(), Link::Quic(server)));

        let fake = connector.clone();
        tokio::spawn(async move {
            let (mut send, mut recv) = fake.accept_bi().await.expect("tunnel stream");
            let Message::Connect { stream_id, .. } = read_frame(&mut recv).await.expect("frame")
            else {
                panic!("expected Connect");
            };
            let ok = Message::ConnectOk { stream_id }.frame().expect("frame");
            send.write_all(&ok).await.expect("ok");
            // Drop `recv` before writing the response so `upload` hits `WriteError::Stopped` first.
            let _ = recv.stop(0u32.into());
            drop(recv);
            tokio::time::sleep(Duration::from_millis(30)).await;
            send.write_all(EARLY_RESP).await.expect("early response");
            let _ = send.finish();
        });

        let (client, stream) = duplex(8192);
        let (mut client_rd, mut client_wr) = tokio::io::split(client);
        manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect("bridge should start");

        let writer = tokio::spawn(async move {
            let chunk = [b'x'; 4096];
            while client_wr.write_all(&chunk).await.is_ok() {}
        });

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client_rd.read_to_end(&mut resp))
            .await
            .expect("early response must drain")
            .expect("read");
        assert_eq!(&resp, EARLY_RESP);

        writer.abort();
        drop(connector);
    }

    /// 1-RTT WSS pipelining: request Data is sent right behind Connect without
    /// waiting for ConnectOk.
    #[tokio::test]
    async fn wss_tunnel_pipelines_data_before_connect_ok() {
        let (manager, mut rx) = test_manager(8);
        let (mut peer_end, stream) = duplex(64);
        peer_end.write_all(b"early-req").await.expect("write");
        manager
            .bridge_cancellable("http://example.internal", stream, None)
            .expect("bridge should start");

        let stream_id = next_matching(&mut rx, |m| match m {
            Message::Connect { stream_id, .. } => Some(stream_id),
            _ => None,
        })
        .await;
        let payload = next_matching(&mut rx, |m| match m {
            Message::Data {
                stream_id: id,
                payload,
            } if id == stream_id => Some(payload),
            _ => None,
        })
        .await;
        assert_eq!(&payload[..], b"early-req");
    }

    /// A connected QUIC pair: (server side, connector side, endpoints to keep alive).
    async fn quic_pair() -> (
        quinn::Connection,
        quinn::Connection,
        (quinn::Endpoint, quinn::Endpoint),
    ) {
        let _ = x2rp_proto::tls::crypto_provider(false).install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let cert_der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key.into()).expect("tls"),
            "127.0.0.1:0".parse().expect("addr"),
        )
        .expect("server endpoint");
        let addr = server.local_addr().expect("local addr");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("trust cert");
        let mut client =
            quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client");
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).expect("client tls"),
        );

        let accept = server.accept();
        let connecting = client.connect(addr, "localhost").expect("connect");
        let (server_conn, client_conn) = tokio::join!(
            async { accept.await.expect("incoming").await.expect("accept") },
            async { connecting.await.expect("handshake") }
        );
        (server_conn, client_conn, (server, client))
    }
}
