use anyhow::Result;
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{WebSocketStream, tungstenite::{Message, protocol::{Role, WebSocketConfig}}};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

use super::limiter::UnauthGuard;

/// A connection that delivers no datagram for this long is closed. Clients
/// send a keepalive every few seconds (5 s by default), so only a dead or
/// abandoned connection gets here; before, one stayed open until the kernel
/// noticed, holding a task and, behind a web server, one of its connections.
/// Sessions themselves survive: they time out separately and a client can
/// carry on over a new connection.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Time from the connection being taken for UoT to the server's first reply.
/// A client sends its handshake the moment the connection is up (after the TLS
/// or HTTP upgrade step, which the sniffer has already passed), and the server
/// answers a valid one at once, so a healthy link needs a few round trips.
/// 20 s leaves room for a lossy mobile link losing the first flight a few
/// times (the client resends), and is still short next to `IDLE_TIMEOUT`,
/// which any frame, valid or not, used to reset.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(20);

/// The longest one frame may take to be written to the client. A client that
/// stops reading (or a path that died without a reset) used to hold the
/// writer, its queue of up to 16384 frames and the connection for as long as
/// the kernel kept retrying, since nothing was ever read from it again. The
/// session survives, as with `IDLE_TIMEOUT`: the client can carry on over a
/// new connection.
pub const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Reliable carriers accepted by the TCP listener.
#[derive(Clone, Copy)]
enum TcpFraming {
    Uot,
    WebSocket(&'static str),
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_websocket_connection<S>(
    stream: S,
    carrier: &'static str,
    peer_addr: SocketAddr,
    tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    inbound: impl Into<crate::shards::Inbound>,
    unauth: Option<UnauthGuard>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    handle_connection(
        stream, peer_addr, tcp_map, inbound, unauth, IDLE_TIMEOUT, AUTH_TIMEOUT,
        WRITE_STALL_TIMEOUT, TcpFraming::WebSocket(carrier),
    ).await
}

/// `unauth` is the source's slot among not-yet-authenticated connections; it
/// is given back as soon as the server has answered (a reply is only ever
/// sent to a valid handshake or a live session), or when the connection ends.
pub async fn handle_tcp_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    udp_tx: impl Into<crate::shards::Inbound>,
    unauth: Option<UnauthGuard>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    handle_tcp_connection_with_idle(stream, peer_addr, tcp_map, udp_tx, unauth, IDLE_TIMEOUT, AUTH_TIMEOUT).await
}

async fn handle_tcp_connection_with_idle<S>(
    stream: S,
    peer_addr: SocketAddr,
    tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    udp_tx: impl Into<crate::shards::Inbound>,
    unauth: Option<UnauthGuard>,
    idle: Duration,
    auth_timeout: Duration,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    handle_tcp_connection_with_timeouts(stream, peer_addr, tcp_map, udp_tx, unauth, idle, auth_timeout, WRITE_STALL_TIMEOUT).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_connection_with_timeouts<S>(
    stream: S,
    peer_addr: SocketAddr,
    tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    udp_tx: impl Into<crate::shards::Inbound>,
    unauth: Option<UnauthGuard>,
    idle: Duration,
    auth_timeout: Duration,
    write_stall: Duration,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    handle_connection(
        stream, peer_addr, tcp_map, udp_tx, unauth, idle, auth_timeout, write_stall, TcpFraming::Uot,
    ).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    udp_tx: impl Into<crate::shards::Inbound>,
    unauth: Option<UnauthGuard>,
    idle: Duration,
    auth_timeout: Duration,
    write_stall: Duration,
    framing: TcpFraming,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use futures_util::{Sink, Stream};
    use std::{io, pin::Pin};

    type PacketReader<'a> = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send + 'a>>;
    type PacketWriter<'a> = Pin<Box<dyn Sink<Bytes, Error = io::Error> + Send + 'a>>;

    let (mut packets, mut output, queue_size): (PacketReader<'_>, PacketWriter<'_>, _) = match framing {
        TcpFraming::Uot => {
            let (read_half, write_half) = tokio::io::split(stream);
            let packets = futures_util::stream::unfold(read_half, |mut reader| async move {
                let packet = async {
                    let len = reader.read_u16().await? as usize;
                    let mut data = vec![0; len];
                    reader.read_exact(&mut data).await?;
                    Ok(Bytes::from(data))
                }.await;
                Some((packet, reader))
            });
            let output = futures_util::sink::unfold(write_half, |mut writer, packet: Bytes| async move {
                let mut out = BytesMut::with_capacity(2 + packet.len());
                out.put_u16(packet.len() as u16);
                out.put_slice(&packet);
                writer.write_all(&out).await?;
                Ok(writer)
            });
            (Box::pin(packets), Box::pin(output), 16384)
        }
        TcpFraming::WebSocket(_) => {
            let config = WebSocketConfig::default().read_buffer_size(8192).write_buffer_size(0)
                .max_message_size(Some(u16::MAX as usize)).max_frame_size(Some(u16::MAX as usize));
            let (writer, reader) = WebSocketStream::from_raw_socket(stream, Role::Server, Some(config)).await.split();
            let packets = reader.filter_map(|message| async {
                match message {
                    Ok(Message::Binary(data)) => Some(Ok(data)),
                    // Tungstenite queues protocol replies and flushes them on subsequent reads.
                    Ok(Message::Ping(_) | Message::Pong(_) | Message::Close(_)) => None,
                    _ => Some(Err(io::Error::other("invalid OSTP WebSocket message"))),
                }
            });
            let output = writer.sink_map_err(|_| io::Error::other("WebSocket write failed"))
                .with(|packet| std::future::ready(Ok(Message::Binary(packet))));
            (Box::pin(packets), Box::pin(output), 64)
        }
    };
    let carrier = match framing {
        TcpFraming::Uot => "UoT",
        TcpFraming::WebSocket(carrier) => carrier,
    };
    crate::logs::carrier_connected(carrier, peer_addr);
    let udp_tx: crate::shards::Inbound = udp_tx.into();

    // Register this connection in the map
    let (tx, mut rx) = mpsc::channel::<Bytes>(queue_size);
    // Weak: a strong sender kept here would stop a replaced connection from
    // ending (its writer waits for every sender to go away).
    let me = tx.downgrade();
    {
        tcp_map.write().await.insert(peer_addr, tx);
    }

    let authenticated = Arc::new(AtomicBool::new(false));
    let auth_deadline = tokio::time::Instant::now() + auth_timeout;

    let writer_authed = authenticated.clone();
    let drain = crate::carrier_queue::register(peer_addr);
    let mut meter = crate::carrier_queue::Meter::new(drain.clone());
    let writer = async move {
        let mut unauth = unauth;
        while let Some(packet) = rx.recv().await {
            let wire_size = packet.len() + match framing {
                TcpFraming::Uot => 2,
                TcpFraming::WebSocket(_) if packet.len() < 126 => 2,
                TcpFraming::WebSocket(_) => 4,
            };
            match tokio::time::timeout(write_stall, output.send(packet)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break,
                Err(_) => {
                    crate::logs::connection_closed(peer_addr, &format_args!("the client read nothing for {write_stall:?}"));
                    break;
                }
            }
            // How fast this connection really drains (see carrier_queue).
            meter.written(wire_size, rx.len(), std::time::Instant::now());
            if !writer_authed.swap(true, Ordering::Relaxed) {
                drop(unauth.take());
            }
        }
    };

    let reader = async move {
        loop {
            let frame = packets.next();
            tokio::pin!(frame);
            let data = loop {
                let authed = authenticated.load(Ordering::Relaxed);
                let limit = if authed {
                    idle
                } else {
                    auth_deadline.saturating_duration_since(tokio::time::Instant::now()).min(idle)
                };
                // Timing out on `&mut frame` keeps a half-read frame intact.
                match tokio::time::timeout(limit, &mut frame).await {
                    Ok(Some(Ok(data))) => break Some(data),
                    Ok(_) => break None,
                    // The server answered while this frame was awaited: the
                    // deadline no longer applies, only `idle` does.
                    Err(_) if !authed && authenticated.load(Ordering::Relaxed) => continue,
                    Err(_) => {
                        crate::logs::carrier_idle(carrier, peer_addr, limit);
                        break None;
                    }
                }
            };
            let Some(data) = data else { break };
            if udp_tx.send((data, peer_addr)).await.is_err() { break; }
        }
    };

    // Either half completing means the connection is dead in that direction, so
    // tear the whole thing down: `select!` drops (cancels) the other half. The
    // old code `join!`ed both, so a half-open connection (client's read side
    // gone but no outbound data pending) left the writer parked on rx.recv()
    // forever, leaking the task and its stale tcp_map entry.
    tokio::select! {
        _ = writer => {},
        _ = reader => {},
    }

    // A newer connection from the same address (a local web server reuses
    // ports) has its own entry by now; it is not ours to remove.
    {
        let mut map = tcp_map.write().await;
        if map.get(&peer_addr).zip(me.upgrade()).is_some_and(|(m, t)| m.same_channel(&t)) {
            map.remove(&peer_addr);
        }
    }
    crate::carrier_queue::unregister(peer_addr, &drain);
    crate::logs::carrier_disconnected(carrier, peer_addr);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    /// Inbound framing: length-prefixed frames written by the client are
    /// reassembled (even when split across reads) and forwarded to udp_tx.
    #[tokio::test]
    async fn reader_reassembles_framed_datagrams() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (udp_tx, mut udp_rx) = mpsc::channel(16);
        let handle = tokio::spawn(handle_tcp_connection(server, peer(), tcp_map.clone(), udp_tx, None));

        // Two datagrams; write the second one byte-at-a-time to exercise the
        // read_exact reassembly across TCP segment boundaries.
        let d1 = b"hello".to_vec();
        client.write_all(&(d1.len() as u16).to_be_bytes()).await.unwrap();
        client.write_all(&d1).await.unwrap();

        let d2 = vec![0xAB_u8; 1400];
        let framed2: Vec<u8> = (d2.len() as u16).to_be_bytes().iter().chain(d2.iter()).copied().collect();
        for b in &framed2 {
            client.write_all(&[*b]).await.unwrap();
        }

        let (got1, _) = udp_rx.recv().await.unwrap();
        assert_eq!(got1.as_ref(), d1.as_slice());
        let (got2, from) = udp_rx.recv().await.unwrap();
        assert_eq!(got2.as_ref(), d2.as_slice());
        assert_eq!(from, peer());

        drop(client);
        let _ = handle.await;
    }

    /// Outbound framing + teardown: a datagram sent via the tcp_map sender is
    /// written to the wire with its u16 length prefix, and once the client
    /// hangs up the connection is torn down and its tcp_map entry removed.
    #[tokio::test]
    async fn writer_frames_outbound_and_cleans_up_on_close() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (udp_tx, _udp_rx) = mpsc::channel(16);
        let handle = tokio::spawn(handle_tcp_connection(server, peer(), tcp_map.clone(), udp_tx, None));

        // Wait for registration, then push an outbound datagram.
        let tx = loop {
            if let Some(tx) = tcp_map.read().await.get(&peer()).cloned() { break tx; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        tx.send(Bytes::from_static(b"world!")).await.unwrap();

        let mut len_buf = [0u8; 2];
        client.read_exact(&mut len_buf).await.unwrap();
        assert_eq!(u16::from_be_bytes(len_buf) as usize, 6);
        let mut body = [0u8; 6];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"world!");

        // Client hangs up -> reader hits EOF -> select! tears down -> entry gone.
        drop(client);
        let _ = handle.await;
        assert!(!tcp_map.read().await.contains_key(&peer()), "tcp_map entry must be removed on close");
    }

    /// A local web server reuses ports: when an old connection from an address
    /// ends after a newer one from the same address registered, the newer
    /// one's entry must stay.
    #[tokio::test]
    async fn a_closing_connection_leaves_a_newer_one_registered() {
        let tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (udp_tx, _udp_rx) = mpsc::channel(16);

        let (client_a, server_a) = tokio::io::duplex(1024);
        let handle_a = tokio::spawn(handle_tcp_connection(server_a, peer(), tcp_map.clone(), udp_tx.clone(), None));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let (_client_b, server_b) = tokio::io::duplex(1024);
        let _handle_b = tokio::spawn(handle_tcp_connection(server_b, peer(), tcp_map.clone(), udp_tx, None));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        drop(client_a);
        let _ = handle_a.await;
        assert!(tcp_map.read().await.contains_key(&peer()), "the newer connection was unregistered");
    }

    /// Frames alone do not keep an unauthenticated connection open: without a
    /// reply from the server it is closed at the authentication deadline.
    /// Once the server has answered, the same traffic is held to `idle` only.
    #[tokio::test]
    async fn a_connection_the_server_never_answers_is_closed_at_the_auth_deadline() {
        let tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (udp_tx, mut udp_rx) = mpsc::channel(64);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let handle = tokio::spawn(handle_tcp_connection_with_idle(
            server, peer(), tcp_map.clone(), udp_tx.clone(), None,
            Duration::from_secs(5), Duration::from_millis(300),
        ));
        // A frame every 50 ms never lets `idle` run out.
        let started = std::time::Instant::now();
        while !handle.is_finished() {
            let _ = client.write_all(&[0, 1, 7]).await;
            let _ = tokio::time::timeout(Duration::from_millis(20), udp_rx.recv()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(started.elapsed() < Duration::from_secs(3), "never closed");
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!tcp_map.read().await.contains_key(&peer()));

        // Same, but the server answers: the connection outlives the deadline.
        let peer2: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let handle = tokio::spawn(handle_tcp_connection_with_idle(
            server, peer2, tcp_map.clone(), udp_tx, None,
            Duration::from_secs(5), Duration::from_millis(300),
        ));
        let tx = loop {
            if let Some(tx) = tcp_map.read().await.get(&peer2).cloned() { break tx; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        client.write_all(&[0, 1, 7]).await.unwrap();
        tx.send(Bytes::from_static(b"r")).await.unwrap();
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!handle.is_finished(), "an answered connection stays open past the deadline");
    }

    /// A client that stops reading is cut off once a write has waited for
    /// the stall timeout, and its entry is removed.
    #[tokio::test]
    async fn a_client_that_stops_reading_is_closed() {
        let tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (udp_tx, _udp_rx) = mpsc::channel(16);
        let (_client, server) = tokio::io::duplex(4096);
        let handle = tokio::spawn(handle_tcp_connection_with_timeouts(
            server, peer(), tcp_map.clone(), udp_tx, None,
            Duration::from_secs(30), Duration::from_secs(30), Duration::from_millis(200),
        ));
        let tx = loop {
            if let Some(tx) = tcp_map.read().await.get(&peer()).cloned() { break tx; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        // Far more than the pipe holds; the client never reads.
        for _ in 0..64 {
            let _ = tx.try_send(Bytes::from(vec![0u8; 1000]));
        }
        drop(tx);
        tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("a stalled writer must end the connection")
            .unwrap()
            .unwrap();
        assert!(!tcp_map.read().await.contains_key(&peer()));
    }

    /// A connection that goes quiet is closed and unregistered, while one
    /// that keeps sending stays open past the same interval.
    #[tokio::test]
    async fn an_idle_connection_is_closed() {
        let idle = std::time::Duration::from_millis(200);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let tcp_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (udp_tx, mut udp_rx) = mpsc::channel(16);
        let handle = tokio::spawn(handle_tcp_connection_with_idle(
            server, peer(), tcp_map.clone(), udp_tx, None, idle, AUTH_TIMEOUT,
        ));

        // Keepalives every 100 ms for 500 ms: longer than `idle` in total.
        for _ in 0..5 {
            client.write_all(&[0, 1, 7]).await.unwrap();
            assert_eq!(udp_rx.recv().await.unwrap().0.as_ref(), &[7]);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!handle.is_finished(), "an active connection must stay open");

        // Half a frame, then silence.
        client.write_all(&[0, 10, 1, 2]).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("an idle connection must be closed")
            .unwrap()
            .unwrap();
        assert!(!tcp_map.read().await.contains_key(&peer()));
        // The server side is gone, so the client sees the end of the stream.
        let mut buf = [0u8; 1];
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
    }
}
