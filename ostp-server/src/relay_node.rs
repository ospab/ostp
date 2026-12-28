//! Transparent relay node.
//!
//! Forwards traffic to a fixed upstream OSTP server:
//!
//!   Client -> [Relay] -> [Target server]
//!
//! ## Why this performs no authentication of its own
//!
//! The previous design had the relay authenticate clients itself, with an
//! HMAC handshake and a background job that pulled the access-key list from the
//! target server's management API. That was wrong on two counts.
//!
//! It did not work: no OSTP client has ever produced those credentials. The TCP
//! path expected an HTTP request (`GET /stream` with an `Authorization: Bearer`
//! header) and the UDP path expected a `timestamp || HMAC` preamble, while the
//! client sends junk frames followed by length-prefixed OSTP frames, and an
//! obfuscated Noise handshake, respectively. Every connection was rejected.
//!
//! It was also weak where it did apply: the HMAC covered only an 8-byte
//! timestamp, so a captured signature was a bearer token that anyone could
//! replay from any address for the length of the clock-skew window. And the
//! HTTP handshake was a plaintext `GET /stream` on the wire, a greppable
//! signature in a protocol whose entire premise is that no byte is
//! recognisable.
//!
//! Authentication belongs where it is cryptographically meaningful: the target
//! server already authenticates every session end-to-end via Noise with a PSK
//! derived from the access key, and silently drops anything that fails. A relay
//! that re-checks credentials adds a second, weaker gate and a copy of the key
//! list on a machine that has no need for it. So this relay makes no security
//! decisions at all — it is a pipe, and says so.
//!
//! What it does need is protection against being used as a resource sink, which
//! is what the session cap and admission rate limit below are for. It forwards
//! only to one fixed upstream. UDP return traffic is governed by that upstream.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

/// Configuration for a relay node.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Address(es) to accept client traffic on (UDP and TCP both bind here).
    pub listen_addrs: Vec<String>,
    /// Upstream target for TCP (UoT) traffic.
    pub upstream_tcp: String,
    /// Upstream target for UDP traffic.
    pub upstream_udp: String,
}

/// Maximum concurrent UDP client sessions. Each holds one upstream socket and
/// one reader task, so this bounds both file descriptors and tasks.
const MAX_UDP_SESSIONS: usize = 4096;
/// A UDP session with no traffic for this long is reclaimed. Mobile NAT
/// bindings are typically shorter-lived than this, so it is generous enough not
/// to break roaming clients.
const UDP_SESSION_IDLE: Duration = Duration::from_secs(120);
/// Maximum concurrent relayed TCP connections.
const MAX_TCP_CONNECTIONS: usize = 4096;
/// Sustained rate (and burst ceiling) for admitting NEW sessions, per second.
/// Established sessions are never rate limited; this only bounds how fast an
/// unknown source can cause state to be allocated.
const NEW_SESSION_RATE: f64 = 200.0;
/// How long to wait for the upstream TCP connection before giving up.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// Token bucket bounding how fast new sessions may be created.
struct AdmissionLimiter {
    tokens: f64,
    last_refill: Instant,
}

impl AdmissionLimiter {
    fn new() -> Self {
        Self { tokens: NEW_SESSION_RATE, last_refill: Instant::now() }
    }

    /// Consume one admission slot, or report that the caller should drop.
    fn try_admit(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * NEW_SESSION_RATE).min(NEW_SESSION_RATE);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Bind both transports on every address before starting any forwarding.
pub async fn run_relay_node(cfg: RelayConfig) -> Result<()> {
    anyhow::ensure!(!cfg.listen_addrs.is_empty(), "relay: no listen addresses");
    let mut listeners = Vec::new();
    for bind in &cfg.listen_addrs {
        let tcp = TcpListener::bind(bind).await
            .with_context(|| format!("relay: failed to bind TCP on {bind}"))?;
        let addr = tcp.local_addr()?;
        let udp = UdpSocket::bind(addr).await
            .with_context(|| format!("relay: failed to bind UDP on {addr}"))?;
        listeners.push((tcp, Arc::new(udp)));
    }

    let udp_slots = Arc::new(Semaphore::new(MAX_UDP_SESSIONS));
    let tcp_slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let udp_admission = Arc::new(Mutex::new(AdmissionLimiter::new()));
    let tcp_admission = Arc::new(Mutex::new(AdmissionLimiter::new()));
    let mut tasks = JoinSet::new();
    for (tcp, udp) in listeners {
        let addr = tcp.local_addr()?;
        tracing::info!("Relay {addr}: TCP -> {}, UDP -> {}", cfg.upstream_tcp, cfg.upstream_udp);
        tasks.spawn(serve_udp_relay(udp, cfg.upstream_udp.clone(), udp_slots.clone(), udp_admission.clone()));
        tasks.spawn(serve_tcp_relay(tcp, cfg.upstream_tcp.clone(), tcp_slots.clone(), tcp_admission.clone()));
    }

    // Dropping the set also stops the other listeners and their sessions.
    tasks.join_next().await.context("relay: no running listeners")???;
    anyhow::bail!("relay: a listener stopped unexpectedly")
}

const UDP_QUEUE: usize = 8;

async fn serve_udp_relay(
    socket: Arc<UdpSocket>,
    upstream: String,
    slots: Arc<Semaphore>,
    admission: Arc<Mutex<AdmissionLimiter>>,
) -> Result<()> {
    // Each listener owns its table so replies always use the original ingress.
    let mut sessions = HashMap::<SocketAddr, mpsc::Sender<Vec<u8>>>::new();
    let mut workers = JoinSet::new();
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            biased;
            Some(done) = workers.join_next() => {
                let peer = done.context("relay UDP worker failed")?;
                sessions.remove(&peer);
            }
            packet = socket.recv_from(&mut buf) => {
                let (len, peer) = match packet {
                    Ok(packet) => packet,
                    // Windows can report an ICMP error from a previous send here.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e).context("relay: UDP receive failed"),
                };
                if let Some(tx) = sessions.get(&peer) {
                    if let Ok(permit) = tx.try_reserve() {
                        permit.send(buf[..len].to_vec());
                    }
                    continue;
                }
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                if !admission.lock().unwrap().try_admit() {
                    continue;
                }

                let (tx, rx) = mpsc::channel(UDP_QUEUE);
                let first = buf[..len].to_vec();
                sessions.insert(peer, tx);
                let socket = socket.clone();
                let upstream = upstream.clone();
                workers.spawn(async move {
                    let _slot = slot;
                    if let Err(e) = udp_session(socket, peer, &upstream, first, rx).await {
                        tracing::debug!("Relay UDP session closed: {e}");
                    }
                    peer
                });
            }
        }
    }
}

async fn udp_session(
    listener: Arc<UdpSocket>,
    peer: SocketAddr,
    target: &str,
    first: Vec<u8>,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let upstream = tokio::time::timeout(Duration::from_secs(5), new_upstream_socket(target))
        .await.context("relay: UDP upstream resolution timed out")??;
    upstream.send(&first).await?;
    let mut buf = vec![0; 65535];
    let idle = tokio::time::sleep(UDP_SESSION_IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            packet = packets.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                upstream.send(&packet).await?;
            }
            reply = upstream.recv(&mut buf) => {
                let len = reply?;
                listener.send_to(&buf[..len], peer).await?;
            }
        }
        idle.as_mut().reset(tokio::time::Instant::now() + UDP_SESSION_IDLE);
    }
}

async fn new_upstream_socket(upstream: &str) -> Result<UdpSocket> {
    let mut addrs: Vec<_> = tokio::net::lookup_host(upstream).await
        .with_context(|| format!("resolve upstream {upstream}"))?.collect();
    // A UDP connect cannot confirm reachability. Prefer IPv4 for dual-stack
    // names so an unavailable IPv6 route does not silently swallow traffic.
    addrs.sort_by_key(SocketAddr::is_ipv6);
    let mut last_error = None;
    for addr in addrs {
        let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let result = async {
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(addr).await?;
            Ok::<_, std::io::Error>(socket)
        }.await;
        match result {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) => Err(error).with_context(|| format!("connect to UDP upstream {upstream}")),
        None => anyhow::bail!("upstream {upstream} resolved to no addresses"),
    }
}

async fn serve_tcp_relay(
    listener: TcpListener,
    upstream: String,
    slots: Arc<Semaphore>,
    admission: Arc<Mutex<AdmissionLimiter>>,
) -> Result<()> {
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(done) = workers.join_next() => { done.context("relay TCP worker failed")?; }
            accepted = listener.accept() => {
                let (client, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    Err(e) => return Err(e).context("relay: TCP accept failed"),
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                if !admission.lock().unwrap().try_admit() {
                    continue;
                }
                let upstream = upstream.clone();
                workers.spawn(async move {
                    let _slot = slot;
                    if let Err(e) = splice_tcp(client, &upstream).await {
                        crate::logs::relay_tcp_closed(peer, &e);
                    }
                });
            }
        }
    }
}

/// Splice a client connection to the upstream, byte for byte.
///
/// Nothing is parsed or rewritten: the relay must stay agnostic to the payload,
/// both because the payload is an opaque encrypted stream and because any
/// parsing would be a place for the relay to disagree with the endpoints.
async fn splice_tcp(mut client: TcpStream, upstream_addr: &str) -> Result<()> {
    let mut upstream = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect(upstream_addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("upstream {upstream_addr} connect timed out"))?
    .with_context(|| format!("connect to upstream {upstream_addr}"))?;

    // Both sides carry latency-sensitive framed traffic; Nagle would add delay
    // for no benefit on an already-batched stream.
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);

    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relay_fails_to_start_when_udp_port_is_taken() {
        // A UDP-assigned port can already be in use by TCP. Pick the port
        // through TCP first and hold it while reserving the matching UDP port.
        let (tcp_reservation, occupied) = (0..32)
            .find_map(|_| {
                let tcp = std::net::TcpListener::bind("127.0.0.1:0")
                    .expect("reserve a local TCP port");
                let addr = tcp.local_addr().unwrap();
                std::net::UdpSocket::bind(addr).ok().map(|udp| (tcp, udp))
            })
            .expect("reserve a port on both TCP and UDP");
        let addr = occupied.local_addr().unwrap();
        drop(tcp_reservation);
        let result = tokio::time::timeout(Duration::from_secs(3), run_relay_node(RelayConfig {
            listen_addrs: vec![addr.to_string()],
            upstream_tcp: addr.to_string(),
            upstream_udp: addr.to_string(),
        })).await.expect("relay must report a bind failure");
        assert!(result.unwrap_err().to_string().contains("failed to bind UDP"));
        assert!(TcpListener::bind(addr).await.is_ok(), "TCP listener was left open");
    }

    /// The admission limiter is what replaced per-client authentication as the
    /// defence against resource abuse, so it has to actually stop admitting.
    #[test]
    fn admission_limiter_stops_at_the_burst_ceiling() {
        let mut limiter = AdmissionLimiter::new();
        let mut admitted = 0usize;
        // Ask for far more than one burst without letting time pass.
        for _ in 0..(NEW_SESSION_RATE as usize * 3) {
            if limiter.try_admit() {
                admitted += 1;
            }
        }
        assert!(
            admitted <= NEW_SESSION_RATE as usize + 1,
            "admitted {admitted} sessions in one instant, ceiling is {NEW_SESSION_RATE}"
        );
        assert!(admitted > 0, "limiter admitted nothing at all");
    }

    /// It must also refill, or the relay would accept a burst once and then
    /// refuse every client forever.
    #[test]
    fn admission_limiter_refills_over_time() {
        let mut limiter = AdmissionLimiter::new();
        while limiter.try_admit() {}
        assert!(!limiter.try_admit(), "bucket should be empty");

        std::thread::sleep(Duration::from_millis(50));
        assert!(
            limiter.try_admit(),
            "limiter never refilled; the relay would stop accepting new clients"
        );
    }

    /// End-to-end through the real UDP path: a client datagram reaches the
    /// upstream and the reply comes back to that same client. This is the whole
    /// job of the relay, and it is what the previous implementation could not do
    /// with a real client, because it demanded credentials no client sends.
    #[tokio::test]
    async fn udp_relay_forwards_both_directions() {
        // Stand-in upstream that echoes with a marker.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = upstream.send_to(&reply, from).await;
            }
        });

        let slots = Arc::new(Semaphore::new(MAX_UDP_SESSIONS));
        let admission = Arc::new(Mutex::new(AdmissionLimiter::new()));
        let mut listeners = Vec::new();
        for _ in 0..2 {
            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            listeners.push(relay.local_addr().unwrap());
            tokio::spawn(serve_udp_relay(relay, upstream_addr.to_string(), slots.clone(), admission.clone()));
        }

        // Reuse the same source address across both relay listeners.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for relay in listeners {
            client.send_to(b"opaque-payload", relay).await.unwrap();
            let mut buf = [0u8; 1500];
            let (len, source) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
                .await.expect("relay reply timed out").unwrap();
            assert_eq!(source, relay);
            assert_eq!(&buf[..len], b"echo:opaque-payload");
        }
    }
    /// Same for TCP: bytes must cross unmodified in both directions, with no
    /// handshake demanded of the client.
    #[tokio::test]
    async fn tcp_relay_splices_both_directions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 128];
                if let Ok(n) = sock.read(&mut buf).await {
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&reply).await;
                }
            }
        });

        // The relay gets a listener already bound. Binding a probe port,
        // closing it and having the relay bind it again let a test running in
        // parallel take that port in between: the client then reached the
        // wrong server and was reset.
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_listen = relay.local_addr().unwrap();
        tokio::spawn(serve_tcp_relay(
            relay,
            upstream_addr.to_string(),
            Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS)),
            Arc::new(Mutex::new(AdmissionLimiter::new())),
        ));

        let mut client = TcpStream::connect(relay_listen).await.unwrap();
        client.write_all(b"opaque-stream").await.unwrap();

        let mut buf = [0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("relay did not deliver a reply within 3s")
            .unwrap();

        assert_eq!(&buf[..n], b"echo:opaque-stream");
    }
}
