//! The server's side of one UDP-associate stream.
//!
//! The stream opens nothing. A socket is made by the first datagram that has
//! to leave this server (not one answered here: the built-in DNS, `.ov`, an
//! empty AAAA), and it is connected to that datagram's target: the kernel then
//! lists it as established rather than listening, and drops whatever comes
//! from any other address (an unconnected wildcard socket forwarded it all
//! into the client, and showed up in `ss -lun` once per DNS query). Sockets
//! close when idle (short for DNS), so the server does not wait for the
//! client to end the stream. The outbound SOCKS5 proxy's UDP association is
//! the same: set up by the first datagram the rules send to the proxy,
//! closed when idle or with the stream.

use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use portable_atomic::AtomicU64;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::router::{Router, UdpEgress, UdpSessionRouter};

/// A reply for the client: session, stream, the address it came from, bytes.
pub(crate) type Reply = (u32, u32, String, Vec<u8>);

/// Targets one stream keeps a socket for at once (a SOCKS5-style associate
/// can send to many); past this the one idle longest is closed.
const MAX_SOCKETS: usize = 16;

/// Errors in a row after which a reader stops, and the pause after each.
const READ_MAX_ERRORS: u32 = 64;
const READ_ERROR_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Clone, Copy)]
pub(crate) struct Timing {
    /// Idle time after which a socket (or the proxy association) is closed.
    pub idle: Duration,
    /// The same for a port-53 target: its answer comes at once or never.
    pub idle_dns: Duration,
    /// How often idle sockets are looked for.
    pub tick: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing { idle: Duration::from_secs(60), idle_dns: Duration::from_secs(15), tick: Duration::from_secs(5) }
    }
}

struct Conn {
    sock: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    last: Arc<AtomicU64>,
    dns: bool,
    live: Arc<AtomicUsize>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.reader.abort();
        self.live.fetch_sub(1, Relaxed);
    }
}

pub(crate) struct Assoc {
    router: Arc<Router>,
    client_ip: IpAddr,
    session_id: u32,
    stream_id: u32,
    reply_tx: mpsc::Sender<Reply>,
    timing: Timing,
    base: Instant,
    /// Sockets of this stream open now.
    pub live: Arc<AtomicUsize>,
    conns: HashMap<SocketAddr, Conn>,
    session: Option<Arc<UdpSessionRouter>>,
    proxy_reader: Option<JoinHandle<()>>,
    proxy_last: Arc<AtomicU64>,
}

fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        _ => addr,
    }
}

fn touch(last: &AtomicU64, base: Instant) {
    last.store(base.elapsed().as_millis() as u64, Relaxed);
}

impl Assoc {
    pub fn new(router: Arc<Router>, client_ip: IpAddr, session_id: u32, stream_id: u32, reply_tx: mpsc::Sender<Reply>, timing: Timing) -> Self {
        Assoc {
            router,
            client_ip,
            session_id,
            stream_id,
            reply_tx,
            timing,
            base: Instant::now(),
            live: Arc::new(AtomicUsize::new(0)),
            conns: HashMap::new(),
            session: None,
            proxy_reader: None,
            proxy_last: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Runs until the stream is closed (`cancel_rx`) or its sender is gone.
    /// `_permit` is the key's connection slot, given back at the end.
    pub async fn run(
        mut self,
        mut udp_rx: mpsc::Receiver<(String, Bytes)>,
        mut cancel_rx: mpsc::Receiver<()>,
        _permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let mut tick = tokio::time::interval(self.timing.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel_rx.recv() => break,
                item = udp_rx.recv() => match item {
                    Some((target, data)) => self.send(target, &data).await,
                    None => break,
                },
                _ = tick.tick() => self.reap(),
            }
        }
    }

    async fn send(&mut self, target: String, data: &[u8]) {
        let mut target = target;
        if target.starts_with("10.1.0.1:") {
            target = target.replace("10.1.0.1:", "127.0.0.1:");
        }
        let session = self
            .session
            .get_or_insert_with(|| Arc::new(self.router.route_udp_lazy(self.client_ip)))
            .clone();
        match session.plan(&target).await {
            Err(e) => tracing::debug!("UDP association [{}:{}]: {e}", self.session_id, self.stream_id),
            Ok(UdpEgress::Proxy(p)) => {
                touch(&self.proxy_last, self.base);
                if self.proxy_reader.is_none() {
                    self.proxy_reader = Some(self.spawn_proxy_reader(p.clone()));
                }
                let _ = p.send_to(data, &target).await;
            }
            Ok(UdpEgress::Direct(addr)) => self.send_direct(unmap(addr), data).await,
        }
    }

    async fn send_direct(&mut self, addr: SocketAddr, data: &[u8]) {
        if !self.conns.contains_key(&addr) {
            if self.conns.len() >= MAX_SOCKETS {
                let oldest = self.conns.iter().min_by_key(|(_, c)| c.last.load(Relaxed)).map(|(a, _)| *a);
                if let Some(a) = oldest {
                    self.conns.remove(&a);
                }
            }
            match self.open(addr).await {
                Ok(c) => {
                    self.conns.insert(addr, c);
                }
                Err(e) => {
                    tracing::debug!("UDP association [{}:{}]: no socket to {addr}: {e}", self.session_id, self.stream_id);
                    return;
                }
            }
        }
        let Some(conn) = self.conns.get(&addr) else { return };
        touch(&conn.last, self.base);
        if let Err(e) = conn.sock.send(data).await {
            // An ICMP error to an earlier datagram is reported by the next
            // call on a connected socket; the datagram itself was not sent.
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                let _ = conn.sock.send(data).await;
            }
        }
    }

    /// A socket of the target's address family (on `bind_ip` if set),
    /// connected to the target.
    async fn open(&self, addr: SocketAddr) -> std::io::Result<Conn> {
        let sock = crate::router::bind_wildcard_udp(self.router.bind_ip.as_deref(), Some(addr.ip())).await?;
        sock.connect(addr).await?;
        let sock = Arc::new(sock);
        let last = Arc::new(AtomicU64::new(0));
        touch(&last, self.base);
        let reader = {
            let sock = sock.clone();
            let last = last.clone();
            let reply_tx = self.reply_tx.clone();
            let ip_names = self.router.ip_names.clone();
            let (client_ip, session_id, stream_id, base) = (self.client_ip, self.session_id, self.stream_id, self.base);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut errors = 0_u32;
                loop {
                    match sock.recv(&mut buf).await {
                        Ok(n) => {
                            errors = 0;
                            touch(&last, base);
                            if addr.port() == 53 {
                                ip_names.remember_dns_answer(client_ip, &buf[..n]);
                            }
                            let _ = reply_tx.try_send((session_id, stream_id, addr.to_string(), buf[..n].to_vec()));
                        }
                        // ICMP "unreachable" for an earlier datagram: not the end.
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                        Err(_) => {
                            errors += 1;
                            if errors >= READ_MAX_ERRORS {
                                break;
                            }
                            tokio::time::sleep(READ_ERROR_BACKOFF).await;
                        }
                    }
                }
            })
        };
        self.live.fetch_add(1, Relaxed);
        Ok(Conn { sock, reader, last, dns: addr.port() == 53, live: self.live.clone() })
    }

    fn spawn_proxy_reader(&self, p: Arc<crate::outbound::UdpProxySocket>) -> JoinHandle<()> {
        let reply_tx = self.reply_tx.clone();
        let ip_names = self.router.ip_names.clone();
        let last = self.proxy_last.clone();
        let (client_ip, session_id, stream_id, base) = (self.client_ip, self.session_id, self.stream_id, self.base);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            // Errors in a row from the proxy's socket. One error is a bad
            // packet; a socket failing every time (closed, or ICMP errors)
            // used to spin this loop at full speed.
            let mut errors = 0_u32;
            loop {
                match p.recv_from(&mut buf).await {
                    Ok((len, target)) => {
                        errors = 0;
                        touch(&last, base);
                        if target.ends_with(":53") {
                            ip_names.remember_dns_answer(client_ip, &buf[..len]);
                        }
                        let _ = reply_tx.try_send((session_id, stream_id, target, buf[..len].to_vec()));
                    }
                    Err(e) => {
                        errors += 1;
                        if errors >= READ_MAX_ERRORS {
                            tracing::debug!("UDP association [{session_id}:{stream_id}]: the proxy socket keeps failing ({e}), no longer read");
                            break;
                        }
                        tokio::time::sleep(READ_ERROR_BACKOFF).await;
                    }
                }
            }
        })
    }

    /// Closes what has been idle: sockets, and the proxy's association (the
    /// next datagram for the proxy makes a new one).
    fn reap(&mut self) {
        let now = self.base.elapsed().as_millis() as u64;
        let (idle, idle_dns) = (self.timing.idle.as_millis() as u64, self.timing.idle_dns.as_millis() as u64);
        self.conns.retain(|_, c| now.saturating_sub(c.last.load(Relaxed)) < if c.dns { idle_dns } else { idle });
        if self.proxy_reader.is_some() && now.saturating_sub(self.proxy_last.load(Relaxed)) >= idle {
            if let Some(r) = self.proxy_reader.take() {
                r.abort();
            }
            self.session = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{OutboundAction, OutboundConfig};

    fn router(outbound: Option<OutboundConfig>) -> Arc<Router> {
        let mut r = Router::new(outbound, None, crate::dns::DnsServer::new(Default::default(), None), false);
        r.ipv6_egress = false;
        // The targets here are on this machine.
        r.set_local_policy(true, None);
        Arc::new(r)
    }

    struct Harness {
        udp_tx: mpsc::Sender<(String, Bytes)>,
        replies: mpsc::Receiver<Reply>,
        reply_tx: mpsc::Sender<Reply>,
        live: Arc<AtomicUsize>,
        _cancel: mpsc::Sender<()>,
    }

    fn start(router: Arc<Router>, timing: Timing) -> Harness {
        let (udp_tx, udp_rx) = mpsc::channel(16);
        let (cancel_tx, cancel_rx) = mpsc::channel(1);
        let (reply_tx, replies) = mpsc::channel(16);
        let permit = Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap();
        let assoc = Assoc::new(router, "203.0.113.5".parse().unwrap(), 1, 2, reply_tx.clone(), timing);
        let live = assoc.live.clone();
        tokio::spawn(assoc.run(udp_rx, cancel_rx, permit));
        Harness { udp_tx, replies, reply_tx, live, _cancel: cancel_tx }
    }

    fn fast() -> Timing {
        Timing { idle: Duration::from_millis(300), idle_dns: Duration::from_millis(100), tick: Duration::from_millis(20) }
    }

    async fn wait_for(what: &str, cond: impl Fn() -> bool) {
        for _ in 0..250 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    async fn target() -> (UdpSocket, String) {
        let t = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let name = t.local_addr().unwrap().to_string();
        (t, name)
    }

    /// No socket until a datagram has to go out; it is closed when idle.
    #[tokio::test]
    async fn a_socket_exists_only_while_it_is_used() {
        let h = start(router(None), fast());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(h.live.load(Relaxed), 0, "an associate with no datagram holds a socket");

        let (t, name) = target().await;
        h.udp_tx.send((name, Bytes::from_static(b"ping"))).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), t.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(h.live.load(Relaxed), 1);

        wait_for("the idle socket to close", || h.live.load(Relaxed) == 0).await;
    }

    /// The socket takes datagrams from its target only: another address
    /// that finds the port cannot inject into the client.
    #[tokio::test]
    async fn a_datagram_from_another_address_is_not_forwarded() {
        let mut h = start(router(None), Timing::default());
        let (t, name) = target().await;
        h.udp_tx.send((name.clone(), Bytes::from_static(b"hi"))).await.unwrap();
        let mut buf = [0u8; 16];
        let (_, assoc_addr) = tokio::time::timeout(Duration::from_secs(5), t.recv_from(&mut buf)).await.unwrap().unwrap();

        let intruder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        intruder.send_to(b"forged", assoc_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        t.send_to(b"real", assoc_addr).await.unwrap();

        let (sid, stid, from, data) = tokio::time::timeout(Duration::from_secs(5), h.replies.recv()).await.unwrap().unwrap();
        assert_eq!((sid, stid), (1, 2));
        assert_eq!(data, b"real", "the first thing forwarded must be the target's answer");
        assert_eq!(from, name);
        assert!(h.replies.try_recv().is_err());
    }

    /// One stream sending to several targets keeps one socket per target.
    #[tokio::test]
    async fn one_socket_per_target() {
        let h = start(router(None), Timing::default());
        let (t1, n1) = target().await;
        let (t2, n2) = target().await;
        for n in [&n1, &n2, &n1] {
            h.udp_tx.send((n.clone(), Bytes::from_static(b"x"))).await.unwrap();
        }
        let mut buf = [0u8; 16];
        for t in [&t1, &t2, &t1] {
            tokio::time::timeout(Duration::from_secs(5), t.recv_from(&mut buf)).await.unwrap().unwrap();
        }
        assert_eq!(h.live.load(Relaxed), 2);
    }

    fn socks5_outbound(port: u16) -> OutboundConfig {
        OutboundConfig {
            enabled: true,
            protocol: "socks5".into(),
            address: "127.0.0.1".into(),
            port,
            username: String::new(),
            password: String::new(),
            rules: Vec::new(),
            default_action: OutboundAction::Direct,
        }
    }

    /// With an outbound SOCKS5 proxy configured, an associate whose traffic
    /// all goes direct never makes an association with the proxy.
    #[tokio::test]
    async fn direct_traffic_opens_no_socks5_association() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_ok() {
                    counter.fetch_add(1, Relaxed);
                }
            }
        });
        let h = start(router(Some(socks5_outbound(port))), Timing::default());
        let (t, name) = target().await;
        h.udp_tx.send((name, Bytes::from_static(b"direct"))).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), t.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"direct");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(accepted.load(Relaxed), 0, "a direct datagram made a SOCKS5 connection");
    }

    fn aaaa_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 28, 0, 1]);
        q
    }

    /// DNS the server answers itself (here an empty AAAA, as `.ov` and the
    /// built-in resolver) never reaches the association: no socket.
    #[tokio::test]
    async fn answered_dns_makes_no_socket() {
        let mut h = start(router(None), fast());
        let r = router(None);
        let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
        let answered = crate::relay::answered_locally(&r, 1, 2, "203.0.113.5".parse().unwrap(), "8.8.8.8:53", &aaaa_query(), &h.reply_tx, &ui_tx);
        assert!(answered, "the empty AAAA answer is given by the server");
        let (_, _, from, data) = tokio::time::timeout(Duration::from_secs(5), h.replies.recv()).await.unwrap().unwrap();
        assert_eq!(from, "8.8.8.8:53");
        assert!(data.len() >= 12);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(h.live.load(Relaxed), 0);

        // Other UDP is not answered here: it goes on to the association.
        let (_, name) = target().await;
        assert!(!crate::relay::answered_locally(&r, 1, 2, "203.0.113.5".parse().unwrap(), &name, b"quic", &h.reply_tx, &ui_tx));
    }
}
