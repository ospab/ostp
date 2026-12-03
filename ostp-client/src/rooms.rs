//! Rooms, the client's side: a private UDP network with the other users of the
//! server (two friends and a game one of them hosts).
//!
//! A client joins a room only because its user asked (`rooms` in the config,
//! `--room` of `ostp connect`); the server lets it in only if the owner listed
//! it. What the user gets is an address in the room network. To play, the
//! host starts the game on its own computer as usual and tells the others its
//! room address; they connect to `<that address>:<the game's port>`.
//!
//! Joiner: nothing to do here beyond routing. The program's datagram to the
//! host's room address is plain tunnel traffic (a UDP association with a
//! target), which the server recognises. In TUN mode the room network is
//! routed into the tunnel while the room is joined, and the exclusions never
//! take it out (`in_active_network`); in proxy mode the program must send
//! through the SOCKS5 proxy.
//!
//! Host: the server hands over each joiner's datagrams as `RoomData`. They go
//! to `127.0.0.1:<port>`, from a socket of its own for each remote flow (the
//! game sees one peer per joiner's socket, as it would on a LAN) that is
//! connected to the game's port; what the game answers on that socket goes
//! back as `RoomData` to the same flow. A socket idle for `PEER_IDLE` is
//! closed. Only the ports the room lists are served.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// A local stream id is the proxy's, below this; the room streams take ids
/// from here on, so the bridge can tell them apart.
pub(crate) const ROOM_LOCAL_BASE: u32 = 0xFFFF_0000;

/// A remote flow's socket is closed after this long without traffic.
pub const PEER_IDLE: Duration = Duration::from_secs(60);

/// Remote flows served at once; past this the oldest idle one makes room.
const MAX_PEERS: usize = 256;

pub(crate) fn is_room_local(local: u32) -> bool {
    local >= ROOM_LOCAL_BASE
}

// ── What the user (and an app) can see ───────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomMember {
    pub name: String,
    pub address: String,
    pub online: bool,
}

/// One room this client asked to join, and where that stands.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomStatus {
    pub name: String,
    pub joined: bool,
    /// This client's address in the room network.
    pub address: Option<String>,
    /// The room network, `10.88.0.0/16`.
    pub network: Option<String>,
    /// What may pass, as `udp/34197`.
    pub ports: Vec<String>,
    pub members: Vec<RoomMember>,
    /// Why the room is not joined (the server's words), when it is not.
    pub error: Option<String>,
}

/// Shared view of the rooms of one run, for an app or a test.
#[derive(Clone, Default)]
pub struct RoomsHandle(Arc<Mutex<Vec<RoomStatus>>>);

impl RoomsHandle {
    pub fn status(&self) -> Vec<RoomStatus> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

static CURRENT: Mutex<Option<RoomsHandle>> = Mutex::new(None);

/// The rooms of the tunnel that runs in this process (empty when none were
/// asked for). One tunnel runs per process.
pub fn status() -> Vec<RoomStatus> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(RoomsHandle::status).unwrap_or_default()
}

// ── The room network, as the exclusions must see it ──────────────────────────

/// The network of the rooms joined now, (address, prefix).
static ACTIVE_NET: Mutex<Option<(u32, u8)>> = Mutex::new(None);

fn set_active_net(net: Option<(Ipv4Addr, u8)>) {
    *ACTIVE_NET.lock().unwrap_or_else(|e| e.into_inner()) = net.map(|(a, p)| (u32::from(a), p));
}

/// Whether `ip` is in the network of a room that is joined. The exclusions
/// never take such an address out of the tunnel: it exists nowhere else.
pub fn in_active_network(ip: &IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else { return false };
    match *ACTIVE_NET.lock().unwrap_or_else(|e| e.into_inner()) {
        Some((net, prefix)) => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
            u32::from(*v4) & mask == net & mask
        }
        None => false,
    }
}

// ── The host's sockets ───────────────────────────────────────────────────────

/// What a peer's socket read from the game, to go back to the flow.
pub(crate) struct RoomOut {
    pub local: u32,
    pub peer: Ipv4Addr,
    pub peer_port: u16,
    pub port: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    local: u32,
    peer: Ipv4Addr,
    peer_port: u16,
    port: u16,
}

struct Peer {
    sock: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    last: Instant,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// `udp/34197` -> 34197.
pub(crate) fn parse_port(text: &str) -> Option<u16> {
    let (proto, number) = text.split_once('/')?;
    if !proto.eq_ignore_ascii_case("udp") {
        return None;
    }
    number.parse().ok().filter(|p| *p != 0)
}

pub(crate) struct RoomClient {
    wanted: Vec<String>,
    handle: RoomsHandle,
    /// Room streams: local id -> index in `wanted`.
    streams: HashMap<u32, usize>,
    peers: HashMap<FlowKey, Peer>,
    out_tx: mpsc::UnboundedSender<RoomOut>,
    /// TUN mode: the room network gets a route of its own while joined.
    tun: bool,
    /// The network currently routed into the tunnel.
    routed: Option<(Ipv4Addr, u8)>,
}

impl RoomClient {
    pub fn new(wanted: &[String], tun: bool) -> (Self, mpsc::UnboundedReceiver<RoomOut>) {
        let mut names: Vec<String> = Vec::new();
        for w in wanted {
            let w = w.trim();
            if !w.is_empty() && !names.iter().any(|n| n == w) {
                names.push(w.to_string());
            }
        }
        let handle = RoomsHandle::default();
        *handle.0.lock().unwrap_or_else(|e| e.into_inner()) =
            names.iter().map(|n| RoomStatus { name: n.clone(), ..Default::default() }).collect();
        *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.clone());
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        (RoomClient { wanted: names, handle, streams: HashMap::new(), peers: HashMap::new(), out_tx, tun, routed: None }, out_rx)
    }

    pub fn is_wanted(&self) -> bool {
        !self.wanted.is_empty()
    }

    pub fn wanted(&self) -> &[String] {
        &self.wanted
    }

    pub fn handle(&self) -> RoomsHandle {
        self.handle.clone()
    }

    /// The stream of room `index` is `local`.
    pub fn opened(&mut self, local: u32, index: usize) {
        self.streams.insert(local, index);
    }

    pub fn index_of(&self, local: u32) -> Option<usize> {
        self.streams.get(&local).copied()
    }

    fn with_status<R>(&self, index: usize, f: impl FnOnce(&mut RoomStatus) -> R) -> Option<R> {
        let mut all = self.handle.0.lock().unwrap_or_else(|e| e.into_inner());
        all.get_mut(index).map(f)
    }

    /// Why a room cannot be joined here, without a stream (the server does not know rooms).
    pub fn refuse_all(&self, why: &str) {
        let mut all = self.handle.0.lock().unwrap_or_else(|e| e.into_inner());
        for r in all.iter_mut() {
            r.joined = false;
            r.error = Some(why.to_string());
        }
    }

    /// The server's greeting: this client's address and the room's ports.
    /// Returns the line for the log.
    pub fn joined(&mut self, local: u32, addr: Ipv4Addr, prefix: u8, ports: Vec<String>) -> Option<String> {
        let index = self.index_of(local)?;
        let net = Ipv4Addr::from(u32::from(addr) & if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) });
        let first = self
            .with_status(index, |r| {
                let first = !r.joined;
                r.joined = true;
                r.error = None;
                r.address = Some(addr.to_string());
                r.network = Some(format!("{net}/{prefix}"));
                r.ports = ports.clone();
                (first, r.name.clone())
            })?;
        self.sync_network(Some((net, prefix)));
        let (first, name) = first;
        Some(format!(
            "Room \"{name}\": {} as {addr} in {net}/{prefix}; ports {}",
            if first { "joined" } else { "updated" },
            if ports.is_empty() { "none".to_string() } else { ports.join(", ") }
        ))
    }

    /// A member of the room came, went, or was listed. Returns the line for the log.
    pub fn peer(&mut self, local: u32, addr: Ipv4Addr, online: bool, name: String) -> Option<String> {
        let index = self.index_of(local)?;
        self.with_status(index, |r| {
            let address = addr.to_string();
            let changed = match r.members.iter_mut().find(|m| m.address == address) {
                Some(m) => {
                    let changed = m.online != online || m.name != name;
                    m.online = online;
                    m.name = name.clone();
                    changed
                }
                None => {
                    r.members.push(RoomMember { name: name.clone(), address: address.clone(), online });
                    true
                }
            };
            changed.then(|| format!("Room \"{}\": {name} ({address}) is {}", r.name, if online { "here" } else { "not here" }))
        })?
    }

    /// The room is over for this client: the server refused or ended it.
    pub fn ended(&mut self, local: u32, why: &str) -> Option<String> {
        let index = self.streams.remove(&local)?;
        let name = self.with_status(index, |r| {
            r.joined = false;
            r.error = Some(why.to_string());
            r.members.clear();
            r.name.clone()
        })?;
        self.peers.retain(|k, _| k.local != local);
        if !self.any_joined() {
            self.sync_network(None);
        }
        Some(format!("Room \"{name}\": {why}"))
    }

    fn any_joined(&self) -> bool {
        self.handle.0.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|r| r.joined)
    }

    /// The connection to the server is gone or being replaced: nothing is
    /// joined any more, the sockets are closed and the route goes. The rooms
    /// are asked for again with the next session.
    pub fn link_lost(&mut self) {
        self.streams.clear();
        self.peers.clear();
        {
            let mut all = self.handle.0.lock().unwrap_or_else(|e| e.into_inner());
            for r in all.iter_mut() {
                r.joined = false;
                r.members.clear();
            }
        }
        self.sync_network(None);
    }

    /// Keeps what depends on the room network (the exclusions' override and,
    /// in TUN mode, the route) in step with it: set while a room is joined,
    /// gone with the last one.
    fn sync_network(&mut self, net: Option<(Ipv4Addr, u8)>) {
        set_active_net(net);
        if self.routed == net {
            return;
        }
        let old = std::mem::replace(&mut self.routed, net);
        if !self.tun {
            return;
        }
        // Blocking (it runs the system's route tool), so off the async loop.
        let work = move || {
            if let Some((n, p)) = old {
                ostp_tun::unroute_through_tunnel(n, p);
            }
            if let Some((n, p)) = net {
                if !ostp_tun::route_through_tunnel(n, p) {
                    tracing::debug!("no route for the room network {n}/{p} was added: the system's own routes into the tunnel apply");
                }
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(work);
            }
            Err(_) => work(),
        }
    }

    /// A datagram of a flow of the room's other members, to the game on this
    /// machine. `Err` says why it was dropped.
    pub async fn deliver(&mut self, local: u32, peer: Ipv4Addr, peer_port: u16, port: u16, data: Vec<u8>) -> Result<(), String> {
        let index = self.index_of(local).ok_or("data for a room stream that is not open")?;
        let listed = self
            .with_status(index, |r| r.joined && r.ports.iter().filter_map(|p| parse_port(p)).any(|p| p == port))
            .unwrap_or(false);
        if !listed {
            return Err(format!("port {port} is not listed for the room"));
        }
        let key = FlowKey { local, peer, peer_port, port };
        if !self.peers.contains_key(&key) {
            if self.peers.len() >= MAX_PEERS {
                let oldest = self.peers.iter().min_by_key(|(_, p)| p.last).map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.peers.remove(&k);
                }
            }
            let sock = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| format!("no socket for {peer}:{peer_port}: {e}"))?;
            sock.connect(("127.0.0.1", port)).await.map_err(|e| format!("cannot connect to 127.0.0.1:{port}: {e}"))?;
            let sock = Arc::new(sock);
            let reader = {
                let (sock, tx, key) = (sock.clone(), self.out_tx.clone(), key.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let mut errors = 0u32;
                    loop {
                        match sock.recv(&mut buf).await {
                            Ok(n) => {
                                errors = 0;
                                let out = RoomOut { local: key.local, peer: key.peer, peer_port: key.peer_port, port: key.port, data: buf[..n].to_vec() };
                                if tx.send(out).is_err() {
                                    break;
                                }
                            }
                            // The game is not listening (yet): ICMP says so to the
                            // next call on a connected socket. Not the end of the flow.
                            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                            Err(_) => {
                                errors += 1;
                                if errors >= 64 {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                })
            };
            self.peers.insert(key.clone(), Peer { sock, reader, last: Instant::now() });
        }
        let peer = self.peers.get_mut(&key).ok_or("flow vanished")?;
        peer.last = Instant::now();
        if let Err(e) = peer.sock.send(&data).await {
            // The same ICMP, reported by the send that follows it: once more.
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                let _ = peer.sock.send(&data).await;
            }
        }
        Ok(())
    }

    /// Closes the sockets of flows idle for `idle`.
    pub fn reap(&mut self, idle: Duration) {
        if self.peers.is_empty() {
            return;
        }
        let now = Instant::now();
        self.peers.retain(|_, p| now.duration_since(p.last) < idle);
    }

    #[cfg(test)]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// A datagram read from the game on a flow's socket counts as its activity.
    pub fn touch(&mut self, out: &RoomOut) {
        let key = FlowKey { local: out.local, peer: out.peer, peer_port: out.peer_port, port: out.port };
        if let Some(p) = self.peers.get_mut(&key) {
            p.last = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The room network the exclusions see is one per process: tests that
    /// join a room run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn client(rooms: &[&str]) -> (RoomClient, mpsc::UnboundedReceiver<RoomOut>) {
        RoomClient::new(&rooms.iter().map(|s| s.to_string()).collect::<Vec<_>>(), false)
    }

    #[test]
    fn nothing_is_asked_for_unless_the_config_names_a_room() {
        let (c, _) = client(&[]);
        assert!(!c.is_wanted());
        let (c, _) = client(&["factorio", " factorio ", ""]);
        assert_eq!(c.wanted(), ["factorio"]);
        assert_eq!(c.handle().status()[0].name, "factorio");
        assert!(!c.handle().status()[0].joined);
    }

    #[test]
    fn the_greeting_and_the_peers_show_in_the_status() {
        let _one_at_a_time = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (mut c, _) = client(&["factorio"]);
        let local = ROOM_LOCAL_BASE;
        c.opened(local, 0);
        let line = c.joined(local, Ipv4Addr::new(10, 88, 1, 2), 16, vec!["udp/34197".into()]).unwrap();
        assert!(line.contains("joined as 10.88.1.2 in 10.88.0.0/16"), "{line}");
        assert!(line.contains("udp/34197"));
        let line = c.peer(local, Ipv4Addr::new(10, 88, 3, 4), true, "bob".into()).unwrap();
        assert!(line.contains("bob (10.88.3.4) is here"));
        assert!(c.peer(local, Ipv4Addr::new(10, 88, 3, 4), true, "bob".into()).is_none(), "no news, no line");
        assert!(c.peer(local, Ipv4Addr::new(10, 88, 3, 4), false, "bob".into()).unwrap().contains("not here"));
        let s = &c.handle().status()[0];
        assert!(s.joined);
        assert_eq!(s.address.as_deref(), Some("10.88.1.2"));
        assert_eq!(s.network.as_deref(), Some("10.88.0.0/16"));
        assert_eq!(s.members.len(), 1);
        // The exclusions must not take the room network out of the tunnel while joined.
        assert!(in_active_network(&"10.88.9.9".parse().unwrap()));
        assert!(!in_active_network(&"10.89.0.1".parse().unwrap()));
        assert!(!in_active_network(&"::1".parse().unwrap()));
        // Refused or ended: the reason is kept, and the network is released.
        let line = c.ended(local, "the server said: no room \"factorio\" for this key").unwrap();
        assert!(line.contains("no room"));
        let s = &c.handle().status()[0];
        assert!(!s.joined && s.error.as_deref().unwrap().contains("no room") && s.members.is_empty());
        assert!(!in_active_network(&"10.88.9.9".parse().unwrap()));
    }

    #[test]
    fn losing_the_server_forgets_the_rooms_until_they_are_asked_for_again() {
        let _one_at_a_time = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (mut c, _) = client(&["a"]);
        c.opened(ROOM_LOCAL_BASE, 0);
        c.joined(ROOM_LOCAL_BASE, Ipv4Addr::new(10, 88, 1, 2), 16, vec![]);
        c.link_lost();
        assert!(!c.handle().status()[0].joined);
        assert!(c.index_of(ROOM_LOCAL_BASE).is_none());
        assert!(!in_active_network(&"10.88.1.1".parse().unwrap()));
    }

    /// The host side: a datagram for a listed port reaches the game on
    /// localhost from a socket of its own for that flow, and what the game
    /// answers goes back to the same flow. Other ports are never touched.
    #[tokio::test]
    async fn a_room_datagram_reaches_the_local_game_and_the_answer_comes_back() {
        let _one_at_a_time = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let game = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = game.local_addr().unwrap().port();
        let (mut c, mut out) = client(&["lan"]);
        let local = ROOM_LOCAL_BASE;
        c.opened(local, 0);
        c.joined(local, Ipv4Addr::new(10, 88, 1, 2), 16, vec![format!("udp/{port}")]);
        let friend = Ipv4Addr::new(10, 88, 7, 7);

        c.deliver(local, friend, 40001, port, b"join me".to_vec()).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), game.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"join me");
        assert!(from.ip().is_loopback(), "the game sees a local peer");
        game.send_to(b"welcome", from).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), out.recv()).await.unwrap().unwrap();
        assert_eq!((reply.peer, reply.peer_port, reply.port), (friend, 40001, port));
        assert_eq!(reply.data, b"welcome");

        // The same flow keeps its socket (the game sees one peer); another flow is another peer.
        c.deliver(local, friend, 40001, port, b"again".to_vec()).await.unwrap();
        let (_, from2) = tokio::time::timeout(Duration::from_secs(5), game.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(from, from2);
        c.deliver(local, friend, 40002, port, b"second".to_vec()).await.unwrap();
        let (_, from3) = tokio::time::timeout(Duration::from_secs(5), game.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_ne!(from, from3);
        assert_eq!(c.peer_count(), 2);

        // A port the room does not list is refused before any socket is made.
        let before = c.peer_count();
        assert!(c.deliver(local, friend, 40003, port.wrapping_add(1).max(1), b"x".to_vec()).await.is_err());
        assert_eq!(c.peer_count(), before);
        // A stream that is not a joined room is refused too.
        assert!(c.deliver(ROOM_LOCAL_BASE + 5, friend, 1, port, b"x".to_vec()).await.is_err());

        // Idle flows are closed.
        c.reap(Duration::from_millis(0));
        assert_eq!(c.peer_count(), 0);
    }

    #[test]
    fn ports_are_udp_only() {
        assert_eq!(parse_port("udp/34197"), Some(34197));
        assert_eq!(parse_port("UDP/1"), Some(1));
        assert_eq!(parse_port("tcp/80"), None);
        assert_eq!(parse_port("udp/0"), None);
        assert_eq!(parse_port("udp/x"), None);
    }
}
