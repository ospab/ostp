//! Rooms, the client's side: a private IPv4 network with the other members of
//! a room on the server (friends and a game one of them hosts, a LAN party).
//!
//! A client joins a room only because its user asked (the Rooms page of an
//! app, `--room` of `ostp connect`, `rooms` in the config); the server lets
//! it in if the owner listed it, or the user knows the room's password. What
//! the user gets is an address in the room network, and a display name the
//! others see.
//!
//! Rooms need TUN mode: the programs' IP packets for the room network are
//! taken out of the TUN before the userspace network stack sees them
//! (`divert`), sent whole to the server on the room stream as `RoomPacket`
//! datagrams, and the packets that come back are written into the TUN
//! (`to_tun`). While a room is joined the TUN interface carries the member's
//! room address (so programs use it as the source address, which the server
//! checks) and the room network has a route into the tunnel; both go when the
//! room is left or the connection ends. Android sets addresses only when the
//! VPN interface is established: the app reads `status()` and sets up the
//! interface again with the extra address (`address_applied` is false while it
//! has not been done).
//!
//! What the apps see and ask is here: `status()` (the server's rooms, the
//! room list, the room the client is in) and `RoomsHandle::request`
//! (list, join, create, leave, change the password, remove a member, delete).
//! Answers come as `RoomReply`; the room list and the state arrive in `status()`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;

/// The local stream id of the room stream; it is above the proxy's ids, so
/// the bridge can tell it apart.
pub(crate) const ROOM_LOCAL: u32 = 0xFFFF_0000;

pub(crate) fn is_room_local(local: u32) -> bool {
    local >= ROOM_LOCAL
}

/// The longest display name, as the server checks it.
pub const NICK_MAX: usize = 24;

/// Whether `nick` (already trimmed) is a display name: 1 to 24 letters,
/// digits, spaces, `-` and `_`.
pub fn valid_nick(nick: &str) -> bool {
    let n = nick.chars().count();
    n >= 1 && n <= NICK_MAX && !nick.starts_with(' ') && !nick.ends_with(' ') && nick.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
}

// ── What the user (and an app) can see ───────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomMember {
    pub name: String,
    pub address: String,
    pub online: bool,
}

/// The room this client is in, or is joining.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomStatus {
    pub name: String,
    pub joined: bool,
    /// The server is being asked (the answer has not come).
    pub joining: bool,
    /// This client's address in the room network.
    pub address: Option<String>,
    /// The room network, `10.88.0.0/16`.
    pub network: Option<String>,
    /// The display name the others see.
    pub me: Option<String>,
    pub creator: bool,
    pub listed: bool,
    pub has_password: bool,
    /// What may pass, as `udp/34197`; empty: everything.
    pub ports: Vec<String>,
    pub members: Vec<RoomMember>,
    /// The TUN interface carries `address` and the network is routed into
    /// the tunnel. False on Android, where the app does it (see the module).
    pub address_applied: bool,
}

/// A room in the server's list.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomListing {
    pub name: String,
    pub members: u32,
    pub online: u32,
    pub max: u32,
    pub password: bool,
    pub mine: bool,
    pub creator: bool,
}

/// A refusal, for the screen: a code to act on and the words.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomProblem {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomsState {
    /// The server announced rooms inside the tunnel (it has some).
    pub supported: bool,
    /// The server's info, received inside the tunnel, says this key has
    /// rooms here. Apps show the Rooms button only when this is true.
    pub available: bool,
    /// Users may make rooms here.
    pub user_rooms: bool,
    pub min_password: u32,
    pub name_max: u32,
    pub nick_max: u32,
    /// TUN mode: the only mode rooms work in.
    pub tun: bool,
    /// The display name saved by the user; none until it is asked for.
    pub nick: Option<String>,
    pub current: Option<RoomStatus>,
    pub list: Vec<RoomListing>,
    /// Why the last join or creation did not work, or why the room ended.
    pub problem: Option<RoomProblem>,
}

/// What an app asks.
#[derive(Debug, Clone)]
pub enum RoomRequest {
    List,
    Join { name: String, password: String },
    Create { name: String, password: String, listed: bool },
    /// Leave the room for good (it is not a plain disconnect: the membership of
    /// a room made by a user ends).
    Leave,
    /// The creator changes the password.
    Passwd { password: String },
    /// The creator removes the member with this room address.
    Kick { address: String },
    /// The creator deletes the room.
    Delete,
}

/// The answer to a request.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoomReply {
    pub ok: bool,
    pub code: String,
    pub message: String,
}

impl RoomReply {
    pub fn good() -> Self {
        Self { ok: true, ..Default::default() }
    }

    pub fn refused(code: &str, message: &str) -> Self {
        Self { ok: false, code: code.to_string(), message: message.to_string() }
    }
}

// ── The room network, as the exclusions and the TUN must see it ──────────────

/// The network of the room joined now, packed: a flag, the address, the prefix.
static ACTIVE_NET: AtomicU64 = AtomicU64::new(0);

fn set_active_net(net: Option<(Ipv4Addr, u8)>) {
    ACTIVE_NET.store(net.map(|(a, p)| (1 << 63) | (u64::from(u32::from(a)) << 8) | u64::from(p)).unwrap_or(0), Ordering::Relaxed);
}

fn net_contains((net, prefix): (Ipv4Addr, u8), ip: Ipv4Addr) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    u32::from(ip) & mask == u32::from(net) & mask
}

fn in_net(word: u64, ip: Ipv4Addr) -> bool {
    if word == 0 {
        return false;
    }
    let (net, prefix) = (((word >> 8) & 0xffff_ffff) as u32, (word & 0xff) as u8);
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    u32::from(ip) & mask == net & mask
}

/// Whether `ip` is in the network of a room that is joined. The exclusions
/// never take such an address out of the tunnel: it exists nowhere else.
pub fn in_active_network(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => in_net(ACTIVE_NET.load(Ordering::Relaxed), *v4),
        IpAddr::V6(_) => false,
    }
}

// ── The shared part ──────────────────────────────────────────────────────────

struct Inner {
    st: RoomsState,
    my_addr: Option<Ipv4Addr>,
    /// The network of the room joined, address and prefix.
    net: Option<(Ipv4Addr, u8)>,
    pending: HashMap<u64, std::sync::mpsc::Sender<RoomReply>>,
    next_id: u64,
}

struct Shared {
    inner: Mutex<Inner>,
    uplink: mpsc::UnboundedSender<Vec<u8>>,
    cmds: mpsc::UnboundedSender<(u64, RoomRequest)>,
    /// Where packets for this client's TUN go (own, for a test; else the
    /// TUN's, see `attach_tun_sink`).
    sink: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
}

/// Shared view of the rooms of one run, for an app or a test.
#[derive(Clone)]
pub struct RoomsHandle(Arc<Shared>);

static CURRENT: Mutex<Option<RoomsHandle>> = Mutex::new(None);
static TUN_SINK: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>> = Mutex::new(None);

/// The rooms of the tunnel that runs in this process. One tunnel runs per process.
pub fn current() -> Option<RoomsHandle> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// What an app shows: see `RoomsState`. Empty before a tunnel was started.
pub fn status() -> RoomsState {
    current().map(|h| h.status()).unwrap_or_default()
}

/// Asks the running tunnel something (see `RoomsHandle::request`).
pub fn request(req: RoomRequest) -> std::sync::mpsc::Receiver<RoomReply> {
    match current() {
        Some(h) => h.request(req),
        None => {
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = tx.send(RoomReply::refused("not_connected", "Not connected to a server."));
            rx
        }
    }
}

/// `request`, waiting for the answer (it may take a few seconds, and the
/// password of a room is checked slowly on purpose).
pub fn call(req: RoomRequest, timeout: std::time::Duration) -> RoomReply {
    request(req).recv_timeout(timeout).unwrap_or_else(|_| RoomReply::refused("timeout", "The server did not answer."))
}

impl RoomRequest {
    /// A request as an app's bridge passes it as JSON: `{"op":"join","name":
    /// "..","password":".."}`; `op` is list, join, create (`listed`), leave,
    /// passwd (`password`), kick (`address`) or delete.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        match v.get("op").and_then(Value::as_str).unwrap_or("") {
            "list" => Ok(RoomRequest::List),
            "join" => Ok(RoomRequest::Join { name: s("name"), password: s("password") }),
            "create" => Ok(RoomRequest::Create { name: s("name"), password: s("password"), listed: v.get("listed").and_then(Value::as_bool).unwrap_or(false) }),
            "leave" => Ok(RoomRequest::Leave),
            "passwd" => Ok(RoomRequest::Passwd { password: s("password") }),
            "kick" => Ok(RoomRequest::Kick { address: s("address") }),
            "delete" => Ok(RoomRequest::Delete),
            other => Err(format!("unknown room request \"{other}\"")),
        }
    }
}

/// `status()` as JSON, for an app's bridge (Tauri, JNI, the helper).
pub fn status_json() -> Value {
    serde_json::to_value(status()).unwrap_or(Value::Null)
}

/// `call` for a JSON request; the answer is `RoomReply` as JSON.
pub fn call_json(req: &Value, timeout: std::time::Duration) -> Value {
    let reply = match RoomRequest::from_json(req) {
        Ok(r) => call(r, timeout),
        Err(e) => RoomReply::refused("bad_request", &e),
    };
    serde_json::to_value(reply).unwrap_or(Value::Null)
}

/// Saves the display name the user chose for this run (the apps keep it in
/// their settings and call this at start). Err: not a valid name.
pub fn set_nick(nick: &str) -> Result<String, String> {
    match current() {
        Some(h) => h.set_nick(nick),
        None => Err("start the tunnel first".to_string()),
    }
}

/// The TUN's side: packets for the TUN are sent to `tx` until `detach_tun_sink`.
pub fn attach_tun_sink(tx: mpsc::UnboundedSender<Vec<u8>>) {
    *TUN_SINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
}

pub fn detach_tun_sink() {
    *TUN_SINK.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The TUN's side: a packet read from the TUN. True when it was taken for the
/// room (its destination is in the network of the joined room): the netstack
/// must not see it. Everything else (a packet of another network, any packet
/// while no room is joined) is left to the netstack, as before.
pub fn divert(packet: &[u8]) -> bool {
    let word = ACTIVE_NET.load(Ordering::Relaxed);
    if word == 0 || packet.len() < 20 || packet[0] >> 4 != 4 {
        return false;
    }
    if !in_net(word, Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19])) {
        return false;
    }
    match current() {
        Some(h) => h.offer(packet),
        None => false,
    }
}

impl RoomsHandle {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What an app shows. `available` and the limits come from the server's
    /// info, which only arrives inside the tunnel.
    pub fn status(&self) -> RoomsState {
        let mut st = self.inner().st.clone();
        let info: Option<Value> = crate::app::server_info().and_then(|t| serde_json::from_str(&t).ok());
        let rooms = info.as_ref().and_then(|v| v.get("rooms")).cloned().unwrap_or(Value::Null);
        st.available = st.supported && rooms.get("available").and_then(Value::as_bool).unwrap_or(false);
        st.user_rooms = st.available && rooms.get("user_rooms").and_then(Value::as_bool).unwrap_or(false);
        st.min_password = rooms.get("min_password").and_then(Value::as_u64).unwrap_or(8) as u32;
        st.name_max = rooms.get("name_max").and_then(Value::as_u64).unwrap_or(32) as u32;
        st.nick_max = rooms.get("nick_max").and_then(Value::as_u64).unwrap_or(NICK_MAX as u64) as u32;
        st
    }

    /// The display name for this run. Trimmed; Err when it is not valid.
    pub fn set_nick(&self, nick: &str) -> Result<String, String> {
        let nick = nick.trim();
        if !valid_nick(nick) {
            return Err(format!("A display name is 1 to {NICK_MAX} letters, digits, spaces, - and _."));
        }
        self.inner().st.nick = Some(nick.to_string());
        Ok(nick.to_string())
    }

    /// Asks the tunnel for something; the answer arrives on the receiver.
    /// Refused at once, without the server, when it cannot work here: not in
    /// TUN mode, no display name, or the server has no rooms.
    pub fn request(&self, req: RoomRequest) -> std::sync::mpsc::Receiver<RoomReply> {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut inner = self.inner();
        let refuse = |tx: &std::sync::mpsc::Sender<RoomReply>, code: &str, msg: &str| {
            let _ = tx.send(RoomReply::refused(code, msg));
        };
        let needs_nick = matches!(req, RoomRequest::Join { .. } | RoomRequest::Create { .. });
        if matches!(req, RoomRequest::Join { .. } | RoomRequest::Create { .. }) && !inner.st.tun {
            refuse(&tx, "needs_tun", "Rooms work in TUN mode only. Switch the connection to TUN mode and connect again.");
        } else if !inner.st.supported {
            refuse(&tx, "no_rooms", "This server has no rooms.");
        } else if needs_nick && inner.st.nick.is_none() {
            refuse(&tx, "nick_required", "Choose a display name first.");
        } else {
            inner.next_id += 1;
            let id = inner.next_id;
            inner.pending.insert(id, tx.clone());
            if self.0.cmds.send((id, req)).is_err() {
                inner.pending.remove(&id);
                refuse(&tx, "not_connected", "Not connected to a server.");
            }
        }
        rx
    }

    /// The TUN's side: the packet is for the room, and goes to the server.
    /// False: it is not (no room joined, or its destination is elsewhere).
    pub fn offer(&self, packet: &[u8]) -> bool {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return false;
        }
        let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let ours = {
            let inner = self.inner();
            inner.my_addr.is_some() && inner.st.current.as_ref().is_some_and(|c| c.joined) && inner.net.is_some_and(|n| net_contains(n, dst))
        };
        if ours {
            let _ = self.0.uplink.send(packet.to_vec());
        }
        ours
    }

    /// Sets where packets for this client's TUN go, instead of the TUN's.
    pub fn attach_sink(&self, tx: mpsc::UnboundedSender<Vec<u8>>) {
        *self.0.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    /// A packet from the server: written into the TUN when it is for this
    /// client's room address (the server checks too).
    pub(crate) fn to_tun(&self, packet: Vec<u8>) -> bool {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return false;
        }
        let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let ok = {
            let inner = self.inner();
            inner.my_addr == Some(dst) && inner.net.is_some_and(|n| net_contains(n, src))
        };
        if !ok {
            return false;
        }
        if let Some(tx) = self.0.sink.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return tx.send(packet).is_ok();
        }
        match TUN_SINK.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(tx) => tx.send(packet).is_ok(),
            None => false,
        }
    }

    fn resolve(&self, id: u64, reply: RoomReply) {
        if let Some(tx) = self.inner().pending.remove(&id) {
            let _ = tx.send(reply);
        }
    }
}

// ── The bridge's side ────────────────────────────────────────────────────────

/// What the bridge must send for the rooms.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Out {
    /// Open the room stream and send this request on it.
    OpenRoomStream(Value),
    /// On the room stream, which is open.
    RoomStream(Value),
    /// On the session's control stream.
    Control(Value),
    /// Forget the room stream (after what was sent on it).
    CloseRoomStream,
}

pub(crate) struct RoomClient {
    handle: RoomsHandle,
    tun: bool,
    /// The room to join again after a new connection (the user joined it).
    wanted: Option<String>,
    /// The password of a room asked for at start (`--room`), used once.
    first_password: Option<String>,
    join_id: Option<u64>,
    /// Pieces of a document on the control stream, and on the room stream.
    control_pieces: ostp_core::relay::ServerInfoAssembler,
    stream_pieces: ostp_core::relay::ServerInfoAssembler,
    /// The network and address applied to the system.
    applied: Option<(Ipv4Addr, u8)>,
    /// A session that carries the room stream is up.
    session_up: bool,
}

pub(crate) struct RoomRx {
    pub uplink: mpsc::UnboundedReceiver<Vec<u8>>,
    pub cmds: mpsc::UnboundedReceiver<(u64, RoomRequest)>,
}

/// Android runs every connection through the VPN interface (a TUN) whatever
/// the config's `mode` says: the app tells the core so before it starts.
static ASSUME_TUN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn assume_tun(yes: bool) {
    ASSUME_TUN.store(yes, Ordering::Relaxed);
}

/// Serializes what changes the system's addresses and routes.
static NETWORK_OPS: Mutex<()> = Mutex::new(());

/// The room address the app put on the VPN interface itself (Android: it can
/// be set only when the interface is established).
static INTERFACE_ADDR: Mutex<Option<Ipv4Addr>> = Mutex::new(None);

/// The app says which room address its VPN interface carries now (none: no
/// room address). The room then counts as applied.
pub fn set_interface_address(addr: Option<Ipv4Addr>) {
    *INTERFACE_ADDR.lock().unwrap_or_else(|e| e.into_inner()) = addr;
    if let Some(h) = current() {
        let mut inner = h.inner();
        let mine = inner.my_addr;
        if let Some(c) = inner.st.current.as_mut() {
            c.address_applied = addr.is_some() && addr == mine;
        }
    }
}

impl RoomClient {
    pub fn new(rooms: &[String], nick: Option<&str>, tun: bool) -> (Self, RoomRx) {
        let tun = tun || ASSUME_TUN.load(Ordering::Relaxed);
        let (uplink, uplink_rx) = mpsc::unbounded_channel();
        let (cmds, cmds_rx) = mpsc::unbounded_channel();
        let st = RoomsState { tun, nick: nick.map(str::trim).filter(|n| valid_nick(n)).map(str::to_string), ..Default::default() };
        let handle = RoomsHandle(Arc::new(Shared {
            inner: Mutex::new(Inner { st, my_addr: None, net: None, pending: HashMap::new(), next_id: 0 }),
            uplink,
            cmds,
            sink: Mutex::new(None),
        }));
        *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.clone());
        set_active_net(None);
        let wanted = rooms.iter().map(|r| r.trim()).find(|r| !r.is_empty()).map(str::to_string);
        let first_password = std::env::var("OSTP_ROOM_PASSWORD").ok().filter(|p| !p.is_empty());
        (
            RoomClient {
                handle,
                tun,
                wanted,
                first_password,
                join_id: None,
                control_pieces: Default::default(),
                stream_pieces: Default::default(),
                applied: None,
                session_up: false,
            },
            RoomRx { uplink: uplink_rx, cmds: cmds_rx },
        )
    }

    pub fn handle(&self) -> RoomsHandle {
        self.handle.clone()
    }

    /// The server's `Features` answer: whether it has rooms. Returns what to
    /// send (a join of the room the user asked for, again after a new
    /// connection or at start).
    pub fn on_features(&mut self, supported: bool) -> Vec<Out> {
        self.session_up = true;
        self.handle.inner().st.supported = supported;
        if !supported {
            if let Some(name) = self.wanted.take() {
                self.fail_current(&name, "no_rooms", "This server has no rooms.");
            }
            return Vec::new();
        }
        let Some(name) = self.wanted.clone() else { return Vec::new() };
        let nick = self.handle.inner().st.nick.clone();
        let Some(nick) = nick else {
            self.wanted = None;
            self.fail_current(&name, "nick_required", "Choose a display name to join a room.");
            return Vec::new();
        };
        if !self.tun {
            self.wanted = None;
            self.fail_current(&name, "needs_tun", "Rooms work in TUN mode only.");
            return Vec::new();
        }
        let password = self.first_password.take().unwrap_or_default();
        self.start_join(None, &name, &password, &nick, None)
    }

    fn fail_current(&mut self, name: &str, code: &str, message: &str) {
        let mut inner = self.handle.inner();
        inner.st.current = None;
        inner.st.problem = Some(RoomProblem { code: code.to_string(), message: format!("Room \"{name}\": {message}") });
    }

    fn start_join(&mut self, id: Option<u64>, name: &str, password: &str, nick: &str, listed: Option<bool>) -> Vec<Out> {
        let mut doc = json!({ "op": if listed.is_some() { "create" } else { "join" }, "name": name, "password": password, "nick": nick });
        if let Some(id) = id {
            doc["id"] = json!(id);
        }
        if let Some(l) = listed {
            doc["listed"] = json!(l);
        }
        self.join_id = id;
        {
            let mut inner = self.handle.inner();
            inner.st.problem = None;
            inner.st.current = Some(RoomStatus { name: name.to_string(), joining: true, me: Some(nick.to_string()), ..Default::default() });
        }
        vec![Out::OpenRoomStream(doc)]
    }

    /// An app's request.
    pub fn on_request(&mut self, id: u64, req: RoomRequest) -> Vec<Out> {
        let handle = self.handle.clone();
        let refuse = |code: &str, msg: &str| handle.resolve(id, RoomReply::refused(code, msg));
        if !self.session_up {
            refuse("not_connected", "Not connected to a server.");
            return Vec::new();
        }
        let (current, nick) = {
            let inner = self.handle.inner();
            (inner.st.current.clone(), inner.st.nick.clone())
        };
        match req {
            RoomRequest::List => vec![Out::Control(json!({ "op": "list", "id": id }))],
            RoomRequest::Join { name, password } | RoomRequest::Create { name, password, .. } if current.is_some() => {
                let _ = (name, password);
                refuse("busy", "You are in a room: leave it first.");
                Vec::new()
            }
            RoomRequest::Join { name, password } => match nick {
                Some(n) => self.start_join(Some(id), name.trim(), &password, &n, None),
                None => {
                    refuse("nick_required", "Choose a display name first.");
                    Vec::new()
                }
            },
            RoomRequest::Create { name, password, listed } => match nick {
                Some(n) => self.start_join(Some(id), name.trim(), &password, &n, Some(listed)),
                None => {
                    refuse("nick_required", "Choose a display name first.");
                    Vec::new()
                }
            },
            RoomRequest::Leave => {
                let Some(c) = current else {
                    handle.resolve(id, RoomReply::good());
                    return Vec::new();
                };
                self.wanted = None;
                self.join_id = None;
                let mut out = Vec::new();
                if c.joined || c.joining {
                    out.push(Out::RoomStream(json!({ "op": "leave", "id": id, "name": c.name })));
                }
                out.push(Out::CloseRoomStream);
                self.end_local(None);
                handle.resolve(id, RoomReply::good());
                out
            }
            RoomRequest::Passwd { password } => match current.filter(|c| c.joined && c.creator) {
                Some(c) => vec![Out::Control(json!({ "op": "passwd", "id": id, "name": c.name, "password": password }))],
                None => {
                    refuse("not_creator", "Only the creator of a room may do this.");
                    Vec::new()
                }
            },
            RoomRequest::Kick { address } => match current.filter(|c| c.joined && c.creator) {
                Some(c) => vec![Out::Control(json!({ "op": "kick", "id": id, "name": c.name, "addr": address }))],
                None => {
                    refuse("not_creator", "Only the creator of a room may do this.");
                    Vec::new()
                }
            },
            RoomRequest::Delete => match current.filter(|c| c.joined && c.creator) {
                Some(c) => vec![Out::Control(json!({ "op": "delete", "id": id, "name": c.name }))],
                None => {
                    refuse("not_creator", "Only the creator of a room may do this.");
                    Vec::new()
                }
            },
        }
    }

    /// A piece of a document from the server. `on_room_stream`: it came on
    /// the room stream (else the control stream). Returns what to send and a
    /// line for the log.
    pub fn on_event(&mut self, on_room_stream: bool, more: bool, chunk: &[u8]) -> (Vec<Out>, Option<String>) {
        let pieces = if on_room_stream { &mut self.stream_pieces } else { &mut self.control_pieces };
        let Some(text) = pieces.push(more, chunk) else { return (Vec::new(), None) };
        match serde_json::from_str::<Value>(&text) {
            Ok(doc) => self.on_doc(&doc),
            Err(_) => (Vec::new(), None),
        }
    }

    fn on_doc(&mut self, doc: &Value) -> (Vec<Out>, Option<String>) {
        let id = doc.get("id").and_then(Value::as_u64);
        let text = |k: &str| doc.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        match doc.get("ev").and_then(Value::as_str).unwrap_or("") {
            "list" => {
                let list: Vec<RoomListing> = doc
                    .get("rooms")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|r| RoomListing {
                                name: r.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                                members: r.get("members").and_then(Value::as_u64).unwrap_or(0) as u32,
                                online: r.get("online").and_then(Value::as_u64).unwrap_or(0) as u32,
                                max: r.get("max").and_then(Value::as_u64).unwrap_or(0) as u32,
                                password: r.get("password").and_then(Value::as_bool).unwrap_or(false),
                                mine: r.get("mine").and_then(Value::as_bool).unwrap_or(false),
                                creator: r.get("creator").and_then(Value::as_bool).unwrap_or(false),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                self.handle.inner().st.list = list;
                if let Some(id) = id {
                    self.handle.resolve(id, RoomReply::good());
                }
                (Vec::new(), None)
            }
            "result" => {
                let ok = doc.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let reply = if ok { RoomReply::good() } else { RoomReply::refused(&text("code"), &text("message")) };
                let mut out = Vec::new();
                if !ok && id.is_some() && id == self.join_id {
                    // The join did not work: the stream is not a room stream.
                    self.join_id = None;
                    let name = self.handle.inner().st.current.as_ref().map(|c| c.name.clone()).unwrap_or_default();
                    self.wanted = None;
                    self.handle.inner().st.current = None;
                    self.handle.inner().st.problem = Some(RoomProblem { code: reply.code.clone(), message: reply.message.clone() });
                    out.push(Out::CloseRoomStream);
                    if let Some(id) = id {
                        self.handle.resolve(id, reply);
                    }
                    return (out, Some(format!("Room \"{name}\": refused ({})", text("code"))));
                }
                if let Some(id) = id {
                    self.handle.resolve(id, reply);
                }
                (out, None)
            }
            "joined" => {
                let (Ok(addr), prefix) = (text("addr").parse::<Ipv4Addr>(), doc.get("prefix").and_then(Value::as_u64).unwrap_or(16) as u8) else {
                    return (Vec::new(), None);
                };
                let name = text("room");
                let members = parse_members(doc);
                let first;
                {
                    let mut inner = self.handle.inner();
                    first = !inner.st.current.as_ref().is_some_and(|c| c.joined);
                    let applied = inner.st.current.as_ref().is_some_and(|c| c.address_applied);
                    inner.st.problem = None;
                    inner.my_addr = Some(addr);
                    let net = ostp_tun::network_of(IpAddr::V4(addr), prefix);
                    if let IpAddr::V4(n) = net.0 {
                        inner.net = Some((n, prefix));
                    }
                    inner.st.current = Some(RoomStatus {
                        name: name.clone(),
                        joined: true,
                        joining: false,
                        address: Some(addr.to_string()),
                        network: Some(format!("{}/{}", net.0, prefix)),
                        me: Some(text("me")).filter(|m| !m.is_empty()),
                        creator: doc.get("creator").and_then(Value::as_bool).unwrap_or(false),
                        listed: doc.get("listed").and_then(Value::as_bool).unwrap_or(false),
                        has_password: doc.get("has_password").and_then(Value::as_bool).unwrap_or(false),
                        ports: doc.get("ports").and_then(Value::as_array).map(|a| a.iter().filter_map(|p| p.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                        members,
                        address_applied: applied,
                    });
                }
                self.wanted = Some(name.clone());
                self.apply_network(addr, prefix);
                if let Some(id) = id.or(self.join_id.take()) {
                    self.handle.resolve(id, RoomReply::good());
                }
                self.join_id = None;
                let line = format!("Room {}: {} as {addr}", room_name(&name), if first { "joined" } else { "updated" });
                (Vec::new(), Some(line))
            }
            "peer" => {
                let (address, name, online) = (text("addr"), text("name"), doc.get("online").and_then(Value::as_bool).unwrap_or(false));
                let mut inner = self.handle.inner();
                if let Some(c) = inner.st.current.as_mut() {
                    match c.members.iter_mut().find(|m| m.address == address) {
                        Some(m) => {
                            m.online = online;
                            if !name.is_empty() {
                                m.name = name;
                            }
                        }
                        None => c.members.push(RoomMember { name, address, online }),
                    }
                }
                (Vec::new(), None)
            }
            "ended" => {
                let message = text("message");
                let name = self.handle.inner().st.current.as_ref().map(|c| c.name.clone()).unwrap_or_default();
                self.wanted = None;
                self.join_id = None;
                self.end_local(Some(("ended", &message)));
                (vec![Out::CloseRoomStream], Some(format!("Room {}: {message}", room_name(&name))))
            }
            _ => (Vec::new(), None),
        }
    }

    /// The room stream ended without a word (an `Error`, or the stream was reset).
    pub fn on_stream_closed(&mut self, why: &str) -> (Vec<Out>, Option<String>) {
        if self.handle.inner().st.current.is_none() {
            return (Vec::new(), None);
        }
        let name = self.handle.inner().st.current.as_ref().map(|c| c.name.clone()).unwrap_or_default();
        let id = self.join_id.take();
        self.wanted = None;
        self.end_local(Some(("ended", why)));
        if let Some(id) = id {
            self.handle.resolve(id, RoomReply::refused("ended", why));
        }
        (vec![Out::CloseRoomStream], Some(format!("Room {}: {why}", room_name(&name))))
    }

    /// The connection to the server is gone or being replaced: nothing is
    /// joined any more and the address and the route go. The room the user
    /// joined is asked for again with the next session.
    pub fn link_lost(&mut self) {
        self.session_up = false;
        self.join_id = None;
        self.control_pieces = Default::default();
        self.stream_pieces = Default::default();
        let pending: Vec<_> = {
            let mut inner = self.handle.inner();
            inner.st.supported = false;
            inner.st.list.clear();
            inner.pending.drain().collect()
        };
        for (_, tx) in pending {
            let _ = tx.send(RoomReply::refused("not_connected", "The connection to the server was lost."));
        }
        let keep = self.wanted.clone();
        self.end_local(None);
        if let Some(name) = keep {
            // Shown as joining again: it is asked for with the next session.
            let me = self.handle.inner().st.nick.clone();
            self.handle.inner().st.current = Some(RoomStatus { name, joining: true, me, ..Default::default() });
        }
    }

    /// Clears the joined state and the system's address and route.
    fn end_local(&mut self, problem: Option<(&str, &str)>) {
        {
            let mut inner = self.handle.inner();
            inner.st.current = None;
            inner.my_addr = None;
            inner.net = None;
            if let Some((code, message)) = problem {
                inner.st.problem = Some(RoomProblem { code: code.to_string(), message: message.to_string() });
            }
        }
        self.release_network();
    }

    /// The address on the TUN and the route into the tunnel, kept in step with
    /// the room: set while joined, gone with it.
    fn apply_network(&mut self, addr: Ipv4Addr, prefix: u8) {
        let net = match ostp_tun::network_of(IpAddr::V4(addr), prefix) {
            (IpAddr::V4(n), p) => (n, p),
            _ => return,
        };
        set_active_net(Some(net));
        if !self.tun || self.applied == Some((addr, prefix)) {
            return;
        }
        let old = self.applied.replace((addr, prefix));
        let handle = self.handle.clone();
        let work = move || {
            let _one = NETWORK_OPS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((a, p)) = old {
                let (n, _) = ostp_tun::network_of(IpAddr::V4(a), p);
                if let IpAddr::V4(n) = n {
                    ostp_tun::unroute_through_tunnel(n, p);
                }
                ostp_tun::remove_address(a, p);
            }
            let by_app = *INTERFACE_ADDR.lock().unwrap_or_else(|e| e.into_inner()) == Some(addr);
            let added = ostp_tun::add_address(addr, prefix) || by_app;
            let routed = ostp_tun::route_through_tunnel(net.0, net.1) || by_app;
            if !(added && routed) {
                tracing::debug!("room address {addr}/{prefix}: added={added} routed={routed} (the system's own routes apply, or the app sets the interface up)");
            }
            let mut inner = handle.inner();
            if inner.my_addr == Some(addr) {
                if let Some(c) = inner.st.current.as_mut() {
                    c.address_applied = added && routed;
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

    fn release_network(&mut self) {
        set_active_net(None);
        let Some((addr, prefix)) = self.applied.take() else { return };
        let work = move || {
            let _one = NETWORK_OPS.lock().unwrap_or_else(|e| e.into_inner());
            if let (IpAddr::V4(n), p) = ostp_tun::network_of(IpAddr::V4(addr), prefix) {
                ostp_tun::unroute_through_tunnel(n, p);
            }
            ostp_tun::remove_address(addr, prefix);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(work);
            }
            Err(_) => work(),
        }
    }

    /// A packet of the room from the server.
    pub fn packet_from_server(&self, packet: Vec<u8>) {
        if !self.handle.to_tun(packet) {
            tracing::debug!("a room packet was not for this client, dropped");
        }
    }
}

/// A room's name for a log line: only in `debug` mode.
fn room_name(name: &str) -> String {
    ostp_core::logpriv::fmt_target(format!("\"{name}\"")).into_owned()
}

fn parse_members(doc: &Value) -> Vec<RoomMember> {
    doc.get("members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|m| RoomMember {
                    name: m.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                    address: m.get("addr").and_then(Value::as_str).unwrap_or("").to_string(),
                    online: m.get("online").and_then(Value::as_bool).unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
