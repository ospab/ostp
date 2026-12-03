//! Rooms: a private UDP network between chosen users of one server.
//!
//! Two friends who play a game that has no server of its own (one hosts it on
//! their computer, the other joins) used to need a virtual LAN program. A
//! room is that, built from what OSTP already has: both are connected to this
//! server, the server gives each member an address in the room network
//! (`10.88.0.0/16` by default), and a datagram a joiner sends to the host's
//! room address is passed on, inside the tunnels, to the host.
//!
//! Nothing here is on by itself: a room exists only because the owner wrote
//! it into the `rooms` section, a member's client joins only when its user
//! asks, and nothing opens a port: everything rides on the sessions that are
//! already there.
//!
//! How a datagram travels (UDP only):
//!
//! * The joiner's program sends to `<host room address>:<port>`; the client
//!   puts that in the tunnel as the `UdpData` it always sends. The server sees
//!   a target inside the room network and never lets it go to the internet
//!   (`deliver_udp` answers for every address of the network, member or not).
//!   It checks that the sender and the target are members of one room, that
//!   both have joined, and that the port is listed; then it hands the datagram
//!   to the host as `RoomData`, from the sender's room address and a flow
//!   number (`UdpData` carries no source port; each UDP association of the
//!   joiner is one flow).
//! * The host's client sends it to `127.0.0.1:<port>` from a socket of its own
//!   for that peer; what the game answers goes back as `RoomData` on the
//!   host's room stream; `reply_from_host` turns it into the `UdpData` the
//!   joiner's association expects, from `<host room address>:<port>`.
//!
//! The shards (see `shards`) each own some of the sessions, so two members of
//! a room can be served by different packet loops. The hub (this file) is
//! what they share; it holds no stream, only where each member's stream is,
//! and a delivery to another shard goes through that shard's control queue.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ostp_core::relay::{RelayMessage, ROOM_MAX_PORTS, ROOM_NAME_MAX};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;

use crate::api::UserMeta;
use crate::shards::Control;

/// The room network unless the owner picks another.
pub const DEFAULT_SUBNET: &str = "10.88.0.0/16";

/// Deliveries waiting in one member's shard queue; past this a datagram is
/// dropped, as UDP may, instead of piling up behind a slow shard.
const MAX_PENDING: usize = 512;
/// One joiner's flows (UDP associations toward the hosts) at once.
const MAX_FLOWS: usize = 256;
/// A flow that carried nothing for this long may be taken over.
const FLOW_IDLE: Duration = Duration::from_secs(120);
/// Flow numbers, the "source ports" a host sees.
const FLOW_PORTS: std::ops::RangeInclusive<u16> = 20000..=65535;

// ── Configuration ────────────────────────────────────────────────────────────

/// The `rooms` section of the server config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoomsConfig {
    /// The room network, `a.b.c.d/p` (p from 8 to 24), inside a private range.
    #[serde(default = "default_subnet")]
    pub subnet: String,
    #[serde(default)]
    pub list: Vec<RoomConfig>,
}

fn default_subnet() -> String {
    DEFAULT_SUBNET.to_string()
}

impl Default for RoomsConfig {
    fn default() -> Self {
        Self { subnet: default_subnet(), list: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoomConfig {
    pub name: String,
    /// Who may join: the `name` or the `sub_id` of a user in `access_keys`.
    #[serde(default)]
    pub members: Vec<String>,
    /// What may pass between members, as `udp/34197`.
    #[serde(default)]
    pub ports: Vec<String>,
}

/// Whether a user (by its `name` and `sub_id`) is what a `members` entry names.
pub fn member_matches(id: &str, name: Option<&str>, sub_id: Option<&str>) -> bool {
    !id.is_empty() && (name == Some(id) || sub_id == Some(id))
}

fn parse_port(text: &str) -> Result<u16, String> {
    let (proto, number) = text
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("port \"{text}\": write it as udp/34197"))?;
    match proto.to_ascii_lowercase().as_str() {
        "udp" => {}
        "tcp" => return Err(format!("port \"{text}\": only UDP passes between members in this version")),
        _ => return Err(format!("port \"{text}\": the protocol must be udp")),
    }
    match number.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(format!("port \"{text}\": the port must be a number from 1 to 65535")),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= ROOM_NAME_MAX && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl RoomsConfig {
    /// What the section may not say. Checked when the owner changes it (CLI,
    /// panel) and when the server reads it.
    pub fn validate(&self) -> Result<(), String> {
        Subnet::parse(&self.subnet)?;
        let mut names = HashSet::new();
        for room in &self.list {
            if !valid_name(&room.name) {
                return Err(format!(
                    "room name \"{}\": use 1 to {ROOM_NAME_MAX} letters, digits, - _ .",
                    room.name
                ));
            }
            if !names.insert(room.name.as_str()) {
                return Err(format!("room \"{}\" is listed twice", room.name));
            }
            if room.ports.is_empty() {
                return Err(format!("room \"{}\" lists no ports: nothing could pass (e.g. \"udp/34197\")", room.name));
            }
            if room.ports.len() > ROOM_MAX_PORTS {
                return Err(format!("room \"{}\" lists more than {ROOM_MAX_PORTS} ports", room.name));
            }
            for p in &room.ports {
                parse_port(p).map_err(|e| format!("room \"{}\": {e}", room.name))?;
            }
            let mut members = HashSet::new();
            for m in &room.members {
                if m.is_empty() || m.len() > ROOM_NAME_MAX {
                    return Err(format!("room \"{}\": a member must be a user name or sub_id (1 to {ROOM_NAME_MAX} characters)", room.name));
                }
                if !members.insert(m.as_str()) {
                    return Err(format!("room \"{}\": member \"{m}\" is listed twice", room.name));
                }
            }
        }
        Ok(())
    }

    /// The section of a parsed config file; absent or null is "no rooms".
    pub fn from_value(section: Option<&serde_json::Value>) -> Result<Self, String> {
        match section {
            None | Some(serde_json::Value::Null) => Ok(Self::default()),
            Some(v) => {
                let cfg: Self = serde_json::from_value(v.clone()).map_err(|e| format!("the rooms section does not parse: {e}"))?;
                cfg.validate()?;
                Ok(cfg)
            }
        }
    }

    fn room_mut(&mut self, name: &str) -> Result<&mut RoomConfig, String> {
        self.list.iter_mut().find(|r| r.name == name).ok_or_else(|| format!("no room \"{name}\""))
    }

    /// Adds a room (with its ports, and members if given). Validated by the caller.
    pub fn add_room(&mut self, name: &str, ports: Vec<String>, members: Vec<String>) -> Result<(), String> {
        if self.list.iter().any(|r| r.name == name) {
            return Err(format!("room \"{name}\" exists already"));
        }
        self.list.push(RoomConfig { name: name.to_string(), members, ports });
        Ok(())
    }

    pub fn remove_room(&mut self, name: &str) -> Result<(), String> {
        let before = self.list.len();
        self.list.retain(|r| r.name != name);
        if self.list.len() == before {
            return Err(format!("no room \"{name}\""));
        }
        Ok(())
    }

    pub fn add_member(&mut self, room: &str, member: &str) -> Result<(), String> {
        let room = self.room_mut(room)?;
        if room.members.iter().any(|m| m == member) {
            return Err(format!("\"{member}\" is a member of \"{}\" already", room.name));
        }
        room.members.push(member.to_string());
        Ok(())
    }

    pub fn remove_member(&mut self, room: &str, member: &str) -> Result<(), String> {
        let room = self.room_mut(room)?;
        let before = room.members.len();
        room.members.retain(|m| m != member);
        if room.members.len() == before {
            return Err(format!("\"{member}\" is not a member of \"{}\"", room.name));
        }
        Ok(())
    }

    pub fn set_ports(&mut self, room: &str, ports: Vec<String>) -> Result<(), String> {
        self.room_mut(room)?.ports = ports;
        Ok(())
    }
}

// ── The network and its addresses ────────────────────────────────────────────

/// An IPv4 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    net: u32,
    prefix: u8,
}

impl Subnet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (ip, bits) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("subnet \"{text}\": write it as 10.88.0.0/16"))?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| format!("subnet \"{text}\": not an IPv4 address"))?;
        let prefix: u8 = bits.parse().map_err(|_| format!("subnet \"{text}\": the prefix is not a number"))?;
        if !(8..=24).contains(&prefix) {
            return Err(format!("subnet \"{text}\": the prefix must be from 8 to 24"));
        }
        let net = u32::from(ip) & Self::mask(prefix);
        let subnet = Subnet { net, prefix };
        // Members' addresses are never routed to the internet, so the network
        // must not be one that is: a private range.
        if !ostp_core::net::is_private(std::net::IpAddr::V4(Ipv4Addr::from(net))) {
            return Err(format!("subnet \"{text}\": must lie in a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)"));
        }
        // 10.1.0.1 is the server itself as every client sees it.
        if subnet.contains(Ipv4Addr::new(10, 1, 0, 1)) {
            return Err(format!("subnet \"{text}\": contains 10.1.0.1, the server's own address inside the tunnel"));
        }
        Ok(subnet)
    }

    fn mask(prefix: u8) -> u32 {
        u32::MAX << (32 - u32::from(prefix))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.prefix) == self.net
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net)
    }

    /// Addresses a member may get: all but the network and broadcast ones.
    fn hosts(&self) -> u32 {
        (1u32 << (32 - u32::from(self.prefix))) - 2
    }

    fn host(&self, index: u32) -> Ipv4Addr {
        Ipv4Addr::from(self.net + 1 + index)
    }
}

/// FNV-1a over the parts, each followed by a zero byte. Not `DefaultHasher`:
/// an address must stay what it was across restarts and versions.
fn fnv1a(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for b in part.bytes().chain(std::iter::once(0)) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

#[derive(Debug, Clone)]
pub struct Member {
    /// The entry of `members` that named the user, as written.
    pub entry: String,
    /// The access key of the user.
    pub key: String,
    /// What the others see: the user's name, else its address.
    pub name: String,
    pub addr: Ipv4Addr,
}

#[derive(Debug, Clone)]
pub struct Room {
    pub name: String,
    pub ports: Vec<u16>,
    pub members: Vec<Member>,
}

impl Room {
    fn member(&self, key: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.key == key)
    }

    fn lists(&self, port: u16) -> bool {
        self.ports.contains(&port)
    }

    fn port_names(&self) -> Vec<String> {
        self.ports.iter().map(|p| format!("udp/{p}")).collect()
    }
}

/// The configured rooms, resolved against the users: who is behind each
/// member entry and which address each one has. Replaced as a whole on a
/// reload.
#[derive(Debug, Clone)]
pub struct RoomTable {
    subnet: Subnet,
    rooms: Vec<Room>,
    by_addr: HashMap<Ipv4Addr, (usize, usize)>,
}

impl Default for RoomTable {
    fn default() -> Self {
        Self { subnet: Subnet::parse(DEFAULT_SUBNET).expect("the default subnet is valid"), rooms: Vec::new(), by_addr: HashMap::new() }
    }
}

impl RoomTable {
    /// The table for `cfg` and the current users, and what could not be
    /// resolved (a member that is no user, or two users of one name).
    ///
    /// A member's address is a hash of the room's name and the entry as it is
    /// written, so it does not change when other rooms or members come and
    /// go; only when two entries land on the same address does the later one
    /// (in name order) take the next free one.
    pub fn build(cfg: &RoomsConfig, keys: &HashMap<String, UserMeta>) -> Result<(Self, Vec<String>), String> {
        cfg.validate()?;
        let subnet = Subnet::parse(&cfg.subnet)?;
        let mut warnings = Vec::new();
        // (room index, member entry as written, key)
        let mut resolved: Vec<(usize, String, String)> = Vec::new();
        for (ri, room) in cfg.list.iter().enumerate() {
            let mut seen_keys = HashSet::new();
            for id in &room.members {
                let hits: Vec<&String> = keys
                    .iter()
                    .filter(|(_, m)| member_matches(id, m.name.as_deref(), m.sub_id.as_deref()))
                    .map(|(k, _)| k)
                    .collect();
                match hits.as_slice() {
                    [] => warnings.push(format!("room \"{}\": \"{id}\" is no user of this server, skipped", room.name)),
                    [key] => {
                        if seen_keys.insert((*key).clone()) {
                            resolved.push((ri, id.clone(), (*key).clone()));
                        }
                    }
                    _ => warnings.push(format!("room \"{}\": more than one user is called \"{id}\", skipped", room.name)),
                }
            }
        }
        let mut order: Vec<usize> = (0..resolved.len()).collect();
        order.sort_by(|&a, &b| (&cfg.list[resolved[a].0].name, &resolved[a].1).cmp(&(&cfg.list[resolved[b].0].name, &resolved[b].1)));
        let capacity = subnet.hosts();
        if resolved.len() as u64 > u64::from(capacity) {
            return Err(format!("the room network has {capacity} addresses for {} members: widen the subnet", resolved.len()));
        }
        let mut taken: HashSet<u32> = HashSet::new();
        let mut addr_of: HashMap<usize, Ipv4Addr> = HashMap::new();
        for i in order {
            let (ri, id, _) = &resolved[i];
            let mut slot = (fnv1a(&[cfg.list[*ri].name.as_str(), id.as_str()]) % u64::from(capacity)) as u32;
            while !taken.insert(slot) {
                slot = (slot + 1) % capacity;
            }
            addr_of.insert(i, subnet.host(slot));
        }
        let mut rooms: Vec<Room> = cfg
            .list
            .iter()
            .map(|r| Room {
                name: r.name.clone(),
                ports: r.ports.iter().filter_map(|p| parse_port(p).ok()).collect(),
                members: Vec::new(),
            })
            .collect();
        for (i, (ri, entry, key)) in resolved.iter().enumerate() {
            let addr = addr_of[&i];
            let name = keys.get(key).and_then(|m| m.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| addr.to_string());
            rooms[*ri].members.push(Member { entry: entry.clone(), key: key.clone(), name, addr });
        }
        let mut by_addr = HashMap::new();
        for (ri, room) in rooms.iter().enumerate() {
            for (mi, m) in room.members.iter().enumerate() {
                by_addr.insert(m.addr, (ri, mi));
            }
        }
        Ok((RoomTable { subnet, rooms, by_addr }, warnings))
    }

    fn room(&self, name: &str) -> Option<(usize, &Room)> {
        self.rooms.iter().enumerate().find(|(_, r)| r.name == name)
    }

    pub fn subnet(&self) -> Subnet {
        self.subnet
    }

    /// `(entry as written, name shown to the others, address)` of a room's
    /// members that resolved to a user.
    pub fn addresses(&self, room: &str) -> Vec<(String, String, Ipv4Addr)> {
        self.room(room)
            .map(|(_, r)| r.members.iter().map(|m| (m.entry.clone(), m.name.clone(), m.addr)).collect())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.rooms.is_empty()
    }
}

// ── Where members are, and how traffic reaches them ──────────────────────────

/// A stream of a session: which shard owns it, and its ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct StreamAt {
    pub shard: usize,
    pub session_id: u32,
    pub stream_id: u32,
}

/// What a shard is told to send on a stream of its own.
pub(crate) struct RoomDelivery {
    pub session_id: u32,
    pub stream_id: u32,
    pub msg: RelayMessage,
    /// The queue this delivery counted in; the shard takes it out when it
    /// handles the delivery (`MAX_PENDING`).
    pub pending: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct Target {
    at: StreamAt,
    pending: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Outbox(Vec<(usize, RoomDelivery)>);

impl Outbox {
    fn push(&mut self, to: &Target, msg: RelayMessage) {
        to.pending.fetch_add(1, Ordering::Relaxed);
        self.0.push((
            to.at.shard,
            RoomDelivery { session_id: to.at.session_id, stream_id: to.at.stream_id, msg, pending: to.pending.clone() },
        ));
    }
}

/// The numbers a host sees as the sources of one joiner's datagrams: each of
/// the joiner's UDP associations is one flow.
#[derive(Default)]
struct Flows {
    by_stream: HashMap<StreamAt, (u16, Instant)>,
    by_port: HashMap<u16, StreamAt>,
    next: u16,
}

impl Flows {
    fn port_for(&mut self, at: StreamAt, now: Instant) -> Option<u16> {
        if let Some((port, last)) = self.by_stream.get_mut(&at) {
            *last = now;
            return Some(*port);
        }
        if self.by_stream.len() >= MAX_FLOWS {
            let idle: Vec<StreamAt> = self
                .by_stream
                .iter()
                .filter(|(_, (_, last))| now.duration_since(*last) >= FLOW_IDLE)
                .map(|(at, _)| *at)
                .collect();
            for at in idle {
                if let Some((port, _)) = self.by_stream.remove(&at) {
                    self.by_port.remove(&port);
                }
            }
            if self.by_stream.len() >= MAX_FLOWS {
                return None;
            }
        }
        let (lo, hi) = (*FLOW_PORTS.start(), *FLOW_PORTS.end());
        let mut candidate = if self.next < lo { lo } else { self.next };
        loop {
            if !self.by_port.contains_key(&candidate) {
                break;
            }
            candidate = if candidate >= hi { lo } else { candidate + 1 };
        }
        self.next = if candidate >= hi { lo } else { candidate + 1 };
        self.by_stream.insert(at, (candidate, now));
        self.by_port.insert(candidate, at);
        Some(candidate)
    }

    fn stream_of(&self, port: u16) -> Option<StreamAt> {
        self.by_port.get(&port).copied()
    }
}

struct Live {
    token: u64,
    target: Target,
    flows: Flows,
}

struct HubState {
    table: Arc<RoomTable>,
    /// Members that are joined: (room, key).
    live: HashMap<(String, String), Live>,
    next_token: u64,
}

/// What became of a datagram aimed at the room network.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Not for the room network: the server handles it as it always did.
    NotRoom,
    /// Handed to the member's shard.
    Delivered,
    /// For the room network and refused (why, for the debug log). Never
    /// forwarded anywhere.
    Dropped(&'static str),
}

/// The rooms of this server and who is in them right now. One per server,
/// shared by every shard through the `Router`.
pub struct RoomHub {
    state: Mutex<HubState>,
    controls: OnceLock<Vec<UnboundedSender<Control>>>,
    /// The room network in one word, 0 while there are no rooms: what every
    /// UDP datagram of every client is asked about, so it takes no lock.
    network: AtomicU64,
}

/// `network` of a table: a flag, the address and the prefix.
fn pack_network(table: &RoomTable) -> u64 {
    if table.is_empty() {
        return 0;
    }
    (1 << 63) | (u64::from(u32::from(table.subnet.network())) << 8) | u64::from(table.subnet.prefix())
}

impl Default for RoomHub {
    fn default() -> Self {
        Self {
            state: Mutex::new(HubState { table: Arc::new(RoomTable::default()), live: HashMap::new(), next_token: 0 }),
            controls: OnceLock::new(),
            network: AtomicU64::new(0),
        }
    }
}

/// What the panel and the CLI show of one room.
#[derive(Debug, Clone, Serialize)]
pub struct RoomView {
    pub name: String,
    pub ports: Vec<String>,
    pub members: Vec<MemberView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemberView {
    pub name: String,
    pub address: String,
    pub online: bool,
}

impl RoomHub {
    /// The shards' control queues, in shard order. Set once, when they exist.
    pub(crate) fn set_controls(&self, controls: Vec<UnboundedSender<Control>>) {
        let _ = self.controls.set(controls);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn flush(&self, out: Outbox) {
        for (shard, delivery) in out.0 {
            match self.controls.get().and_then(|c| c.get(shard)) {
                Some(tx) => {
                    let _ = tx.send(Control::Room(delivery));
                }
                None => {
                    delivery.pending.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Whether any room is configured. Without one the server treats the room
    /// network like any other address.
    pub fn is_enabled(&self) -> bool {
        self.network.load(Ordering::Relaxed) != 0
    }

    /// The room network, while rooms are configured: closed to every other
    /// way out of this server (`TargetPolicy`).
    pub fn closed_network(&self) -> Option<(Ipv4Addr, u8)> {
        let word = self.network.load(Ordering::Relaxed);
        (word != 0).then(|| (Ipv4Addr::from(((word >> 8) & 0xffff_ffff) as u32), (word & 0xff) as u8))
    }

    /// Whether `ip` is in the room network (and rooms exist).
    pub(crate) fn in_network(&self, ip: Ipv4Addr) -> bool {
        match self.closed_network() {
            Some((net, prefix)) => u32::from(ip) & (u32::MAX << (32 - u32::from(prefix))) == u32::from(net),
            None => false,
        }
    }

    /// Reads the `rooms` section of a parsed config against the users and
    /// applies it. A section that is wrong leaves the rooms as they were.
    /// Returns what could not be resolved, for the log.
    pub fn apply_section(&self, section: Option<&serde_json::Value>, keys: &HashMap<String, UserMeta>) -> Result<Vec<String>, String> {
        let cfg = RoomsConfig::from_value(section)?;
        self.apply(&cfg, keys)
    }

    pub fn apply(&self, cfg: &RoomsConfig, keys: &HashMap<String, UserMeta>) -> Result<Vec<String>, String> {
        let (table, warnings) = RoomTable::build(cfg, keys)?;
        let table = Arc::new(table);
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            let old = std::mem::replace(&mut st.table, table.clone());
            self.network.store(pack_network(&table), Ordering::Relaxed);
            // Members that may no longer be here are told and let go.
            let gone: Vec<(String, String)> = st
                .live
                .keys()
                .filter(|(room, key)| !table.room(room).is_some_and(|(_, r)| r.member(key).is_some()))
                .cloned()
                .collect();
            for k in gone {
                if let Some(live) = st.live.remove(&k) {
                    out.push(&live.target, RelayMessage::Error(format!("you are no longer a member of room \"{}\"", k.0)));
                }
            }
            // Members that are still here see the room as it is now: their own
            // address and ports, and who is in it (whoever vanished from the
            // list is shown offline first).
            let viewers: Vec<(String, String)> = st.live.keys().cloned().collect();
            for (room_name, key) in viewers {
                let Some((_, room)) = table.room(&room_name) else { continue };
                let Some(me) = room.member(&key) else { continue };
                let Some(live) = st.live.get(&(room_name.clone(), key.clone())) else { continue };
                if let Some((_, old_room)) = old.room(&room_name) {
                    for m in &old_room.members {
                        if m.key != key && room.member(&m.key).is_none() {
                            out.push(&live.target, RelayMessage::RoomPeer { addr: m.addr, online: false, name: m.name.clone() });
                        }
                    }
                }
                greet(&mut out, &st, &table, room, me, &live.target);
            }
        }
        self.flush(out);
        Ok(warnings)
    }

    /// `key` asks to join `room`, from the stream `at`. The greeting (its
    /// address, the room's ports, the other members) is queued for the stream;
    /// the others are told it is here. Returns the token the membership is
    /// known by (`leave`). One answer for "no such room" and "not a member":
    /// whoever is not in a room learns nothing about it.
    pub(crate) fn join(&self, room: &str, key: &str, at: StreamAt) -> Result<u64, String> {
        let mut out = Outbox::default();
        let token;
        {
            let mut st = self.lock();
            let table = st.table.clone();
            if table.is_empty() {
                return Err("this server has no rooms".to_string());
            }
            let denied = || format!("no room \"{room}\" for this key");
            let (_, r) = table.room(room).ok_or_else(denied)?;
            let me = r.member(key).ok_or_else(denied)?;
            st.next_token += 1;
            token = st.next_token;
            let target = Target { at, pending: Arc::new(AtomicUsize::new(0)) };
            let live = Live { token, target: target.clone(), flows: Flows::default() };
            if let Some(old) = st.live.insert((r.name.clone(), key.to_string()), live) {
                out.push(&old.target, RelayMessage::Error("this room was joined again with the same key; this connection is no longer in it".to_string()));
            }
            greet(&mut out, &st, &table, r, me, &target);
            for m in &r.members {
                if m.key == key {
                    continue;
                }
                if let Some(other) = st.live.get(&(r.name.clone(), m.key.clone())) {
                    out.push(&other.target, RelayMessage::RoomPeer { addr: me.addr, online: true, name: me.name.clone() });
                }
            }
        }
        self.flush(out);
        Ok(token)
    }

    /// The member's stream ended. A no-op when the member has joined again
    /// since (a newer token).
    pub(crate) fn leave(&self, room: &str, key: &str, token: u64) {
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            let k = (room.to_string(), key.to_string());
            if st.live.get(&k).map(|l| l.token) != Some(token) {
                return;
            }
            st.live.remove(&k);
            let table = st.table.clone();
            if let Some((_, r)) = table.room(room) {
                if let Some(me) = r.member(key) {
                    for m in &r.members {
                        if m.key == key {
                            continue;
                        }
                        if let Some(other) = st.live.get(&(r.name.clone(), m.key.clone())) {
                            out.push(&other.target, RelayMessage::RoomPeer { addr: me.addr, online: false, name: me.name.clone() });
                        }
                    }
                }
            }
        }
        self.flush(out);
    }

    /// A datagram of `key`'s association `from` to `dst:port`. For anything
    /// in the room network this never answers `NotRoom`: it is delivered to a
    /// member or dropped, whoever sent it and wherever it was meant to go.
    pub(crate) fn deliver_udp(&self, key: &str, from: StreamAt, dst: Ipv4Addr, port: u16, data: &[u8]) -> Verdict {
        let mut out = Outbox::default();
        let verdict = {
            let mut st = self.lock();
            let table = st.table.clone();
            if table.is_empty() || !table.subnet.contains(dst) {
                return Verdict::NotRoom;
            }
            self.route_udp(&mut st, &table, key, from, dst, port, data, &mut out)
        };
        self.flush(out);
        verdict
    }

    #[allow(clippy::too_many_arguments)]
    fn route_udp(&self, st: &mut HubState, table: &RoomTable, key: &str, from: StreamAt, dst: Ipv4Addr, port: u16, data: &[u8], out: &mut Outbox) -> Verdict {
        let Some(&(ri, mi)) = table.by_addr.get(&dst) else {
            return Verdict::Dropped("no member has this room address");
        };
        let room = &table.rooms[ri];
        let Some(me) = room.member(key) else {
            return Verdict::Dropped("the sender is not a member of that room");
        };
        let host = &room.members[mi];
        if host.key == key {
            return Verdict::Dropped("a member's datagram to its own room address");
        }
        if !room.lists(port) {
            return Verdict::Dropped("the port is not listed for the room");
        }
        let flow = match st.live.get_mut(&(room.name.clone(), key.to_string())) {
            None => return Verdict::Dropped("the sender has not joined the room"),
            Some(sender) => match sender.flows.port_for(from, Instant::now()) {
                Some(p) => p,
                None => return Verdict::Dropped("too many flows from the sender"),
            },
        };
        let Some(target) = st.live.get(&(room.name.clone(), host.key.clone())).map(|l| l.target.clone()) else {
            return Verdict::Dropped("the target has not joined the room");
        };
        if target.pending.load(Ordering::Relaxed) >= MAX_PENDING {
            return Verdict::Dropped("the target's queue is full");
        }
        out.push(&target, RelayMessage::RoomData { peer: me.addr, peer_port: flow, port, data: data.to_vec() });
        Verdict::Delivered
    }

    /// The host `key` (joined as `token`) answers the flow `peer_port` of
    /// `peer` from its `port`: back to that joiner's association as the
    /// `UdpData` of the host's room address.
    pub(crate) fn reply_from_host(&self, room: &str, key: &str, token: u64, peer: Ipv4Addr, peer_port: u16, port: u16, data: Vec<u8>) -> Verdict {
        let mut out = Outbox::default();
        let verdict = {
            let st = self.lock();
            let table = st.table.clone();
            let Some((ri, r)) = table.room(room) else {
                return Verdict::Dropped("the room is gone");
            };
            if st.live.get(&(room.to_string(), key.to_string())).map(|l| l.token) != Some(token) {
                return Verdict::Dropped("the room stream is not the member's current one");
            }
            let Some(host) = r.member(key) else {
                return Verdict::Dropped("the host is no longer a member");
            };
            let Some(&(pri, pmi)) = table.by_addr.get(&peer) else {
                return Verdict::Dropped("the peer is not in the room network");
            };
            if pri != ri {
                return Verdict::Dropped("the peer is in another room");
            }
            if !r.lists(port) {
                return Verdict::Dropped("the port is not listed for the room");
            }
            let joiner = &r.members[pmi];
            let Some(joiner_live) = st.live.get(&(room.to_string(), joiner.key.clone())) else {
                return Verdict::Dropped("the peer has left the room");
            };
            let Some(at) = joiner_live.flows.stream_of(peer_port) else {
                return Verdict::Dropped("no such flow (it expired)");
            };
            let to = Target { at, pending: joiner_live.target.pending.clone() };
            if to.pending.load(Ordering::Relaxed) >= MAX_PENDING {
                return Verdict::Dropped("the peer's queue is full");
            }
            out.push(&to, RelayMessage::UdpData(format!("{}:{port}", host.addr), data));
            Verdict::Delivered
        };
        self.flush(out);
        verdict
    }

    /// Every room with who is joined, for the panel and the CLI.
    pub fn snapshot(&self) -> Vec<RoomView> {
        let st = self.lock();
        st.table
            .rooms
            .iter()
            .map(|r| RoomView {
                name: r.name.clone(),
                ports: r.port_names(),
                members: r
                    .members
                    .iter()
                    .map(|m| MemberView {
                        name: m.name.clone(),
                        address: m.addr.to_string(),
                        online: st.live.contains_key(&(r.name.clone(), m.key.clone())),
                    })
                    .collect(),
            })
            .collect()
    }
}

/// Queues for `to` what a member needs to know about its room: its address
/// and the ports, then every other member and whether it is here.
fn greet(out: &mut Outbox, st: &HubState, table: &RoomTable, room: &Room, me: &Member, to: &Target) {
    out.push(to, RelayMessage::RoomJoined { addr: me.addr, prefix: table.subnet.prefix(), ports: room.port_names() });
    for m in &room.members {
        if m.key == me.key {
            continue;
        }
        let online = st.live.contains_key(&(room.name.clone(), m.key.clone()));
        out.push(to, RelayMessage::RoomPeer { addr: m.addr, online, name: m.name.clone() });
    }
}

/// A room stream's tie to the hub: when the stream's state is dropped (the
/// stream ended, or its session did) the member leaves the room.
pub(crate) struct RoomLink {
    hub: Arc<RoomHub>,
    pub room: String,
    pub key: String,
    pub token: u64,
}

impl RoomLink {
    pub fn new(hub: Arc<RoomHub>, room: String, key: String, token: u64) -> Self {
        Self { hub, room, key, token }
    }
}

impl Drop for RoomLink {
    fn drop(&mut self) {
        self.hub.leave(&self.room, &self.key, self.token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    fn user(name: &str) -> UserMeta {
        UserMeta { name: Some(name.to_string()), limit_bytes: None, max_devices: None, expires_at: None, sub_id: Some(format!("sub-{name}")) }
    }

    fn keys() -> HashMap<String, UserMeta> {
        ["alice", "bob", "carol", "dave"].iter().map(|n| (format!("key-{n}"), user(n))).collect()
    }

    fn config() -> RoomsConfig {
        RoomsConfig {
            subnet: DEFAULT_SUBNET.into(),
            list: vec![
                RoomConfig { name: "factorio".into(), members: vec!["alice".into(), "bob".into()], ports: vec!["udp/34197".into()] },
                // carol is in another room that lists the same port, dave in none.
                RoomConfig { name: "other".into(), members: vec!["carol".into(), "alice".into()], ports: vec!["udp/27015".into()] },
            ],
        }
    }

    /// A hub whose "shards" are channels the test reads.
    fn hub_with_shards(n: usize) -> (RoomHub, Vec<mpsc::UnboundedReceiver<Control>>) {
        let hub = RoomHub::default();
        let (txs, rxs): (Vec<_>, Vec<_>) = (0..n).map(|_| mpsc::unbounded_channel()).unzip();
        hub.set_controls(txs);
        hub.apply(&config(), &keys()).unwrap();
        (hub, rxs)
    }

    fn at(shard: usize, session_id: u32, stream_id: u32) -> StreamAt {
        StreamAt { shard, session_id, stream_id }
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<Control>) -> Vec<(u32, u32, RelayMessage)> {
        let mut out = Vec::new();
        while let Ok(c) = rx.try_recv() {
            if let Control::Room(d) = c {
                d.pending.fetch_sub(1, Ordering::Relaxed);
                out.push((d.session_id, d.stream_id, d.msg));
            }
        }
        out
    }

    fn addr_of(hub: &RoomHub, room: &str, name: &str) -> Ipv4Addr {
        let view = hub.snapshot();
        let r = view.iter().find(|r| r.name == room).unwrap();
        r.members.iter().find(|m| m.name == name).unwrap().address.parse().unwrap()
    }

    #[test]
    fn addresses_are_stable_distinct_and_inside_the_network() {
        let (t1, w1) = RoomTable::build(&config(), &keys()).unwrap();
        assert!(w1.is_empty());
        let (t2, _) = RoomTable::build(&config(), &keys()).unwrap();
        let subnet = Subnet::parse(DEFAULT_SUBNET).unwrap();
        let mut seen = HashSet::new();
        for (a, b) in t1.rooms.iter().zip(&t2.rooms) {
            for (m1, m2) in a.members.iter().zip(&b.members) {
                assert_eq!(m1.addr, m2.addr, "the same config gives the same addresses");
                assert!(subnet.contains(m1.addr));
                assert_ne!(m1.addr, Ipv4Addr::new(10, 88, 0, 0));
                assert_ne!(m1.addr, Ipv4Addr::new(10, 88, 255, 255));
                assert!(seen.insert(m1.addr), "{} is given twice", m1.addr);
            }
        }
        // Another room being added does not move the first one's addresses.
        let mut more = config();
        more.list.push(RoomConfig { name: "zzz".into(), members: vec!["dave".into()], ports: vec!["udp/1".into()] });
        let (t3, _) = RoomTable::build(&more, &keys()).unwrap();
        assert_eq!(t1.rooms[0].members[0].addr, t3.rooms[0].members[0].addr);
    }

    #[test]
    fn members_resolve_by_name_or_sub_id_and_unknown_ones_are_reported() {
        let mut cfg = config();
        cfg.list[0].members = vec!["alice".into(), "sub-bob".into(), "nobody".into(), "sub-alice".into()];
        let (t, warnings) = RoomTable::build(&cfg, &keys()).unwrap();
        let names: Vec<&str> = t.rooms[0].members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["alice", "bob"], "alice once, though listed by name and sub_id");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("nobody"));
        // The sub_id (a secret URL token) is never what the others see.
        assert!(!t.rooms[0].members.iter().any(|m| m.name.contains("sub-")));
        // Two users with one name: skipped, not guessed.
        let mut ambiguous = keys();
        ambiguous.insert("key-alice2".into(), user("alice"));
        let (t, warnings) = RoomTable::build(&config(), &ambiguous).unwrap();
        assert!(t.rooms[0].members.iter().all(|m| m.name != "alice"));
        assert!(warnings.iter().any(|w| w.contains("more than one user")));
    }

    #[test]
    fn the_section_is_checked() {
        assert!(RoomsConfig::default().validate().is_ok());
        assert!(config().validate().is_ok());
        let bad = |f: &dyn Fn(&mut RoomsConfig)| {
            let mut c = config();
            f(&mut c);
            c.validate().unwrap_err()
        };
        assert!(bad(&|c| c.subnet = "8.8.8.0/24".into()).contains("private"));
        assert!(bad(&|c| c.subnet = "10.0.0.0/8".into()).contains("10.1.0.1"));
        assert!(bad(&|c| c.subnet = "10.88.0.0/30".into()).contains("prefix"));
        assert!(bad(&|c| c.list[0].ports = vec!["tcp/80".into()]).contains("only UDP"));
        assert!(bad(&|c| c.list[0].ports = vec!["udp/0".into()]).contains("1 to 65535"));
        assert!(bad(&|c| c.list[0].ports = vec![]).contains("no ports"));
        assert!(bad(&|c| c.list[1].name = "factorio".into()).contains("twice"));
        assert!(bad(&|c| c.list[0].name = "a b".into()).contains("room name"));
        assert!(bad(&|c| c.list[0].members.push("alice".into())).contains("twice"));
        // Absent or null: no rooms.
        assert!(RoomsConfig::from_value(None).unwrap().list.is_empty());
        assert!(RoomsConfig::from_value(Some(&serde_json::Value::Null)).unwrap().list.is_empty());
        let v = serde_json::json!({ "list": [{ "name": "x", "ports": ["udp/5"] }] });
        let c = RoomsConfig::from_value(Some(&v)).unwrap();
        assert_eq!(c.subnet, DEFAULT_SUBNET);
        assert_eq!(c.list[0].members.len(), 0);
    }

    #[test]
    fn editing_helpers_refuse_what_does_not_fit() {
        let mut c = RoomsConfig::default();
        c.add_room("lan", vec!["udp/1".into()], vec![]).unwrap();
        assert!(c.add_room("lan", vec![], vec![]).is_err());
        c.add_member("lan", "alice").unwrap();
        assert!(c.add_member("lan", "alice").is_err());
        assert!(c.add_member("nope", "alice").is_err());
        c.set_ports("lan", vec!["udp/2".into()]).unwrap();
        c.remove_member("lan", "alice").unwrap();
        assert!(c.remove_member("lan", "alice").is_err());
        c.remove_room("lan").unwrap();
        assert!(c.remove_room("lan").is_err());
    }

    #[test]
    fn a_server_without_rooms_refuses_to_join_and_says_so() {
        let hub = RoomHub::default();
        assert!(!hub.is_enabled());
        assert_eq!(hub.closed_network(), None);
        let err = hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap_err();
        assert_eq!(err, "this server has no rooms");
        // And the network is nobody's: a datagram there is handled as before.
        assert_eq!(hub.deliver_udp("key-alice", at(0, 1, 3), Ipv4Addr::new(10, 88, 1, 1), 34197, b"x"), Verdict::NotRoom);
    }

    #[test]
    fn only_members_join_and_they_are_told_about_the_room() {
        let (hub, mut rx) = hub_with_shards(2);
        assert!(hub.join("factorio", "key-carol", at(0, 9, 1)).is_err(), "not a member");
        assert!(hub.join("nope", "key-alice", at(0, 9, 1)).is_err(), "no such room");
        assert_eq!(
            hub.join("factorio", "key-carol", at(0, 9, 1)).unwrap_err(),
            hub.join("nope", "key-alice", at(0, 9, 1)).unwrap_err().replace("nope", "factorio"),
            "a room that exists and one that does not look the same to an outsider"
        );
        assert!(drain(&mut rx[0]).is_empty() && drain(&mut rx[1]).is_empty());

        hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap();
        let hello = drain(&mut rx[0]);
        assert_eq!(hello.len(), 2);
        match &hello[0] {
            (1, 1, RelayMessage::RoomJoined { addr, prefix: 16, ports }) => {
                assert_eq!(*addr, addr_of(&hub, "factorio", "alice"));
                assert_eq!(ports, &["udp/34197".to_string()]);
            }
            other => panic!("expected the room's address first, got {other:?}"),
        }
        assert!(matches!(&hello[1], (1, 1, RelayMessage::RoomPeer { online: false, name, .. }) if name == "bob"));

        // bob joins from the other shard: he is told alice is here, alice that bob came.
        hub.join("factorio", "key-bob", at(1, 2, 1)).unwrap();
        let bob = drain(&mut rx[1]);
        assert!(matches!(&bob[1], (2, 1, RelayMessage::RoomPeer { online: true, name, .. }) if name == "alice"));
        let alice = drain(&mut rx[0]);
        assert!(matches!(&alice[..], [(1, 1, RelayMessage::RoomPeer { online: true, name, .. })] if name == "bob"));

        // He leaves: alice is told.
        let token = hub.state.lock().unwrap().live[&("factorio".to_string(), "key-bob".to_string())].token;
        hub.leave("factorio", "key-bob", token);
        let alice = drain(&mut rx[0]);
        assert!(matches!(&alice[..], [(1, 1, RelayMessage::RoomPeer { online: false, name, .. })] if name == "bob"));
        // A stale token (he had joined again) changes nothing.
        hub.leave("factorio", "key-alice", token + 100);
        assert!(hub.snapshot()[0].members.iter().any(|m| m.name == "alice" && m.online));
    }

    #[test]
    fn a_datagram_crosses_shards_and_the_answer_finds_its_way_back() {
        let (hub, mut rx) = hub_with_shards(2);
        let alice = addr_of(&hub, "factorio", "alice");
        let bob = addr_of(&hub, "factorio", "bob");
        // bob hosts from shard 1; alice joins from shard 0 and her game's
        // association is stream 3 of session 11, on shard 0.
        let bob_token = hub.join("factorio", "key-bob", at(1, 2, 1)).unwrap();
        hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap();
        drain(&mut rx[0]);
        drain(&mut rx[1]);

        let v = hub.deliver_udp("key-alice", at(0, 11, 3), bob, 34197, b"hello host");
        assert_eq!(v, Verdict::Delivered);
        let got = drain(&mut rx[1]);
        let (flow, ..) = match &got[..] {
            [(2, 1, RelayMessage::RoomData { peer, peer_port, port: 34197, data })] => {
                assert_eq!(*peer, alice, "the host sees the sender's room address");
                assert_eq!(data, b"hello host");
                (*peer_port, ())
            }
            other => panic!("the host should get the datagram on its room stream: {other:?}"),
        };
        assert!(FLOW_PORTS.contains(&flow));
        assert!(drain(&mut rx[0]).is_empty(), "nothing went to the sender's shard");

        // The same association is the same flow; another one is another flow.
        assert_eq!(hub.deliver_udp("key-alice", at(0, 11, 3), bob, 34197, b"again"), Verdict::Delivered);
        assert!(matches!(&drain(&mut rx[1])[..], [(_, _, RelayMessage::RoomData { peer_port, .. })] if *peer_port == flow));
        assert_eq!(hub.deliver_udp("key-alice", at(0, 11, 5), bob, 34197, b"second socket"), Verdict::Delivered);
        assert!(matches!(&drain(&mut rx[1])[..], [(_, _, RelayMessage::RoomData { peer_port, .. })] if *peer_port != flow));

        // The host answers; it reaches the association on shard 0 as UdpData from the host's room address.
        let v = hub.reply_from_host("factorio", "key-bob", bob_token, alice, flow, 34197, b"world state".to_vec());
        assert_eq!(v, Verdict::Delivered);
        match &drain(&mut rx[0])[..] {
            [(11, 3, RelayMessage::UdpData(from, data))] => {
                assert_eq!(from, &format!("{bob}:34197"));
                assert_eq!(data, b"world state");
            }
            other => panic!("the answer should reach the joiner's association: {other:?}"),
        }
    }

    #[test]
    fn what_is_not_allowed_is_dropped_and_never_goes_anywhere() {
        let (hub, mut rx) = hub_with_shards(2);
        let alice = addr_of(&hub, "factorio", "alice");
        let bob = addr_of(&hub, "factorio", "bob");
        let carol = addr_of(&hub, "other", "carol");
        let bob_token = hub.join("factorio", "key-bob", at(1, 2, 1)).unwrap();
        hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap();
        hub.join("other", "key-carol", at(1, 4, 1)).unwrap();
        for r in rx.iter_mut() {
            drain(r);
        }
        let flow_stream = at(0, 11, 3);
        let dropped = |hub: &RoomHub, key: &str, dst: Ipv4Addr, port: u16| {
            matches!(hub.deliver_udp(key, flow_stream, dst, port, b"x"), Verdict::Dropped(_))
        };

        // A port that is not listed.
        assert!(dropped(&hub, "key-alice", bob, 34198));
        assert!(dropped(&hub, "key-alice", bob, 27015), "listed for the other room only");
        // Someone who is no member of the target's room, even a member of another room.
        assert!(dropped(&hub, "key-dave", bob, 34197), "not in any room");
        assert!(dropped(&hub, "key-carol", bob, 34197), "in another room only");
        // A member who has not joined that room (alice is in "other" too, but never joined it).
        assert!(dropped(&hub, "key-alice", carol, 27015));
        // Inside the room network, but nobody's address: never NotRoom, so never forwarded.
        for ip in [Ipv4Addr::new(10, 88, 0, 1), Ipv4Addr::new(10, 88, 200, 200), Ipv4Addr::new(10, 88, 255, 255)] {
            if ip != alice && ip != bob && ip != carol {
                assert!(dropped(&hub, "key-alice", ip, 34197), "{ip} is in the room network and must not go out");
            }
        }
        // To itself.
        assert!(dropped(&hub, "key-alice", alice, 34197));
        // A host that has left.
        let t = hub.state.lock().unwrap().live[&("factorio".to_string(), "key-bob".to_string())].token;
        hub.leave("factorio", "key-bob", t);
        drain(&mut rx[0]);
        assert!(dropped(&hub, "key-alice", bob, 34197), "the host left");
        // Nothing of all this reached a shard.
        assert!(drain(&mut rx[0]).is_empty() && drain(&mut rx[1]).is_empty());
        // Outside the room network: not ours.
        assert_eq!(hub.deliver_udp("key-alice", flow_stream, Ipv4Addr::new(8, 8, 8, 8), 53, b"x"), Verdict::NotRoom);
        assert_eq!(hub.deliver_udp("key-alice", flow_stream, Ipv4Addr::new(10, 89, 0, 1), 53, b"x"), Verdict::NotRoom);

        // A reply naming a flow that does not exist, a peer of another room, or from a stale stream.
        let bob_token2 = hub.join("factorio", "key-bob", at(1, 2, 1)).unwrap();
        drain(&mut rx[0]);
        drain(&mut rx[1]);
        assert!(matches!(hub.reply_from_host("factorio", "key-bob", bob_token2, alice, 55555, 34197, vec![1]), Verdict::Dropped(_)));
        assert!(matches!(hub.reply_from_host("factorio", "key-bob", bob_token2, carol, 55555, 34197, vec![1]), Verdict::Dropped(_)));
        assert!(matches!(hub.reply_from_host("factorio", "key-bob", bob_token, alice, 55555, 34197, vec![1]), Verdict::Dropped(_)), "an old stream's token");
        assert_eq!(hub.deliver_udp("key-alice", flow_stream, bob, 34197, b"x"), Verdict::Delivered);
        let flow = match &drain(&mut rx[1])[..] {
            [(_, _, RelayMessage::RoomData { peer_port, .. })] => *peer_port,
            other => panic!("{other:?}"),
        };
        assert!(matches!(hub.reply_from_host("factorio", "key-bob", bob_token2, alice, flow, 1234, vec![1]), Verdict::Dropped(_)), "a port that is not listed");
        assert!(drain(&mut rx[0]).is_empty());
    }

    #[test]
    fn a_full_shard_queue_drops_instead_of_piling_up() {
        let (hub, mut rx) = hub_with_shards(2);
        let bob = addr_of(&hub, "factorio", "bob");
        hub.join("factorio", "key-bob", at(1, 2, 1)).unwrap();
        hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap();
        drain(&mut rx[0]);
        drain(&mut rx[1]);
        let mut delivered = 0;
        for _ in 0..MAX_PENDING * 2 {
            if hub.deliver_udp("key-alice", at(0, 11, 3), bob, 34197, b"x") == Verdict::Delivered {
                delivered += 1;
            }
        }
        assert_eq!(delivered, MAX_PENDING, "the shard that does not take them gets no more than the queue holds");
        drain(&mut rx[1]);
        assert_eq!(hub.deliver_udp("key-alice", at(0, 11, 3), bob, 34197, b"x"), Verdict::Delivered, "room again once the shard caught up");
    }

    #[test]
    fn a_reload_removes_members_and_tells_the_rest() {
        let (hub, mut rx) = hub_with_shards(2);
        hub.join("factorio", "key-bob", at(1, 2, 1)).unwrap();
        hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap();
        drain(&mut rx[0]);
        drain(&mut rx[1]);
        let mut cfg = config();
        cfg.list[0].members = vec!["alice".into()];
        hub.apply(&cfg, &keys()).unwrap();
        let bob = drain(&mut rx[1]);
        assert!(matches!(&bob[..], [(2, 1, RelayMessage::Error(m))] if m.contains("no longer a member")), "{bob:?}");
        let alice = drain(&mut rx[0]);
        assert!(alice.iter().any(|(_, _, m)| matches!(m, RelayMessage::RoomPeer { online: false, name, .. } if name == "bob")));
        assert!(alice.iter().any(|(_, _, m)| matches!(m, RelayMessage::RoomJoined { .. })));
        // A section that does not parse leaves the rooms as they were.
        let before = hub.snapshot().len();
        assert!(hub.apply_section(Some(&serde_json::json!({ "subnet": "1.2.3.0/24" })), &keys()).is_err());
        assert_eq!(hub.snapshot().len(), before);
        // No section: no rooms, and the network is nobody's again.
        hub.apply_section(None, &keys()).unwrap();
        assert!(!hub.is_enabled());
        assert!(matches!(&drain(&mut rx[0])[..], [(1, 1, RelayMessage::Error(_))]));
    }

    #[test]
    fn a_link_leaves_the_room_when_dropped() {
        let (hub, mut rx) = hub_with_shards(1);
        let hub = Arc::new(hub);
        hub.join("factorio", "key-alice", at(0, 1, 1)).unwrap();
        let token = hub.join("factorio", "key-bob", at(0, 2, 1)).unwrap();
        drain(&mut rx[0]);
        let link = RoomLink::new(hub.clone(), "factorio".into(), "key-bob".into(), token);
        assert!(hub.snapshot()[0].members.iter().all(|m| m.online));
        drop(link);
        assert!(hub.snapshot()[0].members.iter().any(|m| m.name == "bob" && !m.online));
        assert!(matches!(&drain(&mut rx[0])[..], [(1, 1, RelayMessage::RoomPeer { online: false, .. })]));
    }

    #[test]
    fn flows_reuse_ports_per_stream_and_make_room_when_full() {
        let mut flows = Flows::default();
        let now = Instant::now();
        let a = flows.port_for(at(0, 1, 1), now).unwrap();
        assert_eq!(flows.port_for(at(0, 1, 1), now), Some(a));
        assert_eq!(flows.stream_of(a), Some(at(0, 1, 1)));
        for i in 0..MAX_FLOWS as u32 - 1 {
            assert!(flows.port_for(at(0, 2, i), now).is_some());
        }
        assert_eq!(flows.port_for(at(0, 3, 0), now), None, "full of busy flows");
        let later = now + FLOW_IDLE + Duration::from_secs(1);
        let fresh = flows.port_for(at(0, 3, 0), later).unwrap();
        assert!(flows.stream_of(fresh).is_some());
        assert_eq!(flows.stream_of(a), None, "an idle flow is let go");
    }
}
