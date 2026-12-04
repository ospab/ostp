//! Rooms: a private IPv4 network between chosen users of one server.
//!
//! Two friends who play a game that has no server of its own (one hosts it on
//! their computer, the other joins) used to need a virtual LAN program. A
//! room is that, built from what OSTP already has: every member is connected
//! to this server, the server gives each member an address in the room
//! network (`10.88.0.0/16` by default), and an IP packet a member sends to
//! another member's room address is passed on, inside the tunnels, to that
//! member. Whole packets: TCP, UDP, ICMP, whatever the programs speak.
//!
//! Nothing is on by itself. A room exists because the owner wrote it into the
//! `rooms` section, or (only if the owner set `rooms.user_rooms`) because a
//! user made one. A member's client joins only when its user asks, and
//! nothing opens a port: everything rides on the sessions already there.
//!
//! How a packet travels:
//!
//! * The sender's client takes it from its TUN (its destination is in the room
//!   network) and sends it as a `RoomPacket` datagram on its room stream.
//! * The server accepts it only if the sender has joined, the source address
//!   is exactly the sender's room address, the destination is a member of the
//!   same room that has joined, it is IPv4 unicast (broadcast and multicast
//!   are dropped), it fits the MTU and passes the room's port filter. Anything
//!   else is dropped. The room network never leaves the server for the
//!   internet (`TargetPolicy`).
//! * The packet is handed to the destination's shard through its control
//!   queue (two members may be served by different shards) and sent on the
//!   destination's room stream; its client writes it into its TUN.
//!
//! The hub (this file) holds no stream, only where each member's room stream
//! is. Memberships of rooms made by users live in a state file next to the
//! config (`rooms.json`, password hashes only, never a password).

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use portable_atomic::AtomicU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use ostp_core::relay::RelayMessage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::UnboundedSender;

use crate::api::UserMeta;
use crate::shards::Control;

/// The room network unless the owner picks another.
pub const DEFAULT_SUBNET: &str = "10.88.0.0/16";
/// The largest IP packet between members, bytes.
pub const ROOM_MTU: usize = 1400;
/// The longest room name and display name, in characters.
pub const NAME_MAX: usize = 32;
pub const NICK_MAX: usize = 24;

/// Deliveries waiting in one member's shard queue; past this a packet is
/// dropped, as a datagram may, instead of piling up behind a slow shard.
const MAX_PENDING: usize = 512;
/// Pieces of a JSON document sent on a room stream fit this many bytes.
const EVENT_PIECE: usize = 1000;
/// The state file's name, next to the config.
pub const STATE_FILE: &str = "rooms.json";
/// The file the CLI leaves admin requests in for a running server.
pub const REQUESTS_FILE: &str = "rooms-requests.jsonl";

// ── Configuration ────────────────────────────────────────────────────────────

/// Limits of rooms made by users (and of any room's traffic). Every field has
/// a default; `rooms.limits` overrides some.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct RoomLimits {
    /// Shortest password of a room made by a user, characters.
    pub min_password: usize,
    /// Rooms one key may have created at once.
    pub max_rooms_per_key: usize,
    /// Members of one room.
    pub max_members: usize,
    /// Rooms made by users on the server.
    pub max_rooms: usize,
    /// Failed joins (and creations) per minute, per key and per room name,
    /// before a lockout starts. The lockout doubles with every repeat.
    pub join_attempts_per_minute: u32,
    /// The first lockout, seconds (at most an hour however often it doubles).
    pub lockout_seconds: u64,
    /// A room of a user with nobody connected for this long is deleted, hours.
    pub idle_ttl_hours: u64,
    /// One member's room traffic: packets and bytes per second.
    pub packets_per_second: u32,
    pub bytes_per_second: u64,
    /// PBKDF2 iterations for new room passwords (see `password`).
    pub password_iterations: u32,
}

impl Default for RoomLimits {
    fn default() -> Self {
        Self {
            min_password: 8,
            max_rooms_per_key: 3,
            max_members: 16,
            max_rooms: 100,
            join_attempts_per_minute: 5,
            lockout_seconds: 60,
            idle_ttl_hours: 24,
            packets_per_second: 2000,
            bytes_per_second: 4 << 20,
            password_iterations: 300_000,
        }
    }
}

impl RoomLimits {
    fn validate(&self) -> Result<(), String> {
        let bad = |what: &str| Err(format!("rooms.limits: {what}"));
        if !(4..=128).contains(&self.min_password) {
            return bad("min_password must be from 4 to 128");
        }
        if self.max_members < 2 || self.max_members > 1024 {
            return bad("max_members must be from 2 to 1024");
        }
        if self.max_rooms_per_key == 0 || self.max_rooms == 0 {
            return bad("max_rooms_per_key and max_rooms must be at least 1");
        }
        if self.join_attempts_per_minute == 0 || self.lockout_seconds == 0 || self.idle_ttl_hours == 0 {
            return bad("join_attempts_per_minute, lockout_seconds and idle_ttl_hours must be at least 1");
        }
        if self.packets_per_second == 0 || self.bytes_per_second < 1024 {
            return bad("packets_per_second must be at least 1 and bytes_per_second at least 1024");
        }
        if !(1000..=10_000_000).contains(&self.password_iterations) {
            return bad("password_iterations must be from 1000 to 10000000");
        }
        Ok(())
    }
}

/// The `rooms` section of the server config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoomsConfig {
    /// The room network, `a.b.c.d/p` (p from 8 to 24), inside a private range.
    #[serde(default = "default_subnet")]
    pub subnet: String,
    /// Rooms of the owner. Rooms made by users are not here.
    #[serde(default)]
    pub list: Vec<RoomConfig>,
    /// Any client with a valid key may make rooms and join them with a password.
    #[serde(default)]
    pub user_rooms: bool,
    /// Users (name or sub_id) who may do nothing with rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banned: Vec<String>,
    #[serde(default)]
    pub limits: RoomLimits,
}

fn default_subnet() -> String {
    DEFAULT_SUBNET.to_string()
}

impl Default for RoomsConfig {
    fn default() -> Self {
        Self { subnet: default_subnet(), list: Vec::new(), user_rooms: false, banned: Vec::new(), limits: RoomLimits::default() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoomConfig {
    pub name: String,
    /// Who may join without a password: the `name` or the `sub_id` of a user
    /// in `access_keys`.
    #[serde(default)]
    pub members: Vec<String>,
    /// What may pass between members, as `udp/34197`, `tcp/25565`, `icmp`.
    /// Empty: no filter, everything passes (ICMP included).
    #[serde(default)]
    pub ports: Vec<String>,
    /// A salted hash (`ostp rooms password`): anyone with a valid key who
    /// knows the password may join. Absent: only `members`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Shown in every user's room list (a room with a password is joined by
    /// name and password either way).
    #[serde(default)]
    pub listed: bool,
}

/// Whether a user (by its `name` and `sub_id`) is what a `members` entry names.
pub fn member_matches(id: &str, name: Option<&str>, sub_id: Option<&str>) -> bool {
    !id.is_empty() && (name == Some(id) || sub_id == Some(id))
}

/// One rule of a port filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Icmp,
    Udp(u16),
    Tcp(u16),
}

pub fn parse_rule(text: &str) -> Result<Rule, String> {
    let t = text.trim().to_ascii_lowercase();
    if t == "icmp" {
        return Ok(Rule::Icmp);
    }
    let (proto, number) = t.split_once('/').ok_or_else(|| format!("\"{text}\": write it as udp/34197, tcp/25565 or icmp"))?;
    let port = match number.parse::<u16>() {
        Ok(p) if p != 0 => p,
        _ => return Err(format!("\"{text}\": the port must be a number from 1 to 65535")),
    };
    match proto {
        "udp" => Ok(Rule::Udp(port)),
        "tcp" => Ok(Rule::Tcp(port)),
        _ => Err(format!("\"{text}\": the protocol must be udp, tcp or icmp")),
    }
}

/// A room's port filter. Empty is off: every IPv4 packet between members
/// passes. Otherwise a TCP or UDP packet passes when its source or its
/// destination port is listed (the answer of a listed service has the listed
/// port as its source), an ICMP one when `icmp` is listed; anything else, and
/// any fragment, is dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter(Vec<Rule>);

impl Filter {
    pub fn parse(rules: &[String]) -> Result<Self, String> {
        rules.iter().map(|r| parse_rule(r)).collect::<Result<Vec<_>, _>>().map(Filter)
    }

    pub fn is_off(&self) -> bool {
        self.0.is_empty()
    }

    pub fn names(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|r| match r {
                Rule::Icmp => "icmp".to_string(),
                Rule::Udp(p) => format!("udp/{p}"),
                Rule::Tcp(p) => format!("tcp/{p}"),
            })
            .collect()
    }

    /// `packet` is a checked IPv4 packet (see `check_packet`).
    pub fn allows(&self, packet: &[u8]) -> bool {
        if self.is_off() {
            return true;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        let fragment = packet[6] & 0x3f != 0 || packet[7] != 0;
        if fragment {
            return false;
        }
        match packet[9] {
            1 => self.0.contains(&Rule::Icmp),
            6 | 17 => {
                if packet.len() < ihl + 4 {
                    return false;
                }
                let src = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                let dst = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                let tcp = packet[9] == 6;
                let rule = |p: u16| if tcp { Rule::Tcp(p) } else { Rule::Udp(p) };
                self.0.contains(&rule(src)) || self.0.contains(&rule(dst))
            }
            _ => false,
        }
    }
}

/// A room name made by a user, or a display name: trimmed by the caller,
/// letters, digits, space, `-` and `_`.
fn clean_chars(text: &str, max: usize) -> bool {
    let n = text.chars().count();
    n >= 1 && n <= max && !text.starts_with(' ') && !text.ends_with(' ') && text.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
}

/// A room name made by a user: 1 to 32 characters.
pub fn valid_room_name(name: &str) -> bool {
    clean_chars(name, NAME_MAX)
}

/// A display name: 1 to 24 characters, the same charset.
pub fn valid_nick(nick: &str) -> bool {
    clean_chars(nick, NICK_MAX)
}

/// The names of the owner's rooms may also hold a dot.
fn valid_admin_name(name: &str) -> bool {
    let n = name.chars().count();
    n >= 1 && n <= NAME_MAX && name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')) && name.trim() == name
}

/// A room's name for a log line: not in `strict` mode.
pub fn shown(name: &str) -> String {
    if ostp_core::logpriv::privacy() == ostp_core::logpriv::Privacy::Strict {
        "<room>".to_string()
    } else {
        format!("\"{name}\"")
    }
}

fn lname(name: &str) -> String {
    name.to_lowercase()
}

impl RoomsConfig {
    /// What the section may not say. Checked when the owner changes it (CLI,
    /// panel) and when the server reads it.
    pub fn validate(&self) -> Result<(), String> {
        Subnet::parse(&self.subnet)?;
        self.limits.validate()?;
        let mut names = HashSet::new();
        for room in &self.list {
            if !valid_admin_name(&room.name) {
                return Err(format!("room name \"{}\": use 1 to {NAME_MAX} letters, digits, space, - _ .", room.name));
            }
            if !names.insert(lname(&room.name)) {
                return Err(format!("room \"{}\" is listed twice (names are not case sensitive)", room.name));
            }
            if room.ports.len() > 32 {
                return Err(format!("room \"{}\" lists more than 32 ports", room.name));
            }
            Filter::parse(&room.ports).map_err(|e| format!("room \"{}\": port {e}", room.name))?;
            if let Some(p) = &room.password {
                if !crate::password::is_hash(p) {
                    return Err(format!("room \"{}\": the password must be a hash made by `ostp rooms password`", room.name));
                }
            }
            let mut members = HashSet::new();
            for m in &room.members {
                if m.is_empty() || m.chars().count() > 128 {
                    return Err(format!("room \"{}\": a member must be a user name or sub_id", room.name));
                }
                if !members.insert(m.as_str()) {
                    return Err(format!("room \"{}\": member \"{m}\" is listed twice", room.name));
                }
            }
        }
        for b in &self.banned {
            if b.is_empty() {
                return Err("rooms.banned: an entry must be a user name or sub_id".to_string());
            }
        }
        Ok(())
    }

    /// The section of a parsed config file; absent or null is "no rooms".
    pub fn from_value(section: Option<&Value>) -> Result<Self, String> {
        match section {
            None | Some(Value::Null) => Ok(Self::default()),
            Some(v) => {
                let cfg: Self = serde_json::from_value(v.clone()).map_err(|e| format!("the rooms section does not parse: {e}"))?;
                cfg.validate()?;
                Ok(cfg)
            }
        }
    }

    fn room_mut(&mut self, name: &str) -> Result<&mut RoomConfig, String> {
        let ln = lname(name);
        self.list.iter_mut().find(|r| lname(&r.name) == ln).ok_or_else(|| format!("no room \"{name}\""))
    }

    /// Adds a room. Validated by the caller.
    pub fn add_room(&mut self, name: &str, ports: Vec<String>, members: Vec<String>, password: Option<String>, listed: bool) -> Result<(), String> {
        if self.list.iter().any(|r| lname(&r.name) == lname(name)) {
            return Err(format!("room \"{name}\" exists already"));
        }
        self.list.push(RoomConfig { name: name.to_string(), members, ports, password, listed });
        Ok(())
    }

    pub fn remove_room(&mut self, name: &str) -> Result<(), String> {
        let ln = lname(name);
        let before = self.list.len();
        self.list.retain(|r| lname(&r.name) != ln);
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

    pub fn set_password(&mut self, room: &str, hash: Option<String>) -> Result<(), String> {
        self.room_mut(room)?.password = hash;
        Ok(())
    }

    pub fn set_listed(&mut self, room: &str, listed: bool) -> Result<(), String> {
        self.room_mut(room)?.listed = listed;
        Ok(())
    }

    pub fn ban(&mut self, user: &str) -> Result<(), String> {
        if self.banned.iter().any(|b| b == user) {
            return Err(format!("\"{user}\" is banned from rooms already"));
        }
        self.banned.push(user.to_string());
        Ok(())
    }

    pub fn unban(&mut self, user: &str) -> Result<(), String> {
        let before = self.banned.len();
        self.banned.retain(|b| b != user);
        if self.banned.len() == before {
            return Err(format!("\"{user}\" is not banned from rooms"));
        }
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
        let (ip, bits) = text.trim().split_once('/').ok_or_else(|| format!("subnet \"{text}\": write it as 10.88.0.0/16"))?;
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

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net | !Self::mask(self.prefix))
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

/// The first free address from the one the parts hash to; `None` when the
/// network is full.
fn alloc(subnet: &Subnet, taken: &HashSet<Ipv4Addr>, parts: &[&str]) -> Option<Ipv4Addr> {
    let cap = subnet.hosts();
    let start = (fnv1a(parts) % u64::from(cap)) as u32;
    (0..cap).map(|i| subnet.host((start + i) % cap)).find(|a| !taken.contains(a))
}

/// What identifies a key in the state file and the hub: not the key.
pub fn key_id(key: &str) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ── An IP packet, checked ────────────────────────────────────────────────────

/// Why a packet is not passed (for the debug log), or its destination.
fn check_packet(packet: &[u8], src: Ipv4Addr, subnet: &Subnet) -> Result<Ipv4Addr, &'static str> {
    if packet.len() > ROOM_MTU {
        return Err("larger than the room MTU");
    }
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err("not an IPv4 packet");
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total < ihl || total > packet.len() {
        return Err("a malformed IPv4 header");
    }
    if Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]) != src {
        return Err("the source is not the sender's room address");
    }
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if dst.is_broadcast() || dst == subnet.broadcast() {
        return Err("broadcast is not passed");
    }
    if dst.is_multicast() {
        return Err("multicast is not passed");
    }
    if !subnet.contains(dst) {
        return Err("the destination is not in the room network");
    }
    if packet[8] == 0 {
        return Err("the TTL is 0");
    }
    Ok(dst)
}

// ── Rooms ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// In the config.
    Admin,
    /// Made by a user.
    User,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub key_id: String,
    /// The display name the member joined with; empty until it first joins.
    pub name: String,
    pub addr: Ipv4Addr,
    /// The config entry that named the user, for the owner's members; empty
    /// for one who joined with a password.
    pub entry: String,
}

impl Member {
    fn fixed(&self) -> bool {
        !self.entry.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Room {
    pub name: String,
    pub origin: Origin,
    pub password: Option<String>,
    pub listed: bool,
    pub creator: Option<String>,
    pub filter: Filter,
    pub members: Vec<Member>,
    pub created: u64,
    pub last_active: u64,
}

impl Room {
    fn lname(&self) -> String {
        lname(&self.name)
    }

    fn member(&self, kid: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.key_id == kid)
    }
}

// ── Stored state ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredMember {
    id: String,
    name: String,
    addr: Ipv4Addr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRoom {
    name: String,
    /// A salted hash, never a password.
    password: String,
    listed: bool,
    creator: Option<String>,
    created: u64,
    last_active: u64,
    members: Vec<StoredMember>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredState {
    #[serde(default)]
    rooms: Vec<StoredRoom>,
    /// Members of the owner's rooms who joined with a password, by room.
    #[serde(default)]
    members: HashMap<String, Vec<StoredMember>>,
}

fn to_stored(m: &Member) -> StoredMember {
    StoredMember { id: m.key_id.clone(), name: m.name.clone(), addr: m.addr }
}

fn from_stored(m: &StoredMember) -> Member {
    Member { key_id: m.id.clone(), name: m.name.clone(), addr: m.addr, entry: String::new() }
}

// ── Failed attempts ──────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct Attempt {
    fails: Vec<u64>,
    locked_until: u64,
    strikes: u32,
    last: u64,
}

/// Failed joins and creations, by key and by room name. A lockout starts when
/// `limit` failures fall within a minute and doubles with each repeat.
#[derive(Debug, Default)]
struct Limiter {
    map: HashMap<String, Attempt>,
}

impl Limiter {
    /// Seconds left of a lockout of any of `ids`.
    fn locked(&self, ids: &[&str], now: u64) -> Option<u64> {
        ids.iter().filter_map(|id| self.map.get(*id)).filter(|a| a.locked_until > now).map(|a| a.locked_until - now).max()
    }

    fn fail(&mut self, id: &str, now: u64, limits: &RoomLimits) {
        if self.map.len() > 10_000 {
            self.map.retain(|_, a| a.locked_until > now || now.saturating_sub(a.last) < 3600);
        }
        let a = self.map.entry(id.to_string()).or_default();
        // A quiet hour forgives the strikes.
        if now.saturating_sub(a.last) > 3600 && a.locked_until <= now {
            a.strikes = 0;
        }
        a.last = now;
        a.fails.retain(|t| now.saturating_sub(*t) < 60);
        a.fails.push(now);
        if a.fails.len() as u32 >= limits.join_attempts_per_minute {
            let shift = a.strikes.min(16);
            let secs = limits.lockout_seconds.saturating_mul(1u64 << shift).min(3600);
            a.locked_until = now + secs;
            a.strikes += 1;
            a.fails.clear();
        }
    }

    fn ok(&mut self, id: &str) {
        if let Some(a) = self.map.get_mut(id) {
            a.fails.clear();
        }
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
    /// The stream is over after this message: the shard closes it.
    pub end: bool,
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
    fn push(&mut self, to: &Target, msg: RelayMessage, end: bool) {
        to.pending.fetch_add(1, Ordering::Relaxed);
        self.0.push((to.at.shard, RoomDelivery { session_id: to.at.session_id, stream_id: to.at.stream_id, msg, end, pending: to.pending.clone() }));
    }

    /// A JSON document, in as many pieces as fit a datagram.
    fn event(&mut self, to: &Target, doc: &Value, end: bool) {
        let bytes = serde_json::to_vec(doc).unwrap_or_default();
        let pieces = ostp_core::relay::room_event_messages(&bytes, EVENT_PIECE);
        let last = pieces.len().saturating_sub(1);
        for (i, p) in pieces.into_iter().enumerate() {
            self.push(to, p, end && i == last);
        }
    }
}

/// A member's allowance of packets and bytes.
struct Bucket {
    packets: f64,
    bytes: f64,
    at: Instant,
}

impl Bucket {
    fn new(limits: &RoomLimits, now: Instant) -> Self {
        Self { packets: f64::from(limits.packets_per_second), bytes: limits.bytes_per_second as f64, at: now }
    }

    fn allow(&mut self, limits: &RoomLimits, now: Instant, len: usize) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        let (pps, bps) = (f64::from(limits.packets_per_second), limits.bytes_per_second as f64);
        self.packets = (self.packets + dt * pps).min(pps);
        self.bytes = (self.bytes + dt * bps).min(bps);
        if self.packets < 1.0 || self.bytes < len as f64 {
            return false;
        }
        self.packets -= 1.0;
        self.bytes -= len as f64;
        true
    }
}

struct Live {
    token: u64,
    target: Target,
    bucket: Bucket,
}

/// A refusal, with a code an app can act on and words for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomError {
    pub code: &'static str,
    pub message: String,
}

fn err(code: &'static str, message: impl Into<String>) -> RoomError {
    RoomError { code, message: message.into() }
}

impl std::fmt::Display for RoomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn disabled() -> RoomError {
    err("rooms_disabled", "rooms are disabled for this key")
}

fn denied() -> RoomError {
    err("denied", "there is no such room, or the password is wrong")
}

struct HubState {
    cfg: RoomsConfig,
    subnet: Subnet,
    banned: HashSet<String>,
    rooms: Vec<Room>,
    /// Members of the owner's rooms who joined with a password, until the
    /// room is applied (they are read before the config).
    stash: HashMap<String, Vec<Member>>,
    by_addr: HashMap<Ipv4Addr, (String, String)>,
    live: HashMap<(String, String), Live>,
    limiter: Limiter,
    next_token: u64,
    store: Option<PathBuf>,
}

impl HubState {
    fn enabled(&self) -> bool {
        !self.cfg.list.is_empty() || self.cfg.user_rooms
    }

    fn find(&self, ln: &str) -> Option<usize> {
        self.rooms.iter().position(|r| r.lname() == ln)
    }

    fn reindex(&mut self) {
        self.by_addr.clear();
        for r in &self.rooms {
            for m in &r.members {
                self.by_addr.insert(m.addr, (r.lname(), m.key_id.clone()));
            }
        }
    }

    fn live_room_of(&self, kid: &str) -> Option<String> {
        self.live.keys().find(|(_, k)| k == kid).map(|(r, _)| r.clone())
    }

    fn online(&self, room: &Room, kid: &str) -> bool {
        self.live.contains_key(&(room.lname(), kid.to_string()))
    }

    fn taken(&self) -> HashSet<Ipv4Addr> {
        self.rooms.iter().flat_map(|r| r.members.iter().map(|m| m.addr)).collect()
    }

    fn members_json(&self, room: &Room) -> Vec<Value> {
        room.members.iter().map(|m| json!({ "addr": m.addr.to_string(), "name": m.name, "online": self.online(room, &m.key_id) })).collect()
    }

    /// What a member is told when it is in: its address, the room, the others.
    fn joined_doc(&self, room: &Room, me: &Member, req_id: Option<u64>) -> Value {
        json!({
            "ev": "joined",
            "id": req_id,
            "room": room.name,
            "addr": me.addr.to_string(),
            "prefix": self.subnet.prefix(),
            "me": me.name,
            "creator": room.creator.as_deref() == Some(me.key_id.as_str()),
            "listed": room.listed,
            "has_password": room.password.is_some(),
            "ports": room.filter.names(),
            "mtu": ROOM_MTU,
            "members": self.members_json(room),
        })
    }

    fn save(&self) {
        let Some(path) = &self.store else { return };
        let mut state = StoredState::default();
        for r in &self.rooms {
            match (r.origin, &r.password) {
                (Origin::User, Some(pw)) => state.rooms.push(StoredRoom {
                    name: r.name.clone(),
                    password: pw.clone(),
                    listed: r.listed,
                    creator: r.creator.clone(),
                    created: r.created,
                    last_active: r.last_active,
                    members: r.members.iter().map(to_stored).collect(),
                }),
                (Origin::Admin, _) => {
                    let dynamic: Vec<StoredMember> = r.members.iter().filter(|m| !m.fixed()).map(to_stored).collect();
                    if !dynamic.is_empty() {
                        state.members.insert(r.name.clone(), dynamic);
                    }
                }
                _ => {}
            }
        }
        for (name, ms) in &self.stash {
            state.members.entry(name.clone()).or_insert_with(|| ms.iter().map(to_stored).collect());
        }
        let write = || -> std::io::Result<()> {
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_vec_pretty(&state).map_err(std::io::Error::other)?)?;
            std::fs::rename(&tmp, path)
        };
        if let Err(e) = write() {
            tracing::error!("rooms: the state could not be saved: {e}");
        }
    }
}

/// What became of a packet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Delivered,
    /// Dropped, and why (for the debug log). Never forwarded anywhere.
    Dropped(&'static str),
}

/// What a join needs before it may go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// Nothing more is asked: a member, or an open room.
    Open,
    /// The password must match this hash (verify it off the packet loop).
    Password { hash: String, listed: bool },
}

/// What the joiner proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    None,
    /// The password matched this hash.
    Hash(String),
}

/// The rooms of this server and who is in them right now. One per server,
/// shared by every shard through the `Router`.
pub struct RoomHub {
    state: Mutex<HubState>,
    controls: OnceLock<Vec<UnboundedSender<Control>>>,
    /// The room network in one word, 0 while rooms are off: what every
    /// connection and datagram is asked about, so it takes no lock.
    network: AtomicU64,
}

fn pack_network(subnet: &Subnet, on: bool) -> u64 {
    if !on {
        return 0;
    }
    (1 << 63) | (u64::from(u32::from(subnet.network())) << 8) | u64::from(subnet.prefix())
}

impl Default for RoomHub {
    fn default() -> Self {
        Self::new(None)
    }
}

/// What the panel, the CLI and the API show of one room.
#[derive(Debug, Clone, Serialize)]
pub struct RoomView {
    pub name: String,
    pub origin: &'static str,
    pub listed: bool,
    pub has_password: bool,
    pub creator: Option<String>,
    pub ports: Vec<String>,
    pub idle_hours: Option<u64>,
    pub members: Vec<MemberView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemberView {
    pub name: String,
    pub address: String,
    pub online: bool,
    /// The config entry, for the owner's members.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub entry: String,
}

impl RoomHub {
    /// A hub that keeps the rooms of users in `store` (none: in memory only).
    pub fn new(store: Option<PathBuf>) -> Self {
        let subnet = Subnet::parse(DEFAULT_SUBNET).expect("the default subnet is valid");
        let mut state = HubState {
            cfg: RoomsConfig::default(),
            subnet,
            banned: HashSet::new(),
            rooms: Vec::new(),
            stash: HashMap::new(),
            by_addr: HashMap::new(),
            live: HashMap::new(),
            limiter: Limiter::default(),
            next_token: 0,
            store: store.clone(),
        };
        if let Some(path) = &store {
            match std::fs::read(path) {
                Ok(bytes) => match serde_json::from_slice::<StoredState>(&bytes) {
                    Ok(stored) => {
                        for r in stored.rooms {
                            state.rooms.push(Room {
                                name: r.name,
                                origin: Origin::User,
                                password: Some(r.password),
                                listed: r.listed,
                                creator: r.creator,
                                filter: Filter::default(),
                                members: r.members.iter().map(from_stored).collect(),
                                created: r.created,
                                last_active: r.last_active,
                            });
                        }
                        state.stash = stored.members.iter().map(|(k, v)| (k.clone(), v.iter().map(from_stored).collect())).collect();
                        state.reindex();
                    }
                    Err(e) => tracing::error!("rooms: {} does not parse, starting without it: {e}", path.display()),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::error!("rooms: {} cannot be read: {e}", path.display()),
            }
        }
        Self { state: Mutex::new(state), controls: OnceLock::new(), network: AtomicU64::new(0) }
    }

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

    /// Whether rooms exist on this server at all (the owner's, or users').
    /// Without them the server treats the room network like any other address
    /// and a client's rooms bit is not answered.
    pub fn is_enabled(&self) -> bool {
        self.network.load(Ordering::Relaxed) != 0
    }

    /// The room network, while rooms are on: closed to every other way out of
    /// this server (`TargetPolicy`).
    pub fn closed_network(&self) -> Option<(Ipv4Addr, u8)> {
        let word = self.network.load(Ordering::Relaxed);
        (word != 0).then(|| (Ipv4Addr::from(((word >> 8) & 0xffff_ffff) as u32), (word & 0xff) as u8))
    }

    /// Whether `ip` is in the room network (and rooms are on).
    pub(crate) fn in_network(&self, ip: Ipv4Addr) -> bool {
        match self.closed_network() {
            Some((net, prefix)) => u32::from(ip) & (u32::MAX << (32 - u32::from(prefix))) == u32::from(net),
            None => false,
        }
    }

    /// The `rooms` key of a session's server info: whether this key has rooms
    /// here. Said inside the tunnel only.
    pub fn info_for(&self, key: &str) -> Value {
        let kid = key_id(key);
        let st = self.lock();
        let banned = st.banned.contains(&kid);
        let available = !banned
            && (st.cfg.user_rooms
                || st.rooms.iter().any(|r| r.origin == Origin::Admin && (r.password.is_some() || r.listed || r.member(&kid).is_some())));
        if !available {
            return json!({ "available": false });
        }
        json!({
            "available": true,
            "user_rooms": st.cfg.user_rooms,
            "min_password": st.cfg.limits.min_password,
            "name_max": NAME_MAX,
            "nick_max": NICK_MAX,
        })
    }

    /// Reads the `rooms` section of a parsed config against the users and
    /// applies it. A section that is wrong leaves the rooms as they were.
    /// Returns what could not be resolved, for the log.
    pub fn apply_section(&self, section: Option<&Value>, keys: &HashMap<String, UserMeta>) -> Result<Vec<String>, String> {
        let cfg = RoomsConfig::from_value(section)?;
        self.apply(&cfg, keys)
    }

    pub fn apply(&self, cfg: &RoomsConfig, keys: &HashMap<String, UserMeta>) -> Result<Vec<String>, String> {
        cfg.validate()?;
        let subnet = Subnet::parse(&cfg.subnet)?;
        let mut warnings = Vec::new();

        // Users who may do nothing with rooms.
        let mut banned = HashSet::new();
        for entry in &cfg.banned {
            let hits: Vec<&String> = keys.iter().filter(|(_, m)| member_matches(entry, m.name.as_deref(), m.sub_id.as_deref())).map(|(k, _)| k).collect();
            if hits.is_empty() {
                warnings.push(format!("banned: \"{entry}\" is no user of this server"));
            }
            if hits.len() > 1 {
                warnings.push(format!("banned: more than one user is called \"{entry}\", all of them are banned"));
            }
            banned.extend(hits.into_iter().map(|k| key_id(k)));
        }

        // Who the owner's members are.
        let mut resolved: Vec<Vec<(String, String)>> = Vec::new(); // per room: (entry, key_id)
        for room in &cfg.list {
            let mut seen = HashSet::new();
            let mut list = Vec::new();
            for id in &room.members {
                let hits: Vec<&String> = keys.iter().filter(|(_, m)| member_matches(id, m.name.as_deref(), m.sub_id.as_deref())).map(|(k, _)| k).collect();
                match hits.as_slice() {
                    [] => warnings.push(format!("room \"{}\": \"{id}\" is no user of this server, skipped", room.name)),
                    [key] => {
                        let kid = key_id(key);
                        if seen.insert(kid.clone()) {
                            list.push((id.clone(), kid));
                        }
                    }
                    _ => warnings.push(format!("room \"{}\": more than one user is called \"{id}\", skipped", room.name)),
                }
            }
            resolved.push(list);
        }

        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            let old = std::mem::take(&mut st.rooms);
            let mut stash = std::mem::take(&mut st.stash);
            let was_user: HashSet<String> = old.iter().filter(|r| r.origin == Origin::User).map(|r| r.lname()).collect();
            let mut rooms: Vec<Room> = Vec::new();
            let mut taken: HashSet<Ipv4Addr> = HashSet::new();
            let mut dropped_user = false;

            // Rooms of users stay while the owner allows them.
            for r in old.iter().filter(|r| r.origin == Origin::User) {
                if cfg.user_rooms {
                    let mut r = r.clone();
                    r.members.retain(|m| !banned.contains(&m.key_id));
                    taken.extend(r.members.iter().map(|m| m.addr));
                    rooms.push(r);
                } else {
                    dropped_user = true;
                }
            }
            if dropped_user {
                tracing::info!("rooms: rooms made by users are turned off, {} removed", was_user.len());
            }

            // The owner's rooms, with who joined them by password.
            let mut dynamic: Vec<Vec<Member>> = Vec::new();
            for rc in &cfg.list {
                let ln = lname(&rc.name);
                let prev = old.iter().find(|r| r.origin == Origin::Admin && r.lname() == ln);
                let mut dynm: Vec<Member> = match prev {
                    Some(p) => p.members.iter().filter(|m| !m.fixed()).cloned().collect(),
                    None => stash.remove(&rc.name).or_else(|| stash.remove(&ln)).unwrap_or_default(),
                };
                dynm.retain(|m| !banned.contains(&m.key_id));
                taken.extend(dynm.iter().map(|m| m.addr));
                dynamic.push(dynm);
            }
            let mut order: Vec<usize> = (0..cfg.list.len()).collect();
            order.sort_by_key(|&i| lname(&cfg.list[i].name));
            let mut built: HashMap<usize, Room> = HashMap::new();
            for i in order {
                let rc = &cfg.list[i];
                let ln = lname(&rc.name);
                let prev = old.iter().find(|r| r.origin == Origin::Admin && r.lname() == ln);
                let mut members: Vec<Member> = Vec::new();
                let mut by_entry = resolved[i].clone();
                by_entry.sort();
                for (entry, kid) in by_entry {
                    // The owner's entry wins over an earlier password join.
                    dynamic[i].retain(|m| m.key_id != kid);
                    let name = prev.and_then(|p| p.member(&kid)).map(|m| m.name.clone()).unwrap_or_default();
                    // A member keeps its address; a new one gets the one its entry hashes to.
                    let addr = match prev.and_then(|p| p.member(&kid)).filter(|m| m.fixed()) {
                        Some(m) if !taken.contains(&m.addr) => Some(m.addr),
                        _ => alloc(&subnet, &taken, &[&rc.name, &entry]),
                    };
                    match addr {
                        Some(addr) => {
                            taken.insert(addr);
                            members.push(Member { key_id: kid, name, addr, entry });
                        }
                        None => warnings.push(format!("room \"{}\": the room network is full, \"{entry}\" skipped", rc.name)),
                    }
                }
                members.extend(std::mem::take(&mut dynamic[i]));
                let filter = Filter::parse(&rc.ports)?;
                let (created, last_active) = prev.map(|p| (p.created, p.last_active)).unwrap_or((now_secs(), now_secs()));
                built.insert(
                    i,
                    Room { name: rc.name.clone(), origin: Origin::Admin, password: rc.password.clone(), listed: rc.listed, creator: None, filter, members, created, last_active },
                );
            }
            for i in 0..cfg.list.len() {
                if let Some(r) = built.remove(&i) {
                    rooms.push(r);
                }
            }
            // A room of the owner takes a name a user's room had: the user's goes.
            let mut seen = HashSet::new();
            rooms.sort_by_key(|r| (r.origin == Origin::User, r.lname()));
            rooms.retain(|r| seen.insert(r.lname()));
            if rooms.iter().filter(|r| r.origin == Origin::User).count() > cfg.limits.max_rooms {
                warnings.push("more rooms made by users than rooms.limits.max_rooms: nothing new can be made until some are gone".to_string());
            }

            let on = cfg.user_rooms || !cfg.list.is_empty();
            st.cfg = cfg.clone();
            st.subnet = subnet;
            st.banned = banned.clone();
            st.rooms = rooms;
            st.stash = stash;
            st.reindex();
            self.network.store(pack_network(&subnet, on), Ordering::Relaxed);

            // Members that may no longer be here are told and let go.
            let live_keys: Vec<(String, String)> = st.live.keys().cloned().collect();
            let mut changed_rooms: HashSet<String> = HashSet::new();
            for (ln, kid) in live_keys {
                let why = if banned.contains(&kid) {
                    Some("rooms are disabled for this key".to_string())
                } else {
                    match st.find(&ln) {
                        None if was_user.contains(&ln) && !cfg.user_rooms => Some("rooms made by users are turned off on this server".to_string()),
                        None => Some("this room no longer exists".to_string()),
                        Some(i) if st.rooms[i].member(&kid).is_none() => Some("you are no longer a member of this room".to_string()),
                        Some(_) => None,
                    }
                };
                if let Some(why) = why {
                    if let Some(live) = st.live.remove(&(ln.clone(), kid)) {
                        out.event(&live.target, &json!({ "ev": "ended", "room": ln, "message": why }), true);
                    }
                    changed_rooms.insert(ln);
                }
            }
            // Members that are still here see the room as it is now.
            let viewers: Vec<(String, String)> = st.live.keys().cloned().collect();
            for (ln, kid) in viewers {
                let Some(i) = st.find(&ln) else { continue };
                let room = &st.rooms[i];
                let Some(me) = room.member(&kid) else { continue };
                if let Some(live) = st.live.get(&(ln.clone(), kid.clone())) {
                    out.event(&live.target, &st.joined_doc(room, me, None), false);
                }
            }
            st.save();
        }
        self.flush(out);
        Ok(warnings)
    }

    // ── What a client asks ───────────────────────────────────────────────

    fn check_user(st: &HubState, kid: &str) -> Result<(), RoomError> {
        if st.banned.contains(kid) {
            return Err(disabled());
        }
        if !st.enabled() {
            return Err(err("no_rooms", "this server has no rooms"));
        }
        Ok(())
    }

    /// The rooms this key may see: the listed ones, and the ones it is in.
    pub fn list(&self, key: &str) -> Result<Value, RoomError> {
        let kid = key_id(key);
        let st = self.lock();
        Self::check_user(&st, &kid)?;
        let mut rooms: Vec<&Room> = st.rooms.iter().filter(|r| r.listed || r.member(&kid).is_some()).collect();
        rooms.sort_by_key(|r| r.lname());
        let rooms: Vec<Value> = rooms
            .into_iter()
            .map(|r| {
                json!({
                    "name": r.name,
                    "members": r.members.len(),
                    "online": r.members.iter().filter(|m| st.online(r, &m.key_id)).count(),
                    "max": st.cfg.limits.max_members,
                    "password": r.password.is_some(),
                    "mine": r.member(&kid).is_some(),
                    "creator": r.creator.as_deref() == Some(kid.as_str()),
                })
            })
            .collect();
        Ok(json!({ "ev": "list", "user_rooms": st.cfg.user_rooms, "rooms": rooms }))
    }

    /// The first step of a join: may this key try, and what must it prove?
    pub fn gate(&self, key: &str, name: &str, nick: &str) -> Result<Gate, RoomError> {
        self.gate_at(key, name, nick, now_secs())
    }

    fn gate_at(&self, key: &str, name: &str, nick: &str, now: u64) -> Result<Gate, RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let mut st = self.lock();
        Self::check_user(&st, &kid)?;
        if !valid_nick(nick.trim()) {
            return Err(err("bad_nick", format!("a display name is 1 to {NICK_MAX} letters, digits, spaces, - and _")));
        }
        if let Some(retry) = st.limiter.locked(&[&format!("k:{kid}"), &format!("r:{ln}")], now) {
            return Err(err("rate_limited", format!("too many wrong tries: wait {retry} seconds")));
        }
        if let Some(cur) = st.live_room_of(&kid) {
            if cur != ln {
                return Err(err("busy", "you are in another room: leave it first"));
            }
        }
        let limits = st.cfg.limits.clone();
        let found = st.find(&ln).map(|i| (st.rooms[i].member(&kid).is_some(), st.rooms[i].password.clone(), st.rooms[i].listed));
        match found {
            Some((true, ..)) => Ok(Gate::Open),
            Some((false, Some(hash), listed)) => Ok(Gate::Password { hash, listed }),
            _ => {
                st.limiter.fail(&format!("k:{kid}"), now, &limits);
                st.limiter.fail(&format!("r:{ln}"), now, &limits);
                Err(denied())
            }
        }
    }

    /// The password did not match (the caller verified it): counted, and
    /// answered in words only for a room anyone can see.
    pub fn wrong_password(&self, key: &str, name: &str, listed: bool) -> RoomError {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let mut st = self.lock();
        let limits = st.cfg.limits.clone();
        let now = now_secs();
        st.limiter.fail(&format!("k:{kid}"), now, &limits);
        st.limiter.fail(&format!("r:{ln}"), now, &limits);
        if listed {
            err("wrong_password", "the password is wrong")
        } else {
            denied()
        }
    }

    /// Puts `key` in the room from the stream `at`. Returns the token the
    /// membership is known by (`leave_live`). The joined news (its address,
    /// the room, the others) is queued for the stream; the others are told it
    /// is here.
    pub(crate) fn enter(&self, key: &str, name: &str, proof: Proof, nick: &str, at: StreamAt, req_id: Option<u64>) -> Result<u64, RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let nick = nick.trim().to_string();
        let mut out = Outbox::default();
        let token;
        {
            let mut st = self.lock();
            Self::check_user(&st, &kid)?;
            if !valid_nick(&nick) {
                return Err(err("bad_nick", format!("a display name is 1 to {NICK_MAX} letters, digits, spaces, - and _")));
            }
            let i = st.find(&ln).ok_or_else(denied)?;
            let limits = st.cfg.limits.clone();
            let member = st.rooms[i].member(&kid).is_some();
            if !member {
                match (&proof, &st.rooms[i].password) {
                    (Proof::Hash(h), Some(p)) if h == p => {}
                    _ => return Err(denied()),
                }
                if st.rooms[i].members.len() >= limits.max_members {
                    return Err(err("room_full", format!("the room is full ({} members)", limits.max_members)));
                }
            }
            if st.rooms[i].members.iter().any(|m| m.key_id != kid && lname(&m.name) == lname(&nick)) {
                return Err(err("nick_taken", "someone in this room has this display name: choose another"));
            }
            if !member {
                let taken = st.taken();
                let subnet = st.subnet;
                let addr = alloc(&subnet, &taken, &[&st.rooms[i].name, &kid]).ok_or_else(|| err("network_full", "the room network has no free address"))?;
                st.rooms[i].members.push(Member { key_id: kid.clone(), name: nick.clone(), addr, entry: String::new() });
                if st.rooms[i].creator.is_none() && st.rooms[i].origin == Origin::User {
                    st.rooms[i].creator = Some(kid.clone());
                }
                st.reindex();
            } else if let Some(m) = st.rooms[i].members.iter_mut().find(|m| m.key_id == kid) {
                m.name = nick.clone();
            }
            st.rooms[i].last_active = now_secs();
            st.limiter.ok(&format!("k:{kid}"));
            st.limiter.ok(&format!("r:{ln}"));
            st.next_token += 1;
            token = st.next_token;
            let target = Target { at, pending: Arc::new(AtomicUsize::new(0)) };
            let live = Live { token, target: target.clone(), bucket: Bucket::new(&limits, Instant::now()) };
            if let Some(old) = st.live.insert((ln.clone(), kid.clone()), live) {
                out.event(&old.target, &json!({ "ev": "ended", "room": name, "message": "this room was joined again with the same key; this connection is no longer in it" }), true);
            }
            let room = &st.rooms[i];
            let me = room.member(&kid).expect("just added");
            out.event(&target, &st.joined_doc(room, me, req_id), false);
            let peer = json!({ "ev": "peer", "room": room.name, "addr": me.addr.to_string(), "name": me.name, "online": true });
            for m in &room.members {
                if m.key_id != kid {
                    if let Some(other) = st.live.get(&(ln.clone(), m.key_id.clone())) {
                        out.event(&other.target, &peer, false);
                    }
                }
            }
            st.save();
        }
        self.flush(out);
        Ok(token)
    }

    /// Joins with a password, all in one (tests, and callers that may block).
    pub(crate) fn join_blocking(&self, key: &str, name: &str, password: Option<&str>, nick: &str, at: StreamAt, req_id: Option<u64>) -> Result<u64, RoomError> {
        let proof = match self.gate(key, name, nick)? {
            Gate::Open => Proof::None,
            Gate::Password { hash, listed } => match password {
                Some(p) if crate::password::verify(p, &hash) => Proof::Hash(hash),
                _ => return Err(self.wrong_password(key, name, listed)),
            },
        };
        self.enter(key, name, proof, nick, at, req_id)
    }

    /// The checks of a creation that need no hashing: refuse a weak password,
    /// a bad name or nick, a taken name, a key with too many rooms, and count
    /// the try.
    pub fn check_create(&self, key: &str, name: &str, password: &str, nick: &str) -> Result<(), RoomError> {
        let kid = key_id(key);
        let now = now_secs();
        let mut st = self.lock();
        Self::check_user(&st, &kid)?;
        if !st.cfg.user_rooms {
            return Err(err("user_rooms_off", "this server does not allow rooms made by users"));
        }
        if let Some(retry) = st.limiter.locked(&[&format!("c:{kid}")], now) {
            return Err(err("rate_limited", format!("too many tries: wait {retry} seconds")));
        }
        let limits = st.cfg.limits.clone();
        let name = name.trim();
        if !valid_room_name(name) {
            return Err(err("bad_name", format!("a room name is 1 to {NAME_MAX} letters, digits, spaces, - and _")));
        }
        if !valid_nick(nick.trim()) {
            return Err(err("bad_nick", format!("a display name is 1 to {NICK_MAX} letters, digits, spaces, - and _")));
        }
        if password.chars().count() < limits.min_password || password.len() > 256 {
            return Err(err("weak_password", format!("the password must be at least {} characters", limits.min_password)));
        }
        if st.find(&lname(name)).is_some() {
            return Err(err("name_taken", "a room with this name exists"));
        }
        if st.rooms.iter().filter(|r| r.creator.as_deref() == Some(kid.as_str())).count() >= limits.max_rooms_per_key {
            return Err(err("too_many_rooms", format!("one key may have {} rooms: delete one first", limits.max_rooms_per_key)));
        }
        if st.rooms.iter().filter(|r| r.origin == Origin::User).count() >= limits.max_rooms {
            return Err(err("server_full", "this server has as many rooms as it allows"));
        }
        if st.live_room_of(&kid).is_some() {
            return Err(err("busy", "you are in a room: leave it first"));
        }
        // What goes on to the (slow) hashing is counted: a key may not make the
        // server hash without end.
        st.limiter.fail(&format!("c:{kid}"), now, &limits);
        Ok(())
    }

    /// Makes the room (the password already hashed) and puts its creator in.
    pub(crate) fn create(&self, key: &str, name: &str, hash: String, listed: bool, nick: &str, at: StreamAt, req_id: Option<u64>) -> Result<u64, RoomError> {
        let kid = key_id(key);
        let name = name.trim().to_string();
        {
            let mut st = self.lock();
            Self::check_user(&st, &kid)?;
            let limits = st.cfg.limits.clone();
            if !st.cfg.user_rooms {
                return Err(err("user_rooms_off", "this server does not allow rooms made by users"));
            }
            if !valid_room_name(&name) {
                return Err(err("bad_name", "bad room name"));
            }
            if st.find(&lname(&name)).is_some() {
                return Err(err("name_taken", "a room with this name exists"));
            }
            if st.rooms.iter().filter(|r| r.creator.as_deref() == Some(kid.as_str())).count() >= limits.max_rooms_per_key
                || st.rooms.iter().filter(|r| r.origin == Origin::User).count() >= limits.max_rooms
            {
                return Err(err("too_many_rooms", "no more rooms can be made"));
            }
            let now = now_secs();
            st.rooms.push(Room {
                name: name.clone(),
                origin: Origin::User,
                password: Some(hash.clone()),
                listed,
                creator: Some(kid),
                filter: Filter::default(),
                members: Vec::new(),
                created: now,
                last_active: now,
            });
        }
        // The creator joins like anyone who knows the password.
        match self.enter(key, &name, Proof::Hash(hash), nick, at, req_id) {
            Ok(t) => Ok(t),
            Err(e) => {
                let mut st = self.lock();
                st.rooms.retain(|r| lname(&r.name) != lname(&name));
                st.reindex();
                Err(e)
            }
        }
    }

    pub(crate) fn create_blocking(&self, key: &str, name: &str, password: &str, listed: bool, nick: &str, at: StreamAt, req_id: Option<u64>) -> Result<u64, RoomError> {
        self.check_create(key, name, password, nick)?;
        let iterations = self.lock().cfg.limits.password_iterations;
        self.create(key, name, crate::password::hash_with(password, iterations), listed, nick, at, req_id)
    }

    /// The member's stream ended. It stays a member, offline. A no-op when the
    /// member has joined again since (a newer token).
    pub(crate) fn leave_live(&self, room_ln: &str, kid: &str, token: u64) {
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            let k = (room_ln.to_string(), kid.to_string());
            if st.live.get(&k).map(|l| l.token) != Some(token) {
                return;
            }
            st.live.remove(&k);
            if let Some(i) = st.find(room_ln) {
                st.rooms[i].last_active = now_secs();
                let room = &st.rooms[i];
                if let Some(me) = room.member(kid) {
                    let peer = json!({ "ev": "peer", "room": room.name, "addr": me.addr.to_string(), "name": me.name, "online": false });
                    for m in &room.members {
                        if m.key_id != kid {
                            if let Some(other) = st.live.get(&(room_ln.to_string(), m.key_id.clone())) {
                                out.event(&other.target, &peer, false);
                            }
                        }
                    }
                }
            }
        }
        self.flush(out);
    }

    /// Removes a member for good (it asked to leave, or was kicked) and tells
    /// the rest. `reason` goes to the member's stream when it is open.
    fn remove_member(&self, st: &mut HubState, out: &mut Outbox, ln: &str, kid: &str, reason: Option<&str>) {
        let Some(i) = st.find(ln) else { return };
        let Some(pos) = st.rooms[i].members.iter().position(|m| m.key_id == kid) else { return };
        if st.rooms[i].members[pos].fixed() {
            // The owner's own members are in the config: they only go offline.
            if let Some(live) = st.live.remove(&(ln.to_string(), kid.to_string())) {
                if let Some(r) = reason {
                    out.event(&live.target, &json!({ "ev": "ended", "room": ln, "message": r }), true);
                }
            }
            let room = &st.rooms[i];
            let me = &room.members[pos];
            let peer = json!({ "ev": "peer", "room": room.name, "addr": me.addr.to_string(), "name": me.name, "online": false });
            for m in &room.members {
                if m.key_id != kid {
                    if let Some(other) = st.live.get(&(ln.to_string(), m.key_id.clone())) {
                        out.event(&other.target, &peer, false);
                    }
                }
            }
            return;
        }
        let gone = st.rooms[i].members.remove(pos);
        if st.rooms[i].creator.as_deref() == Some(kid) {
            st.rooms[i].creator = st.rooms[i].members.first().map(|m| m.key_id.clone());
        }
        if let Some(live) = st.live.remove(&(ln.to_string(), kid.to_string())) {
            if let Some(r) = reason {
                out.event(&live.target, &json!({ "ev": "ended", "room": st.rooms[i].name, "message": r }), true);
            }
        }
        st.reindex();
        // The others see it leave: the room as it is now.
        let room = &st.rooms[i];
        let live_others: Vec<String> = room.members.iter().filter(|m| st.live.contains_key(&(ln.to_string(), m.key_id.clone()))).map(|m| m.key_id.clone()).collect();
        for k in live_others {
            if let (Some(me), Some(live)) = (room.member(&k), st.live.get(&(ln.to_string(), k.clone()))) {
                out.event(&live.target, &st.joined_doc(room, me, None), false);
            }
        }
        let _ = gone;
    }

    /// The member asks to leave the room for good.
    pub fn leave(&self, key: &str, name: &str) -> Result<(), RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            Self::check_user(&st, &kid)?;
            let i = st.find(&ln).ok_or_else(|| err("not_member", "you are not in this room"))?;
            if st.rooms[i].member(&kid).is_none() {
                return Err(err("not_member", "you are not in this room"));
            }
            self.remove_member(&mut st, &mut out, &ln, &kid, None);
            st.save();
        }
        self.flush(out);
        Ok(())
    }

    fn creator_of(st: &HubState, kid: &str, ln: &str) -> Result<usize, RoomError> {
        let i = st.find(ln).ok_or_else(|| err("not_creator", "only the creator of a room may do this"))?;
        if st.rooms[i].origin != Origin::User || st.rooms[i].creator.as_deref() != Some(kid) {
            return Err(err("not_creator", "only the creator of a room may do this"));
        }
        Ok(i)
    }

    /// Whether `key` may change the room's password (and the password is fit).
    pub fn check_passwd(&self, key: &str, name: &str, password: &str) -> Result<(), RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let now = now_secs();
        let mut st = self.lock();
        Self::check_user(&st, &kid)?;
        Self::creator_of(&st, &kid, &ln)?;
        if let Some(retry) = st.limiter.locked(&[&format!("c:{kid}")], now) {
            return Err(err("rate_limited", format!("too many tries: wait {retry} seconds")));
        }
        let limits = st.cfg.limits.clone();
        if password.chars().count() < limits.min_password || password.len() > 256 {
            return Err(err("weak_password", format!("the password must be at least {} characters", limits.min_password)));
        }
        st.limiter.fail(&format!("c:{kid}"), now, &limits);
        Ok(())
    }

    pub fn password_iterations(&self) -> u32 {
        self.lock().cfg.limits.password_iterations
    }

    pub fn set_password(&self, key: &str, name: &str, hash: String) -> Result<(), RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let mut st = self.lock();
        Self::check_user(&st, &kid)?;
        let i = Self::creator_of(&st, &kid, &ln)?;
        st.rooms[i].password = Some(hash);
        st.save();
        Ok(())
    }

    pub fn passwd_blocking(&self, key: &str, name: &str, password: &str) -> Result<(), RoomError> {
        self.check_passwd(key, name, password)?;
        let hash = crate::password::hash_with(password, self.password_iterations());
        self.set_password(key, name, hash)
    }

    /// The creator removes a member (by its room address). It may join again
    /// with the password.
    pub fn kick(&self, key: &str, name: &str, addr: &str) -> Result<(), RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let addr: Ipv4Addr = addr.parse().map_err(|_| err("bad_request", "not a room address"))?;
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            Self::check_user(&st, &kid)?;
            let i = Self::creator_of(&st, &kid, &ln)?;
            let target = st.rooms[i].members.iter().find(|m| m.addr == addr).map(|m| m.key_id.clone());
            let target = target.ok_or_else(|| err("not_member", "nobody in this room has this address"))?;
            if target == kid {
                return Err(err("bad_request", "you cannot remove yourself: leave the room or delete it"));
            }
            self.remove_member(&mut st, &mut out, &ln, &target, Some("you were removed from the room by its creator"));
            st.save();
        }
        self.flush(out);
        Ok(())
    }

    /// The creator deletes the room; everybody in it is told.
    pub fn delete(&self, key: &str, name: &str) -> Result<(), RoomError> {
        let kid = key_id(key);
        let ln = lname(name.trim());
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            Self::check_user(&st, &kid)?;
            Self::creator_of(&st, &kid, &ln)?;
            self.drop_room(&mut st, &mut out, &ln, "the creator deleted this room");
            st.save();
        }
        self.flush(out);
        Ok(())
    }

    fn drop_room(&self, st: &mut HubState, out: &mut Outbox, ln: &str, why: &str) {
        let Some(i) = st.find(ln) else { return };
        let room = st.rooms.remove(i);
        let ks: Vec<(String, String)> = st.live.keys().filter(|(r, _)| r == ln).cloned().collect();
        for k in ks {
            if let Some(live) = st.live.remove(&k) {
                out.event(&live.target, &json!({ "ev": "ended", "room": room.name, "message": why }), true);
            }
        }
        st.reindex();
    }

    // ── The owner ───────────────────────────────────────────────────────

    /// Every room, hidden and users' included, for the CLI and the API.
    pub fn snapshot(&self) -> Vec<RoomView> {
        let st = self.lock();
        let now = now_secs();
        let mut rooms: Vec<&Room> = st.rooms.iter().collect();
        rooms.sort_by_key(|r| (r.origin == Origin::User, r.lname()));
        rooms
            .into_iter()
            .map(|r| RoomView {
                name: r.name.clone(),
                origin: if r.origin == Origin::Admin { "config" } else { "user" },
                listed: r.listed,
                has_password: r.password.is_some(),
                creator: r.creator.as_ref().and_then(|c| r.member(c)).map(|m| m.name.clone()),
                ports: r.filter.names(),
                idle_hours: (r.origin == Origin::User && !r.members.iter().any(|m| st.online(r, &m.key_id))).then(|| now.saturating_sub(r.last_active) / 3600),
                members: r
                    .members
                    .iter()
                    .map(|m| MemberView { name: m.name.clone(), address: m.addr.to_string(), online: st.online(r, &m.key_id), entry: m.entry.clone() })
                    .collect(),
            })
            .collect()
    }

    /// The owner deletes a room made by a user (the owner's own rooms are in
    /// the config).
    pub fn admin_delete(&self, name: &str) -> Result<(), String> {
        let ln = lname(name.trim());
        let mut out = Outbox::default();
        {
            let mut st = self.lock();
            let i = st.find(&ln).ok_or_else(|| format!("no room \"{name}\""))?;
            if st.rooms[i].origin == Origin::Admin {
                return Err(format!("\"{name}\" is a room of the config: remove it with `ostp rooms remove`"));
            }
            self.drop_room(&mut st, &mut out, &ln, "the owner of the server deleted this room");
            st.save();
        }
        self.flush(out);
        Ok(())
    }

    /// Deletes rooms of users with nobody connected for the TTL.
    pub fn sweep(&self) -> usize {
        self.sweep_at(now_secs())
    }

    fn sweep_at(&self, now: u64) -> usize {
        let mut out = Outbox::default();
        let n;
        {
            let mut st = self.lock();
            let ttl = st.cfg.limits.idle_ttl_hours.saturating_mul(3600);
            let stale: Vec<String> = st
                .rooms
                .iter()
                .filter(|r| r.origin == Origin::User && !r.members.iter().any(|m| st.online(r, &m.key_id)) && now.saturating_sub(r.last_active) >= ttl)
                .map(|r| r.lname())
                .collect();
            n = stale.len();
            for ln in stale {
                self.drop_room(&mut st, &mut out, &ln, "this room was idle too long");
            }
            if n > 0 {
                st.save();
            }
            st.limiter.map.retain(|_, a| a.locked_until > now || now.saturating_sub(a.last) < 3600);
        }
        self.flush(out);
        n
    }

    // ── Packets ─────────────────────────────────────────────────────────

    /// An IP packet from the member whose room stream is `link`.
    pub(crate) fn forward(&self, link: &RoomLink, packet: &[u8]) -> Verdict {
        self.forward_at(&link.room, &link.key_id, link.token, packet, Instant::now())
    }

    fn forward_at(&self, ln: &str, kid: &str, token: u64, packet: &[u8], now: Instant) -> Verdict {
        let mut out = Outbox::default();
        let verdict = {
            let mut st = self.lock();
            let limits = st.cfg.limits.clone();
            if st.banned.contains(kid) {
                return Verdict::Dropped("rooms are disabled for the sender's key");
            }
            match st.live.get_mut(&(ln.to_string(), kid.to_string())) {
                Some(l) if l.token == token => {
                    if !l.bucket.allow(&limits, now, packet.len()) {
                        return Verdict::Dropped("the sender is over its rate limit");
                    }
                }
                _ => return Verdict::Dropped("the room stream is not the member's current one"),
            }
            let Some(i) = st.find(ln) else { return Verdict::Dropped("the room is gone") };
            let room = &st.rooms[i];
            let Some(me) = room.member(kid) else { return Verdict::Dropped("the sender is no longer a member") };
            let dst = match check_packet(packet, me.addr, &st.subnet) {
                Ok(d) => d,
                Err(why) => return Verdict::Dropped(why),
            };
            let Some((dst_room, dst_kid)) = st.by_addr.get(&dst) else { return Verdict::Dropped("no member has this room address") };
            if dst_room != ln {
                return Verdict::Dropped("the destination is a member of another room");
            }
            if dst == me.addr {
                return Verdict::Dropped("a packet to the sender's own address");
            }
            if !room.filter.allows(packet) {
                return Verdict::Dropped("the room's port filter does not pass it");
            }
            let Some(target) = st.live.get(&(ln.to_string(), dst_kid.clone())).map(|l| l.target.clone()) else {
                return Verdict::Dropped("the destination has not joined the room");
            };
            if target.pending.load(Ordering::Relaxed) >= MAX_PENDING {
                return Verdict::Dropped("the destination's queue is full");
            }
            out.push(&target, RelayMessage::RoomPacket(packet.to_vec()), false);
            Verdict::Delivered
        };
        self.flush(out);
        verdict
    }
}

/// A room stream's tie to the hub: when the stream's state is dropped (the
/// stream ended, or its session did) the member goes offline.
pub(crate) struct RoomLink {
    hub: Arc<RoomHub>,
    /// The room's name, lower case.
    pub room: String,
    pub key_id: String,
    pub token: u64,
}

impl RoomLink {
    pub fn new(hub: Arc<RoomHub>, room: &str, key: &str, token: u64) -> Self {
        Self { hub, room: lname(room.trim()), key_id: key_id(key), token }
    }
}

impl Drop for RoomLink {
    fn drop(&mut self) {
        self.hub.leave_live(&self.room, &self.key_id, self.token);
    }
}

/// A room of a user as the state file has it, for `ostp rooms` (which runs
/// without the server).
#[derive(Debug, Clone)]
pub struct StoredSummary {
    pub name: String,
    pub listed: bool,
    pub members: usize,
    pub idle_hours: u64,
}

/// The rooms of users in the state file `path`; empty when there is none.
pub fn read_stored(path: &std::path::Path) -> Vec<StoredSummary> {
    let Ok(bytes) = std::fs::read(path) else { return Vec::new() };
    let Ok(state) = serde_json::from_slice::<StoredState>(&bytes) else { return Vec::new() };
    let now = now_secs();
    state
        .rooms
        .into_iter()
        .map(|r| StoredSummary { name: r.name, listed: r.listed, members: r.members.len(), idle_hours: now.saturating_sub(r.last_active) / 3600 })
        .collect()
}

/// Rooms of the CLI's requests file: one JSON object per line.
#[derive(Debug, Deserialize)]
pub struct AdminRequest {
    pub op: String,
    #[serde(default)]
    pub room: String,
}

impl RoomHub {
    /// Runs what the CLI left in `path` (deletions of rooms of users) and
    /// empties it.
    pub fn run_requests(&self, path: &std::path::Path) -> Vec<String> {
        let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
        let _ = std::fs::remove_file(path);
        let mut done = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            match serde_json::from_str::<AdminRequest>(line) {
                Ok(r) if r.op == "delete" => match self.admin_delete(&r.room) {
                    Ok(()) => done.push(format!("deleted room {}", shown(&r.room))),
                    Err(_) => done.push("a request named no room of a user".to_string()),
                },
                Ok(r) => done.push(format!("unknown request \"{}\"", r.op)),
                Err(e) => done.push(format!("a request does not parse: {e}")),
            }
        }
        done
    }
}

#[cfg(test)]
mod tests;
