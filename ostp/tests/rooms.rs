//! End to end for rooms: a real server with a `rooms` section, real client
//! bridges (no TUN device: the test plays the TUN, handing IP packets to the
//! client as the TUN would and reading what the client writes back).
//!
//! What is checked, through the whole chain: members of a room exchange IP
//! packets (UDP, TCP-shaped, ICMP) through the server, unchanged; a stranger,
//! a wrong password, a spoofed source, a key that is banned and a client in
//! proxy mode get nothing through; rooms made by users work with a password.
//! The members' display names are what the others see. A v5 session cannot
//! have rooms and is told so.
//!
//! The rooms of a client and the server's info are one per process, so the
//! tests run one at a time.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostp_client::app::{BridgeCommand, UiEvent};
use ostp_client::bridge::{Bridge, BridgeMetrics};
use ostp_client::config::ClientConfig;
use ostp_client::rooms::{RoomReply, RoomRequest, RoomsHandle, RoomsState};
use ostp_client::tunnel::{ProxyEvent, ProxyToClientMsg};
use portable_atomic::{AtomicU32, AtomicU64, AtomicU8};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

const ALICE: &str = "rooms-e2e-key-alice";
const BOB: &str = "rooms-e2e-key-bob";
const CAROL: &str = "rooms-e2e-key-carol";
const EVE: &str = "rooms-e2e-key-eve";
const MALLORY: &str = "rooms-e2e-key-mallory";

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

struct Server {
    addr: SocketAddr,
    /// The server's public key when it speaks v6.
    pk: Option<[u8; 32]>,
}

/// A server with the keys alice, bob, carol, eve and mallory. `rooms`: the
/// `rooms` section of its config file (none: a server without rooms).
async fn start_server(v6: bool, rooms: Option<serde_json::Value>) -> Server {
    let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let users = [(ALICE, "alice"), (BOB, "bob"), (CAROL, "carol"), (EVE, "eve"), (MALLORY, "mallory")];
    let config_path = rooms.map(|rooms| {
        let dir = std::env::temp_dir().join(format!("ostp-rooms-e2e-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let entries: Vec<serde_json::Value> = users.iter().map(|(k, n)| serde_json::json!({ "access_key": k, "name": n })).collect();
        let cfg = serde_json::json!({ "mode": "server", "listen": addr.to_string(), "access_keys": entries, "rooms": rooms });
        std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        path
    });
    let (private, public) = ostp_core::crypto::noise::generate_server_key();
    let params = ostp_server::ServerParams {
        bind_addrs: vec![addr.to_string()],
        server_public_ip: None,
        bind_ip: Some("127.0.0.1".to_string()),
        access_keys: users
            .iter()
            .map(|(k, n)| {
                (
                    k.to_string(),
                    ostp_server::api::UserMeta { name: Some(n.to_string()), limit_bytes: None, max_devices: None, expires_at: None, sub_id: None },
                )
            })
            .collect(),
        outbound: None,
        api_config: None,
        fallback_config: None,
        privacy: ostp_core::logpriv::Privacy::Debug,
        dns_config: None,
        config_path,
        tls: None,
        subscription: None,
        overnet: None,
        warp: None,
        local_access: true,
        wire: if v6 {
            ostp_server::WireSettings { server_key: Some(private), accept_v5: false }
        } else {
            ostp_server::WireSettings { server_key: None, accept_v5: true }
        },
    };
    tokio::spawn(async move {
        if let Err(e) = ostp_server::run_server(params).await {
            panic!("server failed: {e}");
        }
    });
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return Server { addr, pk: v6.then_some(public) };
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server did not start on {addr}");
}

struct Client {
    rooms: RoomsHandle,
    /// What the client writes into its TUN.
    tun: mpsc::UnboundedReceiver<Vec<u8>>,
    logs: Arc<Mutex<Vec<String>>>,
    _proxy_ev: mpsc::Sender<ProxyEvent>,
    _to_app: mpsc::UnboundedReceiver<(u32, ProxyToClientMsg)>,
    _shutdown: watch::Sender<bool>,
    _cmd: mpsc::Sender<BridgeCommand>,
}

impl Client {
    async fn start(server: &Server, key: &str, tun_mode: bool) -> Client {
        let mut cfg = ClientConfig::default();
        cfg.ostp.server_addr = server.addr.to_string();
        cfg.ostp.access_key = key.to_string();
        cfg.ostp.server_pk = server.pk.as_ref().map(ostp_core::server_key::encode_key);
        cfg.transport.mode = "udp".to_string();
        cfg.multiplex.enabled = false;
        cfg.mode = if tun_mode { "tun" } else { "proxy" }.to_string();
        let metrics = Arc::new(BridgeMetrics {
            bytes_sent: AtomicU64::new(0),
            bytes_recv: AtomicU64::new(0),
            connection_state: AtomicU8::new(0),
            rtt_ms: AtomicU32::new(0),
            queue_ms: AtomicU32::new(0),
        });
        let bridge = Bridge::new(&cfg, metrics).unwrap();
        let rooms = bridge.rooms();
        let (tun_tx, tun) = mpsc::unbounded_channel();
        rooms.attach_sink(tun_tx);
        let (ui_tx, mut ui_rx) = mpsc::channel(4096);
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (proxy_ev_tx, proxy_ev_rx) = mpsc::channel(256);
        let (to_app_tx, to_app_rx) = mpsc::unbounded_channel();
        tokio::spawn(bridge.run(ui_tx, cmd_rx, shutdown_rx, proxy_ev_rx, to_app_tx));
        let logs = Arc::new(Mutex::new(Vec::new()));
        {
            let logs = logs.clone();
            tokio::spawn(async move {
                while let Some(ev) = ui_rx.recv().await {
                    if let UiEvent::Log(line) = ev {
                        logs.lock().unwrap().push(line);
                    }
                }
            });
        }
        cmd_tx.send(BridgeCommand::ToggleTunnel).await.unwrap();
        let client = Client { rooms, tun, logs, _proxy_ev: proxy_ev_tx, _to_app: to_app_rx, _shutdown: shutdown_tx, _cmd: cmd_tx };
        for _ in 0..400 {
            if client.log_text().contains("Connection established") {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the tunnel did not come up; log:\n{}", client.log_text());
    }

    fn log_text(&self) -> String {
        self.logs.lock().unwrap().join("\n")
    }

    /// Waits until the state satisfies `cond`.
    async fn wait(&self, what: &str, cond: impl Fn(&RoomsState) -> bool) -> RoomsState {
        for _ in 0..400 {
            let st = self.rooms.status();
            if cond(&st) {
                return st;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for: {what}\nstate: {:?}\nlog:\n{}", self.rooms.status(), self.log_text());
    }

    async fn ask(&self, req: RoomRequest) -> RoomReply {
        let rx = self.rooms.request(req);
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| RoomReply::refused("timeout", "no answer")))
            .await
            .unwrap()
    }

    /// Joins a room as `nick`, once the server has said it has rooms.
    async fn join(&self, nick: &str, room: &str, password: &str) -> RoomReply {
        self.rooms.set_nick(nick).unwrap();
        self.wait("the server's rooms", |s| s.supported).await;
        self.ask(RoomRequest::Join { name: room.to_string(), password: password.to_string() }).await
    }

    async fn address(&self) -> Ipv4Addr {
        let st = self.wait("joined", |s| s.current.as_ref().is_some_and(|c| c.joined && c.address.is_some())).await;
        st.current.unwrap().address.unwrap().parse().unwrap()
    }

    /// The next packet written into the TUN, if one comes.
    async fn tun_packet(&mut self, wait_ms: u64) -> Option<Vec<u8>> {
        tokio::time::timeout(Duration::from_millis(wait_ms), self.tun.recv()).await.ok().flatten()
    }

    /// Hands a packet to the client as its TUN would; sent again until it
    /// arrives or the tries are over (datagrams may be lost).
    async fn send_until(&self, packet: &[u8], to: &mut Client) -> Option<Vec<u8>> {
        for _ in 0..20 {
            assert!(self.rooms.offer(packet), "the client did not take a packet for the room");
            if let Some(p) = to.tun_packet(250).await {
                return Some(p);
            }
        }
        None
    }

    /// Sends a few times and expects nothing to arrive at `to`.
    async fn send_nothing(&self, packet: &[u8], to: &mut Client) {
        for _ in 0..6 {
            self.rooms.offer(packet);
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        assert!(to.tun_packet(300).await.is_none(), "a packet got through that must not");
    }
}

/// An IPv4 packet (`proto` 6 TCP, 17 UDP, 1 ICMP echo request) with a marker payload.
fn packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, sport: u16, dport: u16, marker: &[u8]) -> Vec<u8> {
    let transport = match proto {
        1 => 8,
        6 => 20,
        _ => 8,
    };
    let total = 20 + transport + marker.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    if proto == 1 {
        p[20] = 8;
    } else {
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
    }
    if proto == 6 {
        p[32] = 0x50; // data offset
        p[33] = 0x02; // SYN
    }
    p[20 + transport..].copy_from_slice(marker);
    p
}

fn lan() -> serde_json::Value {
    serde_json::json!({
        "list": [
            { "name": "lan", "members": ["alice", "bob"] },
            { "name": "vault", "password": ostp_server::password::hash_with("vault password", 1000), "listed": true },
        ],
        "limits": { "password_iterations": 1000 },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn members_exchange_ip_packets_through_the_server_and_nobody_else_does() {
    let _one = ONE_AT_A_TIME.lock().await;
    let server = start_server(true, Some(lan())).await;
    let mut alice = Client::start(&server, ALICE, true).await;
    let mut bob = Client::start(&server, BOB, true).await;

    // Both join: each gets an address in the room network and sees the other by display name.
    assert!(alice.join("Ally", "lan", "").await.ok);
    assert!(bob.join("Bobby", "LAN", "").await.ok, "room names are not case sensitive");
    let (a_addr, b_addr) = (alice.address().await, bob.address().await);
    assert_ne!(a_addr, b_addr);
    let seen = alice.wait("alice sees bob online", |s| s.current.as_ref().is_some_and(|c| c.members.iter().any(|m| m.name == "Bobby" && m.online))).await;
    let room = seen.current.unwrap();
    assert_eq!(room.me.as_deref(), Some("Ally"));
    assert_eq!(room.network.as_deref(), Some("10.88.0.0/16"));
    let names: Vec<&str> = room.members.iter().map(|m| m.name.as_str()).collect();
    assert!(names.contains(&"Ally") && names.contains(&"Bobby"), "{names:?}");
    // What the others see is a display name: not the key's user name, not a sub_id or a key.
    let shown = serde_json::to_string(&seen_members(&alice)).unwrap();
    assert!(!shown.contains("alice") && !shown.contains("bob") && !shown.contains("rooms-e2e-key"), "{shown}");

    // UDP, TCP-shaped and ICMP packets arrive byte for byte.
    for (proto, sport, dport) in [(17u8, 40000u16, 34197u16), (6, 50000, 25565), (1, 0, 0)] {
        let p = packet(a_addr, b_addr, proto, sport, dport, b"hello bob");
        assert_eq!(alice.send_until(&p, &mut bob).await.as_deref(), Some(p.as_slice()), "proto {proto} alice to bob");
        let back = packet(b_addr, a_addr, proto, dport, sport, b"hello alice");
        assert_eq!(bob.send_until(&back, &mut alice).await.as_deref(), Some(back.as_slice()), "proto {proto} bob to alice");
    }

    // A packet that claims another source address is dropped by the server.
    let mut eve = Client::start(&server, EVE, true).await;
    let spoof = packet(Ipv4Addr::new(10, 88, 99, 99), b_addr, 17, 1, 2, b"spoofed");
    alice.send_nothing(&spoof, &mut bob).await;
    // Broadcast and multicast are dropped.
    for dst in [Ipv4Addr::BROADCAST, Ipv4Addr::new(10, 88, 255, 255), Ipv4Addr::new(224, 0, 0, 251)] {
        alice.send_nothing(&packet(a_addr, dst, 17, 1, 2, b"to all"), &mut bob).await;
    }
    // The internet is not behind a room: a packet for a public address is not the room's at all.
    assert!(!alice.rooms.offer(&packet(a_addr, Ipv4Addr::new(93, 184, 216, 34), 6, 1, 443, b"web")));

    // A stranger is refused, in the same words as for a room that does not exist.
    eve.rooms.set_nick("Eve").unwrap();
    eve.wait("rooms", |s| s.supported).await;
    let stranger = eve.ask(RoomRequest::Join { name: "lan".into(), password: String::new() }).await;
    let missing = eve.ask(RoomRequest::Join { name: "no such room".into(), password: String::new() }).await;
    assert!(!stranger.ok && !missing.ok);
    assert_eq!((stranger.code.as_str(), &stranger.message), (missing.code.as_str(), &missing.message));
    assert!(eve.rooms.status().current.is_none());
    assert!(!eve.rooms.offer(&packet(Ipv4Addr::new(10, 88, 1, 1), a_addr, 17, 1, 2, b"let me in")), "a client in no room takes nothing for a room");

    // A room with a password: wrong gets nothing, right is in.
    let wrong = eve.ask(RoomRequest::Join { name: "vault".into(), password: "not the password".into() }).await;
    assert_eq!((wrong.ok, wrong.code.as_str()), (false, "wrong_password"), "the room is listed: said in words");
    assert!(eve.tun_packet(100).await.is_none());
    let right = eve.ask(RoomRequest::Join { name: "vault".into(), password: "vault password".into() }).await;
    assert!(right.ok, "{right:?}");
    eve.address().await;
    // Eve is in another room: alice's packets for bob's address are not hers, and hers do not reach bob.
    let eve_addr = eve.address().await;
    eve.send_nothing(&packet(eve_addr, b_addr, 17, 1, 2, b"across rooms"), &mut bob).await;
    alice.send_nothing(&packet(a_addr, eve_addr, 17, 1, 2, b"across rooms"), &mut eve).await;

    // Leaving: the others see it, and nothing is taken for the room any more.
    assert!(bob.ask(RoomRequest::Leave).await.ok);
    assert!(bob.rooms.status().current.is_none());
    assert!(!bob.rooms.offer(&packet(b_addr, a_addr, 17, 1, 2, b"gone")));
    alice.wait("alice sees bob go", |s| s.current.as_ref().is_some_and(|c| c.members.iter().any(|m| m.name == "Bobby" && !m.online))).await;
}

fn seen_members(c: &Client) -> Vec<(String, String)> {
    c.rooms.status().current.map(|r| r.members.into_iter().map(|m| (m.name, m.address)).collect()).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn rooms_made_by_users_work_with_a_password_and_the_creator_manages_them() {
    let _one = ONE_AT_A_TIME.lock().await;
    let rooms = serde_json::json!({
        "user_rooms": true,
        "banned": ["mallory"],
        "limits": { "password_iterations": 1000 },
    });
    let server = start_server(true, Some(rooms)).await;
    let mut alice = Client::start(&server, ALICE, true).await;
    let mut bob = Client::start(&server, BOB, true).await;
    let carol = Client::start(&server, CAROL, true).await;

    // The server says inside the tunnel that rooms are here, and may be made.
    let st = alice.wait("rooms are available", |s| s.available).await;
    assert!(st.user_rooms && st.min_password == 8 && st.nick_max == 24);
    // No display name, no room.
    let r = alice.rooms.request(RoomRequest::Create { name: "Game Night".into(), password: "long enough pw".into(), listed: true }).recv().unwrap();
    assert_eq!(r.code, "nick_required");
    alice.rooms.set_nick("Ally").unwrap();
    // A weak password and a bad name are refused by the server.
    let weak = alice.ask(RoomRequest::Create { name: "Game Night".into(), password: "short".into(), listed: true }).await;
    assert_eq!(weak.code, "weak_password");
    let bad = alice.ask(RoomRequest::Create { name: "no/slashes".into(), password: "long enough pw".into(), listed: true }).await;
    assert_eq!(bad.code, "bad_name");
    let made = alice.ask(RoomRequest::Create { name: "Game Night".into(), password: "long enough pw".into(), listed: true }).await;
    assert!(made.ok, "{made:?}");
    let room = alice.wait("alice is the creator", |s| s.current.as_ref().is_some_and(|c| c.joined && c.creator)).await.current.unwrap();
    assert!(room.listed && room.has_password);

    // The room is in everybody's list, with its lock and member count; no keys in it.
    bob.wait("rooms", |s| s.supported).await;
    assert!(bob.ask(RoomRequest::List).await.ok);
    let list = bob.rooms.status().list;
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].name.as_str(), list[0].password, list[0].members, list[0].mine), ("Game Night", true, 1, false));

    // A wrong password gets nothing; the right one is in, and packets pass.
    bob.rooms.set_nick("Ally").unwrap();
    let dup = bob.ask(RoomRequest::Join { name: "game night".into(), password: "long enough pw".into() }).await;
    assert_eq!(dup.code, "nick_taken", "a display name is unique in a room");
    let wrong = bob.join("Bobby", "Game Night", "wrong wrong wrong").await;
    assert_eq!(wrong.code, "wrong_password");
    assert!(bob.join("Bobby", "Game Night", "long enough pw").await.ok);
    let (a_addr, b_addr) = (alice.address().await, bob.address().await);
    let p = packet(b_addr, a_addr, 6, 50000, 25565, b"join me");
    assert_eq!(bob.send_until(&p, &mut alice).await.as_deref(), Some(p.as_slice()));

    // Carol does not know the password: nothing of the room reaches her or comes from her.
    carol.rooms.set_nick("Cara").unwrap();
    carol.wait("rooms", |s| s.supported).await;
    let c = carol.ask(RoomRequest::Join { name: "Game Night".into(), password: "guess guess guess".into() }).await;
    assert!(!c.ok);
    assert!(!carol.rooms.offer(&packet(Ipv4Addr::new(10, 88, 7, 7), a_addr, 17, 1, 2, b"x")));

    // A banned key can do nothing: every request is refused (that the app does
    // not offer the button is the server's info, tested with the hub: the
    // info of every client of this process lands in one place).
    let mallory = Client::start(&server, MALLORY, true).await;
    mallory.wait("the server's rooms", |s| s.supported).await;
    mallory.rooms.set_nick("Mal").unwrap();
    for req in [
        RoomRequest::List,
        RoomRequest::Join { name: "Game Night".into(), password: "long enough pw".into() },
        RoomRequest::Create { name: "Mine".into(), password: "long enough pw".into(), listed: true },
    ] {
        let r = mallory.ask(req).await;
        assert_eq!((r.ok, r.code.as_str(), r.message.as_str()), (false, "rooms_disabled", "rooms are disabled for this key"));
    }

    // Only the creator manages: bob's attempts are refused; alice kicks bob, who is told.
    assert_eq!(bob.ask(RoomRequest::Delete).await.code, "not_creator");
    assert_eq!(bob.ask(RoomRequest::Kick { address: a_addr.to_string() }).await.code, "not_creator");
    assert!(alice.ask(RoomRequest::Passwd { password: "a new long password".into() }).await.ok);
    assert!(alice.ask(RoomRequest::Kick { address: b_addr.to_string() }).await.ok);
    let st = bob.wait("bob was removed", |s| s.current.is_none() && s.problem.is_some()).await;
    assert!(st.problem.unwrap().message.contains("removed"));
    // His old password no longer lets him back in; the new one does.
    assert_eq!(bob.ask(RoomRequest::Join { name: "Game Night".into(), password: "long enough pw".into() }).await.code, "wrong_password");
    assert!(bob.ask(RoomRequest::Join { name: "Game Night".into(), password: "a new long password".into() }).await.ok);
    bob.address().await;
    // Deleting: everybody in it is told.
    assert!(alice.ask(RoomRequest::Delete).await.ok);
    alice.wait("alice is out", |s| s.current.is_none()).await;
    bob.wait("bob is out", |s| s.current.is_none() && s.problem.is_some()).await;
    assert!(alice.ask(RoomRequest::List).await.ok);
    assert!(alice.rooms.status().list.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_in_proxy_mode_is_refused_in_words_and_a_server_without_rooms_has_none() {
    let _one = ONE_AT_A_TIME.lock().await;
    let server = start_server(true, Some(lan())).await;
    let proxy = Client::start(&server, ALICE, false).await;
    proxy.rooms.set_nick("Ally").unwrap();
    proxy.wait("rooms", |s| s.supported).await;
    let r = proxy.ask(RoomRequest::Join { name: "lan".into(), password: String::new() }).await;
    assert_eq!(r.code, "needs_tun");
    assert!(r.message.contains("TUN"), "{}", r.message);
    assert!(proxy.rooms.status().current.is_none());

    let none = start_server(true, None).await;
    let client = Client::start(&none, ALICE, true).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let st = client.rooms.status();
    assert!(!st.supported && !st.available, "a server without rooms says nothing of them");
    client.rooms.set_nick("Ally").unwrap();
    let r = client.ask(RoomRequest::Join { name: "lan".into(), password: String::new() }).await;
    assert_eq!(r.code, "no_rooms");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_joined_unless_the_user_asks() {
    let _one = ONE_AT_A_TIME.lock().await;
    let server = start_server(true, Some(lan())).await;
    // alice is a member of "lan", but nobody asked for it.
    let client = Client::start(&server, ALICE, true).await;
    client.wait("rooms", |s| s.supported).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(client.rooms.status().current.is_none());
    assert!(!client.log_text().contains("Room"), "{}", client.log_text());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v5_session_cannot_have_rooms_and_is_told_so() {
    let _one = ONE_AT_A_TIME.lock().await;
    let server = start_server(false, Some(lan())).await;
    let client = Client::start(&server, ALICE, true).await;
    client.rooms.set_nick("Ally").unwrap();
    client.wait("rooms", |s| s.supported).await;
    let r = client.ask(RoomRequest::Join { name: "lan".into(), password: String::new() }).await;
    assert_eq!((r.ok, r.code.as_str()), (false, "needs_v6"));
    assert!(client.rooms.status().current.is_none());
}
