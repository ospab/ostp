//! End to end for rooms: a real server with a `rooms` section, real client
//! bridges, and a "game" (a UDP echo on localhost) on the host's machine.
//!
//! What is checked, through the whole chain: a member that joins gets its
//! address and the room's ports; a datagram a joiner sends to the host's room
//! address reaches the game on the host's localhost and the game's answer
//! comes back to the joiner as from the host's room address; a stranger, a
//! port the room does not list and a client that never joined get nothing
//! through; a server without rooms refuses a join in words. Over v6 and v5.
//! (Which shard serves which member is up to the server: with two or more
//! cores the second session lands on another shard than the first. The shard
//! crossing itself is pinned deterministically in the hub's own tests.)

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ostp_client::app::{BridgeCommand, UiEvent};
use ostp_client::bridge::{Bridge, BridgeMetrics};
use ostp_client::config::ClientConfig;
use ostp_client::rooms::RoomsHandle;
use ostp_client::tunnel::{ProxyEvent, ProxyToClientMsg};
use portable_atomic::{AtomicU32, AtomicU64, AtomicU8};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

const ALICE: &str = "rooms-e2e-key-alice";
const BOB: &str = "rooms-e2e-key-bob";
const CAROL: &str = "rooms-e2e-key-carol";
const EVE: &str = "rooms-e2e-key-eve";
const MALLORY: &str = "rooms-e2e-key-mallory";
const STREAM: u32 = 5;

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

/// A server with the keys alice, bob, carol, eve and mallory (one client each:
/// two sessions of one key from one address are not what is tested here). `rooms`: the `rooms` section of
/// its config file (none: a server without rooms, and no file at all).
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
    proxy_ev: mpsc::Sender<ProxyEvent>,
    to_app: mpsc::UnboundedReceiver<(u32, ProxyToClientMsg)>,
    logs: Arc<Mutex<Vec<String>>>,
    rooms: RoomsHandle,
    _shutdown: watch::Sender<bool>,
    _cmd: mpsc::Sender<BridgeCommand>,
}

impl Client {
    async fn start(server: &Server, key: &str, rooms: &[&str]) -> Client {
        let mut cfg = ClientConfig::default();
        cfg.ostp.server_addr = server.addr.to_string();
        cfg.ostp.access_key = key.to_string();
        cfg.ostp.server_pk = server.pk.as_ref().map(ostp_core::server_key::encode_key);
        cfg.transport.mode = "udp".to_string();
        cfg.multiplex.enabled = false;
        cfg.rooms = rooms.iter().map(|r| r.to_string()).collect();
        let metrics = Arc::new(BridgeMetrics {
            bytes_sent: AtomicU64::new(0),
            bytes_recv: AtomicU64::new(0),
            connection_state: AtomicU8::new(0),
            rtt_ms: AtomicU32::new(0),
            queue_ms: AtomicU32::new(0),
        });
        let bridge = Bridge::new(&cfg, metrics).unwrap();
        let handle = bridge.rooms();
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
        let client = Client { proxy_ev: proxy_ev_tx, to_app: to_app_rx, logs, rooms: handle, _shutdown: shutdown_tx, _cmd: cmd_tx };
        // A program's request before the tunnel is up is dropped, as it would be.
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

    /// The room's state once `cond` holds for it.
    async fn wait_room(&self, what: &str, cond: impl Fn(&ostp_client::rooms::RoomStatus) -> bool) -> ostp_client::rooms::RoomStatus {
        for _ in 0..400 {
            if let Some(r) = self.rooms.status().into_iter().find(|r| cond(r)) {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for: {what}\nrooms: {:?}\nlog:\n{}", self.rooms.status(), self.log_text());
    }

    /// Opens a UDP association and waits for the server to accept it.
    async fn associate(&mut self) {
        self.proxy_ev.send(ProxyEvent::UdpAssociate { stream_id: STREAM }).await.unwrap();
        match timeout(Duration::from_secs(5), self.to_app.recv()).await {
            Ok(Some((STREAM, ProxyToClientMsg::ConnectOk | ProxyToClientMsg::ConnectOkV6))) => {}
            other => panic!("no UDP association ({other:?}); log:\n{}", self.log_text()),
        }
    }

    /// Sends `data` to `target` until an answer comes (UDP may lose some).
    async fn ask(&mut self, target: &str, data: &[u8]) -> Option<(String, Vec<u8>)> {
        for _ in 0..24 {
            self.proxy_ev
                .send(ProxyEvent::UdpData { stream_id: STREAM, target: target.to_string(), payload: Bytes::copy_from_slice(data) })
                .await
                .unwrap();
            if let Ok(Some((STREAM, ProxyToClientMsg::UdpData(from, d)))) = timeout(Duration::from_millis(250), self.to_app.recv()).await {
                return Some((from, d.to_vec()));
            }
        }
        None
    }

    /// Sends `data` a few times and says nothing about an answer.
    async fn shout(&mut self, target: &str, data: &[u8]) {
        for _ in 0..6 {
            self.proxy_ev
                .send(ProxyEvent::UdpData { stream_id: STREAM, target: target.to_string(), payload: Bytes::copy_from_slice(data) })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// A game on localhost: answers "echo:" and what it got, and reports every
/// datagram it receives.
async fn start_game() -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let _ = tx.send(buf[..n].to_vec());
            let mut answer = b"echo:".to_vec();
            answer.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&answer, from).await;
        }
    });
    (port, rx)
}

fn factorio(port: u16) -> serde_json::Value {
    serde_json::json!({ "list": [{ "name": "factorio", "members": ["alice", "bob", "carol"], "ports": [format!("udp/{port}")] }] })
}

async fn a_joiner_reaches_the_host_and_the_answer_comes_back(v6: bool) {
    let (port, mut game) = start_game().await;
    let server = start_server(v6, Some(factorio(port))).await;
    let host = Client::start(&server, ALICE, &["factorio"]).await;
    let mut joiner = Client::start(&server, BOB, &["factorio"]).await;

    // Both are in: each got an address in the room network and the room's ports.
    let h = host.wait_room("the host joined", |r| r.joined && r.address.is_some()).await;
    assert_eq!(h.network.as_deref(), Some("10.88.0.0/16"));
    assert_eq!(h.ports, [format!("udp/{port}")]);
    let host_addr = h.address.unwrap();
    // The joiner sees the host, by name and address, once the host is here.
    let j = joiner.wait_room("the joiner sees the host online", |r| r.joined && r.members.iter().any(|m| m.name == "alice" && m.online)).await;
    assert_eq!(j.members.iter().find(|m| m.name == "alice").unwrap().address, host_addr);
    assert_ne!(j.address.as_deref(), Some(host_addr.as_str()));
    host.wait_room("the host sees the joiner", |r| r.members.iter().any(|m| m.name == "bob" && m.online)).await;

    joiner.associate().await;
    let target = format!("{host_addr}:{port}");
    let (from, answer) = joiner.ask(&target, b"hello host").await.unwrap_or_else(|| {
        panic!("no answer from the game through the room; joiner log:\n{}\nhost log:\n{}", joiner.log_text(), host.log_text())
    });
    assert_eq!(from, target, "the answer is from the host's room address and the game's port");
    assert_eq!(answer, b"echo:hello host");
    assert_eq!(game.recv().await.unwrap(), b"hello host", "the game received the datagram on its own localhost port");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_reaches_the_host_over_v6() {
    a_joiner_reaches_the_host_and_the_answer_comes_back(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_reaches_the_host_over_v5() {
    a_joiner_reaches_the_host_and_the_answer_comes_back(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_unlisted_ports_and_clients_that_never_joined_get_nothing_through() {
    let (port, mut game) = start_game().await;
    // Something else listening on this machine, on a port the room does not list.
    let (other_port, mut other) = start_game().await;
    let server = start_server(true, Some(factorio(port))).await;
    let host = Client::start(&server, ALICE, &["factorio"]).await;
    let h = host.wait_room("the host joined", |r| r.joined && r.address.is_some()).await;
    let host_addr = h.address.unwrap();

    // mallory is no member of the room: his join is refused, in words.
    let mallory = Client::start(&server, MALLORY, &["factorio"]).await;
    let r = mallory.wait_room("mallory is refused", |r| r.error.is_some()).await;
    assert!(!r.joined);
    assert!(r.error.unwrap().contains("no room \"factorio\""), "the reason is the server's");
    assert!(mallory.log_text().contains("Room \"factorio\": the server refused"), "{}", mallory.log_text());

    // Without a join, eve's datagram to the host's room address goes nowhere. So does
    // one from a member that did not join (carol is listed but asked for no room).
    let mut eve = Client::start(&server, EVE, &[]).await;
    eve.associate().await;
    eve.shout(&format!("{host_addr}:{port}"), b"let me in").await;
    let mut carol = Client::start(&server, CAROL, &[]).await;
    carol.associate().await;
    carol.shout(&format!("{host_addr}:{port}"), b"never joined").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(game.try_recv().is_err(), "a stranger's or a non-joined member's datagram reached the game");

    // bob joins; an unlisted port still gets nothing, the listed one works.
    let mut bob = Client::start(&server, BOB, &["factorio"]).await;
    bob.wait_room("bob joined", |r| r.joined && r.members.iter().any(|m| m.name == "alice" && m.online)).await;
    bob.associate().await;
    bob.shout(&format!("{host_addr}:{other_port}"), b"wrong port").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(other.try_recv().is_err(), "a port the room does not list was reached");
    assert!(game.try_recv().is_err());
    // An address of the room network that is nobody's goes nowhere either.
    bob.shout(&format!("10.88.250.250:{port}"), b"nobody").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(game.try_recv().is_err());
    let (_, answer) = bob.ask(&format!("{host_addr}:{port}"), b"now properly").await.expect("the listed port answers");
    assert_eq!(answer, b"echo:now properly");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_rooms_refuses_a_join_in_words() {
    let server = start_server(true, None).await;
    let client = Client::start(&server, ALICE, &["factorio"]).await;
    let r = client.wait_room("the refusal", |r| r.error.is_some()).await;
    assert!(!r.joined);
    assert!(r.error.unwrap().contains("this server has no rooms"));
    assert!(client.log_text().contains("this server has no rooms"), "{}", client.log_text());
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_joined_unless_the_user_asked() {
    let (port, _game) = start_game().await;
    let server = start_server(true, Some(factorio(port))).await;
    // alice is a member, but her config names no room.
    let client = Client::start(&server, ALICE, &[]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(client.rooms.status().is_empty());
    assert!(!client.log_text().contains("Room \""), "{}", client.log_text());
}
