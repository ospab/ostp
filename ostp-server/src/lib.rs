use anyhow::Result;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use dispatcher::{DispatchOutcome, Dispatcher};
use ostp_core::relay::RelayMessage;
use signal::wait_for_shutdown_signal;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, Duration, Instant};

/// Shared per-session download-direction congestion headroom (packets),
/// published by `handle_tick` from `Dispatcher::snapshot_backpressure` and
/// read lock-free by relay reader tasks. See that method's doc comment for
/// why this exists.
pub(crate) type SessionBackpressure = Arc<RwLock<HashMap<u32, Arc<send_gate::SendGate>>>>;

mod dispatcher;
mod logs;
pub mod outbound;
pub mod api;
pub mod config_io;
pub mod fallback;
pub mod transport;
pub mod tls;
pub mod relay_node;
mod relay;
mod udp_assoc;
mod signal;
pub mod dns;
pub mod router;
pub mod ip_names;
pub mod overnet;
pub mod rooms;
pub mod warp;
pub mod password;
pub mod target_policy;
mod admission;
pub mod shards;
mod send_gate;
pub(crate) mod carrier_queue;
mod subscription;
pub mod devices;
pub mod server_info;

pub use subscription::SubscriptionSettings;

pub use outbound::{OutboundAction, OutboundConfig, OutboundRule};
pub use api::ApiConfig;
pub use dispatcher::UserStatsSnapshot;
pub use fallback::FallbackConfig;
pub use relay_node::RelayConfig;
pub use overnet::OvernetConfig;

// ── Internal event types ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum UiCommand {
    Shutdown,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum UiEvent {
    #[allow(dead_code)]
    PeerSeen { peer: IpAddr },
    #[allow(dead_code)] Rx { peer: IpAddr, bytes: usize },
    #[allow(dead_code)] Tx { peer: IpAddr, bytes: usize },
    UnauthorizedProbe { peer: IpAddr, bytes: usize },
    KeyCreated { key: String },
    /// A line that is always logged.
    Info(String),
    /// A line that is logged only in `debug`.
    Log(String),
    #[allow(dead_code)]
    KeyCount(usize),
}

/// Bytes a stream may have waiting for its target to accept them. Without a
/// limit a client sending faster than the target reads (an upload to a slow
/// site, or on purpose) grew the server's memory without bound. Past it the
/// stream is reset. This is the v5 rule: in a v6 session the stream's window
/// (`ostp_core::relay::INITIAL_STREAM_WINDOW`) holds the sender instead, see
/// `V6_QUEUED_UPLOAD_LIMIT`.
pub(crate) const MAX_QUEUED_UPLOAD: usize = 32 * 1024 * 1024;

/// A v6 sender never has more than its window unwritten at the target, so a
/// stream with more than twice that waiting broke the flow control; only then
/// is it reset. A slow target never reaches it.
pub(crate) const V6_QUEUED_UPLOAD_LIMIT: usize = 2 * ostp_core::relay::INITIAL_STREAM_WINDOW as usize;

/// What a task that reads a target hands to the server loop.
pub(crate) enum StreamOut {
    /// Data, and the frames the reader claimed for it from the session's
    /// send gate (`SendGate::claim`); the loop reports them sent.
    Data(Vec<u8>, i64),
    /// v6: the target sent its last byte (half-close).
    Fin,
    /// The target's connection ended or failed: `Close` in a v5 session, an
    /// abort with a reason in v6.
    Close,
}

/// A message from a target's reader, with the send gate of the session it
/// was started for. A gate that is no longer the session's (the session ended,
/// or its id was taken by a new handshake) marks a message for a session that
/// is gone: it is discarded rather than sent into another one.
pub(crate) struct FromTarget {
    pub session_id: u32,
    pub stream_id: u32,
    pub gate: Arc<send_gate::SendGate>,
    pub out: StreamOut,
}

pub(crate) struct RemoteState {
    /// The queue to the task that writes to the target; `None` once the
    /// client's `Fin` has closed it (the task then shuts the target's write
    /// side down after the last queued byte).
    pub data_tx: Option<mpsc::UnboundedSender<Bytes>>,
    /// v6: which halves of the stream have sent `Fin`.
    pub halves: ostp_core::streams::HalfClose,
    /// Bytes in `data_tx` not yet written to the target.
    pub queued: Arc<std::sync::atomic::AtomicUsize>,
    pub udp_tx: Option<mpsc::Sender<(String, Bytes)>>,
    pub cancel_tx: mpsc::Sender<()>,
    #[allow(dead_code)]
    pub is_dns: bool,
    /// Flow control toward the client (see `send_gate::StreamWindow`).
    pub window: Option<Arc<send_gate::StreamWindow>>,
    /// A room stream (see `rooms`): the member leaves the room when this state
    /// is dropped, with the stream or its session.
    pub room: Option<rooms::RoomLink>,
}

// ── Public API ───────────────────────────────────────────────────────────────

/// Everything `run_server` needs, resolved from the on-disk config by the CLI.
pub struct ServerParams {
    pub bind_addrs: Vec<String>,
    pub server_public_ip: Option<String>,
    pub bind_ip: Option<String>,
    pub access_keys: Vec<(String, crate::api::UserMeta)>,
    pub outbound: Option<OutboundConfig>,
    pub api_config: Option<ApiConfig>,
    pub fallback_config: Option<FallbackConfig>,
    /// What the log may say (`log.privacy`; see `ostp_core::logpriv`). `debug`
    /// also turns on the verbose lines and the per-stream detail.
    pub privacy: ostp_core::logpriv::Privacy,
    pub dns_config: Option<dns::DnsConfig>,
    pub config_path: Option<std::path::PathBuf>,
    /// Enabled `tls` section, resolved.
    pub tls: Option<tls::TlsSettings>,
    /// Enabled `subscription` section, resolved (needs `tls`).
    pub subscription: Option<SubscriptionSettings>,
    /// The `overnet` section: `.ov` for clients and the overnet exit.
    pub overnet: Option<OvernetConfig>,
    /// The `warp` section: Cloudflare WARP as this server's exit.
    pub warp: Option<warp::WarpConfig>,
    /// Clients may reach this machine's services and private networks.
    pub local_access: bool,
    /// The `protocol` section: the server's static X25519 private key
    /// (protocol v6) and whether v5 clients are still accepted. Read at
    /// start; a change takes a restart (the hot reload covers access keys only).
    pub wire: WireSettings,
}

/// Which wire versions the server speaks.
#[derive(Debug, Clone, Default)]
pub struct WireSettings {
    /// The private half of the server key. `None`: v5 only, as before 0.5.0.
    pub server_key: Option<[u8; 32]>,
    /// Keep accepting v5 clients next to v6. Ignored without a key.
    pub accept_v5: bool,
}

pub async fn run_server(params: ServerParams) -> Result<()> {
    let ServerParams {
        bind_addrs,
        server_public_ip,
        bind_ip,
        access_keys,
        outbound,
        api_config,
        fallback_config,
        privacy,
        dns_config,
        config_path,
        tls,
        subscription,
        overnet,
        warp,
        local_access,
        wire,
    } = params;
    ostp_core::logpriv::set_privacy(privacy);
    let debug = privacy == ostp_core::logpriv::Privacy::Debug;
    let mut keys_map = HashMap::new();
    for (key, meta) in access_keys {
        keys_map.insert(key, meta);
    }
    let shared_keys = std::sync::Arc::new(std::sync::RwLock::new(keys_map));

    let mut sockets = Vec::new();
    for bind_addr in &bind_addrs {
        let addr = bind_addr.parse::<std::net::SocketAddr>()
            .map_err(|e| anyhow::anyhow!("invalid bind addr '{}': {}", bind_addr, e))?;
        let domain = if addr.is_ipv6() { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
        let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        let _ = sock.set_recv_buffer_size(33554432);
        let _ = sock.set_send_buffer_size(33554432);
        sock.bind(&addr.into())?;
        sock.set_nonblocking(true)?;
        let udp_sock = UdpSocket::from_std(sock.into())?;
        tracing::info!("UDP socket bound to {}", bind_addr);
        sockets.push(std::sync::Arc::new(udp_sock));
    }
    if sockets.is_empty() { anyhow::bail!("no bind addresses specified"); }

    use ostp_core::{NoiseRole, ProtocolConfig};
    // Keys and handshake padding are overridden per session by the dispatcher
    // (derive_all_secrets).
    // The sent history is not lowered here to save memory: the tunnel's TCP
    // streams end at this server, so OSTP's ARQ is their only delivery
    // guarantee, and a frame evicted before it was acknowledged is lost for
    // good and silently corrupts its stream.
    // `mtu_auto`: a v6 session on a datagram carrier finds the datagram size
    // this server sends to it (`ostp_core::pmtu`); a v5 session, and any
    // session on TCP or TLS, uses the 1350 given here, as before.
    let protocol_config = ProtocolConfig {
        max_padding: 256,
        mtu_auto: true,
        ..ProtocolConfig::with_defaults(NoiseRole::Responder, 1350)
    };

    // One packet loop per core, each with its share of the sessions (see
    // `shards`).
    let shard_count = shards::shard_count();
    let shared = dispatcher::Shared::new(shared_keys.clone(), shard_count);
    let dispatchers: Vec<Dispatcher> = (0..shard_count)
        .map(|i| {
            let mut d = Dispatcher::shard(protocol_config.clone(), shared.clone(), i);
            d.set_wire_versions(wire.server_key, wire.accept_v5);
            d
        })
        .collect();
    // Only the public half is ever used outside the dispatcher (links, logs).
    let server_pk = wire.server_key.as_ref().map(ostp_core::crypto::noise::server_public_key);
    match (&server_pk, wire.accept_v5) {
        (Some(_), true) => tracing::info!("Wire: protocol v6 with a server key; clients older than 0.5.0 are still accepted (`ostp key legacy off` ends it)"),
        (Some(_), false) => tracing::info!("Wire: protocol v6 only; clients older than 0.5.0 are refused"),
        (None, _) => tracing::info!("Wire: old handshake only (no server key in the config; `ostp key server new` creates one)"),
    }

    // Traffic per user carries over restarts and updates: without this every
    // restart zeroed the counters, and with them the traffic limits.
    let stats_file = config_path.as_ref().and_then(|p| p.parent()).map(|d| d.join(STATS_FILE));
    let process_started = std::time::SystemTime::now();
    if let Some(path) = &stats_file {
        let restored = restore_user_traffic(path, &shared.user_stats_ref(), &shared_keys);
        if restored > 0 {
            tracing::info!("traffic of {restored} user(s) restored from {}", path.display());
        }
    }
    let traffic = shared.user_stats_ref();

    // The operator's `server_info`, read now and on every reload; clients
    // get it only inside the tunnel (see `server_info`).
    let info_state = Arc::new(server_info::ServerInfoState::default());
    info_state.set_carriers(server_info::carriers(tls.is_some()));
    if let Some(path) = &config_path {
        if let Ok(cfg) = config_io::parse_config(path) {
            info_state.set_operator(server_info::OperatorInfo::from_config(&cfg));
        }
    }
    let info_reload = info_state.clone();

    // The rooms: read now, and again with every reload of the config.
    let rooms_dir = config_path.as_ref().and_then(|p| p.parent()).map(|d| d.to_path_buf());
    let rooms_hub = Arc::new(rooms::RoomHub::new(rooms_dir.as_ref().map(|d| d.join(rooms::STATE_FILE))));
    if let Some(path) = &config_path {
        if let Ok(cfg) = config_io::parse_config(path) {
            let keys = shared_keys.read().unwrap_or_else(|e| e.into_inner()).clone();
            apply_rooms(&rooms_hub, cfg.get("rooms"), &keys);
        }
    }
    let rooms_reload = rooms_hub.clone();
    // Rooms of users idle for too long go, and what `ostp rooms delete` left
    // for the running server is done.
    {
        let hub = rooms_hub.clone();
        let requests = rooms_dir.map(|d| d.join(rooms::REQUESTS_FILE));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                if let Some(path) = &requests {
                    if path.exists() {
                        for line in hub.run_requests(path) {
                            tracing::info!("rooms: {line}");
                        }
                    }
                }
                let n = hub.sweep();
                if n > 0 {
                    tracing::info!("rooms: {n} idle room(s) deleted");
                }
            }
        });
    }

    // Background config hot-reloader for access keys
    let shared_keys_clone = shared_keys.clone();
    let user_stats_clone = shared.user_stats_ref();
    let config_path_clone = config_path.clone();
    tokio::spawn(async move {
        let path_to_watch = if let Some(p) = config_path_clone {
            p
        } else {
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(_) => return,
            };
            let dir = match exe.parent() {
                Some(d) => d,
                None => return,
            };
            dir.join("config.json")
        };
        
        let path_to_watch = match std::fs::canonicalize(&path_to_watch) {
            Ok(p) => p,
            Err(_) => path_to_watch,
        };

        tracing::info!("Watching configuration file for hot-reload: {:?}", path_to_watch);

        let mut last_mtime = None;
        let mut _updated_outbound: Option<OutboundConfig> = None;
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
            if let Ok(metadata) = std::fs::metadata(&path_to_watch) {
                if let Ok(mtime) = metadata.modified() {
                    if last_mtime != Some(mtime) {
                        last_mtime = Some(mtime);
                        match std::fs::read_to_string(&path_to_watch) {
                            Ok(content) => {
                                #[derive(serde::Deserialize)]
                                struct ServerReloadConfig {
                                    mode: String,
                                    #[serde(default)]
                                    access_keys: Vec<ostp_core::access_keys::AccessKeyEntry>,
                                    #[serde(default)]
                                    server_info: Option<serde_json::Value>,
                                    #[serde(default)]
                                    rooms: Option<serde_json::Value>,
                                }
                                
                                let mut stripped = json_comments::StripComments::new(content.as_bytes());
                                let mut content_str = String::new();
                                use std::io::Read;
                                if let Err(e) = stripped.read_to_string(&mut content_str) {
                                    tracing::error!("Failed to strip comments from config during hot-reload: {}", e);
                                    continue;
                                }

                                match serde_json::from_str::<ServerReloadConfig>(&content_str) {
                                    Ok(cfg) => {
                                        if cfg.mode == "server" {
                                            let operator = cfg
                                                .server_info
                                                .and_then(|v| serde_json::from_value::<server_info::OperatorInfo>(v).ok())
                                                .unwrap_or_default();
                                            info_reload.set_operator(operator);
                                            let mut new_keys = HashMap::new();
                                            for uc in cfg.access_keys {
                                                let max_devices = uc.max_devices();
                                                let expires_at = uc.expires_at();
                                                let sub_id = uc.sub_id();
                                                let (k, name, limit_bytes) = uc.into_parts();
                                                new_keys.insert(k, crate::api::UserMeta { name, limit_bytes, max_devices, expires_at, sub_id });
                                            }
                                            
                                            // 1. Update shared_keys
                                            let mut keys_lock = shared_keys_clone.write().unwrap_or_else(|e| e.into_inner());
                                            *keys_lock = new_keys.clone();
                                            
                                            // 2. Synchronize user_stats limits & cleanup deleted keys
                                            let mut stats_lock = user_stats_clone.write().unwrap_or_else(|e| e.into_inner());
                                            stats_lock.retain(|k, _| new_keys.contains_key(k));
                                            
                                            for (k, meta) in &new_keys {
                                                let entry_info = stats_lock.get(k).map(|e| {
                                                    (
                                                        e.limit_bytes,
                                                        e.bytes_up.load(std::sync::atomic::Ordering::Relaxed),
                                                        e.bytes_down.load(std::sync::atomic::Ordering::Relaxed),
                                                        e.connections.load(std::sync::atomic::Ordering::Relaxed),
                                                        e.created_at,
                                                    )
                                                });
                                                if let Some((limit_bytes, bytes_up, bytes_down, connections, created_at)) = entry_info {
                                                    if limit_bytes != meta.limit_bytes {
                                                        stats_lock.insert(k.clone(), std::sync::Arc::new(dispatcher::UserStats {
                                                            bytes_up: portable_atomic::AtomicU64::new(bytes_up),
                                                            bytes_down: portable_atomic::AtomicU64::new(bytes_down),
                                                            connections: portable_atomic::AtomicU64::new(connections),
                                                            limit_bytes: meta.limit_bytes,
                                                            created_at,
                                                        }));
                                                    }
                                                } else {
                                                    stats_lock.insert(k.clone(), std::sync::Arc::new(dispatcher::UserStats::new(meta.limit_bytes)));
                                                }
                                            }
                                            
                                            tracing::info!("Hot-reloaded {} access keys from {:?}", keys_lock.len(), path_to_watch);
                                            // Rooms resolve their members against the users, so they follow.
                                            apply_rooms(&rooms_reload, cfg.rooms.as_ref(), &new_keys);
                                        }
                                    }
                                    Err(e) => {
                                        tracing::error!("Failed to parse config file during hot-reload: {}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::error!("Failed to read config file during hot-reload: {}", e);
                            }
                        }
                    }
                }
            }
        }
    });

    // Инициализируем DNS-сервер
    let dns_cfg = dns_config.unwrap_or_default();
    // Lists are cached next to the config (…/dns/lists).
    let dns_data = config_path.as_ref().and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let dns_server = dns::DnsServer::new(dns_cfg, dns_data);
    dns_server.set_proxy(dns::proxy_url(outbound.as_ref()));
    dns_server.start();
    // Initialize Router
    let router = {
        let mut r = router::Router::new(outbound.clone(), bind_ip, dns_server.clone(), debug);
        r.info = info_state.clone();
        r.rooms = rooms_hub.clone();
        std::sync::Arc::new(r)
    };
    {
        let panel_port = api_config
            .as_ref()
            .filter(|a| a.enabled)
            .and_then(|a| a.bind.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok());
        router.set_local_policy(local_access, panel_port);
        if local_access {
            tracing::warn!("local_access: clients may reach this server's own services and private networks");
        }
    }
    // The WireGuard client and its local SOCKS5 proxy, for as long as the server runs.
    let _warp = warp::start(warp, config_path.as_deref()).await;
    if let Some(cfg) = overnet.filter(|o| o.enabled) {
        if let Err(e) = overnet::apply(cfg, &router).await {
            tracing::error!("overnet: {e:#}");
        }
    }
    match dns::spawn_tcp_listener(dns_server.clone(), router.overnet.clone()).await {
        Ok(addr) => {
            let _ = router.dns_tcp.set(addr);
        }
        Err(e) => tracing::warn!("DNS over TCP for clients is off: {e}"),
    }

    // The panel is also served on the built-in HTTPS frontend at /{webpath},
    // but only at a secret path: at the default /panel/ anyone probing the
    // site would find an OSTP sign-in page. Without one it stays on its bind
    // address and the tunnel (10.1.0.1).
    let panel_route = api_config.as_ref().filter(|a| a.enabled).and_then(|a| {
        let webpath = a.webpath.trim_matches('/');
        if webpath.is_empty() {
            tracing::warn!("panel: no secret webpath, so it is not served on the HTTPS site (ostp panel set --webpath ...)");
            return None;
        }
        Some(transport::sniff::PanelRoute { prefix: format!("/{webpath}"), upstream: loopback_for(&a.bind) })
    });

    // Where clients reach this server, for subscription links.
    let primary = bind_addrs.first().cloned().unwrap_or_else(|| "0.0.0.0:50000".to_string());
    let parts: Vec<&str> = primary.rsplitn(2, ':').collect();
    let server_port: u16 = parts.first().and_then(|p| p.parse().ok()).unwrap_or(50000);
    let server_host = server_public_ip.unwrap_or_else(|| parts.get(1).unwrap_or(&"0.0.0.0").trim_matches(['[', ']']).to_string());
    let tls_link = tls.as_ref().and_then(|t| {
        Some(api::TlsLink {
            host: t.domain.clone()?,
            port: t.public_port,
            // Through a web server the upgrade path is required.
            path: (t.frontend != tls::Frontend::Builtin).then(|| t.ws_path.clone()),
        })
    });
    let subscription = match (subscription, &tls_link) {
        (Some(settings), Some(_)) => {
            tracing::info!("Subscriptions served at https://<domain>{}/<token>", settings.prefix);
            Some(Arc::new(subscription::SubscriptionService {
                settings,
                tls: tls_link.clone(),
                udp: (server_host.clone(), server_port),
                server_pk,
                dns: dns_server.clone(),
                keys: shared_keys.clone(),
                stats: shared.user_stats_ref(),
                lookups: Default::default(),
                devices: devices::DeviceStore::shared(config_path.as_ref().and_then(|p| p.parent()).map(|d| d.join("devices.json"))),
            }))
        }
        (Some(_), None) => {
            tracing::warn!("subscription is enabled but TLS with a domain is not; subscriptions are off");
            None
        }
        _ => None,
    };

    // Spawn Management API if configured
    if let Some(api_cfg) = api_config {
        if api_cfg.enabled {
            let api_keys = shared_keys.clone();
            let api_stats = shared.user_stats_ref();
            let server_host = server_host.clone();
            let config_path_api = config_path.clone();
            let dns_server_api = dns_server.clone();
            let router_api = router.clone();
            let tls_link = tls_link.clone();
            let sub_prefix = subscription.as_ref().map(|s| s.settings.prefix.clone());
            tokio::spawn(async move {
                api::start_api_server(api_cfg, api_keys, api_stats, server_host, server_port, server_pk, tls_link, sub_prefix, config_path_api, dns_server_api, router_api).await;
            });
        }
    }

    // Every TCP listener sniffs; the fallback target (if any) is where
    // non-OSTP traffic goes, and its listen address is one more listener.
    let fallback = fallback_config.filter(|f| f.enabled);
    let mut tcp_listen = bind_addrs.clone();
    if let Some(fb) = &fallback {
        if !tcp_listen.contains(&fb.listen) {
            tcp_listen.push(fb.listen.clone());
        }
    }
    let prepared = tls.as_ref().and_then(prepare_tls);
    let (acceptor, resolver) = match prepared {
        Some((a, r)) => (Some(a), Some(r)),
        None => (None, None),
    };
    let builtin = tls.as_ref().filter(|t| t.frontend == tls::Frontend::Builtin);
    // ACME challenges: answered on the built-in port 80, or on a local
    // responder that the web-server frontend proxies /.well-known/ to.
    let acme = tls.as_ref().filter(|t| t.cert == tls::CertSource::Acme && t.frontend != tls::Frontend::Caddy);
    let challenges = acme.map(|t| tls::acme::ChallengeStore::new(&tls::acme::state_dir(&t.config_dir)));
    let responder = match (acme, &challenges) {
        (Some(t), Some(store)) if t.frontend != tls::Frontend::Builtin => Some((t.acme.responder.clone(), store.clone())),
        _ => None,
    };
    let sniff = SniffSettings {
        tcp_listen,
        ws_path: tls.as_ref().map(|t| t.ws_path.clone()),
        subscription,
        decoy: match &fallback {
            Some(fb) => transport::sniff::Decoy::Proxy(fb.target.clone()),
            None => transport::sniff::Decoy::NotFound,
        },
        https_listen: match (builtin, &acceptor) {
            (Some(t), Some(_)) => t.https_listen.clone(),
            _ => Vec::new(),
        },
        tls: acceptor,
        panel: panel_route,
        http_listen: builtin.map(|t| t.http_listen.clone()).unwrap_or_default(),
        redirect: builtin
            .and_then(|t| t.domain.as_deref().map(|d| tls::http_frontend::RedirectTarget::new(d, t.public_port))),
        challenges: challenges.clone(),
        responder,
    };
    if let (Some(t), Some(store)) = (acme, challenges) {
        tokio::spawn(tls::acme::renewal_task(t.clone(), store, resolver));
    }

    let (ui_cmd_tx, ui_cmd_rx) = mpsc::unbounded_channel::<UiCommand>();
    let (ui_event_tx, mut ui_event_rx) = mpsc::unbounded_channel::<UiEvent>();

    // Headless event logger
    tokio::spawn(async move {
        // Rate-limit unauthorized-probe logging so a junk/probe flood can't spam the log
        // (and so a client running junk-over-UDP can't trigger a self-ban via log noise).
        let mut probe_window_start: Option<Instant> = None;
        let mut probe_suppressed: u64 = 0;
        while let Some(ev) = ui_event_rx.recv().await {
            match ev {
                UiEvent::Info(msg) => tracing::info!("{msg}"),
                UiEvent::Log(msg) => {
                    if debug {
                        tracing::info!("{msg}");
                    }
                }
                UiEvent::KeyCreated { key } => {
                    // Never log the access key verbatim — it's a shared secret.
                    tracing::info!("Access key created (fp={})", crate::dispatcher::key_fp(&key));
                }
                UiEvent::UnauthorizedProbe { peer, bytes } => {
                    if debug {
                        let now = Instant::now();
                        let elapsed = probe_window_start
                            .map(|s| now.duration_since(s))
                            .unwrap_or(Duration::MAX);
                        if elapsed >= Duration::from_secs(30) {
                            if probe_suppressed > 0 {
                                tracing::debug!(
                                    "(+{} more unauthorized probes suppressed in the previous ~30s)",
                                    probe_suppressed
                                );
                            }
                            probe_window_start = Some(now);
                            probe_suppressed = 0;
                            logs::unauthorized_probe(peer, bytes);
                        } else {
                            probe_suppressed += 1;
                        }
                    }
                }
                UiEvent::PeerSeen { .. } => {}
                _ => {}
            }
        }
    });

    let key_count = shared_keys.read().unwrap_or_else(|e| e.into_inner()).len();
    tracing::info!(listeners = bind_addrs.len(), keys = key_count, packet_loops = shard_count, "server started");
    tracing::info!("ARQ config: max_reorder=16384, reorder_buf=8192, sent_history=32768, rto=100ms");
    // The writer outlives the packet loop even when the shutdown deadline cancels it.
    let mut stats_writer = stats_file.map(StatsWriter::new);
    tokio::select! {
        res = run_server_loop(sniff, sockets, dispatchers, shared, ui_cmd_rx, ui_event_tx, shared_keys, router, &mut stats_writer) => {
            if let Err(e) = res {
                tracing::error!("Server error: {e}");
            }
        }
        // SIGTERM (what `systemctl stop` and `restart` send) or Ctrl-C: the
        // loop is told to stop, so it can send each v6 session its `Close`
        // first; if it has not finished in `SHUTDOWN_GRACE`, the process stops
        // anyway.
        _ = async {
            let _ = wait_for_shutdown_signal().await;
            tracing::info!("Shutdown signal received");
            let _ = ui_cmd_tx.send(UiCommand::Shutdown);
            tokio::time::sleep(SHUTDOWN_GRACE).await;
        } => {
            tracing::warn!("The server loop did not stop in time, stopping anyway");
        }
    }

    // A restart or an update stops the service here: keep what was counted
    // since the last periodic write (up to STATS_INTERVAL of traffic, and the
    // DNS counters and query log).
    if let Some(writer) = stats_writer {
        writer.finish(final_stats(&traffic, process_started)).await;
    }
    dns_server.persist();

    Ok(())
}

// ── Server main loop ─────────────────────────────────────────────────────────

/// TCP-side settings for the sniffing listeners.
struct SniffSettings {
    tcp_listen: Vec<String>,
    ws_path: Option<String>,
    subscription: Option<Arc<subscription::SubscriptionService>>,
    decoy: transport::sniff::Decoy,
    tls: Option<tokio_rustls::TlsAcceptor>,
    /// Built-in frontend: TLS-only listeners that also serve the panel.
    https_listen: Vec<String>,
    panel: Option<transport::sniff::PanelRoute>,
    /// Built-in frontend: plain HTTP, redirected to https.
    http_listen: Vec<String>,
    redirect: Option<tls::http_frontend::RedirectTarget>,
    challenges: Option<Arc<tls::acme::ChallengeStore>>,
    /// Local ACME responder for a web-server frontend: (address, store).
    responder: Option<(String, Arc<tls::acme::ChallengeStore>)>,
}

/// "0.0.0.0:9090" -> "127.0.0.1:9090", "[::]:9090" -> "[::1]:9090".
fn loopback_for(bind: &str) -> String {
    match bind.parse::<std::net::SocketAddr>() {
        Ok(mut a) if a.ip().is_unspecified() => {
            a.set_ip(if a.is_ipv6() {
                std::net::Ipv6Addr::LOCALHOST.into()
            } else {
                std::net::Ipv4Addr::LOCALHOST.into()
            });
            a.to_string()
        }
        _ => bind.to_string(),
    }
}

/// Loads (or, before the first issuance, stands in) the certificate and
/// starts watching it. None when OSTP terminates no TLS itself.
fn prepare_tls(t: &tls::TlsSettings) -> Option<(tokio_rustls::TlsAcceptor, Arc<tls::HotCertResolver>)> {
    if t.cert == tls::CertSource::None {
        return None;
    }
    if !t.cert_path.exists() || !t.key_path.exists() {
        match (t.cert, t.domain.as_deref()) {
            (tls::CertSource::Acme, Some(domain)) => {
                if let Err(e) = tls::write_placeholder(domain, &t.cert_path, &t.key_path) {
                    tracing::error!("TLS disabled: cannot write a placeholder certificate: {e:#}");
                    return None;
                }
                tracing::warn!(
                    "No certificate yet for {domain}; serving a self-signed placeholder until it is issued (ostp cert issue)"
                );
            }
            _ => {
                tracing::error!(
                    "TLS disabled: certificate {} or key {} not found",
                    t.cert_path.display(),
                    t.key_path.display()
                );
                return None;
            }
        }
    }
    let resolver = tls::HotCertResolver::new(&t.cert_path, &t.key_path);
    if let Err(e) = resolver.reload() {
        tracing::error!("TLS disabled: {e:#}");
        return None;
    }
    resolver.spawn_watch();
    match tls::build_acceptor(resolver.clone()) {
        Ok(a) => {
            tracing::info!("TLS enabled ({} frontend), certificate {}", t.frontend.as_str(), t.cert_path.display());
            Some((a, resolver))
        }
        Err(e) => {
            tracing::error!("TLS disabled: {e:#}");
            None
        }
    }
}

type TcpMap = std::sync::Arc<tokio::sync::RwLock<HashMap<std::net::SocketAddr, tokio::sync::mpsc::Sender<Bytes>>>>;

#[allow(clippy::too_many_arguments)]
async fn run_server_loop(
    sniff: SniffSettings,
    sockets: Vec<std::sync::Arc<UdpSocket>>,
    dispatchers: Vec<Dispatcher>,
    shared: Arc<dispatcher::Shared>,
    mut ui_cmd_rx: mpsc::UnboundedReceiver<UiCommand>,
    ui_event_tx: mpsc::UnboundedSender<UiEvent>,
    shared_keys: std::sync::Arc<std::sync::RwLock<HashMap<String, crate::api::UserMeta>>>,
    router: std::sync::Arc<crate::router::Router>,
    stats_writer: &mut Option<StatsWriter>,
) -> Result<()> {
    let tcp_map: TcpMap = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));

    // Replies go out of the socket the client reached us on (see
    // transport::udp), not a fixed "primary" one.
    let socket = std::sync::Arc::new(transport::udp::UdpSockets::new(sockets));

    // Each shard's queues: datagrams from the carriers, and messages from the
    // other shards (see `shards`).
    let mut data_txs = Vec::with_capacity(dispatchers.len());
    let mut data_rxs = Vec::with_capacity(dispatchers.len());
    let mut control_txs = Vec::with_capacity(dispatchers.len());
    let mut control_rxs = Vec::with_capacity(dispatchers.len());
    for _ in 0..dispatchers.len() {
        let (tx, rx) = mpsc::channel::<(Bytes, std::net::SocketAddr)>(UDP_INBOUND_QUEUE);
        data_txs.push(tx);
        data_rxs.push(rx);
        let (tx, rx) = mpsc::unbounded_channel::<shards::Control>();
        control_txs.push(tx);
        control_rxs.push(rx);
    }
    shared.set_controls(control_txs.clone());
    router.rooms.set_controls(control_txs.clone());
    let inbound = shards::Inbound::new(shared.routes.clone(), data_txs);

    // A recv task for each socket, handing each datagram to its shard.
    for (index, sock) in socket.sockets().iter().enumerate() {
        let sock_clone = sock.clone();
        let sockets = socket.clone();
        let tx = inbound.clone();
        tokio::spawn(async move {
            let mut buf = vec![0_u8; 65535];
            loop {
                match sock_clone.recv_from(&mut buf).await {
                    Ok((size, peer)) => {
                        sockets.received(index, peer);
                        let packet = Bytes::copy_from_slice(&buf[..size]);
                        match tx.try_send((packet, peer)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => note_inbound_drop(),
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    // An error ends one receive, never the socket. On Windows a
                    // datagram sent to a client socket that has closed (a client
                    // that moved, quit or reconnected) comes back as ICMP port
                    // unreachable, and the next `recv_from` of this unconnected
                    // socket fails with WSAECONNRESET; elsewhere a receive can
                    // fail for a moment too (no buffers). Leaving the loop here
                    // stopped all UDP for every client until a restart, while
                    // TCP kept working.
                    Err(e) => match e.kind() {
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused => {}
                        _ => {
                            tracing::warn!("UDP receive error on socket {index}: {e}");
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    },
                }
            }
        });
    }

    // TCP listeners (UoT, plus HTTP upgrade and decoy on the same ports)
    let limiter = Arc::new(transport::limiter::ConnLimiter::new());
    let pending = Arc::new(tokio::sync::Semaphore::new(transport::sniff::MAX_PENDING));
    let sniff_ctx = Arc::new(transport::sniff::SniffCtx {
        tls: sniff.tls.clone(),
        tls_required: false,
        panel: None,
        ws_path: sniff.ws_path.clone(),
        subscription: sniff.subscription.clone(),
        decoy: sniff.decoy.clone(),
        limiter: limiter.clone(),
        pending: pending.clone(),
        tcp_map: tcp_map.clone(),
        udp_tx: inbound.clone(),
    });
    for addr in &sniff.tcp_listen {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!("TCP listener bound to {}", addr);
                tokio::spawn(transport::sniff::serve_listener(listener, sniff_ctx.clone()));
            }
            Err(e) => tracing::warn!("Failed to bind TCP listener to {}: {}", addr, e),
        }
    }
    drop(sniff_ctx);

    if !sniff.https_listen.is_empty() {
        let https_ctx = Arc::new(transport::sniff::SniffCtx {
            tls: sniff.tls.clone(),
            tls_required: true,
            panel: sniff.panel.clone(),
            ws_path: sniff.ws_path.clone(),
            subscription: sniff.subscription.clone(),
            decoy: sniff.decoy.clone(),
            limiter,
            pending,
            tcp_map: tcp_map.clone(),
            udp_tx: inbound.clone(),
        });
        for addr in &sniff.https_listen {
            match tokio::net::TcpListener::bind(addr).await {
                Ok(listener) => {
                    tracing::info!("HTTPS listener bound to {}", addr);
                    tokio::spawn(transport::sniff::serve_listener(listener, https_ctx.clone()));
                }
                Err(e) => tracing::error!(
                    "Failed to bind HTTPS on {addr}: {e} (another web server on 443, or not running as root?)"
                ),
            }
        }
    }
    if let Some(target) = sniff.redirect {
        let store = sniff
            .challenges
            .clone()
            .unwrap_or_else(|| tls::acme::ChallengeStore::new(std::path::Path::new(".")));
        let app = tls::acme::challenge_router(store, Some(target));
        for addr in &sniff.http_listen {
            match tokio::net::TcpListener::bind(addr).await {
                Ok(listener) => {
                    tracing::info!("HTTP listener bound to {} (redirect to https)", addr);
                    tokio::spawn(tls::http_frontend::serve(listener, app.clone()));
                }
                Err(e) => tracing::error!(
                    "Failed to bind HTTP on {addr}: {e} (another web server on 80, or not running as root?)"
                ),
            }
        }
    }
    if let Some((addr, store)) = sniff.responder {
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(listener) => {
                tracing::info!("ACME responder bound to {}", addr);
                tokio::spawn(tls::http_frontend::serve(listener, tls::acme::challenge_router(store, None)));
            }
            Err(e) => tracing::error!("Failed to bind the ACME responder on {addr}: {e}"),
        }
    }

    drop(inbound); // The queues close when all carriers have ended

    if router.debug {
        let _ = ui_event_tx.send(UiEvent::Log(format!("Server loop started ({} packet loops)", dispatchers.len())));
        let _ = ui_event_tx.send(UiEvent::KeyCount(shared_keys.read().unwrap_or_else(|e| e.into_inner()).len()));
    }

    let mut shard_tasks = tokio::task::JoinSet::new();
    for ((dispatcher, data_rx), control_rx) in dispatchers.into_iter().zip(data_rxs).zip(control_rxs) {
        let shard = Shard::new(dispatcher, tcp_map.clone(), socket.clone(), ui_event_tx.clone(), router.clone());
        shard_tasks.spawn(Shard::run(shard, data_rx, control_rx));
    }

    let started_at = std::time::SystemTime::now();
    let mut stats_tick = interval(STATS_INTERVAL);

    loop {
        tokio::select! {
            _ = stats_tick.tick(), if stats_writer.is_some() => {
                if let Some(writer) = stats_writer.as_mut() {
                    writer.periodic(|| StatsFile {
                        written_at: unix_secs(std::time::SystemTime::now()),
                        started_at: unix_secs(started_at),
                        sessions: shared.active_sessions(),
                        users: shared.snapshot_all_users(),
                    });
                }
            }
            cmd = ui_cmd_rx.recv() => {
                match cmd {
                    Some(UiCommand::Shutdown) | None => {
                        let _ = ui_event_tx.send(UiEvent::Info("Shutdown command received".to_string()));
                        // Every v6 session is told the server is stopping. The
                        // service manager's stop and restart both arrive here
                        // as SIGTERM; `ostp` leaves a marker right before it
                        // restarts the service (see `RESTART_MARKER`), and then
                        // the reason is "restarting", which clients answer by
                        // reconnecting instead of stopping.
                        let reason = if restart_announced() {
                            ostp_core::CloseReason::ServerRestarting
                        } else {
                            ostp_core::CloseReason::ServerShutdown
                        };
                        for tx in &control_txs {
                            let _ = tx.send(shards::Control::Shutdown(reason));
                        }
                        // Each shard sends its sessions their `Close` and ends.
                        while shard_tasks.join_next().await.is_some() {}
                        break;
                    }
                }
            }
            // A packet loop never ends by itself: if one did (a panic), its
            // clients would hang. The server stops instead, and the service
            // manager starts it again, as when the single loop failed.
            Some(ended) = shard_tasks.join_next() => {
                anyhow::bail!("a packet loop stopped: {ended:?}");
            }
        }
    }

    Ok(())
}

/// One packet loop: the sessions of one shard (see `shards`), their streams
/// and send gates, and their 10 ms tick.
struct Shard {
    dispatcher: Dispatcher,
    tcp_map: TcpMap,
    socket: Arc<transport::udp::UdpSockets>,
    ui_event_tx: mpsc::UnboundedSender<UiEvent>,
    router: Arc<router::Router>,
    remotes: HashMap<(u32, u32), RemoteState>,
    peer_last_seen: HashMap<IpAddr, Instant>,
    peer_available: HashMap<IpAddr, bool>,
    last_empty_app_log: Instant,
    session_backpressure: SessionBackpressure,
    // Unbounded, but holds no more data than the readers claimed from their
    // sessions' send gates (see `send_gate`), plus the ends of streams.
    stream_tx: mpsc::UnboundedSender<FromTarget>,
    udp_reply_tx: mpsc::Sender<(u32, u32, String, Vec<u8>)>,
    // Flow control: bytes of a stream written to its target, to be granted
    // back to the client as a `Window`.
    grant_tx: mpsc::UnboundedSender<(u32, u32, u32)>,
    connect_tx: relay::ConnectTx,
}

/// The receiving ends of a shard's own queues.
struct ShardQueues {
    stream_rx: mpsc::UnboundedReceiver<FromTarget>,
    udp_reply_rx: mpsc::Receiver<(u32, u32, String, Vec<u8>)>,
    grant_rx: mpsc::UnboundedReceiver<(u32, u32, u32)>,
    connect_rx: mpsc::UnboundedReceiver<relay::ConnectDone>,
}

impl Shard {
    fn new(
        dispatcher: Dispatcher,
        tcp_map: TcpMap,
        socket: Arc<transport::udp::UdpSockets>,
        ui_event_tx: mpsc::UnboundedSender<UiEvent>,
        router: Arc<router::Router>,
    ) -> (Self, ShardQueues) {
        let (stream_tx, stream_rx) = mpsc::unbounded_channel::<FromTarget>();
        let (udp_reply_tx, udp_reply_rx) = mpsc::channel::<(u32, u32, String, Vec<u8>)>(UDP_REPLY_QUEUE);
        let (grant_tx, grant_rx) = mpsc::unbounded_channel::<(u32, u32, u32)>();
        let (connect_tx, connect_rx) = mpsc::unbounded_channel::<relay::ConnectDone>();
        let shard = Self {
            dispatcher,
            tcp_map,
            socket,
            ui_event_tx,
            router,
            remotes: HashMap::new(),
            peer_last_seen: HashMap::new(),
            peer_available: HashMap::new(),
            last_empty_app_log: Instant::now(),
            session_backpressure: Arc::new(RwLock::new(HashMap::new())),
            stream_tx,
            udp_reply_tx,
            grant_tx,
            connect_tx,
        };
        (shard, ShardQueues { stream_rx, udp_reply_rx, grant_rx, connect_rx })
    }

    async fn datagram(&mut self, packet: Bytes, peer: std::net::SocketAddr, hint: Option<u32>) {
        if let Err(e) = handle_udp_packet(
            packet, peer, hint, &mut self.dispatcher, &self.tcp_map, &self.socket, &mut self.remotes, &self.ui_event_tx,
            self.udp_reply_tx.clone(), self.connect_tx.clone(),
            self.router.clone(),
            &mut self.peer_last_seen, &mut self.peer_available, &mut self.last_empty_app_log,
            &self.session_backpressure
        ).await {
            tracing::error!("handle_udp_packet error: {}", e);
        }
    }

    async fn tick(&mut self) {
        if let Err(e) = handle_tick(
            &mut self.dispatcher, &self.tcp_map, &self.socket, &mut self.remotes, &self.ui_event_tx,
            &mut self.peer_last_seen, &mut self.peer_available, &self.session_backpressure
        ).await {
            tracing::error!("handle_tick error: {}", e);
        }
    }

    /// A message from another shard; `Some` when the server is stopping.
    async fn control(&mut self, msg: shards::Control) -> Option<ostp_core::CloseReason> {
        match msg {
            shards::Control::Adopt(adopted) => self.dispatcher.adopt(*adopted),
            shards::Control::Datagram { peer, packet, sid } => self.datagram(packet, peer, Some(sid)).await,
            shards::Control::Drop { sid, token, reason } => self.dispatcher.drop_if(sid, token, reason),
            shards::Control::Shutdown(reason) => return Some(reason),
            shards::Control::Room(delivery) => {
                delivery.pending.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                // The stream may have ended since the hub looked.
                if self.remotes.contains_key(&(delivery.session_id, delivery.stream_id)) {
                    let _ = relay::send_relay_to_stream(
                        delivery.session_id, delivery.stream_id, delivery.msg,
                        &mut self.dispatcher, &self.socket, &self.ui_event_tx, &self.tcp_map,
                    ).await;
                    if delivery.end {
                        relay::end_stream(delivery.session_id, delivery.stream_id, &mut self.remotes, &mut self.dispatcher);
                    }
                }
            }
        }
        None
    }

    async fn run(
        self_and_queues: (Self, ShardQueues),
        mut data_rx: mpsc::Receiver<(Bytes, std::net::SocketAddr)>,
        mut control_rx: mpsc::UnboundedReceiver<shards::Control>,
    ) {
        let (mut shard, queues) = self_and_queues;
        let ShardQueues { mut stream_rx, mut udp_reply_rx, mut grant_rx, mut connect_rx } = queues;
        let mut retransmit_tick = interval(Duration::from_millis(10));

        let reason = 'serving: loop {
            tokio::select! {
                Some(msg) = control_rx.recv() => {
                    if let Some(reason) = shard.control(msg).await {
                        break 'serving reason;
                    }
                }
                Some((packet, peer)) = data_rx.recv() => {
                    // What other shards sent first: a session handed over
                    // here is installed before the first datagram routed to
                    // it (see `shards`).
                    while let Ok(msg) = control_rx.try_recv() {
                        if let Some(reason) = shard.control(msg).await {
                            break 'serving reason;
                        }
                    }
                    shard.datagram(packet, peer, None).await;
                }
                Some(FromTarget { session_id, stream_id, gate, out }) = stream_rx.recv() => {
                    shard.from_target(session_id, stream_id, gate, out).await;
                }
                Some((session_id, stream_id, bytes)) = grant_rx.recv() => {
                    if shard.remotes.contains_key(&(session_id, stream_id)) {
                        let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::Window(bytes), &mut shard.dispatcher, &shard.socket, &shard.ui_event_tx, &shard.tcp_map).await;
                    }
                }
                Some((session_id, stream_id, target, data)) = udp_reply_rx.recv() => {
                    let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::UdpData(target, data), &mut shard.dispatcher, &shard.socket, &shard.ui_event_tx, &shard.tcp_map).await;
                }
                Some(done) = connect_rx.recv() => {
                    shard.connect_done(done).await;
                }
                _ = retransmit_tick.tick() => {
                    shard.tick().await;
                }
            }
        };

        // Every v6 session of this shard is told the server is stopping
        // (`reason`), and its `Close` resent until acknowledged, for at most
        // CLOSE_FLUSH.
        shard.dispatcher.close_all(reason);
        let until = Instant::now() + CLOSE_FLUSH;
        while Instant::now() < until {
            shard.tick().await;
            if shard.dispatcher.closing_pending() == 0 {
                break;
            }
            // Acknowledgements of the Close frames; a resend
            // is due on the next turn.
            let wait = tokio::time::sleep(Duration::from_millis(10));
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    _ = &mut wait => break,
                    received = data_rx.recv() => match received {
                        Some((packet, peer)) => { let _ = shard.dispatcher.on_datagram(peer, packet); }
                        None => break,
                    },
                    Some(msg) = control_rx.recv() => match msg {
                        // Closed at once: the server is stopping.
                        shards::Control::Adopt(adopted) => shard.dispatcher.adopt(*adopted),
                        shards::Control::Datagram { peer, packet, sid } => { let _ = shard.dispatcher.on_datagram_for(peer, packet, Some(sid)); }
                        shards::Control::Drop { sid, token, reason } => shard.dispatcher.drop_if(sid, token, reason),
                        shards::Control::Shutdown(_) | shards::Control::Room(_) => {}
                    },
                }
            }
        }
    }

    async fn from_target(&mut self, session_id: u32, stream_id: u32, gate: Arc<send_gate::SendGate>, out: StreamOut) {
        if let StreamOut::Data(_, frames) = &out {
            // Sent below, or discarded: either way no longer queued.
            gate.sent(*frames);
        }
        let current = self
            .session_backpressure
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .is_some_and(|g| Arc::ptr_eq(g, &gate));
        if !current {
            return;
        }
        let dispatcher = &mut self.dispatcher;
        let (socket, ui_event_tx, tcp_map) = (&self.socket, &self.ui_event_tx, &self.tcp_map);
        match out {
            StreamOut::Data(data, _) => {
                let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::Data(data), dispatcher, socket, ui_event_tx, tcp_map).await;
            }
            StreamOut::Fin => {
                // The target will send no more; the client may still
                // send. The stream is over when it has said so too.
                let finished = self.remotes.get_mut(&(session_id, stream_id)).map(|r| r.halves.local_fin());
                if let Some(finished) = finished {
                    let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::Fin, dispatcher, socket, ui_event_tx, tcp_map).await;
                    if finished {
                        relay::end_stream(session_id, stream_id, &mut self.remotes, dispatcher);
                    }
                }
            }
            StreamOut::Close => {
                let msg = if dispatcher.is_v6(session_id) {
                    RelayMessage::Abort(ostp_core::relay::ABORT_IO_ERROR)
                } else {
                    RelayMessage::Close
                };
                let _ = relay::send_relay_to_stream(session_id, stream_id, msg, dispatcher, socket, ui_event_tx, tcp_map).await;
                relay::end_stream(session_id, stream_id, &mut self.remotes, dispatcher);
            }
        }
    }

    async fn connect_done(&mut self, done: relay::ConnectDone) {
        let relay::ConnectDone { session_id, stream_id, token, target, result } = done;
        let dispatcher = &mut self.dispatcher;
        let (socket, ui_event_tx, tcp_map) = (&self.socket, &self.ui_event_tx, &self.tcp_map);
        // The stream (or its session) may have ended while the
        // connect was under way: then the connection is dropped here,
        // which closes it, and the key's slot goes back.
        let wanted = dispatcher.finish_connect(session_id, stream_id, token);
        match result {
            Ok(connected) if !wanted => {
                drop(connected);
                let _ = ui_event_tx.send(UiEvent::Log(format!("Stream [{session_id}:{stream_id}] ended before its target answered, connection closed")));
            }
            Err(_) if !wanted => {}
            Ok(connected) => {
                let relay::Started { writer, cancel_tx, window } = connected.start(session_id, stream_id, self.stream_tx.clone());
                let (data_tx, mut data_rx) = mpsc::unbounded_channel::<Bytes>();
                let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let writer_queued = queued.clone();
                let mut writer_task = writer;
                let flow_control = window.is_some();
                let grants = self.grant_tx.clone();
                tokio::spawn(async move {
                    // Written to the target since the last grant.
                    let mut written: u32 = 0;
                    while let Some(data) = data_rx.recv().await {
                        if tokio::io::AsyncWriteExt::write_all(&mut writer_task, &data).await.is_err() {
                            break;
                        }
                        writer_queued.fetch_sub(data.len(), std::sync::atomic::Ordering::Relaxed);
                        if flow_control {
                            written = written.saturating_add(data.len() as u32);
                            if written >= ostp_core::relay::WINDOW_UPDATE_STEP {
                                let _ = grants.send((session_id, stream_id, written));
                                written = 0;
                            }
                        }
                    }
                    // The queue is closed: the client said it will write
                    // no more (v6 `Fin`) or the stream ended. After the
                    // last queued byte the target gets its end of
                    // stream; its reply still comes back.
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut writer_task).await;
                });
                let v6 = dispatcher.is_v6(session_id);
                self.remotes.insert((session_id, stream_id), RemoteState { data_tx: Some(data_tx), halves: Default::default(), queued, udp_tx: None, cancel_tx, is_dns: false, window, room: None });
                let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::ConnectOk, dispatcher, socket, ui_event_tx, tcp_map).await;
                if flow_control && !v6 {
                    // v5, client's upload on this stream: its first window. It
                    // also tells the client that this stream uses flow control.
                    // In v6 the window is part of every stream and starts at
                    // `INITIAL_STREAM_WINDOW` on both sides without a message.
                    let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::Window(ostp_core::relay::INITIAL_STREAM_WINDOW), dispatcher, socket, ui_event_tx, tcp_map).await;
                }
                let _ = ui_event_tx.send(logs::connect_ok(session_id, stream_id, &target));
            }
            Err(err) => {
                let _ = ui_event_tx.send(logs::connect_failed(session_id, stream_id, &target, &err));
                let _ = relay::send_relay_to_stream(session_id, stream_id, RelayMessage::Error(format!("connect failed: {err}")), dispatcher, socket, ui_event_tx, tcp_map).await;
                // The stream never started (v6: its slot is given back).
                dispatcher.release_stream(session_id, stream_id);
            }
        }
    }
}

/// Traffic per user, written next to the config every `STATS_INTERVAL` and on
/// a clean stop, so that `ostp manage` (what the desktop app runs over SSH)
/// can show it without the management API. Read back on start: the counters
/// (and the traffic limits that depend on them) survive restarts and updates.
pub const STATS_FILE: &str = ".ostp_stats.json";
const STATS_INTERVAL: Duration = Duration::from_secs(30);
/// How long a stopping server waits for its `Close` frames to be acknowledged
/// (and resends them). Short on purpose: a restart should not be slowed down
/// by clients that are gone.
const CLOSE_FLUSH: Duration = Duration::from_millis(1500);
/// The longest the process waits for the loop to finish after the signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// Datagrams waiting for the server loop. A datagram can be 64 KiB, so the old
/// 100000 slots were gigabytes in theory; 8192 is 11 MiB of ordinary (~1.4 KiB)
/// datagrams, enough for a burst on a fast link, and 512 MiB at worst. UDP may drop: past this the datagram is
/// counted and discarded instead of buffered (the socket buffer behind it
/// would have dropped it anyway).
const UDP_INBOUND_QUEUE: usize = 8192;
/// Replies from UDP-associate sockets (full-cone: anyone may send to them)
/// waiting for the server loop.
const UDP_REPLY_QUEUE: usize = 1024;
static UDP_INBOUND_DROPPED: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(0);

fn note_inbound_drop() {
    let n = UDP_INBOUND_DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    // First drop and then every 10000th: a flood must not flood the log too.
    if n == 1 || n % 10_000 == 0 {
        tracing::warn!("UDP inbound queue full, {n} datagrams dropped so far");
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct StatsFile {
    pub written_at: u64,
    pub started_at: u64,
    pub sessions: usize,
    pub users: Vec<dispatcher::UserStatsSnapshot>,
}

/// Seeds the per-user counters from the stats file of the previous run. Only
/// users still in the config are restored; live sessions start from zero.
/// Returns how many users got their traffic back.
fn restore_user_traffic(
    path: &std::path::Path,
    stats: &Arc<RwLock<HashMap<String, Arc<dispatcher::UserStats>>>>,
    keys: &Arc<RwLock<HashMap<String, api::UserMeta>>>,
) -> usize {
    let Ok(body) = std::fs::read(path) else { return 0 };
    let saved: StatsFile = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("{} is unreadable, traffic starts from zero: {e}", path.display());
            return 0;
        }
    };
    let keys = keys.read().unwrap_or_else(|e| e.into_inner());
    let mut stats = stats.write().unwrap_or_else(|e| e.into_inner());
    let mut restored = 0;
    for u in saved.users {
        let Some(meta) = keys.get(&u.access_key) else { continue };
        let entry = dispatcher::UserStats::new(meta.limit_bytes);
        entry.bytes_up.store(u.bytes_up, std::sync::atomic::Ordering::Relaxed);
        entry.bytes_down.store(u.bytes_down, std::sync::atomic::Ordering::Relaxed);
        stats.insert(u.access_key, Arc::new(entry));
        restored += 1;
    }
    restored
}

/// The stats file as the service stops: no sessions are left.
fn final_stats(stats: &Arc<RwLock<HashMap<String, Arc<dispatcher::UserStats>>>>, started: std::time::SystemTime) -> StatsFile {
    use std::sync::atomic::Ordering;
    let stats = stats.read().unwrap_or_else(|e| e.into_inner());
    StatsFile {
        written_at: unix_secs(std::time::SystemTime::now()),
        started_at: unix_secs(started),
        sessions: 0,
        users: stats
            .iter()
            .map(|(key, us)| dispatcher::UserStatsSnapshot {
                access_key: key.clone(),
                name: None,
                bytes_up: us.bytes_up.load(Ordering::Relaxed),
                bytes_down: us.bytes_down.load(Ordering::Relaxed),
                connections: 0,
                limit_bytes: us.limit_bytes,
                online: false,
                last_seen: None,
                expires_at: None,
            })
            .collect(),
    }
}

/// Applies the `rooms` section of the config to the hub and says what changed
/// in the log. A section that is wrong is reported and leaves the rooms as
/// they were: a typo in the file must not close a running game.
fn apply_rooms(hub: &rooms::RoomHub, section: Option<&serde_json::Value>, keys: &HashMap<String, api::UserMeta>) {
    let was = hub.is_enabled();
    match hub.apply_section(section, keys) {
        Ok(warnings) => {
            // Names of rooms and users are not logged in `strict` mode.
            if ostp_core::logpriv::privacy() == ostp_core::logpriv::Privacy::Strict {
                if !warnings.is_empty() {
                    tracing::warn!("rooms: {} entries of the section name no user or room that exists", warnings.len());
                }
            } else {
                for w in warnings {
                    tracing::warn!("rooms: {w}");
                }
            }
            let rooms = hub.snapshot();
            if !rooms.is_empty() || was {
                tracing::info!("rooms: {} room(s) configured", rooms.len());
            }
        }
        Err(e) => tracing::error!("rooms: not applied: {e}"),
    }
}

/// Frames dropped because a TCP/TLS client's send queue was full.
static TCP_QUEUE_DROPS: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(0);

/// Hands a frame to a TCP/TLS client's writer. The queue is bounded, and the
/// main loop must not wait on one slow client, so a full queue drops the
/// frame; the client then NACKs the gap. That used to happen silently, which
/// hid the cause of stalls on TLS: now it is logged (the first time, then at
/// every power of two).
/// Slots kept free in a TCP/TLS client's send queue for ACKs and retransmits.
const TCP_QUEUE_RESERVE: usize = 1024;

/// How many new data frames a client on TCP or TLS can take now. The readers
/// are throttled by this as well as by the congestion window: a byte stream
/// drains at its own pace, and frames that overflowed its queue used to be
/// dropped and then waited out the long reliable-carrier RTO, which held a
/// TLS download to a few Mbit/s. UDP clients are not limited here.
///
/// The queue is also kept to about `carrier_queue::TARGET_DELAY` of what the
/// connection drains: filling all of it made tens of seconds of queue on a
/// slow link (see `carrier_queue`).
async fn tcp_headroom(
    tcp_map: &Arc<tokio::sync::RwLock<HashMap<std::net::SocketAddr, mpsc::Sender<Bytes>>>>,
    addr: std::net::SocketAddr,
) -> i64 {
    match tcp_map.read().await.get(&addr) {
        Some(tx) => {
            let free = tx.capacity().saturating_sub(TCP_QUEUE_RESERVE);
            let queued = tx.max_capacity().saturating_sub(tx.capacity());
            let room = carrier_queue::target_frames(addr).saturating_sub(queued);
            free.min(room) as i64
        }
        None => i64::MAX,
    }
}

/// What a frame on its way to a TCP/TLS client is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Urgency {
    /// Stream data from a target: on a full queue it is dropped, and the
    /// client's NACK has it resent.
    Data,
    /// Handshake replies, acknowledgements, resends and the stream and
    /// session control messages: nothing would resend a lost ACK or
    /// handshake reply, and a lost `Close` or `Fin` costs a whole RTO. These
    /// wait for room (up to `TCP_CONTROL_WAIT`) instead of being dropped.
    Control,
}

/// How long a control frame waits for room in a full queue. A client that
/// reads nothing for this long is cut off by its writer anyway
/// (`transport::uot::WRITE_STALL_TIMEOUT`).
const TCP_CONTROL_WAIT: Duration = Duration::from_secs(10);
/// Control frames waiting for room at once, server-wide: past this they are
/// dropped like data, so a stalled client cannot pile up tasks.
const TCP_CONTROL_WAITING_MAX: usize = 4096;
static TCP_CONTROL_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(crate) fn queue_to_tcp(tx: &tokio::sync::mpsc::Sender<bytes::Bytes>, frame: bytes::Bytes, urgency: Urgency) {
    use std::sync::atomic::Ordering;
    let frame = match tx.try_send(frame) {
        Err(tokio::sync::mpsc::error::TrySendError::Full(frame)) => frame,
        _ => return,
    };
    if urgency == Urgency::Control && TCP_CONTROL_WAITING.fetch_add(1, Ordering::Relaxed) < TCP_CONTROL_WAITING_MAX {
        let tx = tx.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(TCP_CONTROL_WAIT, tx.send(frame)).await;
            TCP_CONTROL_WAITING.fetch_sub(1, Ordering::Relaxed);
        });
        return;
    }
    if urgency == Urgency::Control {
        TCP_CONTROL_WAITING.fetch_sub(1, Ordering::Relaxed);
    }
    let n = TCP_QUEUE_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        tracing::warn!("a TCP/TLS client does not keep up: frame dropped from its full send queue ({n} so far)");
    }
}

fn unix_secs(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Serializes stats writes across normal operation and shutdown. A slow disk
/// skips periodic snapshots rather than letting an old one overwrite the final one.
struct StatsWriter {
    path: std::path::PathBuf,
    pending: Option<tokio::task::JoinHandle<()>>,
}

impl StatsWriter {
    fn new(path: std::path::PathBuf) -> Self {
        Self { path, pending: None }
    }

    fn periodic(&mut self, snapshot: impl FnOnce() -> StatsFile) {
        if self.pending.as_ref().is_some_and(|job| !job.is_finished()) {
            return;
        }
        let path = self.path.clone();
        let snapshot = snapshot();
        self.pending = Some(tokio::task::spawn_blocking(move || {
            if let Err(e) = write_stats_file(&path, &snapshot) {
                tracing::debug!("could not write {}: {e}", path.display());
            }
        }));
    }

    async fn finish(self, snapshot: StatsFile) {
        if let Some(job) = self.pending {
            let _ = job.await;
        }
        if let Err(e) = write_stats_file(&self.path, &snapshot) {
            tracing::warn!("could not save traffic to {}: {e}", self.path.display());
        }
    }
}

/// Written to a temporary file and renamed, so a reader never sees half of it.
/// Only root can read it: it holds the access keys.
fn write_stats_file(path: &std::path::Path, stats: &StatsFile) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec(stats).map_err(std::io::Error::other)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    std::io::Write::write_all(&mut opts.open(&tmp)?, &body)?;
    std::fs::rename(&tmp, path)
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp_packet(
    packet: Bytes,
    peer: std::net::SocketAddr,
    hint: Option<u32>,
    dispatcher: &mut Dispatcher,
    tcp_map: &std::sync::Arc<tokio::sync::RwLock<HashMap<std::net::SocketAddr, tokio::sync::mpsc::Sender<Bytes>>>>,
    socket: &transport::udp::UdpSockets,
    remotes: &mut HashMap<(u32, u32), RemoteState>,
    ui_event_tx: &mpsc::UnboundedSender<UiEvent>,
    udp_reply_tx: mpsc::Sender<(u32, u32, String, Vec<u8>)>,
    connect_tx: relay::ConnectTx,
    router: std::sync::Arc<crate::router::Router>,
    peer_last_seen: &mut HashMap<IpAddr, Instant>,
    peer_available: &mut HashMap<IpAddr, bool>,
    last_empty_app_log: &mut Instant,
    session_backpressure: &SessionBackpressure,
) -> Result<()> {
    let size = packet.len();
    let outcome = dispatcher.on_datagram_for(peer, packet, hint);
    // A new handshake took the id of a dropped session: its streams are
    // closed before the new session can open any.
    for sid in dispatcher.take_replaced() {
        let _ = ui_event_tx.send(UiEvent::Info(format!("Session {sid} replaced by a new handshake, releasing the old one's resources")));
        release_session(sid, remotes, session_backpressure);
    }
    match outcome {
        Ok(DispatchOutcome::Junk) | Ok(DispatchOutcome::Forwarded) => return Ok(()),
        Ok(DispatchOutcome::Unauthorized) => {
            let _ = ui_event_tx.send(UiEvent::UnauthorizedProbe { peer: peer.ip(), bytes: size });
        }
        Ok(DispatchOutcome::Accepted { responses, app_payloads, datagrams, resets, peer_addr }) => {
            let peer_ip = peer_addr.ip();
            let now = Instant::now();
            peer_last_seen.insert(peer_ip, now);
            let is_tcp = tcp_map.read().await.contains_key(&peer_addr);
            dispatcher.set_carrier_reliable(peer_addr, is_tcp);
            // An ACK may have opened the window: the readers learn it now, not
            // at the next tick.
            if let Some((sid, available)) = dispatcher.budget_for_addr(peer_addr) {
                let available = available.min(tcp_headroom(tcp_map, peer_addr).await);
                if let Some(gate) = session_backpressure.read().unwrap_or_else(|e| e.into_inner()).get(&sid) {
                    gate.set(available);
                }
            }
            if !peer_available.get(&peer_ip).copied().unwrap_or(false) {
                peer_available.insert(peer_ip, true);
                let proto = if is_tcp { "TCP (UoT)" } else { "UDP" };
                let _ = ui_event_tx.send(logs::client_connected(peer_ip, proto));
            }

            if app_payloads.is_empty() && now.duration_since(*last_empty_app_log) > Duration::from_secs(5) {
                *last_empty_app_log = now;
                let _ = ui_event_tx.send(logs::no_app_payloads(peer_ip, responses.len()));
            }
            for resp in responses {
                let mut sent_tcp = false;
                {
                    let map = tcp_map.read().await;
                    if let Some(tx) = map.get(&peer_addr) {
                        queue_to_tcp(tx, resp.clone(), Urgency::Control);
                        sent_tcp = true;
                    }
                }
                // A send error (an unreachable address, say) must not drop the
                // payloads this datagram delivered: the core has already
                // consumed them, nobody would send them again.
                if !sent_tcp {
                    if let Err(e) = socket.send_to(&resp, peer_addr).await {
                        logs::send_failed(peer_addr, &e);
                    }
                }
            }

            // No per-packet events or log lines here: nothing consumes Rx/Tx,
            // and a formatted line per data packet was work thrown away
            // tens of thousands of times a second.
            for (session_id, stream_id, payload) in app_payloads {
                // At trace level only: in `debug` this was a line per data
                // packet, tens of thousands a minute, drowning everything else.
                tracing::trace!("Deliver app payload sid={session_id} stream={stream_id} bytes={}", payload.len());
                // One bad message must not discard the rest of the datagram's
                // payloads (see above).
                if let Err(e) = relay::handle_relay_message(
                    peer_addr,
                    session_id,
                    stream_id,
                    payload,
                    dispatcher,
                    socket,
                    remotes,
                    ui_event_tx,
                    udp_reply_tx.clone(),
                    connect_tx.clone(),
                    router.clone(),
                    tcp_map,
                    session_backpressure,
                ).await {
                    logs::relay_rejected(session_id, stream_id, &e);
                }
            }
            // v6 datagrams (UDP): not ordered with the streams, only UdpData
            // and the packets of a room are allowed on them.
            for (session_id, stream_id, payload) in datagrams {
                match RelayMessage::decode(&payload) {
                    Ok(msg @ (RelayMessage::UdpData(..) | RelayMessage::RoomPacket(..))) => {
                        if let Err(e) = relay::handle_message(
                            peer_addr, session_id, stream_id, msg, dispatcher, socket, remotes, ui_event_tx,
                            udp_reply_tx.clone(), connect_tx.clone(), router.clone(), tcp_map, session_backpressure,
                        ).await {
                            logs::relay_rejected(session_id, stream_id, &e);
                        }
                    }
                    _ => {
                        let _ = ui_event_tx.send(UiEvent::Log(format!("Datagram of stream [{session_id}:{stream_id}] is not UDP data or a room packet, dropped")));
                    }
                }
            }
            // The peer reset these streams (v6): the targets are closed.
            for (session_id, stream_id) in resets {
                relay::reset_stream(session_id, stream_id, remotes, dispatcher, ui_event_tx);
            }
        }
        Err(err) => {
            let _ = ui_event_tx.send(logs::protocol_error(peer, &err));
        }
    }
    Ok(())
}

async fn handle_tick(
    dispatcher: &mut Dispatcher,
    tcp_map: &std::sync::Arc<tokio::sync::RwLock<HashMap<std::net::SocketAddr, tokio::sync::mpsc::Sender<Bytes>>>>,
    socket: &transport::udp::UdpSockets,
    remotes: &mut HashMap<(u32, u32), RemoteState>,
    ui_event_tx: &mpsc::UnboundedSender<UiEvent>,
    peer_last_seen: &mut HashMap<IpAddr, Instant>,
    peer_available: &mut HashMap<IpAddr, bool>,
    session_backpressure: &SessionBackpressure,
) -> Result<()> {
    let now = Instant::now();
    let peer_timeout = Duration::from_secs(45);
    for (peer_ip, last_seen) in peer_last_seen.iter() {
        let is_available = peer_available.get(peer_ip).copied().unwrap_or(false);
        if is_available && now.duration_since(*last_seen) > peer_timeout {
            peer_available.insert(*peer_ip, false);
            let _ = ui_event_tx.send(logs::client_timeout(*peer_ip));
        }
    }
    // Addresses of clients that came and went (mobile clients change theirs
    // all the time) are forgotten after a day instead of kept for good.
    peer_last_seen.retain(|_, seen| now.duration_since(*seen) < Duration::from_secs(24 * 3600));
    peer_available.retain(|ip, _| peer_last_seen.contains_key(ip));
    // Publish each active session's current download-direction headroom so
    // relay reader tasks (running on other tasks, no access to `dispatcher`)
    // can throttle without touching a lock on every read. New sessions get an
    // entry created here on their first tick after the handshake; entries for
    // sessions that no longer exist are pruned below alongside dropped_sessions.
    {
        let mut snapshot = dispatcher.snapshot_backpressure();
        let mut rooms = Vec::with_capacity(snapshot.len());
        for (sid, addr, available) in snapshot.iter_mut() {
            let room = tcp_headroom(tcp_map, *addr).await;
            *available = (*available).min(room);
            rooms.push((*sid, room));
        }
        // Retransmissions on a TCP/TLS carrier fit the same queue as new data:
        // after a move to a new connection the whole window is due at once,
        // and past the queue it was dropped (see ProtocolMachine::carrier_room).
        for (sid, room) in rooms {
            let room = (room != i64::MAX).then(|| room.max(0) as usize);
            dispatcher.set_carrier_room(sid, room);
        }
        let mut map = session_backpressure.write().unwrap_or_else(|e| e.into_inner());
        for (sid, _, available) in snapshot {
            match map.get(&sid) {
                Some(gate) => gate.set(available),
                None => { map.insert(sid, Arc::new(send_gate::SendGate::new(available))); }
            }
        }
    }

    let (frames, dropped_sessions) = dispatcher.on_tick();
    for (frame, peer_addr) in frames {
        let mut sent_tcp = false;
        {
            let map = tcp_map.read().await;
            if let Some(tx) = map.get(&peer_addr) {
                queue_to_tcp(tx, frame.clone(), Urgency::Control);
                sent_tcp = true;
            }
        }
        // Not `?`: one unreachable client would skip the other clients' frames
        // and the cleanup of the dropped sessions below, leaking their streams.
        if !sent_tcp {
            if let Err(e) = socket.send_to(&frame, peer_addr).await {
                logs::send_failed(peer_addr, &e);
            }
        }
    }
    // Streams this side gave up on (v6): their targets are closed.
    for (session_id, stream_id) in dispatcher.take_resets() {
        relay::reset_stream(session_id, stream_id, remotes, dispatcher, ui_event_tx);
    }
    for sid in dropped_sessions {
        let _ = ui_event_tx.send(UiEvent::Info(format!("Session {sid} expired, releasing resources")));
        release_session(sid, remotes, session_backpressure);
    }
    // A TCP/TLS connection that its session left (it roamed to another one)
    // a while ago and that no session uses: closed now instead of after the
    // idle timeout, with its queue and its drain entry. Dropping the map's
    // sender ends the writer once it has written what is queued.
    let vacated = dispatcher.take_vacated(VACATED_GRACE);
    if !vacated.is_empty() {
        let mut map = tcp_map.write().await;
        for addr in vacated {
            if map.remove(&addr).is_some() {
                let _ = ui_event_tx.send(UiEvent::Log("A TCP/TLS connection its session left is closed".to_string()));
            }
        }
    }
    Ok(())
}

/// How long a connection a session roamed away from is kept, in case the
/// client still uses it (a datagram from it moves the session back).
const VACATED_GRACE: Duration = Duration::from_secs(30);

/// The session is gone (expired, dropped, or its id taken by a new
/// handshake): its targets are closed and its send gate forgotten, so that
/// what its readers still hand over is discarded.
fn release_session(sid: u32, remotes: &mut HashMap<(u32, u32), RemoteState>, session_backpressure: &SessionBackpressure) {
    session_backpressure.write().unwrap_or_else(|e| e.into_inner()).remove(&sid);
    remotes.retain(|&(session_id, _), state| {
        if session_id != sid {
            return true;
        }
        let _ = state.cancel_tx.try_send(());
        false
    });
}

#[cfg(test)]
mod traffic_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn meta(limit: Option<u64>) -> api::UserMeta {
        api::UserMeta { name: None, limit_bytes: limit, max_devices: None, expires_at: None, sub_id: None }
    }

    #[test]
    fn traffic_written_on_stop_comes_back_on_start() {
        let path = std::env::temp_dir().join(format!("ostp-stats-{}.json", rand::random::<u64>()));
        let stats: Arc<RwLock<HashMap<String, Arc<dispatcher::UserStats>>>> = Arc::new(RwLock::new(HashMap::new()));
        let alice = dispatcher::UserStats::new(Some(5000));
        alice.bytes_up.store(100, Ordering::Relaxed);
        alice.bytes_down.store(4000, Ordering::Relaxed);
        alice.connections.store(2, Ordering::Relaxed);
        stats.write().unwrap().insert("key-a".into(), Arc::new(alice));
        let gone = dispatcher::UserStats::new(None);
        gone.bytes_down.store(7, Ordering::Relaxed);
        stats.write().unwrap().insert("key-gone".into(), Arc::new(gone));
        write_stats_file(&path, &final_stats(&stats, std::time::SystemTime::now())).unwrap();

        // The next start: key-gone was removed from the config meanwhile,
        // and key-a's limit changed.
        let keys = Arc::new(RwLock::new(HashMap::from([
            ("key-a".to_string(), meta(Some(4096))),
            ("key-b".to_string(), meta(None)),
        ])));
        let fresh: Arc<RwLock<HashMap<String, Arc<dispatcher::UserStats>>>> = Arc::new(RwLock::new(HashMap::new()));
        assert_eq!(restore_user_traffic(&path, &fresh, &keys), 1);
        let fresh = fresh.read().unwrap();
        let a = &fresh["key-a"];
        assert_eq!((a.bytes_up.load(Ordering::Relaxed), a.bytes_down.load(Ordering::Relaxed)), (100, 4000));
        assert_eq!(a.connections.load(Ordering::Relaxed), 0, "no session survives a restart");
        assert_eq!(a.limit_bytes, Some(4096), "the limit comes from the config, not the old file");
        assert!(a.is_over_limit(), "a restart no longer resets the traffic limit");
        assert!(!fresh.contains_key("key-gone"));
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn shutdown_stats_are_written_after_a_pending_periodic_snapshot() {
        let path = std::env::temp_dir().join(format!("ostp-stats-order-{}.json", rand::random::<u64>()));
        let mut writer = StatsWriter::new(path.clone());
        let (resume, wait) = tokio::sync::oneshot::channel::<()>();
        let old_path = path.clone();
        writer.pending = Some(tokio::spawn(async move {
            wait.await.unwrap();
            let old = StatsFile { written_at: 20, started_at: 10, sessions: 1, users: Vec::new() };
            write_stats_file(&old_path, &old).unwrap();
        }));

        writer.periodic(|| panic!("there must be at most one periodic writer"));
        let final_snapshot = StatsFile { written_at: 30, started_at: 10, sessions: 0, users: Vec::new() };
        let write = writer.finish(final_snapshot);
        tokio::pin!(write);
        assert!(futures_util::poll!(write.as_mut()).is_pending());
        assert!(!path.exists());
        resume.send(()).unwrap();
        write.await;

        let saved: StatsFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!((saved.written_at, saved.sessions), (30, 0));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_missing_or_broken_file_starts_from_zero() {
        let keys = Arc::new(RwLock::new(HashMap::from([("k".to_string(), meta(None))])));
        let stats = Arc::new(RwLock::new(HashMap::new()));
        let missing = std::env::temp_dir().join(format!("ostp-stats-missing-{}.json", rand::random::<u64>()));
        assert_eq!(restore_user_traffic(&missing, &stats, &keys), 0);
        let broken = std::env::temp_dir().join(format!("ostp-stats-broken-{}.json", rand::random::<u64>()));
        std::fs::write(&broken, b"{not json").unwrap();
        assert_eq!(restore_user_traffic(&broken, &stats, &keys), 0);
        assert!(stats.read().unwrap().is_empty());
        std::fs::remove_file(broken).unwrap();
    }
}

/// Written by `ostp` right before it restarts the service (a config change,
/// `ostp restart`, an update), read and removed by the server as it stops.
/// A stop with the marker present is a restart: clients are told so and
/// reconnect on their own instead of stopping. In /run, so it never outlives
/// a reboot.
pub const RESTART_MARKER: &str = "/run/ostp-restarting";

/// How old a marker may be and still count: a restart that systemd carries out
/// takes seconds; an older one was left behind by a restart that never came.
const RESTART_MARKER_MAX_AGE: u64 = 120;

/// Marks the next stop as a restart (see `RESTART_MARKER`). Best effort: when
/// it cannot be written the stop is announced as a shutdown, as before.
pub fn mark_restart() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = std::fs::write(RESTART_MARKER, now.to_string());
}

/// Whether this stop was announced as a restart; the marker is consumed.
fn restart_announced() -> bool {
    let Ok(text) = std::fs::read_to_string(RESTART_MARKER) else { return false };
    let _ = std::fs::remove_file(RESTART_MARKER);
    restart_marker_fresh(&text, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

fn restart_marker_fresh(text: &str, now: u64) -> bool {
    text.trim().parse::<u64>().is_ok_and(|at| at <= now && now - at <= RESTART_MARKER_MAX_AGE)
}

#[cfg(test)]
mod restart_marker_tests {
    use super::restart_marker_fresh;

    #[test]
    fn a_recent_marker_is_a_restart_and_an_old_or_bad_one_is_not() {
        assert!(restart_marker_fresh("1000", 1000));
        assert!(restart_marker_fresh("1000
", 1100));
        assert!(!restart_marker_fresh("1000", 1121), "older than two minutes");
        assert!(!restart_marker_fresh("2000", 1000), "from the future");
        assert!(!restart_marker_fresh("garbage", 1000));
        assert!(!restart_marker_fresh("", 1000));
    }
}
