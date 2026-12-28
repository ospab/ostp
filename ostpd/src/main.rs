// ostpd/src/main.rs
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use std::io::Write as _;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Mutex};
use tokio::net::TcpListener;
use portable_atomic::Ordering;

fn log_to_file(msg: &str) {
    let msg = msg.to_string();
    tokio::task::spawn_blocking(move || {
        // Same shared ostp.log as everything else — not a separate ostpd.log.
        let path = ostp_client::logging::log_file_path();
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{}", ostp_client::logging::format_line("INFO", "ostpd", &msg));
        }
    });
}



/// Launch parameters handed over in a file rather than on the command line.
/// See the `--args-file` handling in `main` for why.
#[derive(Deserialize)]
struct HelperArgs {
    port: u16,
    token: String,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase")]
enum GuiCmd {
    Start { config: String, token: String },
    Reload { config: String, token: String },
    Stop { token: String },
    /// Ask the connected server for its information again (sent inside the
    /// tunnel); the answer goes to the GUI as `server_info`.
    Info { token: String },
    /// A request of the Rooms page (`ostp_client::rooms::RoomRequest` as JSON,
    /// with its `op`); the answer goes to the GUI as `roomsreply` with this `id`.
    Rooms { token: String, id: u64, req: serde_json::Value },
    /// The display name the user chose for rooms.
    Roomnick { token: String, nick: String },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
#[allow(dead_code)]
enum HelperMsg {
    Status { value: u8 },
    Stopped { clean: bool },
    Log { message: String },
    Metrics { bytes_sent: u64, bytes_recv: u64, rtt_ms: u32, queue_ms: u32 },
    Error { message: String },
    /// The connected server's information as JSON, when it arrives or changes.
    #[serde(rename = "server_info")]
    ServerInfo { json: String },
    /// The rooms of this tunnel as JSON (`ostp_client::rooms::status`), when
    /// they change.
    Rooms { json: String },
    /// The answer to `GuiCmd::Rooms` number `id`, as JSON.
    Roomsreply { id: u64, json: String },
}

struct TunnelState {
    shutdown_tx: Option<watch::Sender<bool>>,
    config_tx: Option<watch::Sender<ostp_client::config::ClientConfig>>,
    metrics: Option<Arc<ostp_client::bridge::BridgeMetrics>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--release-emergency-block")) {
        return ostp_client::runner::release_emergency_block();
    }
    ostp_client::logging::setup_panic_hook();
    // The helper is a child of the GUI, which already marked the connection in
    // the shared log — pass false so the helper only appends.
    let _log_guard = ostp_client::logging::init_tracing("info", "ostpd", env!("CARGO_PKG_VERSION"), false);

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = std::env::set_current_dir(dir);
        }
    }

    let mut expected_token = std::env::var("OSTP_TUN_TOKEN").unwrap_or_default();
    let mut port = 53211u16;
    let args: Vec<String> = std::env::args().collect();
    for i in 1..args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            port = args[i + 1].parse().unwrap_or(53211);
        }
        if args[i] == "--token-file" && i + 1 < args.len() {
            let path = &args[i + 1];
            if let Ok(content) = std::fs::read_to_string(path) {
                expected_token = content.trim().to_string();
                let _ = std::fs::remove_file(path); // securely delete after reading
            }
        }
        // Both port and token from one file. A Scheduled Task stores a FIXED
        // command line, so anything that varies per launch cannot be passed as
        // an argument — the GUI writes this file immediately before triggering
        // the task instead. That indirection is what lets the task be created
        // once (a single UAC prompt) and reused for every later connect without
        // prompting again.
        if args[i] == "--args-file" && i + 1 < args.len() {
            let path = &args[i + 1];
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    let _ = std::fs::remove_file(path); // single use
                    match serde_json::from_str::<HelperArgs>(&content) {
                        Ok(parsed) => {
                            port = parsed.port;
                            expected_token = parsed.token;
                        }
                        Err(e) => log_to_file(&format!("Failed to parse --args-file: {e}")),
                    }
                }
                Err(e) => log_to_file(&format!("Failed to read --args-file {path}: {e}")),
            }
        }
    }

    log_to_file("Helper started (TCP mode)");

    if expected_token.is_empty() {
        log_to_file("FATAL: Auth token is required for security (--token-file or OSTP_TUN_TOKEN).");
        return Err(anyhow::anyhow!("Auth token is required"));
    }

    if let Err(e) = run_server(expected_token, port).await {
        log_to_file(&format!("Fatal error: {}", e));
    }
    log_to_file("Helper exiting");

    // The WinTun blocking `receive` runs on a thread that `task.abort()` cannot
    // cancel, so it keeps the adapter handle — and the default route bound to it —
    // alive and prevents the tokio runtime from shutting down. Without this the
    // process lingers as a zombie: `ostp_tun` stays Up, its metric-0 default route
    // competes with the physical one, and the NEXT connect fails to install the
    // server bypass route, so traffic loops back into a dead tunnel (no internet).
    // The GUI launches a fresh helper for every connect, so this process has no
    // more work once run_server returns. Give the synchronous route/firewall
    // teardown a moment to finish, then force the process to exit so the kernel
    // reclaims the adapter and every route bound to it. (Ported from 0.3.x b6e78c1.)
    tokio::time::sleep(Duration::from_millis(800)).await;
    std::process::exit(0);
}

async fn run_server(expected_token: String, port: u16) -> Result<()> {
    let state = Arc::new(Mutex::new(TunnelState {
        shutdown_tx: None,
        config_tx: None,
        metrics: None,
    }));

    let bind_addr = format!("127.0.0.1:{}", port);
    log_to_file(&format!("Attempting to bind to {}", bind_addr));
    let listener = TcpListener::bind(&bind_addr).await.map_err(|e| {
        log_to_file(&format!("Bind failed: {}", e));
        e
    })?;
    log_to_file("Listening successfully");

    // Wait for GUI to connect (60 second timeout)
    let (socket, _) = match tokio::time::timeout(Duration::from_secs(60), listener.accept()).await {
        Ok(Ok(s)) => s,
        _ => {
            log_to_file("No connection from GUI within 60s, exiting");
            return Ok(());
        }
    };

    log_to_file("GUI connected via TCP");

    let (reader_half, writer_half) = tokio::io::split(socket);
    let writer = Arc::new(Mutex::new(writer_half));
    let mut reader = BufReader::new(reader_half);

    let send_msg = {
        let writer = writer.clone();
        move |msg: HelperMsg| {
            let writer = writer.clone();
            let json = serde_json::to_string(&msg).unwrap_or_default();
            tokio::spawn(async move {
                let mut w = writer.lock().await;
                let _ = w.write_all(format!("{}\n", json).as_bytes()).await;
            });
        }
    };

    let mut protected_runner = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap_or(0);
        if n == 0 {
            if protected_runner.is_some() {
                // A broken pipe is not an authenticated Stop. Exit without
                // signalling a clean disconnect to the WFP policy.
                log_to_file("GUI disappeared, keeping the emergency block");
                std::process::exit(1);
            }
            log_to_file("GUI disconnected, stopping tunnel");
            let mut st = state.lock().await;
            if let Some(tx) = st.shutdown_tx.take() {
                let _ = tx.send(true);
            }
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }

        let cmd: GuiCmd = match serde_json::from_str(trimmed) {
            Ok(c) => c,
            Err(e) => {
                send_msg(HelperMsg::Error { message: format!("Bad command: {}", e) });
                continue;
            }
        };

        match cmd {
            GuiCmd::Start { config, token } => {
                if token != expected_token {
                    log_to_file("Received START command with invalid token");
                    send_msg(HelperMsg::Error { message: "Invalid authorization token".to_string() });
                    continue;
                }
                if protected_runner.is_some() {
                    send_msg(HelperMsg::Error { message: "Disconnect the protected tunnel first.".into() });
                    continue;
                }
                log_to_file("Received START command");
                {
                    let mut st = state.lock().await;
                    if let Some(tx) = st.shutdown_tx.take() {
                        let _ = tx.send(true);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }

                let cfg: ostp_client::config::ClientConfig = match serde_json::from_str(&config) {
                    Ok(c) => c,
                    Err(e) => {
                        log_to_file(&format!("Config parse error: {}", e));
                        send_msg(HelperMsg::Error { message: format!("Config parse error: {}", e) });
                        continue;
                    }
                };

                let metrics = Arc::new(ostp_client::bridge::BridgeMetrics {
                    bytes_sent: portable_atomic::AtomicU64::new(0),
                    bytes_recv: portable_atomic::AtomicU64::new(0),
                    connection_state: portable_atomic::AtomicU8::new(1),
                    rtt_ms: portable_atomic::AtomicU32::new(0),
                    queue_ms: portable_atomic::AtomicU32::new(0),
                });

                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                let (config_tx, config_rx) = watch::channel(cfg.clone());

                {
                    let mut st = state.lock().await;
                    st.shutdown_tx = Some(shutdown_tx);
                    st.config_tx = Some(config_tx);
                    st.metrics = Some(metrics.clone());
                }

                let metrics_for_runner = metrics.clone();
                let writer_for_err = writer.clone();
                let shutdown_rx_for_core = shutdown_rx.clone();
                let protected = cfg!(windows) && cfg.mode == "tun" && cfg.kill_switch;
                let runner = tokio::spawn(async move {
                    log_to_file("Starting tunnel core...");
                    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<String>(128);
                    let log_writer = writer_for_err.clone();
                    let log_task = tokio::spawn(async move {
                        while let Some(message) = log_rx.recv().await {
                            let Ok(json) = serde_json::to_string(&HelperMsg::Log { message }) else { continue };
                            let mut writer = log_writer.lock().await;
                            if writer.write_all(format!("{json}\n").as_bytes()).await.is_err() { break; }
                        }
                    });
                    let result = ostp_client::runner::run_client_core_with_logs(
                        cfg, metrics_for_runner, shutdown_rx_for_core, Some(config_rx), Some(log_tx),
                    ).await;
                    log_task.abort();
                    match result {
                        Ok(_) => { log_to_file("Tunnel core stopped normally"); }
                        Err(e) => {
                            log_to_file(&format!("Tunnel core error: {}", e));
                            let json = serde_json::to_string(&HelperMsg::Error { message: e.to_string() }).unwrap_or_default();
                            let mut w = writer_for_err.lock().await;
                            let _ = w.write_all(format!("{}\n", json).as_bytes()).await;
                        }
                    }
                });

                if protected {
                    protected_runner = Some(runner);
                }

                let writer_tick = writer.clone();
                let metrics_tick = metrics.clone();
                let mut shutdown_rx_tick = shutdown_rx.clone();
                tokio::spawn(async move {
                    let mut last_state = 99u8;
                    let mut last_info: Option<String> = None;
                    let mut last_rooms: Option<String> = None;
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                            _ = shutdown_rx_tick.changed() => {
                                if *shutdown_rx_tick.borrow() { break; }
                            }
                        }
                        
                        // Zero can also be the gap between attempts. Only Stop or
                        // the runner result may end polling in the desktop app.
                        let cs = metrics_tick.connection_state.load(Ordering::Relaxed).max(1);
                        let sent = metrics_tick.bytes_sent.load(Ordering::Relaxed);
                        let recv = metrics_tick.bytes_recv.load(Ordering::Relaxed);

                        let rtt = metrics_tick.rtt_ms.load(Ordering::Relaxed);
                        let queue = metrics_tick.queue_ms.load(Ordering::Relaxed);

                        // What the server said about itself and the rooms of this
                        // tunnel go to the GUI when they change.
                        let info = ostp_client::app::server_info();
                        let rooms_now = ostp_client::rooms::status_json().to_string();
                        let mut w = writer_tick.lock().await;
                        if info != last_info {
                            last_info = info.clone();
                            if let Some(json) = info {
                                let json = serde_json::to_string(&HelperMsg::ServerInfo { json }).unwrap_or_default();
                                if w.write_all(format!("{}
", json).as_bytes()).await.is_err() { break; }
                            }
                        }
                        if last_rooms.as_deref() != Some(rooms_now.as_str()) {
                            let json = serde_json::to_string(&HelperMsg::Rooms { json: rooms_now.clone() }).unwrap_or_default();
                            last_rooms = Some(rooms_now);
                            if w.write_all(format!("{}
", json).as_bytes()).await.is_err() { break; }
                        }
                        if cs != last_state {
                            last_state = cs;
                            let json = serde_json::to_string(&HelperMsg::Status { value: cs }).unwrap_or_default();
                            if w.write_all(format!("{}\n", json).as_bytes()).await.is_err() { break; }
                        }
                        let json = serde_json::to_string(&HelperMsg::Metrics { bytes_sent: sent, bytes_recv: recv, rtt_ms: rtt, queue_ms: queue }).unwrap_or_default();
                        if w.write_all(format!("{}\n", json).as_bytes()).await.is_err() { break; }
                        drop(w);
                    }
                });

                send_msg(HelperMsg::Status { value: 1 });
            }
            GuiCmd::Reload { config, token } => {
                if token != expected_token {
                    send_msg(HelperMsg::Error { message: "Invalid authorization token".to_string() });
                    continue;
                }
                log_to_file("Received RELOAD command");
                
                let cfg: ostp_client::config::ClientConfig = match serde_json::from_str(&config) {
                    Ok(c) => c,
                    Err(e) => {
                        send_msg(HelperMsg::Error { message: format!("Config parse error during reload: {}", e) });
                        continue;
                    }
                };

                {
                    let st = state.lock().await;
                    if let Some(tx) = &st.config_tx {
                        let _ = tx.send(cfg);
                        log_to_file("Config sent to running core for seamless hot-reload");
                    }
                }

                send_msg(HelperMsg::Status { value: 1 });
            }
            GuiCmd::Stop { token } => {
                if token != expected_token {
                    log_to_file("Received STOP command with invalid token");
                    send_msg(HelperMsg::Error { message: "Invalid authorization token".to_string() });
                    continue;
                }
                log_to_file("Received STOP command");
                let mut st = state.lock().await;
                if let Some(tx) = st.shutdown_tx.take() {
                    let _ = tx.send(true);
                }
                st.metrics = None;
                drop(st);
                let clean = if let Some(task) = protected_runner.take() {
                    matches!(tokio::time::timeout(Duration::from_secs(10), task).await, Ok(Ok(())))
                } else {
                    true
                };
                if !clean {
                    log_to_file("Protected shutdown incomplete. Emergency recovery may be required.");
                }
                send_msg(HelperMsg::Stopped { clean });
                send_msg(HelperMsg::Status { value: 0 });
            }
            GuiCmd::Info { token } => {
                if token != expected_token {
                    send_msg(HelperMsg::Error { message: "Invalid authorization token".to_string() });
                    continue;
                }
                ostp_client::app::request_server_info();
            }
            GuiCmd::Rooms { token, id, req } => {
                if token != expected_token {
                    send_msg(HelperMsg::Error { message: "Invalid authorization token".to_string() });
                    continue;
                }
                // The answer may take a while (a password is checked slowly on
                // purpose): off the command loop.
                let send = send_msg.clone();
                tokio::spawn(async move {
                    let reply = tokio::task::spawn_blocking(move || ostp_client::rooms::call_json(&req, Duration::from_secs(20)))
                        .await
                        .unwrap_or(serde_json::Value::Null);
                    send(HelperMsg::Roomsreply { id, json: reply.to_string() });
                });
            }
            GuiCmd::Roomnick { token, nick } => {
                if token != expected_token {
                    send_msg(HelperMsg::Error { message: "Invalid authorization token".to_string() });
                    continue;
                }
                if let Err(e) = ostp_client::rooms::set_nick(&nick) {
                    log_to_file(&format!("Display name not set: {e}"));
                }
            }
        }
    }
    Ok(())
}
