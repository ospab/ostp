use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring};
use jni::JNIEnv;

use std::collections::VecDeque;
use std::sync::{atomic::Ordering, Arc, RwLock};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch};
use ostp_client::bridge::{Bridge, BridgeMetrics};
use ostp_client::config::ClientConfig;
use ostp_client::tunnel;
use ostp_client::app::{BridgeCommand, UiEvent};
use std::io::Write;

static LOG_TX: std::sync::OnceLock<std::sync::mpsc::Sender<String>> = std::sync::OnceLock::new();

struct JniLogWriter;

impl Write for JniLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let s = String::from_utf8_lossy(buf).trim().to_string();
        if !s.is_empty() {
            if let Some(tx) = LOG_TX.get() {
                let _ = tx.send(s);
            } else {
                add_log(s);
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for JniLogWriter {
    type Writer = JniLogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        JniLogWriter
    }
}

static TRACING_INIT: std::sync::Once = std::sync::Once::new();

fn init_tracing() {
    TRACING_INIT.call_once(|| {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        LOG_TX.set(tx).ok();
        std::thread::spawn(move || {
            while let Ok(text) = rx.recv() {
                add_log(text);
            }
        });

        let subscriber = tracing_subscriber::fmt()
            .with_writer(JniLogWriter)
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

struct SdkState {
    runtime: Option<Runtime>,
    shutdown_tx: Option<watch::Sender<bool>>,
    metrics: Option<Arc<BridgeMetrics>>,
    cmd_tx: Option<mpsc::Sender<BridgeCommand>>,
    /// Kept for the life of the client: dropping it closes the watch channel and
    /// exclusions hot reload (`updateExclusions`) would never reach the tasks.
    exclusions_tx: Option<watch::Sender<ostp_client::config::ExclusionConfig>>,
}

impl SdkState {
    const fn new() -> Self {
        Self {
            runtime: None,
            shutdown_tx: None,
            metrics: None,
            cmd_tx: None,
            exclusions_tx: None,
        }
    }
}

/// Lock helpers that survive poisoning: a panic while a lock was held (caught at
/// the JNI boundary) must not leave the client unable to start again.
fn lock_r<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

fn lock_w<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

/// Runs `$body`; a panic is logged and `$fallback` returned instead of unwinding
/// across the JNI boundary, which would abort the whole app.
macro_rules! guarded {
    ($name:expr, $fallback:expr, $body:block) => {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $body)) {
            Ok(v) => v,
            Err(_) => {
                add_log(format!("internal error (panic) in {}", $name));
                $fallback
            }
        }
    };
}

fn panic_jstring(env: &mut JNIEnv) -> jstring {
    error_jstring(env, "internal error")
}

fn clear_pending_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

static STATE: RwLock<SdkState> = RwLock::new(SdkState::new());
static LOGS: RwLock<VecDeque<String>> = RwLock::new(VecDeque::new());
static JVM: RwLock<Option<jni::JavaVM>> = RwLock::new(None);
static CLASS_REF: RwLock<Option<jni::objects::GlobalRef>> = RwLock::new(None);

/// Longest stored log line; a runaway message must not grow the buffer without bound.
const MAX_LOG_LINE: usize = 4096;

fn add_log(mut text: String) {
    if text.len() > MAX_LOG_LINE {
        let mut end = MAX_LOG_LINE;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    let mut guard = lock_w(&LOGS);
    if guard.len() >= 1000 {
        guard.pop_front();
    }
    guard.push_back(text);
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_nativeStartClient(
    env: JNIEnv,
    _class: JClass,
    config_json: JString,
    fd: jni::sys::jint,
    // tun2socks ("system" TUN stack) removed in 0.4.0 — native OSTP TUN is the only path.
    // These two args are retained to keep the JNI signature ABI-stable with Kotlin; unused.
    _t2s_bin_path: JString,
    _local_proxy: JString,
) -> jboolean {
    guarded!("nativeStartClient", jni::sys::JNI_FALSE, { start_client_impl(env, &config_json, fd) })
}

fn start_client_impl(mut env: JNIEnv, config_json: &JString, fd: jni::sys::jint) -> jboolean {
    let mut state = lock_w(&STATE);

    if state.runtime.is_some() {
        add_log("Client is already running!".to_string());
        return jni::sys::JNI_TRUE;
    }

    init_tracing();

    if let Ok(jvm) = env.get_java_vm() {
        *lock_w(&JVM) = Some(jvm);
    }

    match env.find_class("net/ostp/client/OstpClientSdk") {
        Ok(cls) => {
            if let Ok(global_cls) = env.new_global_ref(cls) {
                *lock_w(&CLASS_REF) = Some(global_cls);
            }
        }
        Err(_) => clear_pending_exception(&mut env),
    }

    ostp_client::bridge::set_socket_protector(|fd| {
        let jvm_guard = lock_r(&JVM);
        let class_guard = lock_r(&CLASS_REF);
        if let (Some(ref jvm), Some(ref class_ref)) = (&*jvm_guard, &*class_guard) {
            if let Ok(mut env) = jvm.attach_current_thread() {
                let class_obj = unsafe { jni::objects::JClass::from_raw(class_ref.as_obj().as_raw()) };
                let val = env.call_static_method(
                    &class_obj,
                    "protectSocket",
                    "(I)Z",
                    &[jni::objects::JValue::from(fd)],
                );
                match val {
                    Ok(jval) => return jval.z().unwrap_or(false),
                    // A Java exception left pending would make every later JNI call
                    // on this thread fail or abort the VM.
                    Err(_) => clear_pending_exception(&mut env),
                }
            }
        }
        false
    });

    let config_str: String = match env.get_string(config_json) {
        Ok(s) => s.into(),
        Err(_) => return jni::sys::JNI_FALSE,
    };

    // Parse config from JSON
    let mut config: ClientConfig = match serde_json::from_str(&config_str) {
        Ok(cfg) => cfg,
        Err(e) => {
            add_log(format!("Failed to parse config JSON: {e}"));
            return jni::sys::JNI_FALSE;
        }
    };
    // `debug` follows `log_privacy`, so the verbose lines are on only in `debug`.
    config.settle_privacy();
    ostp_core::logpriv::set_privacy(config.privacy());

    let debug = config.debug;

    // Create tokio runtime
    let rt = match Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            add_log(format!("Failed to create Tokio runtime: {e}"));
            return jni::sys::JNI_FALSE;
        }
    };

    let (proxy_events_tx, proxy_events_rx) = mpsc::channel(512);
    let (client_msgs_tx, client_msgs_rx) = mpsc::unbounded_channel();

    let metrics = Arc::new(BridgeMetrics {
        bytes_sent: portable_atomic::AtomicU64::new(0),
        bytes_recv: portable_atomic::AtomicU64::new(0),
        connection_state: portable_atomic::AtomicU8::new(0),
        rtt_ms: portable_atomic::AtomicU32::new(0),
        queue_ms: portable_atomic::AtomicU32::new(0),
    });

    // The VPN interface is a TUN, whatever the config's mode says: rooms work.
    ostp_client::rooms::assume_tun(true);
    let bridge = match Bridge::new(&config, Arc::clone(&metrics)) {
        Ok(b) => b,
        Err(e) => {
            add_log(format!("Failed to initialize Bridge: {e}"));
            return jni::sys::JNI_FALSE;
        }
    };

    // Bind the local proxy before anything is started: a busy port is reported to the
    // caller instead of surfacing later as an unobserved task failure.
    let proxy_listener = match rt.block_on(tunnel::bind_local_proxy(&config.local_proxy.bind_addr)) {
        Ok(l) => l,
        Err(e) => {
            add_log(format!("Failed to start the local proxy: {e:#}"));
            return jni::sys::JNI_FALSE;
        }
    };

    let (ui_tx, mut ui_rx) = mpsc::channel(512);
    let (cmd_tx, cmd_rx) = mpsc::channel(128);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_shutdown_rx = shutdown_tx.subscribe();

    // One exclusions channel for the proxy and the TUN stack; the sender is kept in
    // STATE so `updateExclusions` can reach both.
    let (exclusions_tx, exclusions_rx) = watch::channel(config.exclusions.clone());
    let tun_exclusions_rx = exclusions_tx.subscribe();

    let metrics_clone = Arc::clone(&metrics);

    // Spawn async tasks inside runtime
    rt.spawn(async move {
        bridge.run(ui_tx, cmd_rx, shutdown_rx, proxy_events_rx, client_msgs_tx).await
    });

    let config_proxy = config.clone();
    rt.spawn(async move {
        if let Err(e) = tunnel::run_local_socks5_proxy_on(
            proxy_listener,
            config_proxy.local_proxy,
            config_proxy.ostp,
            exclusions_rx,
            config_proxy.debug,
            proxy_shutdown_rx,
            proxy_events_tx,
            client_msgs_rx,
        )
        .await
        {
            add_log(format!("Local proxy stopped with error: {e:#}"));
        }
    });

    // Start logs receiver task
    rt.spawn(async move {
        while let Some(msg) = ui_rx.recv().await {
            match msg {
                UiEvent::Log(text) => add_log(text),
                UiEvent::ProfileChanged(p) => add_log(format!("Profile changed: {p:?}")),
                UiEvent::TunnelStopped => add_log("Tunnel stopped".to_string()),
                UiEvent::ServerClosed(message) => add_log(message),
                _ => {}
            }
        }
    });

    // Toggle tunnel to initiate handshake
    let cmd_tx_clone = cmd_tx.clone();
    rt.spawn(async move {
        let _ = cmd_tx_clone.send(BridgeCommand::ToggleTunnel).await;
    });

    // Native OSTP TUN stack is the only path (tun2socks "system" stack removed in 0.4.0).
    if debug {
        add_log("Using OSTP native TUN stack.".to_string());
    }
    {
        let shutdown_rx_clone = shutdown_tx.subscribe();
        let config_clone = config.clone();
        rt.spawn(async move {
            if let Err(e) = tunnel::native_handler::run_native_tunnel_from_fd(config_clone, shutdown_rx_clone, tun_exclusions_rx, fd).await {
                add_log(format!("Native TUN exited with error: {}", e));
            }
        });
    }

    state.exclusions_tx = Some(exclusions_tx);
    state.runtime = Some(rt);
    state.shutdown_tx = Some(shutdown_tx);
    state.metrics = Some(metrics_clone);
    state.cmd_tx = Some(cmd_tx);

    add_log("OSTP SDK: Client successfully started".to_string());
    jni::sys::JNI_TRUE
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_startClient(
    env: JNIEnv,
    class: JClass,
    config_json: JString,
    fd: jni::sys::jint,
    t2s_bin_path: JString,
    local_proxy: JString,
) -> jboolean {
    // A panic must not unwind across the JNI boundary (that aborts the whole app).
    guarded!("startClient", jni::sys::JNI_FALSE, {
        Java_net_ostp_client_OstpClientSdk_nativeStartClient(env, class, config_json, fd, t2s_bin_path, local_proxy)
    })
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_nativeStopClient(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    guarded!("nativeStopClient", jni::sys::JNI_FALSE, {
        let (shutdown_tx, runtime) = {
            let mut state = lock_w(&STATE);
            let s = state.shutdown_tx.take();
            let r = state.runtime.take();
            state.cmd_tx = None;
            state.metrics = None;
            state.exclusions_tx = None;
            (s, r)
        };

        if let Some(s) = shutdown_tx {
            let _ = s.send(true);
        }

        if let Some(rt) = runtime {
            rt.shutdown_background();
        }

        add_log("OSTP SDK: Client successfully stopped".to_string());
        jni::sys::JNI_TRUE
    })
}

/// Replaces the exclusions of a running client (JSON of `ExclusionConfig`:
/// `domains`, `ips`, `processes`); the proxy and the TUN stack pick them up at once.
/// The Kotlin side declares it as `external fun updateExclusions(json: String): Boolean`.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_updateExclusions(
    mut env: JNIEnv,
    _class: JClass,
    exclusions_json: JString,
) -> jboolean {
    guarded!("updateExclusions", jni::sys::JNI_FALSE, {
        let text: String = match env.get_string(&exclusions_json) {
            Ok(s) => s.into(),
            Err(_) => return jni::sys::JNI_FALSE,
        };
        let parsed: ostp_client::config::ExclusionConfig = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                add_log(format!("updateExclusions: invalid JSON: {e}"));
                return jni::sys::JNI_FALSE;
            }
        };
        match &lock_r(&STATE).exclusions_tx {
            Some(tx) => {
                let _ = tx.send(parsed);
                jni::sys::JNI_TRUE
            }
            None => jni::sys::JNI_FALSE,
        }
    })
}

/// What the connected server said about itself inside the tunnel, as JSON
/// (`ostp_client::app::server_info`), or "" when it has not (yet).
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_getServerInfo(mut env: JNIEnv, _class: JClass) -> jstring {
    guarded!("getServerInfo", panic_jstring(&mut env), {
        let text = ostp_client::app::server_info().unwrap_or_default();
        match env.new_string(text.replace('\0', "")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// Asks the connected server for its info again (`getServerInfo` has the
/// answer shortly after); false when no connected server supports it.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_requestServerInfo(_env: JNIEnv, _class: JClass) -> jboolean {
    guarded!("requestServerInfo", jni::sys::JNI_FALSE, {
        if ostp_client::app::request_server_info() {
            jni::sys::JNI_TRUE
        } else {
            jni::sys::JNI_FALSE
        }
    })
}

/// The rooms of the running tunnel as JSON (`ostp_client::rooms::RoomsState`),
/// or "" with no tunnel.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_roomsState(mut env: JNIEnv, _class: JClass) -> jstring {
    guarded!("roomsState", panic_jstring(&mut env), {
        let text = ostp_client::rooms::status_json().to_string();
        match env.new_string(text.replace('\0', "")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// A request of the Rooms page as JSON (`{"op": "join", ...}`); waits for the
/// answer (call it off the main thread) and returns it as JSON
/// (`{"ok":..,"code":..,"message":..}`).
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_roomsRequest(mut env: JNIEnv, _class: JClass, request: JString) -> jstring {
    guarded!("roomsRequest", panic_jstring(&mut env), {
        let text: String = match env.get_string(&request) {
            Ok(s) => s.into(),
            Err(_) => String::new(),
        };
        let reply = match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => ostp_client::rooms::call_json(&v, std::time::Duration::from_secs(25)),
            Err(_) => serde_json::json!({ "ok": false, "code": "bad_request", "message": "The request is not JSON." }),
        };
        match env.new_string(reply.to_string().replace('\0', "")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// The display name for rooms; "" when it is accepted, else why not.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_roomsSetNick(mut env: JNIEnv, _class: JClass, nick: JString) -> jstring {
    guarded!("roomsSetNick", panic_jstring(&mut env), {
        let text: String = match env.get_string(&nick) {
            Ok(s) => s.into(),
            Err(_) => String::new(),
        };
        let answer = match ostp_client::rooms::set_nick(&text) {
            Ok(_) => String::new(),
            Err(e) => e,
        };
        match env.new_string(answer.replace('\0', "")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// Which room address the app's VPN interface carries ("" none); see
/// `ostp_client::rooms::set_interface_address`.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_roomsInterfaceAddress(mut env: JNIEnv, _class: JClass, addr: JString) -> jboolean {
    guarded!("roomsInterfaceAddress", jni::sys::JNI_FALSE, {
        let text: String = match env.get_string(&addr) {
            Ok(s) => s.into(),
            Err(_) => String::new(),
        };
        ostp_client::rooms::set_interface_address(text.trim().parse().ok());
        jni::sys::JNI_TRUE
    })
}

/// The VPN interface was established again; the running tunnel moves to this
/// descriptor (the room's address and route are on it). False when no tunnel runs.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_swapTunFd(_env: JNIEnv, _class: JClass, fd: jni::sys::jint) -> jboolean {
    guarded!("swapTunFd", jni::sys::JNI_FALSE, {
        if ostp_client::tunnel::native_handler::swap_tun_fd(fd) {
            jni::sys::JNI_TRUE
        } else {
            jni::sys::JNI_FALSE
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_stopClient(
    env: JNIEnv,
    class: JClass,
) -> jboolean {
    guarded!("stopClient", jni::sys::JNI_FALSE, {
        Java_net_ostp_client_OstpClientSdk_nativeStopClient(env, class)
    })
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_nativeGetMetrics(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guarded!("nativeGetMetrics", panic_jstring(&mut env), { get_metrics_impl(&env) })
}

fn get_metrics_impl(env: &JNIEnv) -> jstring {
    let state = lock_r(&STATE);

    if let Some(m) = &state.metrics {
        let sent = m.bytes_sent.load(Ordering::Relaxed);
        let recv = m.bytes_recv.load(Ordering::Relaxed);
        let conn_state = m.connection_state.load(Ordering::Relaxed);
        // The path's round trip, and how much longer the in-tunnel ping takes
        // (the queue in front of the data).
        let rtt = m.rtt_ms.load(Ordering::Relaxed);
        let queue = m.queue_ms.load(Ordering::Relaxed);
        // Why the tunnel stopped by itself (the server closed the session):
        // set before `connection_state` turns to 0. Empty otherwise.
        let stop_reason = serde_json::Value::String(ostp_client::app::stop_notice().unwrap_or_default());
        let json = format!(
            r#"{{"bytes_sent": {}, "bytes_recv": {}, "connection_state": {}, "rtt_ms": {}, "queue_ms": {}, "stop_reason": {}}}"#,
            sent, recv, conn_state, rtt, queue, stop_reason
        );
        match env.new_string(json.replace('\0', "")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    } else {
        match env.new_string(r#"{"bytes_sent": 0, "bytes_recv": 0, "connection_state": 0, "rtt_ms": 0, "queue_ms": 0}"#) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_getMetrics(
    mut env: JNIEnv,
    class: JClass,
) -> jstring {
    guarded!("getMetrics", panic_jstring(&mut env), {
        Java_net_ostp_client_OstpClientSdk_nativeGetMetrics(unsafe { env.unsafe_clone() }, class)
    })
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_nativeGetLogs(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guarded!("nativeGetLogs", panic_jstring(&mut env), {
        let logs_vec: Vec<String> = lock_w(&LOGS).drain(..).collect();

        let json = match serde_json::to_string(&logs_vec) {
            Ok(s) => s,
            Err(_) => "[]".to_string(),
        };

        match env.new_string(json.replace('\0', "")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_getLogs(
    mut env: JNIEnv,
    class: JClass,
) -> jstring {
    guarded!("getLogs", panic_jstring(&mut env), {
        Java_net_ostp_client_OstpClientSdk_nativeGetLogs(unsafe { env.unsafe_clone() }, class)
    })
}

#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_addLog(
    mut env: JNIEnv,
    _class: JClass,
    log_msg: JString,
) {
    guarded!("addLog", (), {
        if let Ok(s) = env.get_string(&log_msg) {
            let text: String = s.into();
            add_log(text);
        }
    })
}

#[derive(serde::Deserialize)]
struct ProberMatrixRequest {
    server_addr: String,
    access_key: String,
    /// The profile's server public key (protocol v6); absent for a v5 profile.
    #[serde(default)]
    server_pk: Option<String>,
    /// Set for a TLS profile: probe UoT inside TLS instead.
    #[serde(default)]
    tls: Option<ostp_client::prober::ProbeTls>,
    #[serde(default = "default_matrix_timeout_ms")]
    timeout_ms: u64,
}
fn default_matrix_timeout_ms() -> u64 { 2500 }

/// Runs a real, authenticated handshake against every resolved
/// address × transport combination for `server_addr` and reports which ones
/// actually complete. Uses its own short-lived tokio runtime, independent of
/// any active VPN session in `STATE` — this can run while a tunnel is
/// connected without disturbing it. Blocks the calling thread until the
/// sweep finishes (callers must invoke this off the UI thread).
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_runProberMatrix(
    mut env: JNIEnv,
    class: JClass,
    request_json: JString,
) -> jstring {
    guarded!("runProberMatrix", panic_jstring(&mut env), {
        run_prober_matrix(unsafe { env.unsafe_clone() }, class, request_json)
    })
}

fn run_prober_matrix(mut env: JNIEnv, _class: JClass, request_json: JString) -> jstring {
    let req_str: String = match env.get_string(&request_json) {
        Ok(s) => s.into(),
        Err(_) => return null_jstring(&mut env),
    };

    let req: ProberMatrixRequest = match serde_json::from_str(&req_str) {
        Ok(r) => r,
        Err(e) => return error_jstring(&mut env, &format!("invalid request json: {e}")),
    };

    let server_pk = match ostp_client::prober::parse_server_pk(req.server_pk.as_deref()) {
        Ok(k) => k,
        Err(e) => return error_jstring(&mut env, &e),
    };
    let result = match Runtime::new() {
        Ok(rt) => rt.block_on(ostp_client::prober::run_matrix(
            &req.server_addr,
            req.access_key.as_bytes(),
            server_pk,
            std::time::Duration::from_millis(req.timeout_ms),
            req.tls,
        )),
        Err(e) => Err(anyhow::anyhow!("failed to create tokio runtime: {e}")),
    };

    match result {
        Ok(entries) => json_jstring(&mut env, &entries),
        Err(e) => error_jstring(&mut env, &e.to_string()),
    }
}

#[derive(serde::Deserialize)]
struct ProberTtlRequest {
    address: String,
    port: u16,
    transport: String,
    access_key: String,
    /// The profile's server public key (protocol v6); absent for a v5 profile.
    #[serde(default)]
    server_pk: Option<String>,
    #[serde(default)]
    tls: Option<ostp_client::prober::ProbeTls>,
    #[serde(default = "default_max_ttl")]
    max_ttl: u32,
    #[serde(default = "default_ttl_timeout_ms")]
    timeout_ms: u64,
}
fn default_max_ttl() -> u32 { 20 }
fn default_ttl_timeout_ms() -> u64 { 900 }

/// Repeats a handshake attempt at increasing IP_TTL against one
/// already-known address × transport combination (normally one the matrix
/// scan above found working, or failing in an interesting way), to estimate
/// the hop distance at which a middlebox starts answering in place of the
/// real server. Same threading model as the matrix scan.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_runProberTtlScan(
    mut env: JNIEnv,
    class: JClass,
    request_json: JString,
) -> jstring {
    guarded!("runProberTtlScan", panic_jstring(&mut env), {
        run_prober_ttl_scan(unsafe { env.unsafe_clone() }, class, request_json)
    })
}

fn run_prober_ttl_scan(mut env: JNIEnv, _class: JClass, request_json: JString) -> jstring {
    let req_str: String = match env.get_string(&request_json) {
        Ok(s) => s.into(),
        Err(_) => return null_jstring(&mut env),
    };

    let req: ProberTtlRequest = match serde_json::from_str(&req_str) {
        Ok(r) => r,
        Err(e) => return error_jstring(&mut env, &format!("invalid request json: {e}")),
    };

    let target_ip: std::net::IpAddr = match req.address.parse() {
        Ok(ip) => ip,
        Err(e) => return error_jstring(&mut env, &format!("invalid address: {e}")),
    };
    let Some(transport) = ostp_client::prober::TransportKind::parse(&req.transport) else {
        return error_jstring(&mut env, &format!("unknown carrier: {}", req.transport));
    };

    let server_pk = match ostp_client::prober::parse_server_pk(req.server_pk.as_deref()) {
        Ok(k) => k,
        Err(e) => return error_jstring(&mut env, &e),
    };
    let report = match Runtime::new() {
        Ok(rt) => rt.block_on(ostp_client::prober::run_ttl_scan(
            target_ip,
            req.port,
            transport,
            req.access_key.as_bytes(),
            server_pk,
            req.max_ttl,
            std::time::Duration::from_millis(req.timeout_ms),
            req.tls,
        )),
        Err(e) => return error_jstring(&mut env, &format!("failed to create tokio runtime: {e}")),
    };

    json_jstring(&mut env, &report)
}

/// Runs the generic (non-ostp) DPI/TSPU fingerprinting battery against fixed
/// public targets — the same differential SNI/DNS/CONNECT tests the
/// standalone `ostp-prober` desktop tool uses — to characterize what the
/// current network filters, independent of whether the user's own server
/// works. Same threading model as the matrix/TTL scans: its own short-lived
/// runtime, safe to run while a tunnel is connected (every probe socket is
/// protected against the VPN), blocks the calling thread (~10s).
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_runProberDpiBattery(
    mut env: JNIEnv,
    class: JClass,
) -> jstring {
    guarded!("runProberDpiBattery", panic_jstring(&mut env), {
        run_prober_dpi_battery(unsafe { env.unsafe_clone() }, class)
    })
}

fn run_prober_dpi_battery(mut env: JNIEnv, _class: JClass) -> jstring {
    let report = match Runtime::new() {
        Ok(rt) => rt.block_on(ostp_client::dpi_probes::run_dpi_battery()),
        Err(e) => return error_jstring(&mut env, &format!("failed to create tokio runtime: {e}")),
    };

    json_jstring(&mut env, &report)
}

fn null_jstring(env: &mut JNIEnv) -> jstring {
    match env.new_string("{}") {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Downloads a subscription (`https://<domain>/sub/<token>`); returns the
/// document as JSON (`name`, `update_interval_hours`, `links`, `usage`) or
/// `{"error": ...}`.
///
/// `send_hwid` false: no device information leaves the phone. True: the identifier
/// sent is a hash of `android_id` made for the URL's host (the id itself is not
/// sent), with `os` and `model` as plain text. A device-limit refusal comes back as
/// `{"error": "device:<code>:<message>"}`.
///
/// A non-empty `proxy` (`host:port` of the core's local SOCKS5 proxy) sends the
/// request through the tunnel, the name resolved there; a failure is returned as an
/// error and the request is never repeated outside the tunnel.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_fetchSubscription(
    mut env: JNIEnv,
    class: JClass,
    url: JString,
    send_hwid: jboolean,
    android_id: JString,
    os: JString,
    model: JString,
    proxy: JString,
) -> jstring {
    guarded!("fetchSubscription", panic_jstring(&mut env), {
        fetch_subscription(unsafe { env.unsafe_clone() }, class, url, send_hwid, android_id, os, model, proxy)
    })
}

fn fetch_subscription(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
    send_hwid: jboolean,
    android_id: JString,
    os: JString,
    model: JString,
    proxy: JString,
) -> jstring {
    let mut text = |s: &JString| -> Option<String> { env.get_string(s).ok().map(String::from) };
    let (Some(url), Some(android_id), Some(os), Some(model), Some(proxy)) =
        (text(&url), text(&android_id), text(&os), text(&model), text(&proxy))
    else {
        return null_jstring(&mut env);
    };
    let proxy = Some(proxy).filter(|p| !p.trim().is_empty());
    let result = match Runtime::new() {
        Ok(rt) => rt.block_on(async {
            let device = if send_hwid != 0 {
                Some(ostp_client::hwid::device_for_url(&url, &android_id, &os, &model)?)
            } else {
                None
            };
            ostp_client::subscription::fetch_via(&url, device.as_ref(), proxy.as_deref()).await
        }),
        Err(e) => Err(anyhow::anyhow!("failed to create tokio runtime: {e}")),
    };
    match result {
        Ok(doc) => json_jstring(&mut env, &doc),
        Err(e) => error_jstring(&mut env, &ostp_client::subscription::error_text(&e)),
    }
}

/// The release this build was cut from, e.g. "v0.4.6-beta.2".
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_buildTag(mut env: JNIEnv, _class: JClass) -> jstring {
    guarded!("buildTag", panic_jstring(&mut env), {
        match env.new_string(ostp_client::updates::build_tag()) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// Newer stable/beta releases on GitHub as JSON, or {"error": ...}. A non-empty
/// `proxy` (`host:port` of the core's local SOCKS5 proxy) sends the request through
/// the tunnel; if that fails the error is returned, the request is not repeated direct.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_checkForUpdates(mut env: JNIEnv, class: JClass, proxy: JString) -> jstring {
    guarded!("checkForUpdates", panic_jstring(&mut env), {
        check_for_updates(unsafe { env.unsafe_clone() }, class, proxy)
    })
}

fn check_for_updates(mut env: JNIEnv, _class: JClass, proxy: JString) -> jstring {
    let Some(proxy) = env.get_string(&proxy).ok().map(String::from) else {
        return null_jstring(&mut env);
    };
    let proxy = Some(proxy).filter(|p| !p.trim().is_empty());
    let result = match Runtime::new() {
        Ok(rt) => rt.block_on(ostp_client::updates::check_via(proxy.as_deref())),
        Err(e) => Err(anyhow::anyhow!("failed to create tokio runtime: {e}")),
    };
    match result {
        Ok(r) => json_jstring(&mut env, &r),
        Err(e) => error_jstring(&mut env, &format!("{e:#}")),
    }
}

fn error_jstring(env: &mut JNIEnv, msg: &str) -> jstring {
    let body = serde_json::json!({ "error": msg }).to_string();
    match env.new_string(body.replace('\0', "")) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn json_jstring<T: serde::Serialize>(env: &mut JNIEnv, value: &T) -> jstring {
    let body = serde_json::to_string(value).unwrap_or_else(|e| {
        serde_json::json!({ "error": format!("failed to serialize report: {e}") }).to_string()
    });
    match env.new_string(body.replace('\0', "")) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Called by Android NetworkCallback when the active network changes (WiFi→LTE, etc.).
/// Sends BridgeCommand::NetworkChanged to trigger an immediate reconnect in the Rust bridge.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_notifyNetworkChanged(
    _env: JNIEnv,
    _class: JClass,
) {
    guarded!("notifyNetworkChanged", (), {
        let state = lock_r(&STATE);
        if let Some(ref cmd_tx) = state.cmd_tx {
            // Use try_send since we're likely on a background thread from Android's ConnectivityManager
            let _ = cmd_tx.try_send(ostp_client::app::BridgeCommand::NetworkChanged);
            add_log("notifyNetworkChanged: BridgeCommand::NetworkChanged sent".to_string());
        }
    })
}


#[cfg(test)]
mod tests {
    /// Every `external fun` the Android app declares must have a matching
    /// export here, or the call fails only at runtime ("No implementation
    /// found for ..."), which no build step catches.
    #[test]
    fn every_kotlin_external_has_a_jni_export() {
        const KOTLIN: &str =
            include_str!("../../ostp-flutter/android/app/src/main/kotlin/net/ostp/client/OstpClientSdk.kt");
        const RUST: &str = include_str!("lib.rs");
        let mut checked = 0;
        for line in KOTLIN.lines() {
            let Some(rest) = line.trim().strip_prefix("external fun ") else { continue };
            let name = rest.split('(').next().unwrap().trim();
            let export = format!("fn Java_net_ostp_client_OstpClientSdk_{name}(");
            assert!(RUST.contains(&export), "Kotlin declares `{name}` but ostp-jni has no `{export}`");
            checked += 1;
        }
        assert!(checked >= 5, "found only {checked} external declarations; did the Kotlin file move?");
    }
}

// ── Servers over SSH ─────────────────────────────────────────────────────────
// The app installs and manages its own servers through ostp_ssh's manager,
// which keeps SSH connections open between calls: one manager and one
// runtime for the life of the process.

static SERVERS_RT: std::sync::OnceLock<Runtime> = std::sync::OnceLock::new();
static SERVERS: tokio::sync::OnceCell<ostp_ssh::manager::Manager> = tokio::sync::OnceCell::const_new();
/// Output of running installs and actions, `(seq, server id, line)`, read by
/// the app with the `lines` op while a call is still running.
static SERVER_LINES: std::sync::Mutex<(u64, VecDeque<(u64, String, String)>)> = std::sync::Mutex::new((0, VecDeque::new()));

fn push_server_line(id: &str, line: &str) {
    if let Ok(mut g) = SERVER_LINES.lock() {
        g.0 += 1;
        let seq = g.0;
        if g.1.len() >= 2000 {
            g.1.pop_front();
        }
        g.1.push_back((seq, id.to_string(), line.to_string()));
    }
}

fn server_lines_since(since: u64) -> serde_json::Value {
    let g = SERVER_LINES.lock().unwrap_or_else(|e| e.into_inner());
    let lines: Vec<_> = g
        .1
        .iter()
        .filter(|(seq, _, _)| *seq > since)
        .map(|(seq, id, line)| serde_json::json!({ "seq": seq, "id": id, "line": line }))
        .collect();
    serde_json::json!({ "lines": lines, "next": g.0 })
}

fn decode_master_key(hex: &str) -> Option<[u8; 32]> {
    ostp_ssh::store::Vault::key_from_hex(hex)
}

/// One request to the server manager as JSON (see
/// `ostp_ssh::manager::Manager::handle`), plus `{"op": "lines", "since": N}`
/// for the output of running calls. `data_dir` holds servers.json;
/// `master_key` (64 hex chars, from the Android Keystore) seals saved
/// secrets, empty when there is none. Returns `{"ok": ...}` or
/// `{"error": ...}`. Blocking: call off the UI thread.
#[no_mangle]
pub extern "system" fn Java_net_ostp_client_OstpClientSdk_serversCall(
    mut env: JNIEnv,
    class: JClass,
    data_dir: JString,
    master_key: JString,
    request: JString,
) -> jstring {
    guarded!("serversCall", panic_jstring(&mut env), {
        servers_call_jni(unsafe { env.unsafe_clone() }, class, data_dir, master_key, request)
    })
}

fn servers_call_jni(mut env: JNIEnv, _class: JClass, data_dir: JString, master_key: JString, request: JString) -> jstring {
    let get = |env: &mut JNIEnv, s: &JString| -> String { env.get_string(s).map(Into::into).unwrap_or_default() };
    let (dir, key, req) = (get(&mut env, &data_dir), get(&mut env, &master_key), get(&mut env, &request));
    let reply = servers_call(&dir, &key, &req);
    match env.new_string(reply.to_string().replace('\0', "")) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn servers_call(dir: &str, key: &str, req: &str) -> serde_json::Value {
    let req: serde_json::Value = match serde_json::from_str(req) {
        Ok(v) => v,
        Err(e) => return serde_json::json!({ "error": format!("bad request: {e}") }),
    };
    if req["op"] == "lines" {
        return serde_json::json!({ "ok": server_lines_since(req["since"].as_u64().unwrap_or(0)) });
    }
    let rt = SERVERS_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime for servers")
    });
    let file = std::path::Path::new(dir).join("servers.json");
    let result = rt.block_on(async {
        let manager = SERVERS
            .get_or_try_init(|| async { ostp_ssh::manager::Manager::new(&file, decode_master_key(key)) })
            .await?;
        let id = req["id"].as_str().unwrap_or_default().to_string();
        let channel = ostp_ssh::manager::Channel::of_version(&ostp_client::updates::build_tag());
        manager.handle(&req, channel, |line| push_server_line(&id, line)).await
    });
    match result {
        Ok(v) => serde_json::json!({ "ok": v }),
        Err(e) => serde_json::json!({ "error": format!("{e:#}") }),
    }
}

#[cfg(test)]
mod servers_tests {
    use super::*;

    #[test]
    fn lines_are_read_in_order_from_a_point() {
        push_server_line("a", "one");
        let mark = server_lines_since(0)["next"].as_u64().unwrap();
        push_server_line("a", "two");
        push_server_line("b", "three");
        let got = server_lines_since(mark);
        let lines: Vec<&str> = got["lines"].as_array().unwrap().iter().map(|l| l["line"].as_str().unwrap()).collect();
        assert_eq!(lines, vec!["two", "three"]);
        assert_eq!(got["next"].as_u64().unwrap(), mark + 2);
    }

    #[test]
    fn requests_go_to_the_manager() {
        let dir = std::env::temp_dir().join(format!("ostp-jni-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_str().unwrap();
        let key = "11".repeat(32);
        assert_eq!(decode_master_key(&key), Some([0x11; 32]));
        assert_eq!(decode_master_key("abc"), None);
        let list = servers_call(dir, &key, r#"{"op":"list"}"#);
        assert_eq!(list["ok"]["servers"], serde_json::json!([]));
        assert_eq!(list["ok"]["can_remember"], true);
        assert!(servers_call(dir, &key, r#"{"op":"remove","id":"nope"}"#)["error"].is_string());
        assert!(servers_call(dir, &key, "not json")["error"].as_str().unwrap().starts_with("bad request"));
    }
}
