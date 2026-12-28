mod servers;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};
use serde::{Deserialize, Serialize};
use anyhow::Result;
use ostp_client::bridge::BridgeMetrics;
use portable_atomic::Ordering;
use tauri::Emitter;

// ── Config types ─────────────────────────────────────────────────────────────

// The GUI reads the file the CLI reads, through the ostp-client structs, and turns
// it into the runtime config with the same `ClientFileConfig::to_runtime`. It only
// parses: config.json is written by the front end, so no field can be dropped here.
use ostp_client::config::{AppMode, ClientFileConfig, UnifiedConfig};

#[derive(Serialize)]
struct UIMetrics {
    bytes_sent: u64,
    bytes_recv: u64,
    /// The path's round trip.
    rtt_ms: u32,
    /// How much longer the in-tunnel ping takes than the path: the queue.
    queue_ms: u32,
}

// ── Messages exchanged with the privileged helper ────────────────────────────

#[derive(Deserialize, Clone)]
#[serde(tag = "type", rename_all = "lowercase")]
enum HelperMsg {
    Status { value: u8 },
    Stopped { clean: bool },
    Log { message: String },
    // `queue_ms` is missing from an older helper's messages.
    Metrics { bytes_sent: u64, bytes_recv: u64, rtt_ms: u32, #[serde(default)] queue_ms: u32 },
    Error { message: String },
    /// The connected server's information (sent inside the tunnel), when it
    /// arrives or changes; an older helper never sends it.
    #[serde(rename = "server_info")]
    ServerInfo { json: String },
    /// The rooms of the tunnel as JSON, when they change.
    Rooms { json: String },
    /// The answer to a rooms request, as JSON.
    Roomsreply { id: u64, json: String },
}

// ── Application state ─────────────────────────────────────────────────────────

struct InProcessState {
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    config_tx:   Option<tokio::sync::watch::Sender<ostp_client::config::ClientConfig>>,
    metrics: Arc<ostp_client::bridge::BridgeMetrics>,
    handle: tokio::task::JoinHandle<Result<(), String>>,
    error_msg: Arc<tokio::sync::Mutex<Option<String>>>,
}

struct HelperState {
    pipe_state: Arc<Mutex<HelperPipeState>>,
    cmd_tx: tokio::sync::mpsc::Sender<String>,
    token: String,
    port: u16,
}

enum TunnelHandle {
    InProcess(InProcessState),
    Helper(HelperState),
}

struct AppStateInner {
    tunnel: Option<TunnelHandle>,
}

impl Drop for AppStateInner {
    fn drop(&mut self) {
        if let Some(TunnelHandle::InProcess(ref mut s)) = self.tunnel {
            if let Some(tx) = s.shutdown_tx.take() {
                let _ = tx.send(true);
            }
        }
    }
}

struct AppState(Mutex<AppStateInner>);

// ── Config helpers ────────────────────────────────────────────────────────────

/// Per-user config location, used whenever the config cannot live next to the
/// executable.
fn user_config_path() -> PathBuf {
    let base = std::env::var_os(if cfg!(windows) { "APPDATA" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = if cfg!(windows) { base.join("OSTP") } else { base.join(".config").join("ostp") };
    dir.join("config.json")
}

/// Where the GUI reads and writes its configuration.
///
/// Portable installs keep the config beside the executable, which is what the
/// zip has always done, and that is preserved wherever the directory is
/// actually writable.
///
/// What it must never do again is fall back to a bare relative `config.json`.
/// That resolves against the process working directory, which for a Start Menu
/// shortcut is whatever Windows chose — often `C:\Windows\System32`. Reading
/// and saving settings then failed with "Access is denied" (os error 5), and on
/// a writable working directory it would have been worse still: settings would
/// silently persist somewhere unrelated and appear to vanish.
///
/// Writability is measured rather than inferred from the install location. An
/// installer can put the app anywhere — a per-machine install onto a data drive
/// may well be writable, while Program Files is not — so the location alone
/// says nothing.
fn get_config_path() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(parent) = exe_path.parent() {
            let portable = parent.join("config.json");
            if portable.exists() {
                if is_file_writable(&portable) {
                    return portable;
                }
                // Read-only beside the exe: unusable as the live file, but its
                // contents are still worth carrying over once.
                let user = user_config_path();
                if !user.exists() {
                    if let Some(dir) = user.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    let _ = std::fs::copy(&portable, &user);
                }
            } else if is_dir_writable(parent) {
                // No config yet and the directory takes writes: a portable
                // unzip, so keep the config travelling with the folder.
                return portable;
            }
        }
    }

    let path = user_config_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    path
}

/// Whether an existing file can actually be written to.
///
/// Answered by opening it, not by reading permission bits: on Windows the
/// effective answer depends on the ACL and on virtualization, and `readonly()`
/// reflects neither.
fn is_file_writable(path: &std::path::Path) -> bool {
    std::fs::OpenOptions::new().append(true).open(path).is_ok()
}

/// Whether new files can be created in a directory, tested by doing it.
fn is_dir_writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(format!(".ostp-write-test-{}", std::process::id()));
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

// ── Tauri commands ────────────────────────────────────────────────────────────

/// Returns the directory path where wintun.dll should be placed.
#[tauri::command]
fn get_wintun_install_path() -> String {
    if let Some(helper) = find_helper_exe() {
        if let Some(dir) = helper.parent() {
            return dir.to_string_lossy().into_owned();
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        return cwd.to_string_lossy().into_owned();
    }
    String::new()
}

/// A `Command` for a console program, with the console window suppressed.
///
/// The GUI is a windowed-subsystem binary, so every console child it spawns
/// pops up a console window for as long as that child runs. With `reg`,
/// `tasklist` and `schtasks` all being invoked from here, that surfaced as
/// windows flashing on screen — worst while polling for the scheduled task,
/// which could spawn twenty of them in a row.
#[cfg(target_os = "windows")]
fn quiet_command(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Sets or removes the app from Windows startup (HKCU\...\Run).
#[tauri::command]
fn set_autostart(enable: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let app_name = "OSTP";
        if enable {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Cannot get exe path: {}", e))?;
            let exe_str = format!("\"{}\"", exe.to_string_lossy());
            let out = quiet_command("reg")
                .args(["add", key, "/v", app_name, "/t", "REG_SZ", "/d", &exe_str, "/f"])
                .output()
                .map_err(|e| format!("reg add failed: {}", e))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).to_string());
            }
        } else {
            let _ = quiet_command("reg")
                .args(["delete", key, "/v", app_name, "/f"])
                .output();
        }
    }
    #[cfg(target_os = "linux")]
    {
        // XDG autostart: desktop environments launch every .desktop file in
        // ~/.config/autostart on login. This is the portable equivalent of the
        // HKCU Run key above and needs no elevation.
        let path = linux_autostart_path().ok_or("Cannot determine the autostart directory")?;
        if enable {
            let exe = std::env::current_exe().map_err(|e| format!("Cannot get exe path: {}", e))?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("Cannot create {}: {}", dir.display(), e))?;
            }
            let entry = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=OSTP\n\
                 Exec=\"{}\"\n\
                 Terminal=false\n\
                 X-GNOME-Autostart-enabled=true\n",
                exe.display()
            );
            std::fs::write(&path, entry)
                .map_err(|e| format!("Cannot write {}: {}", path.display(), e))?;
        } else if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| format!("Cannot remove {}: {}", path.display(), e))?;
        }
    }
    Ok(())
}

/// Path of the XDG autostart entry, honouring XDG_CONFIG_HOME.
#[cfg(target_os = "linux")]
fn linux_autostart_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("ostp.desktop"))
}

/// A real configuration is a few kilobytes; this only stops a runaway paste
/// from being written to disk and parsed at every connect.
const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;

/// Writes through a temporary file and a rename, so a crash or a power cut
/// leaves the old file whole instead of a truncated one. When the rename is
/// refused (another program holds the file open) it falls back to writing in
/// place, which is what this did before.
fn write_config_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, data)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(first) => {
            let _ = std::fs::remove_file(&tmp);
            std::fs::write(path, data).map_err(|_| first)
        }
    }
}

/// A new file only the owner can read, private from the first byte: no window
/// in which another user could open it before a chmod. Used for the tunnel
/// helper's auth token.
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn write_new_private_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)?.write_all(data)
}

#[tauri::command]
async fn save_config(json_content: String) -> Result<bool, String> {
    if json_content.len() > MAX_CONFIG_BYTES {
        return Err("The configuration is too large".into());
    }
    // Strip JSONC comments before validation
    let mut stripped = json_comments::StripComments::new(json_content.as_bytes());
    let _parsed: UnifiedConfig = serde_json::from_reader(&mut stripped)
        .map_err(|e| format!("Invalid configuration: {}", e))?;
    let path = get_config_path();
    write_config_file(&path, json_content.as_bytes()).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            format!("Access to {} was denied. Move the app to a folder you can write to.", path.display())
        } else {
            format!("Failed to write config: {}", e)
        }
    })?;
    Ok(true)
}

#[tauri::command]
async fn get_tunnel_status(state: tauri::State<'_, AppState>) -> Result<u8, String> {
    let guard = state.0.lock().await;
    match &guard.tunnel {
        None => Ok(0),
        Some(TunnelHandle::InProcess(s)) => {
            let finished = s.handle.is_finished();
            let conn_state = s.metrics.connection_state.load(Ordering::Relaxed);
            eprintln!("[OSTP] get_tunnel_status InProcess: finished={} conn_state={}", finished, conn_state);
            if finished {
                let mut err_guard = s.error_msg.lock().await;
                if let Some(e) = err_guard.take() {
                    eprintln!("[OSTP] get_tunnel_status returning Err: {}", e);
                    return Err(e);
                }
                return Ok(0);
            }
            Ok(conn_state)
        }
        Some(TunnelHandle::Helper(h)) => {
            let mut ps = h.pipe_state.lock().await;
            eprintln!("[OSTP] get_tunnel_status Helper: conn_state={}", ps.connection_state);
            if ps.connection_state == 0 {
                if let Some(e) = ps.error_msg.take() {
                    eprintln!("[OSTP] get_tunnel_status returning Err: {}", e);
                    return Err(e);
                }
            }
            Ok(ps.connection_state)
        }
    }
}

#[tauri::command]
async fn get_metrics(state: tauri::State<'_, AppState>) -> Result<Option<UIMetrics>, String> {
    let guard = state.0.lock().await;
    match &guard.tunnel {
        None => Ok(None),
        Some(TunnelHandle::InProcess(s)) => Ok(Some(UIMetrics {
            bytes_sent: s.metrics.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: s.metrics.bytes_recv.load(Ordering::Relaxed),
            rtt_ms: s.metrics.rtt_ms.load(Ordering::Relaxed),
            queue_ms: s.metrics.queue_ms.load(Ordering::Relaxed),
        })),
        Some(TunnelHandle::Helper(h)) => {
            let ps = h.pipe_state.lock().await;
            Ok(Some(UIMetrics {
                bytes_sent: ps.bytes_sent,
                bytes_recv: ps.bytes_recv,
                rtt_ms: ps.rtt_ms,
                queue_ms: ps.queue_ms,
            }))
        }
    }
}

#[tauri::command]
async fn reload_tunnel(state: tauri::State<'_, AppState>) -> Result<bool, String> {
    let guard = state.0.lock().await;
    if guard.tunnel.is_none() {
        return Ok(false);
    }
    
    let path = get_config_path();
    let content = std::fs::read_to_string(&path)
        .map_err(|e| format!("Read config error: {}", e))?;
    let mut stripped = json_comments::StripComments::new(content.as_bytes());
    let unified: UnifiedConfig = serde_json::from_reader(&mut stripped)
        .map_err(|e| format!("Parse config error: {}", e))?;
    let client_cfg = match unified.mode {
        AppMode::Client(c) => c,
        _ => return Err("GUI only supports Client mode.".into()),
    };
    let core_cfg = client_cfg.to_runtime();
    let config_str = serde_json::to_string(&core_cfg).unwrap();

    match &guard.tunnel {
        Some(TunnelHandle::Helper(h)) => {
            let cmd = format!(
                "{{\"cmd\":\"reload\",\"config\":{},\"token\":\"{}\"}}\n",
                serde_json::to_string(&config_str).unwrap(),
                h.token
            );
            send_to_helper(&h.cmd_tx, cmd).await?;
        }
        Some(TunnelHandle::InProcess(s)) => {
            // Hot-reload exclusions by pushing new config into the watch channel.
            // If config_tx is None (old tunnel without this feature), return false.
            if let Some(ref tx) = s.config_tx {
                let _ = tx.send(core_cfg);
                return Ok(true);
            }
            return Ok(false);
        }
        None => {}
    }
    Ok(true)
}

/// Hands one command line to the helper's writer task. The channel is small
/// and the helper may be gone or stuck; waiting for ever would freeze the
/// caller, so the wait is short.
async fn send_to_helper(tx: &tokio::sync::mpsc::Sender<String>, line: String) -> Result<(), String> {
    match tokio::time::timeout(std::time::Duration::from_secs(3), tx.send(line)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err("The ostpd daemon is no longer running".into()),
        Err(_) => Err("The ostpd daemon did not accept the command".into()),
    }
}

/// Stops a tunnel that has already been taken out of the state.
async fn stop_taken(tunnel: Option<TunnelHandle>) -> Result<(), String> {
    match tunnel {
        None => {}
        Some(TunnelHandle::InProcess(mut s)) => {
            if let Some(tx) = s.shutdown_tx.take() { let _ = tx.send(true); }
            s.handle.abort();
            // Brief wait for cleanup
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                s.handle,
            ).await;
        }
        Some(TunnelHandle::Helper(h)) => {
            let stop_cmd = serde_json::json!({
                "cmd": "stop",
                "token": h.token
            }).to_string();
            let (done, result) = tokio::sync::oneshot::channel();
            {
                let mut pipe = h.pipe_state.lock().await;
                if pipe.closed {
                    return Ok(());
                }
                pipe.stop_waiter = Some(done);
            }
            send_to_helper(&h.cmd_tx, format!("{}\n", stop_cmd)).await?;
            match tokio::time::timeout(std::time::Duration::from_secs(11), result).await {
                Ok(Ok(true)) => {}
                _ => return Err("The helper did not finish disconnecting. If traffic stays blocked, use Release emergency block in Settings.".into()),
            }
        }
    }
    Ok(())
}

#[tauri::command]
async fn release_emergency_block() -> Result<(), String> {
    #[cfg(not(windows))]
    return Err("Emergency recovery is available on Windows only.".into());

    #[cfg(windows)]
    tokio::task::spawn_blocking(|| -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{
            Foundation::{CloseHandle, WAIT_OBJECT_0},
            System::Threading::{GetExitCodeProcess, WaitForSingleObject},
            UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC},
        };
        // Fixed sibling and argument only. Always request interactive elevation.
        let exe = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("ostpd.exe");
        let path: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: windows_sys::w!("runas"),
            lpFile: path.as_ptr(),
            lpParameters: windows_sys::w!("--release-emergency-block"),
            ..Default::default()
        };
        unsafe {
            if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let mut code = 1;
            let ok = WaitForSingleObject(info.hProcess, 30000) == WAIT_OBJECT_0
                && GetExitCodeProcess(info.hProcess, &mut code) != 0 && code == 0;
            CloseHandle(info.hProcess);
            if !ok {
                return Err("Could not release the block. Check for an active tunnel or a missing block.".into());
            }
        }
        Ok(())
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_tunnel(state: tauri::State<'_, AppState>) -> Result<bool, String> {
    let mut guard = state.0.lock().await;
    stop_taken(guard.tunnel.take()).await?;
    Ok(true)
}

/// Leaving the app from the tray: the tunnel is stopped first, so quitting
/// does not leave an elevated helper holding the adapter (and the kill switch)
/// behind. Bounded: a start that is still waiting for the administrator prompt
/// must not keep the app from closing.
async fn shutdown_tunnel(state: &AppState) {
    let Ok(mut guard) = tokio::time::timeout(std::time::Duration::from_secs(3), state.0.lock()).await else { return };
    let helper = matches!(guard.tunnel, Some(TunnelHandle::Helper(_)));
    let _ = stop_taken(guard.tunnel.take()).await;
    if helper {
        // The stop line is written by the helper's own task; let it go out.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Render a share link to an SVG QR code locally. The access key never leaves
/// the device — unlike an online QR service. (Ported from the current ostp-gui.)
#[tauri::command]
fn generate_qr(text: String) -> Result<String, String> {
    if text.len() > 2000 {
        return Err("the text is too long for a QR code".into());
    }
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| e.to_string())?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();
    Ok(svg)
}

/// Reads a QR code from a picture (a screenshot, a photo, a saved image),
/// given as base64. Returns the text of the first code that decodes.
#[tauri::command]
async fn decode_qr(image_base64: String) -> Result<String, String> {
    use base64::Engine;
    // About 10 MB of picture. A larger one is not a screenshot of a code.
    const MAX_BASE64: usize = 14_000_000;
    // A decompression bomb is small on disk and enormous in memory: the size
    // is read from the header before the pixels are unpacked.
    const MAX_PIXELS: u64 = 40_000_000;
    if image_base64.len() > MAX_BASE64 {
        return Err("the picture is too large".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(image_base64.trim())
            .map_err(|_| "this is not an image".to_string())?;
        let (w, h) = image::ImageReader::new(std::io::Cursor::new(&bytes[..]))
            .with_guessed_format()
            .and_then(|r| r.into_dimensions().map_err(std::io::Error::other))
            .map_err(|e| format!("cannot read the image: {e}"))?;
        if (w as u64) * (h as u64) > MAX_PIXELS {
            return Err("the picture has too many pixels".to_string());
        }
        let img = image::load_from_memory(&bytes).map_err(|e| format!("cannot read the image: {e}"))?.to_luma8();
        let (w, h) = img.dimensions();
        let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| img.get_pixel(x as u32, y as u32).0[0]);
        prepared
            .detect_grids()
            .into_iter()
            .find_map(|g| g.decode().ok().map(|(_, text)| text))
            .ok_or_else(|| "no QR code found in the image".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Runs a network job on its own thread and runtime (as the Android bridge
/// does), so the probes never need to be `Send` or share the UI runtime.
///
/// `limit` ends a job that waits on a network that never answers; without it
/// the thread, and the button waiting for the result, would be stuck.
async fn off_thread<F, Fut>(limit: std::time::Duration, job: F) -> Result<serde_json::Value, String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<serde_json::Value, String>>,
{
    tauri::async_runtime::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create tokio runtime: {e}"))?;
        let out = rt.block_on(tokio::time::timeout(limit, job()))
            .unwrap_or_else(|_| Err(format!("it did not finish in {} seconds and was stopped", limit.as_secs())));
        // A name lookup stuck in a worker thread must not hold this one back.
        rt.shutdown_timeout(std::time::Duration::from_secs(2));
        out
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What the connected server reports about its operator, itself and this key,
/// as JSON: `{"operator": {..}, "server": {..}, "key": {..}}`. It travels only
/// inside the tunnel, never in the subscription document. `None` while nothing
/// has arrived (or no tunnel runs). With the helper, it is what the helper
/// last passed on.
#[tauri::command]
async fn get_server_info(state: tauri::State<'_, AppState>) -> Result<Option<String>, String> {
    let guard = state.0.lock().await;
    match &guard.tunnel {
        None => Ok(None),
        Some(TunnelHandle::InProcess(_)) => Ok(ostp_client::app::server_info()),
        Some(TunnelHandle::Helper(h)) => Ok(h.pipe_state.lock().await.server_info.clone()),
    }
}

/// The rooms of the running tunnel as JSON (`ostp_client::rooms::RoomsState`:
/// whether the server offers rooms, the list, the room the client is in), or
/// `None` with no tunnel. With the helper, it is what the helper last passed on.
#[tauri::command]
async fn rooms_state(state: tauri::State<'_, AppState>) -> Result<Option<String>, String> {
    let guard = state.0.lock().await;
    match &guard.tunnel {
        None => Ok(None),
        Some(TunnelHandle::InProcess(_)) => Ok(Some(ostp_client::rooms::status_json().to_string())),
        Some(TunnelHandle::Helper(h)) => Ok(h.pipe_state.lock().await.rooms.clone()),
    }
}

/// A request of the Rooms page: `{"op": "list" | "join" | "create" | "leave" |
/// "passwd" | "kick" | "delete", ...}`. The answer is `{ok, code, message}`.
#[tauri::command]
async fn rooms_request(req: serde_json::Value, state: tauri::State<'_, AppState>) -> Result<serde_json::Value, String> {
    enum Route {
        None,
        InProcess,
        Helper(tokio::sync::mpsc::Sender<String>, String, Arc<Mutex<HelperPipeState>>),
    }
    let route = {
        let guard = state.0.lock().await;
        match &guard.tunnel {
            None => Route::None,
            Some(TunnelHandle::InProcess(_)) => Route::InProcess,
            Some(TunnelHandle::Helper(h)) => Route::Helper(h.cmd_tx.clone(), h.token.clone(), h.pipe_state.clone()),
        }
    };
    match route {
        Route::None => Ok(serde_json::json!({ "ok": false, "code": "not_connected", "message": "Not connected to a server." })),
        Route::InProcess => tokio::task::spawn_blocking(move || ostp_client::rooms::call_json(&req, std::time::Duration::from_secs(25)))
            .await
            .map_err(|e| e.to_string()),
        Route::Helper(cmd_tx, token, pipe_state) => {
            let id = ROOM_REQUEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (tx, rx) = tokio::sync::oneshot::channel();
            pipe_state.lock().await.room_waiters.insert(id, tx);
            let cmd = serde_json::json!({ "cmd": "rooms", "id": id, "req": req, "token": token }).to_string();
            if let Err(e) = send_to_helper(&cmd_tx, format!("{cmd}\n")).await {
                pipe_state.lock().await.room_waiters.remove(&id);
                return Err(e);
            }
            match tokio::time::timeout(std::time::Duration::from_secs(30), rx).await {
                Ok(Ok(v)) if !v.is_null() => Ok(v),
                _ => {
                    pipe_state.lock().await.room_waiters.remove(&id);
                    Ok(serde_json::json!({ "ok": false, "code": "timeout", "message": "The server did not answer." }))
                }
            }
        }
    }
}

/// The display name other members of a room see. Checked here; kept by the app
/// in its settings and given to the core at every start (`room_nick`).
#[tauri::command]
async fn rooms_set_nick(nick: String, state: tauri::State<'_, AppState>) -> Result<String, String> {
    let nick = nick.trim().to_string();
    if !ostp_client::rooms::valid_nick(&nick) {
        return Err(format!("A display name is 1 to {} letters, digits, spaces, - and _.", ostp_client::rooms::NICK_MAX));
    }
    let guard = state.0.lock().await;
    match &guard.tunnel {
        None => {}
        Some(TunnelHandle::InProcess(_)) => {
            let _ = ostp_client::rooms::set_nick(&nick);
        }
        Some(TunnelHandle::Helper(h)) => {
            let cmd = serde_json::json!({ "cmd": "roomnick", "nick": nick, "token": h.token }).to_string();
            send_to_helper(&h.cmd_tx, format!("{cmd}\n")).await?;
        }
    }
    Ok(nick)
}

/// Asks the connected server for a fresh copy of that information; true when
/// the request was sent (false with no tunnel, or a server without it).
#[tauri::command]
async fn request_server_info(state: tauri::State<'_, AppState>) -> Result<bool, String> {
    let guard = state.0.lock().await;
    match &guard.tunnel {
        None => Ok(false),
        Some(TunnelHandle::InProcess(_)) => Ok(ostp_client::app::request_server_info()),
        Some(TunnelHandle::Helper(h)) => {
            let cmd = serde_json::json!({ "cmd": "info", "token": h.token }).to_string();
            send_to_helper(&h.cmd_tx, format!("{cmd}
")).await?;
            Ok(true)
        }
    }
}

/// Downloads a subscription (`https://<domain>/sub/<token>`) with the same
/// code as the CLI and Android: verified TLS, JSON or plain link lists.
///
/// `send_hwid` is the "Send a device ID to subscriptions" setting. Only when it is
/// true is a device ID made (a hash for this server's host) and sent. A server's
/// device-limit refusal comes back as `device:<code>:<message>`.
///
/// `via_tunnel` is the "Use the tunnel for subscriptions and updates" setting and `socks`
/// the local proxy address from the settings. With the setting on and the tunnel running the
/// request goes through the core's local SOCKS5 proxy; a failure there is an error and is
/// not repeated direct. With the tunnel down it goes direct.
#[tauri::command]
async fn fetch_subscription(
    url: String,
    send_hwid: Option<bool>,
    via_tunnel: Option<bool>,
    socks: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    if url.len() > 2048 || !url.trim().to_ascii_lowercase().starts_with("https://") {
        return Err("a subscription URL must be an https:// address of at most 2048 characters".into());
    }
    let send_hwid = send_hwid.unwrap_or(false);
    let proxy = app_proxy(&state, via_tunnel, socks.as_deref()).await;
    off_thread(std::time::Duration::from_secs(30), move || async move {
        let device = if send_hwid {
            Some(ostp_client::hwid::local_device(&url).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let doc = ostp_client::subscription::fetch_via(&url, device.as_ref(), proxy.as_deref())
            .await
            .map_err(|e| ostp_client::subscription::error_text(&e))?;
        serde_json::to_value(doc).map_err(|e| e.to_string())
    })
    .await
}

/// The proxy for the app's own requests: the core's local SOCKS5 proxy while the tunnel is
/// running and the setting is on (the default), otherwise none and the request goes direct.
async fn app_proxy(state: &AppState, via_tunnel: Option<bool>, socks: Option<&str>) -> Option<String> {
    let running = state.0.lock().await.tunnel.is_some();
    ostp_client::subscription::app_proxy(via_tunnel.unwrap_or(true), running, socks)
}

/// The release this build was cut from, e.g. "v0.4.6-beta.2".
#[tauri::command]
fn app_build_tag() -> String {
    ostp_client::updates::build_tag()
}

// RFC 6068 requires UTF-8 percent encoding for mailto header values.
fn encode_mailto_value(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
#[test]
fn feedback_mailto_escapes_headers_and_line_breaks() {
    assert_eq!(encode_mailto_value("R&D?#+\r\né"), "R%26D%3F%23%2B%0D%0A%C3%A9");
}

#[tauri::command]
fn open_feedback_draft(app: tauri::AppHandle) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;

    let recipient = option_env!("OSTP_FEEDBACK_EMAIL").unwrap_or("");
    // The address is build configuration. Keep it separate from URI headers.
    let recipient = encode_mailto_value(recipient).replace("%40", "@");
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.to_string())
        .unwrap_or_else(|_| "Unknown".into());
    let body = format!(
        "What worked well or could be improved?\r\n\r\n\r\n\
         Please keep the device information below and do not forward this email to third parties.\r\n\r\n\
         OSTP Desktop: {}\r\nOS: {}\r\nApp architecture: {}\r\nAvailable logical CPUs: {}\r\n",
        app_build_tag(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        parallelism,
    );
    let subject = encode_mailto_value("OSTP Desktop feedback");
    let body = encode_mailto_value(&body);
    app.opener()
        .open_url(format!("mailto:{recipient}?subject={subject}&body={body}"), None::<&str>)
        .map_err(|error| error.to_string())
}

/// Newer stable and beta releases on GitHub, if any.
#[tauri::command]
async fn check_updates(
    via_tunnel: Option<bool>,
    socks: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let proxy = app_proxy(&state, via_tunnel, socks.as_deref()).await;
    off_thread(std::time::Duration::from_secs(30), move || async move {
        let r = ostp_client::updates::check_via(proxy.as_deref()).await.map_err(|e| format!("{e:#}"))?;
        serde_json::to_value(r).map_err(|e| e.to_string())
    })
    .await
}

/// Downloads release `tag`, checks its SHA-256, stops the tunnel and installs
/// it: the Windows installer when the app came from it, otherwise the files
/// next to the app are replaced. The app then quits and the new one starts.
/// Runs only when the user pressed "Update now".
#[tauri::command]
async fn install_update(
    tag: String,
    via_tunnel: Option<bool>,
    socks: Option<String>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let proxy = app_proxy(&state, via_tunnel, socks.as_deref()).await;
    let progress_app = app.clone();
    let downloaded = off_thread(std::time::Duration::from_secs(900), move || async move {
        let mut last = 0u64;
        let d = ostp_client::updates::download_app_update(&tag, proxy.as_deref(), |done, total| {
            // About one event per percent; the bar does not need more.
            if done == total || done - last >= total / 100 {
                last = done;
                let _ = progress_app.emit("update-progress", (done, total));
            }
        })
        .await
        .map_err(|e| format!("{e:#}"))?;
        Ok(serde_json::json!({ "path": d.path, "installer": d.installer }))
    })
    .await?;
    let path = PathBuf::from(downloaded["path"].as_str().unwrap_or_default());
    let installer = downloaded["installer"].as_bool().unwrap_or(false);

    // The installer cannot replace a helper that is still running, and an
    // archive update renames it: stop the tunnel first either way.
    shutdown_tunnel(&state).await;

    if installer {
        run_installer(&path)?;
    } else {
        let exe = ostp_client::updates::apply_app_archive(&path).map_err(|e| format!("{e:#}"))?;
        relaunch(&exe)?;
    }
    app.exit(0);
    Ok(())
}

/// Starts the downloaded Windows installer the way Tauri's own updater does:
/// passive (a progress bar, no questions), as an update (shortcuts and data
/// stay), restarting the app when done. Windows asks for consent because the
/// app is installed for all users.
#[cfg(windows)]
fn run_installer(path: &std::path::Path) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(h: *mut std::ffi::c_void, op: *const u16, f: *const u16, p: *const u16, d: *const u16, s: i32) -> isize;
    }
    let wide = |s: &OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let verb = wide(OsStr::new("open"));
    let file = wide(path.as_os_str());
    let params = wide(OsStr::new("/P /R /UPDATE"));
    let ret = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), 1) };
    if ret <= 32 {
        return Err(format!(
            "the installer did not start (code {ret}); if you declined the Windows prompt, try again. \
             It was saved to {}",
            path.display()
        ));
    }
    unlock_single_instance();
    Ok(())
}

#[cfg(not(windows))]
fn run_installer(_path: &std::path::Path) -> Result<(), String> {
    Err("the installer is for Windows only".into())
}

/// Starts the new app. It waits for this one to let go of the single-instance
/// lock instead of reporting "already running".
fn relaunch(exe: &std::path::Path) -> Result<(), String> {
    unlock_single_instance();
    std::process::Command::new(exe)
        .env(RELAUNCH_ENV, "1")
        .spawn()
        .map_err(|e| format!("the update is installed, but the new app did not start ({e}); start it by hand"))?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct ProberRequest {
    server: String,
    key: String,
    /// The profile's server public key (protocol v6); absent for a v5 profile.
    #[serde(default)]
    server_pk: Option<String>,
    #[serde(default)]
    tls: Option<ostp_client::prober::ProbeTls>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// Real handshakes over every resolved address x carrier (just UoT-in-TLS
/// for a TLS profile).
#[tauri::command]
async fn run_prober_matrix(request: ProberRequest) -> Result<serde_json::Value, String> {
    if request.server.len() > 255 || request.key.len() > 512 {
        return Err("the server address or the key is too long".into());
    }
    let server_pk = ostp_client::prober::parse_server_pk(request.server_pk.as_deref())?;
    off_thread(std::time::Duration::from_secs(60), move || async move {
        let timeout = std::time::Duration::from_millis(request.timeout_ms.unwrap_or(3000).clamp(300, 10_000));
        let entries = ostp_client::prober::run_matrix(&request.server, request.key.as_bytes(), server_pk, timeout, request.tls)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_value(entries).map_err(|e| e.to_string())
    })
    .await
}

#[derive(serde::Deserialize)]
struct TtlRequest {
    address: String,
    port: u16,
    transport: String,
    key: String,
    /// The profile's server public key (protocol v6); absent for a v5 profile.
    #[serde(default)]
    server_pk: Option<String>,
    #[serde(default)]
    tls: Option<ostp_client::prober::ProbeTls>,
    #[serde(default)]
    max_ttl: Option<u32>,
}

/// Where on the path something answers instead of the server.
#[tauri::command]
async fn run_prober_ttl(request: TtlRequest) -> Result<serde_json::Value, String> {
    let ip: std::net::IpAddr = request.address.parse().map_err(|e| format!("invalid address: {e}"))?;
    let transport = ostp_client::prober::TransportKind::parse(&request.transport)
        .ok_or_else(|| format!("unknown carrier: {}", request.transport))?;
    let server_pk = ostp_client::prober::parse_server_pk(request.server_pk.as_deref())?;
    off_thread(std::time::Duration::from_secs(60), move || async move {
        let report = ostp_client::prober::run_ttl_scan(
            ip,
            request.port,
            transport,
            request.key.as_bytes(),
            server_pk,
            request.max_ttl.unwrap_or(20).clamp(1, 64),
            std::time::Duration::from_millis(900),
            request.tls,
        )
        .await;
        serde_json::to_value(report).map_err(|e| e.to_string())
    })
    .await
}

/// What this network filters in general (well-known public targets, ~10 s).
#[tauri::command]
async fn run_dpi_battery() -> Result<serde_json::Value, String> {
    off_thread(std::time::Duration::from_secs(120), || async {
        let report = ostp_client::dpi_probes::run_dpi_battery().await;
        serde_json::to_value(report).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn start_tunnel(state: tauri::State<'_, AppState>, app: tauri::AppHandle) -> Result<bool, String> {
    let mut guard = state.0.lock().await;

    // Tear down any existing tunnel before starting a fresh one — otherwise a
    // server change would silently keep the old connection/server. start_tunnel
    // is only ever invoked on an explicit connect, so restarting here is safe.
    // This implements the plan's "server change = full stop+start, not hot-reload".
    match guard.tunnel.take() {
        None => {}
        old @ Some(TunnelHandle::InProcess(_)) => stop_taken(old).await?,
        old @ Some(TunnelHandle::Helper(_)) => {
            stop_taken(old).await?;
            // Let the elevated helper stop the tunnel and release the ostp_tun
            // adapter before a new helper tries to create it (avoids name clashes).
            tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        }
    }

    // After the old tunnel's last lines: ostp.log keeps that connection and
    // this one, nothing older.
    ostp_client::logging::begin_connection();

    let path = get_config_path();
    let content = std::fs::read_to_string(&path)
        .map_err(|e| format!("Cannot read the configuration {}: {}", path.display(), e))?;
    let mut stripped = json_comments::StripComments::new(content.as_bytes());
    let unified: UnifiedConfig = serde_json::from_reader(&mut stripped)
        .map_err(|e| format!("The configuration file is damaged ({}). Change a setting or pick a profile again to rewrite it.", e))?;

    let client_cfg = match unified.mode {
        AppMode::Client(c) => c,
        _ => return Err("GUI only supports Client mode.".into()),
    };

    let is_tun_enabled = client_cfg.tun.as_ref().map(|t| t.enable).unwrap_or(false);
    eprintln!("[OSTP] start_tunnel: is_tun_enabled={}", is_tun_enabled);

    #[cfg(target_os = "windows")]
    if is_tun_enabled {
        let mut found = false;
        if let Ok(cwd) = std::env::current_dir() {
            let p = cwd.join("wintun.dll");
            eprintln!("[OSTP] checking wintun at: {:?} exists={}", p, p.exists());
            if p.exists() { found = true; }
        }
        if !found {
            if let Some(helper) = find_helper_exe() {
                eprintln!("[OSTP] helper exe found at: {:?}", helper);
                if let Some(dir) = helper.parent() {
                    let p = dir.join("wintun.dll");
                    eprintln!("[OSTP] checking wintun at: {:?} exists={}", p, p.exists());
                    if p.exists() { found = true; }
                }
            } else {
                eprintln!("[OSTP] helper exe NOT FOUND");
            }
        }
        if !found {
            eprintln!("[OSTP] WINTUN_MISSING — returning error");
            return Err("WINTUN_MISSING".to_string());
        }
    }

    if is_tun_enabled {
        eprintln!("[OSTP] starting TUN via helper");
        start_tun_via_helper(&mut guard, &client_cfg, app).await
    } else {
        eprintln!("[OSTP] starting proxy in-process");
        start_proxy_in_process(&mut guard, &client_cfg, app).await
    }
}

async fn start_proxy_in_process(
    guard: &mut AppStateInner,
    raw: &ClientFileConfig,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    let mapped = raw.to_runtime();
    let metrics = Arc::new(BridgeMetrics {
        bytes_sent: portable_atomic::AtomicU64::new(0),
        bytes_recv: portable_atomic::AtomicU64::new(0),
        // Start at 1 (connecting) so UI polling doesn't see 0 and flip back to disconnected
        // before the handshake task has had a chance to begin.
        connection_state: portable_atomic::AtomicU8::new(1),
        rtt_ms: portable_atomic::AtomicU32::new(0),
        queue_ms: portable_atomic::AtomicU32::new(0),
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    // Config hot-reload channel: allows updating exclusions while tunnel is running.
    let (config_tx, config_rx) = watch::channel(mapped.clone());
    let metrics_clone = metrics.clone();
    let error_msg = Arc::new(tokio::sync::Mutex::new(None));
    let error_msg_clone = error_msg.clone();

    let handle = tokio::spawn(async move {
        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<String>(128);
        let log_app = app.clone();
        let log_task = tokio::spawn(async move {
            while let Some(message) = log_rx.recv().await {
                let _ = log_app.emit("tunnel-log", message);
            }
        });
        let result = ostp_client::runner::run_client_core_with_logs(
            mapped, metrics_clone, shutdown_rx, Some(config_rx), Some(log_tx),
        ).await;
        log_task.abort();
        match result {
            Ok(_) => Ok(()),
            Err(e) => {
                let mut err_guard = error_msg_clone.lock().await;
                *err_guard = Some(e.to_string());
                let _ = app.emit("tunnel-error", e.to_string());
                Err(e.to_string())
            }
        }
    });

    guard.tunnel = Some(TunnelHandle::InProcess(InProcessState {
        shutdown_tx: Some(shutdown_tx),
        config_tx: Some(config_tx),
        metrics,
        handle,
        error_msg,
    }));
    Ok(true)
}

async fn start_tun_via_helper(
    guard: &mut AppStateInner,
    raw: &ClientFileConfig,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    // TUN goes through a privileged helper. Elevation is implemented for
    // Windows (UAC) and Linux (polkit/pkexec); anywhere else launch_as_admin
    // reports that plainly rather than letting this fail later as a confusing
    // missing-file error.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("Bind error: {}", e))?;
        listener.local_addr().unwrap().port()
    };

    let auth_token = rand::random::<u64>().to_string();
    let helper_exe = find_helper_exe()
        .ok_or_else(|| format!("{HELPER_EXE_NAME} not found next to the app or in target/."))?;
    launch_as_admin(&helper_exe, &auth_token, port).map_err(|e| format!("Failed to launch helper: {}", e))?;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    let socket = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            match tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port)).await {
                Ok(s) => return Ok::<_, std::io::Error>(s),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
            }
        }
    }).await.map_err(|_| "Timeout connecting to helper.".to_string())?
     .map_err(|e| e.to_string())?;

    // Send the correctly MAPPED config
    let mapped = raw.to_runtime();
    let start_cmd = serde_json::json!({
        "cmd": "start",
        "config": serde_json::to_string(&mapped).unwrap_or_default(),
        "token": auth_token
    }).to_string();

    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<String>(16);
    let pipe_state = Arc::new(Mutex::new(HelperPipeState { connection_state: 1, closed: false, stop_waiter: None, bytes_sent: 0, bytes_recv: 0, rtt_ms: 0, queue_ms: 0, error_msg: None, server_info: None, rooms: None, room_waiters: Default::default() }));
    let state_for_task = pipe_state.clone();

    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, split};
        let (reader_half, mut writer_half) = split(socket);
        let mut reader = BufReader::new(reader_half);
        let _ = writer_half.write_all(format!("{}\n", start_cmd).as_bytes()).await;

        let mut line = String::new();
        loop {
            tokio::select! {
                result = reader.read_line(&mut line) => {
                    if result.unwrap_or(0) == 0 { break; }
                    let trimmed = line.trim().to_string();
                    line.clear();
                    if let Ok(msg) = serde_json::from_str::<HelperMsg>(&trimmed) {
                        let mut s = state_for_task.lock().await;
                        match msg {
                            HelperMsg::Status { value } => s.connection_state = value,
                            HelperMsg::Stopped { clean } => {
                                if let Some(done) = s.stop_waiter.take() {
                                    let _ = done.send(clean);
                                }
                            }
                            HelperMsg::Metrics { bytes_sent, bytes_recv, rtt_ms, queue_ms } => { s.bytes_sent = bytes_sent; s.bytes_recv = bytes_recv; s.rtt_ms = rtt_ms; s.queue_ms = queue_ms; }
                            HelperMsg::ServerInfo { json } => s.server_info = Some(json),
                            HelperMsg::Rooms { json } => s.rooms = Some(json),
                            HelperMsg::Roomsreply { id, json } => {
                                if let Some(tx) = s.room_waiters.remove(&id) {
                                    let _ = tx.send(serde_json::from_str(&json).unwrap_or(serde_json::Value::Null));
                                }
                            }
                            HelperMsg::Error { message } => { 
                                s.connection_state = 0; 
                                s.error_msg = Some(message.clone());
                                eprintln!("Helper error: {}", message);
                                let _ = app.emit("tunnel-error", message);
                            }
                            HelperMsg::Log { message } => { let _ = app.emit("tunnel-log", message); }
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    if let Some(c) = cmd { let _ = writer_half.write_all(c.as_bytes()).await; } else { break; }
                }
            }
        }
        // The pipe closed. If the helper never said why it stopped, the next
        // status read still has to report that it did (no event: after a stop
        // the user asked for, nobody is listening to this state).
        let mut s = state_for_task.lock().await;
        if s.connection_state != 0 && s.error_msg.is_none() {
            s.error_msg = Some("The ostpd daemon stopped without a message. The file ostp.log next to the app may have details.".into());
        }
        s.connection_state = 0;
        s.closed = true;
        s.stop_waiter.take();
    });

    guard.tunnel = Some(TunnelHandle::Helper(HelperState { pipe_state, cmd_tx, token: auth_token, port }));
    Ok(true)
}

struct HelperPipeState {
    connection_state: u8,
    closed: bool,
    stop_waiter: Option<tokio::sync::oneshot::Sender<bool>>,
    bytes_sent: u64,
    bytes_recv: u64,
    rtt_ms: u32,
    queue_ms: u32,
    error_msg: Option<String>,
    server_info: Option<String>,
    /// The rooms of the tunnel the helper reported, as JSON.
    rooms: Option<String>,
    /// Requests of the Rooms page waiting for the helper's answer, by id.
    room_waiters: std::collections::HashMap<u64, tokio::sync::oneshot::Sender<serde_json::Value>>,
}

static ROOM_REQUEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Executable name of the ostpd for the current platform.
///
/// The ".exe" suffix was hardcoded, so on Linux every lookup below searched for
/// a file that cannot exist and the GUI reported the helper as missing on a
/// platform where it ships without an extension.
const HELPER_EXE_NAME: &str = if cfg!(windows) {
    "ostpd.exe"
} else {
    "ostpd"
};

fn find_helper_exe() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // 1. Release/Production adjacent
            let candidate = dir.join(HELPER_EXE_NAME);
            if candidate.exists() { return Some(candidate); }

            // 2. Tauri target directory fallback
            // e.g. from ostp-gui/src-tauri/target/debug/deps/
            let mut parent = dir;
            while let Some(p) = parent.parent() {
                if p.file_name().map(|n| n == "target").unwrap_or(false) {
                    let deb = p.join("debug").join(HELPER_EXE_NAME);
                    if deb.exists() { return Some(deb); }
                    let rel = p.join("release").join(HELPER_EXE_NAME);
                    if rel.exists() { return Some(rel); }
                }
                parent = p;
            }
        }
    }
    // 3. Current working directory target fallback
    let cwd = std::env::current_dir().unwrap_or_default();
    let candidates = [
        cwd.join(HELPER_EXE_NAME),
        cwd.join("target").join("debug").join(HELPER_EXE_NAME),
        cwd.join("target").join("release").join(HELPER_EXE_NAME),
        cwd.join("..").join("target").join("debug").join(HELPER_EXE_NAME),
        cwd.join("..").join("target").join("release").join(HELPER_EXE_NAME),
        cwd.join("..").join("..").join("target").join("debug").join(HELPER_EXE_NAME),
        cwd.join("..").join("..").join("target").join("release").join(HELPER_EXE_NAME),
    ];
    for path in &candidates {
        if path.exists() { return Some(path.clone()); }
    }
    None
}

/// Name of the Scheduled Task that runs the helper elevated without a prompt.
#[cfg(target_os = "windows")]
const HELPER_TASK_NAME: &str = "OSTP Daemon";

/// Fixed path the GUI writes launch parameters to, and the task's command line
/// reads them from.
///
/// A Scheduled Task stores a FIXED command line, so the per-launch port and
/// token cannot travel as arguments. The file lives under the user's own
/// LOCALAPPDATA: the helper runs elevated but as the SAME user, so this keeps
/// the token inside the trust boundary it already had — no other user can read
/// it, which would not be true of a shared location.
#[cfg(target_os = "windows")]
fn helper_args_file() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("OSTP").join("helper-args.json")
}

/// Undoes XML entity escaping. `&amp;` must be handled last, or `&amp;lt;`
/// would come back as `<`.
#[cfg(target_os = "windows")]
fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The exe path currently baked into the registered task, if any.
///
/// Queried as XML rather than `/FO LIST /V`: the list format's field labels are
/// localized (on a Russian Windows "Task To Run" is "Задача для запуска"),
/// whereas XML tag names are fixed.
///
/// Encoding depends on where the output goes, which is measured rather than
/// assumed: to a console schtasks writes UTF-16LE with a BOM, but into a
/// redirected pipe — our case — it writes UTF-8 with no BOM. Both are handled,
/// keyed off the BOM, so this keeps working if that ever flips.
#[cfg(target_os = "windows")]
fn helper_task_command() -> Option<String> {
    let out = quiet_command("schtasks")
        .args(["/Query", "/TN", HELPER_TASK_NAME, "/XML"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }

    let text = if out.stdout.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = out.stdout[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let start = text.find("<Command>")? + "<Command>".len();
    let end = text[start..].find("</Command>")? + start;
    Some(xml_unescape(text[start..end].trim()))
}

/// Whether a task is registered AND still points at the exe we are about to run.
///
/// The path matters as much as the name. A task registered by a dev build (or
/// by an install that has since moved) keeps its original `<Command>`, and
/// `schtasks /Run` reports success merely for *accepting* the request — a task
/// whose exe no longer exists fails asynchronously and silently. Trusting the
/// name alone therefore bought a 60-second "Timeout connecting to helper" on
/// every single connect, permanently, until the task was deleted by hand.
/// Re-registering costs one consent prompt and fixes it for good.
#[cfg(target_os = "windows")]
fn helper_task_matches(exe: &std::path::Path) -> bool {
    let Some(registered) = helper_task_command() else {
        diag_log("task: schtasks /Query returned nothing usable — no task, or its XML had no <Command>");
        return false;
    };
    let registered = registered.trim().trim_matches('"');
    let path = std::path::Path::new(registered);

    // Requiring the registered path to equal the helper we would have launched
    // was too strict, and bought nothing. What the check exists to catch is a
    // task left pointing at a binary that is gone — `schtasks /Run` reports
    // success merely for accepting such a request, so the app would then wait
    // on a helper that never starts. Testing that the file exists catches
    // exactly that, while a task registered by the installer against an
    // equivalent copy of the helper no longer costs the user a prompt.
    let same_program = path
        .file_name()
        .map(|n| n.eq_ignore_ascii_case(HELPER_EXE_NAME))
        .unwrap_or(false);
    let exists = path.is_file();

    diag_log(&format!(
        "task: registered={registered:?} exists={exists} same_program={same_program} wanted={:?}",
        exe.display().to_string()
    ));
    exists && same_program
}

/// Appends a line to a small log beside the helper's argument file.
///
/// The GUI is a windowed binary with no console, so every `eprintln!` on this
/// path went nowhere — which left the one decision that matters, whether the
/// scheduled task gets used or the user gets a consent prompt, completely
/// unobservable from a user's machine.
#[cfg(target_os = "windows")]
fn diag_log(msg: &str) {
    let path = helper_args_file().with_file_name("helper-launch.log");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{msg}");
    }
}

#[cfg(target_os = "windows")]
fn launch_as_admin(exe: &std::path::PathBuf, token: &str, port: u16) -> anyhow::Result<()> {
    // Preferred path: hand the parameters over in a file and trigger the
    // pre-registered task, which runs elevated with no prompt. Falls back to a
    // direct elevated launch when the task is absent (first ever run, or the
    // user removed it) — and that first run is also where the task gets created,
    // so the prompt appears once rather than on every connect.
    let args_file = helper_args_file();
    if let Some(dir) = args_file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let payload = serde_json::json!({ "port": port, "token": token });
    let wrote_args = std::fs::write(&args_file, payload.to_string()).is_ok();

    if wrote_args {
        // Deliberately does NOT create the task when it is missing. Registering
        // one is privileged, so the app could only do it by raising the very
        // prompt this exists to avoid — and it would then charge the user two
        // prompts for the privilege. Creating it belongs to the installer,
        // which is already elevated. Without it we simply fall through to the
        // direct elevated launch, which prompts once per connect as before.
        if helper_task_matches(exe) {
            let run = quiet_command("schtasks")
                .args(["/Run", "/TN", HELPER_TASK_NAME])
                .output();
            match run {
                Ok(o) if o.status.success() => {
                    diag_log("run: schtasks /Run accepted — no consent prompt");
                    return Ok(());
                }
                Ok(o) => diag_log(&format!(
                    "run: schtasks /Run failed ({:?}): {} {}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stdout).trim(),
                    String::from_utf8_lossy(&o.stderr).trim()
                )),
                Err(e) => diag_log(&format!("run: schtasks /Run could not start: {e}")),
            }
        }
        // Falling through: remove the file so a stale token is not left behind.
        let _ = std::fs::remove_file(&args_file);
    }

    diag_log("falling back to a direct elevated launch — this is the consent prompt");
    launch_as_admin_direct(exe, token, port)
}

/// The original one-prompt-per-launch path, kept as the fallback.
#[cfg(target_os = "windows")]
fn launch_as_admin_direct(exe: &std::path::PathBuf, token: &str, port: u16) -> anyhow::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    let exe_wstr: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let verb_wstr: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();
    
    // Write token to temp file for security instead of passing via cmdline
    let temp_dir = std::env::temp_dir();
    let token_file = temp_dir.join(format!("ostp_auth_{}.tmp", rand::random::<u32>()));
    write_new_private_file(&token_file, token.as_bytes())?;

    let params_str = format!("--port {} --token-file \"{}\"", port, token_file.display());
    let params_wstr: Vec<u16> = OsStr::new(&params_str).encode_wide().chain(Some(0)).collect();
    #[link(name = "shell32")] extern "system" { fn ShellExecuteW(h: *mut std::ffi::c_void, op: *const u16, f: *const u16, p: *const u16, d: *const u16, s: i32) -> isize; }
    #[link(name = "kernel32")] extern "system" { fn GetLastError() -> u32; }

    // Use the GUI executable's directory as the working directory so dependencies are found
    let cwd_path = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let dir_wstr: Vec<u16> = cwd_path.parent().unwrap_or(std::path::Path::new(".")).as_os_str().encode_wide().chain(Some(0)).collect();

    // Remove Mark of the Web (Zone.Identifier) so SmartScreen doesn't block UAC
    let zone_id = format!("{}:Zone.Identifier", exe.display());
    let _ = std::fs::remove_file(zone_id);

    // Use SW_SHOWNORMAL (1) instead of SW_HIDE (0) because runas with SW_HIDE is automatically blocked by UAC
    let ret = unsafe { ShellExecuteW(null_mut(), verb_wstr.as_ptr(), exe_wstr.as_ptr(), params_wstr.as_ptr(), dir_wstr.as_ptr(), 1) };

    // ShellExecuteW's return is a pseudo-HINSTANCE: > 32 means the call itself
    // "succeeded" — but that range INCLUDES ERROR_CANCELLED (1223), which is
    // exactly what Windows returns when the user clicks "No" on the UAC prompt.
    // The old `ret <= 32` check alone treated a user-denied prompt as success,
    // silently starting nothing and reporting a single opaque "denied or
    // missing" message that could not distinguish "no prompt ever shown"
    // (missing exe, ret<=32) from "prompt shown and declined" (ret==1223) from
    // any other Win32 failure — exactly the ambiguity blocking diagnosis here.
    if ret == 1223 {
        anyhow::bail!("UAC elevation was denied. TUN mode requires administrator privileges.");
    }
    if ret <= 32 {
        let win_err = unsafe { GetLastError() };
        anyhow::bail!(
            "Failed to request UAC elevation for the ostpd (ShellExecuteW ret={}, \
             GetLastError={}, path={}). If this keeps happening with no prompt ever appearing, \
             an unsigned binary can be silently blocked by SmartScreen/antivirus during \
             elevation — try running ostp-gui.exe as Administrator manually.",
            ret, win_err, exe.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn launch_as_admin(exe: &PathBuf, token: &str, port: u16) -> Result<()> {
    use std::process::Command;

    // Same shape as the Windows path: the token goes through a file rather than
    // argv, so it never shows up in the process list.
    let token_file = std::env::temp_dir().join(format!("ostp_auth_{}.tmp", rand::random::<u32>()));
    // Unlike Windows, /tmp is world-readable here, and this token authenticates
    // control of the privileged tunnel helper: the file is owner-only from creation.
    write_new_private_file(&token_file, token.as_bytes())?;

    // pkexec is polkit's front-end: in a desktop session it raises a graphical
    // authentication dialog. sudo is not an option from a GUI process, which has
    // no terminal to prompt on.
    match Command::new("pkexec")
        .arg(exe)
        .arg("--port")
        .arg(port.to_string())
        .arg("--token-file")
        .arg(&token_file)
        .spawn()
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = std::fs::remove_file(&token_file);
            anyhow::bail!(
                "pkexec was not found, so the ostpd cannot be granted the privileges it \
                 needs. Install polkit (package \"policykit-1\" on Debian/Ubuntu, \"polkit\" on \
                 Fedora/Arch), or use proxy mode, which needs no elevation."
            )
        }
        Err(e) => {
            let _ = std::fs::remove_file(&token_file);
            Err(e.into())
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn launch_as_admin(_exe: &PathBuf, _token: &str, _port: u16) -> Result<()> {
    anyhow::bail!("TUN mode needs a privileged helper, which is implemented on Windows and Linux only. Use proxy mode on this platform.");
}

#[cfg(target_os = "windows")]
fn show_error_dialog(msg: &str) {
    use std::os::windows::ffi::OsStrExt;
    let msg_w: Vec<u16> = std::ffi::OsStr::new(msg).encode_wide().chain(Some(0)).collect();
    let title_w: Vec<u16> = std::ffi::OsStr::new("OSTP GUI Error").encode_wide().chain(Some(0)).collect();
    #[link(name = "user32")] extern "system" { fn MessageBoxW(hWnd: *mut std::ffi::c_void, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32; }
    unsafe { MessageBoxW(std::ptr::null_mut(), msg_w.as_ptr(), title_w.as_ptr(), 0x10); } // 0x10 is MB_ICONERROR
}

#[cfg(not(target_os = "windows"))]
fn show_error_dialog(msg: &str) {
    println!("ERROR: {}", msg);
}

static SINGLE_INSTANCE_LOCK: std::sync::Mutex<Option<std::net::TcpListener>> = std::sync::Mutex::new(None);
/// Set on the app started by an update, which may start before the old one has quit.
const RELAUNCH_ENV: &str = "OSTP_RELAUNCHED";

fn unlock_single_instance() {
    if let Ok(mut lock) = SINGLE_INSTANCE_LOCK.lock() {
        lock.take();
    }
}

fn lock_single_instance() -> bool {
    let tries = if std::env::var_os(RELAUNCH_ENV).is_some() { 50 } else { 1 };
    for i in 0..tries {
        if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:49153") {
            if let Ok(mut lock) = SINGLE_INSTANCE_LOCK.lock() {
                *lock = Some(listener);
            }
            return true;
        }
        if i + 1 < tries {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    false
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    ostp_client::updates::remove_update_leftovers();
    if lock_single_instance() {
        std::env::remove_var(RELAUNCH_ENV);
    } else {
        #[cfg(not(debug_assertions))]
        {
            show_error_dialog("OSTP is already running.");
            return;
        }
        #[cfg(debug_assertions)]
        println!("WARNING: OSTP GUI is already running, ignoring in debug mode.");
    }

    let state = AppState(Mutex::new(AppStateInner { tunnel: None }));
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(state)
        .setup(|app| {
            use tauri::menu::{Menu, MenuItem};
            use tauri::tray::{TrayIconBuilder, TrayIconEvent, MouseButton, MouseButtonState};
            use tauri::{Manager, Emitter};

            let config_path = get_config_path();
            let mut masked_ip = String::from("0.0.0.0");
            if config_path.exists() {
                if let Ok(content) = std::fs::read_to_string(&config_path) {
                    let mut stripped = json_comments::StripComments::new(content.as_bytes());
                    if let Ok(val) = serde_json::from_reader::<_, serde_json::Value>(&mut stripped) {
                        if let Some(server) = val.get("server").and_then(|s| s.as_str()) {
                            let parts: Vec<&str> = server.split(':').collect();
                            let ip = parts[0];
                            let port = if parts.len() > 1 { parts[1] } else { "" };
                            let octets: Vec<&str> = ip.split('.').collect();
                            if octets.len() == 4 {
                                masked_ip = format!("{}.{}.**.**:{}", octets[0], octets[1], port);
                            } else if octets.len() > 2 {
                                masked_ip = format!("{}...:{}", octets[0], port);
                            } else {
                                masked_ip = server.to_string();
                            }
                        }
                    }
                }
            }

            let connect_i = MenuItem::with_id(app, "connect", "Connect", true, None::<&str>)?;
            let disconnect_i = MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
            let server_i = MenuItem::with_id(app, "server", format!("Server: {}", masked_ip), false, None::<&str>)?;
            let version_i = MenuItem::with_id(app, "version", format!("OSTP v{}", ostp_client::updates::version()), false, None::<&str>)?;
            let show_i = MenuItem::with_id(app, "show", "Show window", true, None::<&str>)?;
            let exit_i = MenuItem::with_id(app, "exit", "Quit", true, None::<&str>)?;
            
            let menu = Menu::with_items(app, &[
                &server_i,
                &version_i,
                &connect_i,
                &disconnect_i,
                &show_i,
                &exit_i,
            ])?;

            let _tray = TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .menu(&menu)
                .on_menu_event(|app, event| {
                    match event.id.as_ref() {
                        "connect" => {
                            let _ = app.emit("tray_connect", ());
                        }
                        "disconnect" => {
                            let _ = app.emit("tray_disconnect", ());
                        }
                        "show" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                        "exit" => {
                            // Not while a server is being installed or changed:
                            // half an install leaves the server broken.
                            if servers::jobs_running() > 0 {
                                if let Some(window) = app.get_webview_window("main") {
                                    let _ = window.show();
                                    let _ = window.set_focus();
                                }
                                let _ = app.emit("exit-blocked", ());
                                return;
                            }
                            let handle = app.clone();
                            tauri::async_runtime::spawn(async move {
                                shutdown_tunnel(&handle.state::<AppState>()).await;
                                handle.exit(0);
                            });
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                        let app = tray.app_handle();
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                let _ = window.hide();
                api.prevent_close();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![open_feedback_draft, release_emergency_block, start_tunnel, stop_tunnel, reload_tunnel, get_tunnel_status, get_metrics, save_config, get_wintun_install_path, set_autostart, generate_qr, decode_qr, fetch_subscription, get_server_info, request_server_info, rooms_state, rooms_request, rooms_set_nick, run_prober_matrix, run_prober_ttl, run_dpi_battery, app_build_tag, check_updates, install_update, servers::servers_list, servers::server_add, servers::server_rename, servers::server_remove, servers::server_probe, servers::server_install, servers::server_manage, servers::server_action, servers::server_open_panel])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod qr_tests {
    use super::*;

    /// A QR code rendered to a PNG, as a screenshot of one would be.
    fn png_of(text: &str) -> String {
        use base64::Engine;
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let w = code.width();
        let (scale, quiet) = (6u32, 4u32);
        let side = (w as u32 + 2 * quiet) * scale;
        let colors = code.to_colors();
        let img = image::GrayImage::from_fn(side, side, |x, y| {
            let (mx, my) = ((x / scale) as i64 - quiet as i64, (y / scale) as i64 - quiet as i64);
            let dark = mx >= 0 && my >= 0 && (mx as usize) < w && (my as usize) < w
                && colors[my as usize * w + mx as usize] == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        let mut png = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        base64::engine::general_purpose::STANDARD.encode(png)
    }

    #[tokio::test]
    async fn a_link_comes_back_out_of_its_qr_picture() {
        let link = "ostp://cccccccccccccccccccccccccccccccc@198.51.100.4:50000?type=udp&name=Home";
        assert_eq!(decode_qr(png_of(link)).await.unwrap(), link);
    }

    #[tokio::test]
    async fn pictures_without_a_code_and_non_images_are_refused() {
        use base64::Engine;
        let mut blank = Vec::new();
        image::GrayImage::from_pixel(64, 64, image::Luma([255])).write_to(&mut std::io::Cursor::new(&mut blank), image::ImageFormat::Png).unwrap();
        let blank = base64::engine::general_purpose::STANDARD.encode(blank);
        assert!(decode_qr(blank).await.unwrap_err().contains("no QR code"));
        assert!(decode_qr("%%%".into()).await.is_err());
        assert!(decode_qr(base64::engine::general_purpose::STANDARD.encode(b"plain text")).await.unwrap_err().contains("cannot read"));
    }
}
