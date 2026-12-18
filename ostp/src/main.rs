use anyhow::{anyhow, Context, Result};
use clap::Parser;
use std::fs;
use std::path::{Path, PathBuf};
use colored::Colorize;

mod cert_cmd;
mod sub_cmd;
mod panel_cmd;
mod dns_cmd;
mod overnet_cmd;
mod rooms_cmd;
mod warp_cmd;
mod key_cmd;
mod log_cmd;
mod changelog_cmd;
mod manage_cmd;
mod manage_text;
mod service_cmd;
mod webserver;

#[derive(Parser, Debug)]
#[command(author, version = ostp_client::updates::version(), about = "OSTP: encrypted tunnel for filtered networks", long_about = None)]
struct Args {
    /// Path to the JSON configuration file
    #[cfg_attr(unix, arg(short, long, default_value = "/etc/ostp/config.json", global = true))]
    #[cfg_attr(windows, arg(short, long, default_value = "config.json", global = true))]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(clap::Subcommand, Debug)]
enum Commands {
    /// Run the interactive setup wizard
    Setup {
        /// Optional mode to initialize the config for (client or server)
        #[arg(short, long)]
        init: Option<String>,
        /// Replace an existing config without asking (a dated copy is kept)
        #[arg(long)]
        force: bool,
    },
    /// Initialize config for client, server, or relay mode
    Init {
        mode: String,
        /// Replace an existing config (a dated copy is kept); without it an existing config is left alone
        #[arg(long)]
        force: bool,
    },
    /// Hash a password for the web panel's `api.password_hash` config field
    #[command(name = "hash-password", alias = "hp")]
    HashPassword {
        /// The password to hash. Omit to be prompted (keeps it out of shell history).
        password: Option<String>,
    },
    /// Old name of `ostp key gen`, kept so existing scripts work
    #[command(name = "gk", alias = "generate-key", hide = true)]
    GenerateKey {
        /// Format for generated key (hex, base64)
        #[arg(long, default_value = "hex")]
        format: String,
        /// Number of keys to generate
        // No short `-c`: the global `--config` already owns it and clap panics on a duplicate.
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        /// Also add the keys to access_keys of the server config (before 0.5.0 `gk` did this by itself)
        #[arg(long)]
        add: bool,
    },
    /// Output ready-to-use client sharing links (ostp://...) from the server configuration.
    /// `ostp links qr` shows a QR code per client, one client at a time.
    Links {
        #[arg(value_parser = ["qr"])]
        view: Option<String>,
        /// With qr: a code for every link, not just the best one
        #[arg(long)]
        all: bool,
    },
    /// Validate configuration file
    Check,
    /// Connect using a share link (ostp://ACCESS_KEY@HOST:PORT)
    Connect {
        url: String,
        /// Join a room of the server once connected: a private network with the other members,
        /// e.g. to play a game one of you hosts. Needs TUN mode and --nick. Never joined unless
        /// asked. A room with a password: put it in the OSTP_ROOM_PASSWORD environment variable.
        #[arg(long = "room", value_name = "NAME")]
        rooms: Vec<String>,
        /// Your display name in the room (1 to 24 letters, digits, spaces, - and _): the others see it
        #[arg(long = "nick", value_name = "NAME")]
        nick: Option<String>,
    },
    /// Uninstall OSTP: stop service, remove the binary (the configuration stays unless --purge)
    Uninstall {
        /// Do not ask for confirmation (required when there is no terminal)
        #[arg(long)]
        yes: bool,
        /// Also delete the configuration, certificates and every user key
        #[arg(long)]
        purge: bool,
    },
    /// Update OSTP: re-run the install script to fetch and install the latest version
    Update {
        /// Release branch to update from (stable, beta, alpha)
        #[arg(short = 'b', long, default_value = "stable")]
        branch: String,
        /// Exact release version to update to (e.g. 0.4.1 or 0.4.1-beta.3),
        /// overriding the latest release on the selected branch
        #[arg(short = 'v', long, value_name = "VERSION")]
        version: Option<String>,
    },
    /// Import a share link (ostp://...) or a subscription URL (https://...) into the configuration file
    Import {
        url: String,
    },
    /// Output shell export commands for proxy (eval $(ostp proxy-env))
    ProxyEnv,
    /// Output shell export commands to clear proxy (eval $(ostp proxy-env-clear))
    ProxyEnvClear,
    /// Domain, HTTPS and Let's Encrypt certificate (server only)
    Cert {
        #[command(subcommand)]
        action: cert_cmd::CertAction,
    },
    /// Subscription server: per-user https://<domain><path>/<token> URLs (server only)
    Sub {
        #[command(subcommand)]
        action: sub_cmd::SubAction,
    },
    /// Web panel and management API: on/off, address, path, sign-in, API token (server only)
    Panel {
        #[command(subcommand)]
        action: panel_cmd::PanelAction,
    },
    /// Filtering DNS for connected clients: block lists, rules, local names (server only)
    Dns {
        #[command(subcommand)]
        action: dns_cmd::DnsAction,
    },
    /// overnet: .ov sites for clients and the overnet exit; off unless enabled (server only)
    Overnet {
        #[command(subcommand)]
        action: overnet_cmd::OvernetAction,
    },
    /// Rooms: private UDP networks between chosen users, e.g. a game one of them hosts; none unless created (server only)
    Rooms {
        #[command(subcommand)]
        action: Option<rooms_cmd::RoomsAction>,
    },
    /// Cloudflare WARP as this server's exit: register, enable, status, test (server only)
    Warp {
        #[command(subcommand)]
        action: warp_cmd::WarpAction,
    },
    /// Keys: new access keys, the server's own key (the pk of links), legacy clients (server only)
    Key {
        #[command(subcommand)]
        action: Option<key_cmd::KeyAction>,
    },
    /// Users, limits and server state (server only): text at a terminal, JSON for the apps and scripts
    Manage {
        /// Print JSON even at a terminal (it is printed anyway without one, as the apps run it)
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: manage_cmd::ManageAction,
    },
    /// What changed: the installed version by default (alias: cl)
    #[command(name = "changelog", alias = "cl")]
    Changelog {
        /// Every version
        #[arg(short, long)]
        all: bool,
        /// The N most recent versions
        #[arg(short = 'n', long, value_name = "N", conflicts_with = "all")]
        last: Option<usize>,
        /// One version, e.g. 0.4.5 or 0.4.6-beta.5 (0.4.6 means all of its betas)
        #[arg(short, long, value_name = "VERSION", conflicts_with_all = ["all", "last"])]
        version: Option<String>,
        /// Language: en or ru (default: the system language)
        #[arg(short, long)]
        lang: Option<String>,
    },
    /// Start the ostp service (Linux)
    Start,
    /// Stop the ostp service (Linux)
    Stop,
    /// Restart the ostp service (Linux)
    Restart,
    /// Whether ostp is running, since when, and the last log lines
    Status,
    /// Show the log (the service journal on Linux, ostp.log elsewhere); `ostp log privacy` sets what it may say
    Log {
        /// Number of lines
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Keep printing new lines until Ctrl+C
        #[arg(short, long)]
        follow: bool,
        #[command(subcommand)]
        action: Option<log_cmd::LogAction>,
    },
    /// Upgrade the configuration file to the current schema (only when you run this command)
    Migrate {
        /// Show what would change without writing anything
        #[arg(long)]
        dry_run: bool,
    },
}

/// Flat view of the parsed subcommand that `run_app` dispatches on.
struct LegacyArgs {
    config: PathBuf,
    init: Option<String>,
    setup: bool,
    /// `--force` of `setup`/`init`: replace an existing config without asking.
    force: bool,
    links: bool,
    check: bool,
    url: Option<String>,
    update: bool,
    update_branch: String,
    target_version: Option<String>,
    import: Option<String>,
    proxy_env: bool,
    proxy_env_clear: bool,
    migrate: bool,
    migrate_dry_run: bool,
    /// `--room` of `connect`.
    rooms: Vec<String>,
    /// `--nick` of `connect`.
    room_nick: Option<String>,
}

/// TUN and mux questions for a link given to `ostp connect` or `ostp import`.
fn prompt_client_options(client_cfg: &mut ClientConfig) {
    use std::io::Write;
    let mut input = String::new();

    print!("{} Route all traffic through the tunnel (TUN)? [y/N]: ", "?".blue().bold());
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_line(&mut input).unwrap();
    if input.trim().eq_ignore_ascii_case("y") {
        if let Some(tun) = &mut client_cfg.tun {
            tun.enable = true;
        }
    }

    print!("{} Use several parallel sessions (mux)? [y/N]: ", "?".blue().bold());
    std::io::stdout().flush().unwrap();
    input.clear();
    std::io::stdin().read_line(&mut input).unwrap();
    if input.trim().eq_ignore_ascii_case("y") {
        print!("{} Sessions [5]: ", "?".blue().bold());
        std::io::stdout().flush().unwrap();
        input.clear();
        std::io::stdin().read_line(&mut input).unwrap();
        let mut sessions = 5;
        if !input.trim().is_empty() {
            if let Ok(s) = input.trim().parse() {
                sessions = s;
            }
        }
        if client_cfg.mux.is_none() {
            client_cfg.mux = Some(MuxConfig {
                enabled: Some(true),
                sessions: Some(sessions),
            });
        } else if let Some(mux) = &mut client_cfg.mux {
            mux.enabled = Some(true);
            mux.sessions = Some(sessions);
        }
    }
}

/// `send_hwid` of the client config at `path`; false when there is none, it is not
/// a client config, or it cannot be read.
fn existing_send_hwid(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else { return false };
    let mut stripped = json_comments::StripComments::new(raw.as_bytes());
    match serde_json::from_reader::<_, UnifiedConfig>(&mut stripped) {
        Ok(UnifiedConfig { mode: AppMode::Client(c), .. }) => c.send_hwid.unwrap_or(false),
        _ => false,
    }
}

/// Links for one key: over TLS on the domain when that is set up, and UDP.
fn share_links_for(
    server_cfg: &ostp_client::config::ServerConfig,
    key: &str,
    config_path: &std::path::Path,
) -> Vec<(&'static str, ostp_core::share_link::ShareLink)> {
    use ostp_core::share_link::ShareLink;
    let listen = server_cfg.listen.primary();
    let (listen_host, port) = match listen.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']).to_string(), p.parse().unwrap_or(50000)),
        None => (listen.clone(), 50000),
    };
    let domain = server_cfg.domain.clone().filter(|d| !d.is_empty());
    let host = domain.clone().unwrap_or_else(|| {
        if listen_host == "0.0.0.0" || listen_host == "::" {
            get_or_ask_public_ip(config_path)
        } else {
            listen_host
        }
    });

    // With a server key every link is a v6 profile; without one, v5 as before.
    // A damaged key was refused when the server config was validated.
    let pk = server_cfg.server_public_key().ok().flatten();
    let mut links = Vec::new();
    if let (Some(tls), Some(domain)) = (server_cfg.tls.as_ref().filter(|t| t.is_enabled()), &domain) {
        let path = if tls.frontend() != "builtin" { tls.ws_path.clone() } else { None };
        links.push(("TLS", ShareLink::tls_for(key, domain, tls.public_port.unwrap_or(443), path, false).with_pk(pk)));
    }
    links.push(("UDP", ShareLink::new(key, &host, port).with_pk(pk)));
    links
}

/// `https://<domain>[:port]<path>/<token>` when subscriptions are on; `token` is
/// the user's `sub_token()` (its `sub_id`, or the legacy hash of the key).
fn subscription_url_for(server_cfg: &ostp_client::config::ServerConfig, token: &str) -> Option<String> {
    let sub = server_cfg.subscription.as_ref().filter(|s| s.is_enabled())?;
    let tls = server_cfg.tls.as_ref().filter(|t| t.is_enabled())?;
    let domain = server_cfg.domain.as_deref().filter(|d| !d.is_empty())?;
    Some(ostp_core::subscription::subscription_url(
        domain,
        tls.public_port.unwrap_or(443),
        &sub.path(),
        token,
    ))
}

/// Terminal QR code; light modules drawn as blocks so it scans on the usual
/// dark terminal background.
fn qr_text(data: &str) -> Result<String> {
    use qrcode::render::unicode::Dense1x2;
    let code = qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| anyhow!("cannot encode a QR code: {e}"))?;
    Ok(code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

struct QrClient {
    who: String,
    /// (label, text): SUB when subscriptions are on, then TLS, then UDP.
    links: Vec<(String, String)>,
}

fn qr_clients(server_cfg: &ostp_client::config::ServerConfig, config_path: &Path) -> Vec<QrClient> {
    server_cfg
        .access_keys
        .iter()
        .enumerate()
        .map(|(idx, user)| {
            let key = user.key();
            let mut links: Vec<(String, String)> = Vec::new();
            if let Some(url) = subscription_url_for(server_cfg, &user.sub_token()) {
                links.push(("SUB".into(), url));
            }
            for (label, link) in share_links_for(server_cfg, &key, config_path) {
                links.push((label.to_string(), link.to_uri()));
            }
            QrClient { who: user.name().filter(|n| !n.is_empty()).unwrap_or_else(|| format!("key {}", idx + 1)), links }
        })
        .collect()
}

/// `ostp links qr`: on a terminal, one QR code at a time — left/right switch
/// between the client's links (SUB, TLS, UDP), up/down or Enter between
/// clients, q quits. Piped, every client is printed in turn.
fn cmd_links_qr(config_path: &Path, all: bool) -> Result<()> {
    let content = fs::read_to_string(config_path).with_context(|| format!("cannot read {}", config_path.display()))?;
    let stripped = json_comments::StripComments::new(content.as_bytes());
    let config: UnifiedConfig = serde_json::from_reader(stripped)?;
    let AppMode::Server(server_cfg) = config.mode else {
        anyhow::bail!("`ostp links qr` needs a server configuration");
    };
    let clients = qr_clients(&server_cfg, config_path);
    if clients.is_empty() {
        anyhow::bail!("the config has no access keys");
    }

    let tty = std::io::IsTerminal::is_terminal(&std::io::stdin()) && std::io::IsTerminal::is_terminal(&std::io::stdout());
    if !tty {
        for (idx, c) in clients.iter().enumerate() {
            println!("\n  Client {}/{}: {}", idx + 1, clients.len(), c.who);
            for (n, (label, text)) in c.links.iter().enumerate() {
                if n == 0 || all {
                    println!("\n  {label}\n{}", qr_text(text)?);
                }
                println!("  {label:<3}  {text}");
            }
        }
        return Ok(());
    }
    qr_browser(&clients)
}

#[derive(PartialEq)]
enum QrKey {
    Left,
    Right,
    Up,
    Down,
    Quit,
    Other,
}

/// Terminal in raw-ish mode for single keypresses, restored on drop (also on
/// panic). Uses stty, which every Linux (busybox included) has.
struct RawTerminal {
    saved: String,
}

impl RawTerminal {
    fn enter() -> Option<Self> {
        if !cfg!(unix) {
            return None;
        }
        let out = std::process::Command::new("stty").arg("-g").stdin(std::process::Stdio::inherit()).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let saved = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let ok = std::process::Command::new("stty")
            .args(["-icanon", "-echo", "-isig", "min", "1", "time", "0"])
            .stdin(std::process::Stdio::inherit())
            .status()
            .ok()?
            .success();
        ok.then_some(RawTerminal { saved })
    }

    fn key(&self) -> QrKey {
        use std::io::Read;
        let mut buf = [0u8; 8];
        let n = match std::io::stdin().read(&mut buf) {
            Ok(0) | Err(_) => return QrKey::Quit,
            Ok(n) => n,
        };
        match &buf[..n] {
            [0x1b, b'[', b'D', ..] | [0x1b, b'O', b'D', ..] | [b'h'] | [b'a'] => QrKey::Left,
            [0x1b, b'[', b'C', ..] | [0x1b, b'O', b'C', ..] | [b'l'] | [b'd'] => QrKey::Right,
            [0x1b, b'[', b'A', ..] | [0x1b, b'O', b'A', ..] | [b'k'] | [b'w'] => QrKey::Up,
            [0x1b, b'[', b'B', ..] | [0x1b, b'O', b'B', ..] | [b'j'] | [b's'] | [b'\r'] | [b'\n'] | [b' '] => QrKey::Down,
            [b'q'] | [b'Q'] | [0x1b] | [0x03] | [0x04] => QrKey::Quit,
            _ => QrKey::Other,
        }
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        let _ = std::process::Command::new("stty").arg(&self.saved).stdin(std::process::Stdio::inherit()).status();
        print!("\x1b[?25h");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
}

/// Without stty (Windows): the same keys as letters, each followed by Enter.
fn line_key() -> QrKey {
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return QrKey::Quit;
    }
    match line.trim() {
        "a" | "h" => QrKey::Left,
        "d" | "l" => QrKey::Right,
        "w" | "k" => QrKey::Up,
        "" | "s" | "j" => QrKey::Down,
        "q" | "Q" => QrKey::Quit,
        _ => QrKey::Other,
    }
}

fn qr_browser(clients: &[QrClient]) -> Result<()> {
    use std::io::Write;
    let raw = RawTerminal::enter();
    let (mut ci, mut li) = (0usize, 0usize);
    loop {
        let c = &clients[ci];
        li = li.min(c.links.len().saturating_sub(1));
        let (label, text) = &c.links[li];
        let tabs: Vec<String> = c
            .links
            .iter()
            .enumerate()
            .map(|(i, (l, _))| if i == li { format!("[{}]", l).bold().to_string() } else { format!(" {l} ").dimmed().to_string() })
            .collect();
        let mut out = String::new();
        out.push_str("\x1b[?25l\x1b[2J\x1b[H");
        out.push_str(&format!("  {} {}/{}: {}    {}\n", "Client".bold(), ci + 1, clients.len(), c.who.cyan().bold(), tabs.join(" ")));
        out.push_str(&qr_text(text)?);
        out.push_str(&format!("\n  {label}  {text}\n\n"));
        let hint = if raw.is_some() {
            "  ← → link   ↑ ↓ / Enter client   q quit"
        } else {
            "  a/d + Enter: link   Enter: next client   w: previous   q: quit"
        };
        out.push_str(&hint.dimmed().to_string());
        // Raw mode leaves the terminal without output post-processing on some
        // systems: send explicit carriage returns.
        let out = if raw.is_some() { out.replace('\n', "\r\n") } else { out };
        print!("{out}");
        std::io::stdout().flush()?;

        let key = match &raw {
            Some(t) => t.key(),
            None => line_key(),
        };
        match key {
            QrKey::Left => li = (li + c.links.len() - 1) % c.links.len(),
            QrKey::Right => li = (li + 1) % c.links.len(),
            QrKey::Down => ci = (ci + 1) % clients.len(),
            QrKey::Up => ci = (ci + clients.len() - 1) % clients.len(),
            QrKey::Quit => break,
            QrKey::Other => {}
        }
    }
    drop(raw);
    print!("\x1b[2J\x1b[H");
    std::io::stdout().flush()?;
    Ok(())
}

fn generate_secure_key(format_type: &str) -> String {
    match format_type.to_lowercase().as_str() {
        "base64" => ostp_core::keys::access_key_base64(),
        _ => ostp_core::keys::access_key_hex(),
    }
}


fn parse_outbound_action(value: Option<String>) -> ostp_server::OutboundAction {
    match value.as_deref() {
        Some("direct") => ostp_server::OutboundAction::Direct,
        Some("block") => ostp_server::OutboundAction::Block,
        _ => ostp_server::OutboundAction::Proxy,
    }
}

/// Directory holding the config file; certificates and ACME state live under it.
fn config_dir_of(config_path: &std::path::Path) -> std::path::PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// Fills in the defaults of an (already validated) `tls` section.
fn resolve_tls_settings(
    t: &ostp_client::config::TlsServerCfg,
    domain: Option<String>,
    config_path: &std::path::Path,
) -> ostp_server::tls::TlsSettings {
    use ostp_server::tls::{default_cert_paths, AcmeSettings, CertSource, Frontend, TlsSettings};
    let config_dir = config_dir_of(config_path);
    let frontend = Frontend::parse(t.frontend()).unwrap_or(Frontend::Builtin);
    let cert = CertSource::parse(t.cert_source()).unwrap_or(CertSource::Acme);
    let (default_cert, default_key) = default_cert_paths(&config_dir, domain.as_deref().unwrap_or("default"));
    let acme = t.acme.clone().unwrap_or_default();
    TlsSettings {
        frontend,
        ws_path: t.ws_path.clone().unwrap_or_default(),
        cert,
        cert_path: t.cert_path.clone().map(Into::into).unwrap_or(default_cert),
        key_path: t.key_path.clone().map(Into::into).unwrap_or(default_key),
        acme: AcmeSettings {
            email: acme.email.filter(|e| !e.is_empty()),
            staging: acme.staging.unwrap_or(false),
            directory: acme.directory.filter(|d| !d.is_empty()),
            responder: acme.responder.unwrap_or_else(|| ostp_server::tls::DEFAULT_ACME_RESPONDER.to_string()),
            renew_days_before: acme.renew_days_before,
        },
        https_listen: t.https_listen.as_ref().map(|l| l.addresses()).unwrap_or_else(|| vec!["0.0.0.0:443".into()]),
        http_listen: t.http_listen.as_ref().map(|l| l.addresses()).unwrap_or_else(|| vec!["0.0.0.0:80".into()]),
        public_port: t.public_port.unwrap_or(443),
        reload_command: t.reload_command.clone().filter(|c| !c.is_empty()),
        domain,
        config_dir,
    }
}

// `ClientConfig` here is the on-disk shape; `ostp_client::config::ClientConfig` is the runtime one.
use ostp_client::config::{
    AppMode, ClientFileConfig as ClientConfig, MuxConfig, TransportConfigRaw, UnifiedConfig,
};
// The link parsing is shared with `ostp-tiny`.
use ostp_client::link::{link_carrier, parse_ostp_link};

#[tokio::main]
async fn main() -> Result<()> {
    // Many concurrent connections otherwise hit EMFILE.
    let _ = rlimit::increase_nofile_limit(1048576);
    ostp_client::logging::setup_panic_hook();
    // One-shot commands (`ostp key gen`, `ostp check`) must not truncate a running daemon's log.
    let is_daemon = ostp_client::logging::invocation_is_daemon(std::env::args());
    let _log_guard = ostp_client::logging::init_tracing("info", "ostp-cli", ostp_client::updates::version(), is_daemon);

    let res = run_app().await;
    if let Err(e) = res {
        eprintln!("{} {:#}", "[error]".red().bold(), e);

        #[cfg(target_os = "windows")]
        {
            println!("Press Enter to close this window.");
            let mut dummy = String::new();
            let _ = std::io::stdin().read_line(&mut dummy);
        }
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn is_private_ip(ip: &str) -> bool {
    // Anything not public (private, CGNAT, link-local, loopback...) is not an
    // address to offer as the server's own; an unparsable string is skipped too.
    ip.parse::<std::net::IpAddr>().map_or(true, |ip| !ostp_core::net::is_public(ip))
}

/// Global IPv4 addresses of this machine (Linux only; empty elsewhere). More than one
/// means multi-address egress (`bind_ip` / `send_from`) is possible.
#[cfg(not(target_os = "windows"))]
fn detect_all_public_ipv4() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(out) = std::process::Command::new("ip").args(["-4", "addr", "show", "scope", "global"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(idx) = line.find("inet ") {
                let ip = line[idx + 5..].split(|c: char| c == '/' || c.is_whitespace()).next().unwrap_or("");
                if !ip.is_empty() && !is_private_ip(ip) && !ips.contains(&ip.to_string()) {
                    ips.push(ip.to_string());
                }
            }
        }
    }
    ips
}

#[cfg(target_os = "windows")]
fn detect_all_public_ipv4() -> Vec<String> {
    Vec::new()
}

/// Records the public IPv4 addresses in `.ostp_public_ip` (one per line) and, when there
/// are several, offers multi-address egress. Returns the primary address for `bind_ip`
/// if the operator accepts.
fn setup_public_ips(config_dir: &std::path::Path) -> Option<String> {
    let cache_path = config_dir.join(".ostp_public_ip");
    let detected = detect_all_public_ipv4();
    if detected.is_empty() {
        return None;
    }

    let _ = std::fs::write(&cache_path, detected.join("\n") + "\n");

    if detected.len() == 1 {
        println!("  {} Public IP: {}", "[ostp]".green().bold(), detected[0].cyan());
        return None;
    }

    println!("  {} {} public IPs (saved to {}):", "[ostp]".green().bold(), detected.len(), cache_path.display());
    for ip in &detected {
        println!("      {}", ip.cyan());
    }
    let multi = wizard_yn("Send outgoing traffic from different IPs by rule?", true);
    if !multi {
        return None;
    }
    println!(
        "      bind_ip is {}. Per-rule sources go in outbound rules, e.g.\n      \
         {{ \"domain_suffix\": [\"youtube.com\"], \"action\": \"direct\", \"send_from\": \"{}\" }}",
        detected[0].cyan(),
        detected.last().unwrap()
    );
    detected.into_iter().next()
}

fn get_or_ask_public_ip(config_path: &std::path::Path) -> String {
    let config_dir = config_path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let cache_path = config_dir.join(".ostp_public_ip");

    if cache_path.exists() {
        if let Ok(cached) = std::fs::read_to_string(&cache_path) {
            // The first line is the primary address links advertise.
            if let Some(ip) = cached.lines().map(|l| l.trim()).find(|l| !l.is_empty()) {
                return ip.to_string();
            }
        }
    }

    if let Some(detected) = detect_all_public_ipv4().into_iter().next() {
        println!("[ostp] Public IP: {}", detected);
        let _ = std::fs::write(&cache_path, &detected);
        return detected;
    }

    print!("[ostp] Cannot detect the public IP. Enter the server's IP or domain: ");
    use std::io::Write;
    let _ = std::io::stdout().flush();

    let mut input = String::new();
    if std::io::stdin().read_line(&mut input).is_ok() {
        let ip = input.trim().to_string();
        if !ip.is_empty() {
            let _ = std::fs::write(&cache_path, &ip);
            return ip;
        }
    }

    "<YOUR_SERVER_PUBLIC_IP>".to_string()
}

fn wizard_prompt(prompt: &str, default: &str) -> String {
    use std::io::Write;
    if default.is_empty() {
        print!("  {} ", prompt);
    } else {
        print!("  {} [{}]: ", prompt, default.cyan());
    }
    std::io::stdout().flush().unwrap();
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).unwrap();
    let trimmed = input.trim().to_string();
    if trimmed.is_empty() && !default.is_empty() {
        default.to_string()
    } else {
        trimmed
    }
}

fn wizard_yn(prompt: &str, default_yes: bool) -> bool {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    use std::io::Write;
    print!("  {} [{}]: ", prompt, hint.cyan());
    std::io::stdout().flush().unwrap();
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).unwrap();
    match input.trim().to_lowercase().as_str() {
        "y" | "yes" => true,
        "n" | "no"  => false,
        _            => default_yes,
    }
}

fn wizard_step(n: usize, total: usize, title: &str) {
    println!();
    println!("  {} {}",
        format!("[{}/{}]", n, total).bold().yellow(),
        title.bold());
    println!("  {}", "-".repeat(50).dimmed());
}

fn wizard_summary(lines: &[&str]) {
    for line in lines {
        println!("  {line}");
    }
}

fn wizard_ok(msg: &str) {
    println!("  {} {}", "✓".green().bold(), msg);
}

fn wizard_warn(msg: &str) {
    println!("  {} {}", "!".yellow().bold(), msg.yellow());
}

fn wizard_section(title: &str) {
    println!("\n  {}", title.bold().underline());
}

/// Atomic and private (see `ostp_server::config_io`), no backup: callers that
/// overwrite a config keep their own.
fn write_config_file(path: &std::path::Path, json_value: &serde_json::Value) -> Result<()> {
    let text = serde_json::to_string_pretty(json_value)?;
    ostp_server::config_io::save_config(path, &text, false).map_err(|e| anyhow!(e))
}

/// Port of a `host:port` or `[v6]:port` listen address.
fn listen_addr_port(listen: &str) -> u16 {
    listen.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(50000)
}

/// `access_keys` entries for new users: each key with a random subscription id.
fn new_user_entries(keys: &[String]) -> Vec<serde_json::Value> {
    keys.iter()
        .map(|k| serde_json::json!({ "access_key": k, "sub_id": ostp_core::subscription::new_sub_id() }))
        .collect()
}

/// Number of `access_keys` in a config file, when it reads as one.
fn count_access_keys(path: &std::path::Path) -> Option<usize> {
    let text = fs::read_to_string(path).ok()?;
    let mut stripped = json_comments::StripComments::new(text.as_bytes());
    let v: serde_json::Value = serde_json::from_reader(&mut stripped).ok()?;
    v.get("access_keys")?.as_array().map(Vec::len)
}

/// Where a config is copied before `setup`/`init` replace it: the name carries
/// the time, so a second run never overwrites the copy the first one kept.
fn dated_copy_path(path: &std::path::Path, unix_secs: u64) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "config.json".into());
    path.with_file_name(format!("{name}.{unix_secs}.bak"))
}

/// `setup` and `init` write a whole new config. When one is already there,
/// it holds access keys people use, so it is never replaced silently: `init`
/// refuses without `--force`, `setup` asks, and either way a dated copy is
/// kept first. Returns false when the user chose to keep the config.
fn keep_copy_before_replacing(path: &std::path::Path, force: bool, interactive: bool) -> Result<bool> {
    if !path.exists() {
        return Ok(true);
    }
    let keys = match count_access_keys(path) {
        Some(n) => format!(" with {n} access key(s)"),
        None => String::new(),
    };
    if !force {
        if !interactive {
            anyhow::bail!(
                "{:?} already exists{keys}; it was left as it is. To replace it with a new config, \
                 run this again with --force (a copy of the old one is kept). \
                 To add keys to it instead: ostp key gen --add",
                path
            );
        }
        println!();
        wizard_warn(&format!("{:?} already exists{keys}.", path));
        wizard_warn("Setup writes a new config in its place; the clients of the old keys stop connecting.");
        if !wizard_yn("Replace it (a copy of the old one is kept)?", false) {
            wizard_ok("The config was left as it is. To add keys to it: ostp key gen --add");
            return Ok(false);
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let mut copy = dated_copy_path(path, secs);
    // Two runs in one second must not overwrite the first copy.
    let mut n = 1;
    while copy.exists() {
        copy = PathBuf::from(format!("{}.{n}", dated_copy_path(path, secs).display()));
        n += 1;
    }
    fs::copy(path, &copy).map_err(|e| anyhow!("cannot copy {:?} to {:?}: {e}; nothing was changed", path, copy))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&copy, fs::Permissions::from_mode(0o600));
    }
    println!("[ostp] The old config was copied to {:?}", copy);
    Ok(true)
}

fn wizard_save_config(config_path: &std::path::Path, json_value: &serde_json::Value) -> Result<std::path::PathBuf> {
    let current_path = config_path.to_path_buf();
    
    if let Some(parent) = current_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    
    match write_config_file(&current_path, json_value) {
        Ok(_) => {
            wizard_ok(&format!("Saved {:?}", current_path));
            return Ok(current_path);
        }
        Err(e) => {
            wizard_warn(&format!("Cannot write {:?}: {}", current_path, e));
            let fallback = std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join("config.json");
            if fallback.exists() {
                // Another config already lives there; it is not ours to replace.
                anyhow::bail!("cannot write {:?}, and {:?} already exists", current_path, fallback);
            }
            wizard_warn(&format!("Trying {:?} instead", fallback));
            
            match write_config_file(&fallback, json_value) {
                Ok(_) => {
                    wizard_ok(&format!("Saved {:?}", fallback));
                    return Ok(fallback);
                }
                Err(e2) => {
                    anyhow::bail!("cannot write {:?} either: {}", fallback, e2);
                }
            }
        }
    }
}

/// Returns the saved config's path when the user asked to set up HTTPS,
/// which needs async work the caller runs afterwards.
fn run_setup_wizard(config_path: &std::path::Path) -> Result<Option<PathBuf>> {
    let mut https_for: Option<PathBuf> = None;
    use std::io::Write;

    println!();
    let title = format!("OSTP {} setup", ostp_client::updates::version());
    wizard_summary(&[title.as_str(), "Press Enter to accept the value in [brackets]."]);

    // -- Mode selection ------------------------------------------------
    println!();
    println!("  {}", "Select operating mode:".bold());
    println!("  {}", "-".repeat(50).dimmed());

    #[cfg(unix)]
    {
        println!("    {}  Client       (connect to a server via VPN/proxy)",  "[1]".cyan().bold());
        println!("    {}  Server       (accept client connections)",             "[2]".cyan().bold());
        println!("    {}  Server+Panel (server with web management panel)",     "[3]".cyan().bold());
        println!("    {}  Relay        (forward traffic to another server)",    "[4]".cyan().bold());
    }
    #[cfg(windows)]
    {
        println!("    {}  Client  (connect to a server via VPN/proxy)", "[1]".cyan().bold());
        println!("    {}  Server  (accept client connections)",           "[2]".cyan().bold());
    }

    print!("\n  Your choice: ");
    std::io::stdout().flush().unwrap();
    let mut mode_input = String::new();
    std::io::stdin().read_line(&mut mode_input).unwrap();
    let mode_choice = mode_input.trim();

    #[cfg(unix)]
    let valid_choices = ["1", "2", "3", "4"];
    #[cfg(windows)]
    let valid_choices = ["1", "2"];

    if !valid_choices.contains(&mode_choice) {
        anyhow::bail!("'{}' is not an option", mode_choice);
    }

    match mode_choice {
        // -- CLIENT ----------------------------------------------------
        "1" => {
            #[cfg(unix)]  const TOTAL: usize = 5;
            #[cfg(windows)] const TOTAL: usize = 4;

            wizard_step(1, TOTAL, "Server connection");

            // Try import from link first
            let use_link = wizard_yn("Do you have a share link (ostp://...)?", false);
            let (server, access_key, carrier, server_pk) = if use_link {
                loop {
                    let link_str = wizard_prompt("Paste link", "");
                    match ostp_core::share_link::ShareLink::parse(&link_str) {
                        Ok(l) => break (l.server(), l.key.clone(), link_carrier(&l), l.pk.as_ref().map(ostp_core::server_key::encode_key)),
                        Err(e) => wizard_warn(&format!("Not a valid ostp:// link: {e}")),
                    }
                }
            } else {
                ("127.0.0.1:50000".to_string(), "".to_string(), TransportConfigRaw { mode: Some("udp".into()), ..Default::default() }, None)
            };

            wizard_step(2, TOTAL, "Local proxy");
            let socks_bind = wizard_prompt("Local SOCKS5 proxy bind address", "127.0.0.1:1088");

            wizard_step(3, TOTAL, "VPN (TUN) mode");

            #[cfg(unix)]
            wizard_warn("TUN routes all traffic, SSH included. Make sure the server is reachable before enabling it over SSH.");

            let tun_enable = wizard_yn("Enable TUN (full VPN) mode?", false);

            let (tun_dns, kill_switch) = if tun_enable {
                let dns = wizard_prompt("DNS server for TUN", "1.1.1.1");
                let ks  = wizard_yn("Enable kill switch (block traffic if VPN drops)?", false);
                (dns, ks)
            } else {
                ("1.1.1.1".to_string(), false)
            };

            wizard_step(4, TOTAL, "Multiplexing");
            let mux_enable = wizard_yn("Enable connection multiplexing (better performance)?", false);
            let mux_sessions = if mux_enable {
                let s = wizard_prompt("Number of parallel sessions", "5");
                s.parse::<usize>().unwrap_or(5)
            } else { 1 };

            let mut client_json = serde_json::json!({
                "mode": "client",
                "config_version": ostp_client::migrate::CURRENT_VERSION,
                "log_level": "info",
                "server": server,
                "access_key": access_key,
                "socks5_bind": socks_bind,
                "tun": {
                    "enable": tun_enable,
                    "wintun_path": "./wintun.dll",
                    "ipv4_address": "10.1.0.2/24",
                    "dns": tun_dns,
                    "kill_switch": kill_switch
                },
                "exclude": {
                    "domains": ["localhost", "127.0.0.1"],
                    "ips": [],
                    "processes": []
                },
                "carrier": carrier,
                "mux": {
                    "enabled": mux_enable,
                    "sessions": mux_sessions
                },
                "debug": false
            });
            if let Some(pk) = &server_pk {
                client_json["server_pk"] = serde_json::json!(pk);
            }

            let actual_path = wizard_save_config(config_path, &client_json)?;
            println!();

            #[cfg(unix)]
            {
                wizard_step(5, TOTAL, "Auto-start (systemd)");
                wizard_register_systemd(&actual_path)?;
            }
            #[cfg(windows)]
            wizard_register_windows_service(&actual_path)?;

            // Summary
            println!();
            wizard_summary(&[
                "Done.",
                &format!("Config:       {:?}", config_path),
                &format!("Server:       {}", server),
                &format!("SOCKS5 proxy: {}", socks_bind),
                &format!("TUN mode:     {}", if tun_enable { "enabled" } else { "disabled" }),
                "Start: ostp    Check: ostp check    Proxy env: eval $(ostp proxy-env)",
            ]);
        }

        // -- SERVER ----------------------------------------------------
        "2" => {
            #[cfg(unix)]    const TOTAL: usize = 4;
            #[cfg(windows)] const TOTAL: usize = 3;

            wizard_step(1, TOTAL, "Listen address");
            let listen = wizard_prompt("Listen address (host:port)", "0.0.0.0:50000");

            wizard_step(2, TOTAL, "Access keys");
            let key_count_str = wizard_prompt("Number of access keys to generate", "1");
            let key_count = key_count_str.parse::<usize>().unwrap_or(1).max(1);
            let mut access_keys = Vec::new();
            for _ in 0..key_count {
                access_keys.push(generate_secure_key("hex"));
            }
            wizard_ok(&format!("Generated {} key(s)", key_count));

            let config_dir = config_path.parent().unwrap_or_else(|| std::path::Path::new("."));
            let bind_ip = setup_public_ips(config_dir);

            let mut server_json = serde_json::json!({
                "mode": "server",
                "config_version": ostp_client::migrate::CURRENT_VERSION,
                "log_level": "info",
                "listen": listen,
                "access_keys": new_user_entries(&access_keys),
                "outbound": {
                    "enabled": false,
                    "protocol": "socks5",
                    "address": "127.0.0.1",
                    "port": 9050,
                    "username": "",
                    "password": "",
                    "default_action": "proxy",
                    "rules": []
                },
                "api": {
                    "enabled": false,
                    "bind": "0.0.0.0:9090",
                    "webpath": "",
                    "username": "",
                    "password_hash": ""
                },
                "fallback": { "enabled": false, "listen": "0.0.0.0:443", "target": "127.0.0.1:8080" },
                "overnet": serde_json::to_value(ostp_server::OvernetConfig::default()).unwrap_or_default(),
                "warp": serde_json::to_value(ostp_server::warp::WarpConfig::default()).unwrap_or_default(),
                // A new server speaks v6 and, for 0.4.x clients, v5 too.
                "protocol": key_cmd::new_section(),
                "debug": false
            });
            if let Some(ip) = &bind_ip {
                server_json["bind_ip"] = serde_json::json!(ip);
            }
            let server_pk = key_cmd::public_key_of(&server_json["protocol"]);

            let actual_path = wizard_save_config(config_path, &server_json)?;

            wizard_step(3, TOTAL, "Service registration");
            #[cfg(unix)]
            wizard_register_systemd(&actual_path)?;
            #[cfg(windows)]
            wizard_register_windows_service(&actual_path)?;

            let host = get_or_ask_public_ip(config_path);
            let port = listen_addr_port(&listen);
            println!();
            wizard_section("Share links for clients:");
            for (i, key) in access_keys.iter().enumerate() {
                println!("  [{}] {}", i + 1, ostp_core::share_link::ShareLink::new(key, &host, port).with_pk(server_pk).to_uri());
            }

            println!();
            wizard_summary(&[
                "Done.",
                &format!("Config:  {:?}", config_path),
                &format!("Listen:  {}", listen),
                &format!("Keys:    {}", key_count),
                "Start: ostp    Check: ostp check    Links: ostp links",
            ]);
            println!();
            if wizard_yn("Bind a domain name and serve OSTP over HTTPS on 443 (Let's Encrypt)?", false) {
                https_for = Some(actual_path.clone());
            }
        }

        // -- SERVER + PANEL (Linux only) -------------------------------
        #[cfg(unix)]
        "3" => {
            const TOTAL: usize = 5;

            wizard_step(1, TOTAL, "Listen address");
            let listen = wizard_prompt("Listen address (host:port)", "0.0.0.0:50000");

            wizard_step(2, TOTAL, "Access keys");
            let key_count_str = wizard_prompt("Number of access keys to generate", "1");
            let key_count = key_count_str.parse::<usize>().unwrap_or(1).max(1);
            let mut access_keys: Vec<String> = Vec::new();
            for _ in 0..key_count { access_keys.push(generate_secure_key("hex")); }
            wizard_ok(&format!("Generated {} key(s)", key_count));

            wizard_step(3, TOTAL, "Web panel settings");
            let panel_port = wizard_prompt("Panel port", "9090");
            let rand_path = ostp_core::keys::random_lower_alnum(8);
            let webpath  = wizard_prompt("Secret URL path (leave blank for random)", &rand_path);
            let username = wizard_prompt("Admin username", "admin");
            let rand_pass = ostp_core::keys::random_alnum(12);
            let password  = wizard_prompt("Admin password (blank for random)", &rand_pass);
            // The same format api.rs checks at sign-in.
            let pass_hash = ostp_server::password::hash(&password);

            let config_dir = config_path.parent().unwrap_or_else(|| std::path::Path::new("."));
            let bind_ip = setup_public_ips(config_dir);

            wizard_step(4, TOTAL, "Saving configuration");
            // Loopback only: over plain HTTP from the internet the password
            // would travel in clear. Reached through the tunnel (10.1.0.1),
            // an SSH tunnel, or HTTPS on the domain.
            let panel_bind = format!("127.0.0.1:{}", panel_port);
            let mut server_json = serde_json::json!({
                "mode": "server",
                "config_version": ostp_client::migrate::CURRENT_VERSION,
                "log_level": "info",
                "listen": listen,
                "access_keys": new_user_entries(&access_keys),
                "outbound": {
                    "enabled": false,
                    "protocol": "socks5",
                    "address": "127.0.0.1",
                    "port": 9050,
                    "username": "",
                    "password": "",
                    "default_action": "proxy",
                    "rules": []
                },
                "api": {
                    "enabled": true,
                    "bind": panel_bind,
                    "webpath": webpath,
                    "username": username,
                    "password_hash": pass_hash
                },
                "fallback": { "enabled": false, "listen": "0.0.0.0:443", "target": "127.0.0.1:8080" },
                "overnet": serde_json::to_value(ostp_server::OvernetConfig::default()).unwrap_or_default(),
                "warp": serde_json::to_value(ostp_server::warp::WarpConfig::default()).unwrap_or_default(),
                // A new server speaks v6 and, for 0.4.x clients, v5 too.
                "protocol": key_cmd::new_section(),
                "debug": false
            });
            if let Some(ip) = &bind_ip {
                server_json["bind_ip"] = serde_json::json!(ip);
            }
            let server_pk = key_cmd::public_key_of(&server_json["protocol"]);

            let actual_path = wizard_save_config(config_path, &server_json)?;

            wizard_step(5, TOTAL, "Service registration");
            wizard_register_systemd(&actual_path)?;

            let host = get_or_ask_public_ip(config_path);
            let port = listen_addr_port(&listen);
            println!();
            wizard_section("Share links for clients:");
            for (i, key) in access_keys.iter().enumerate() {
                println!("  [{}] {}", i + 1, ostp_core::share_link::ShareLink::new(key, &host, port).with_pk(server_pk).to_uri());
            }

            println!();
            wizard_summary(&[
                "Done.",
                &format!("Config:   {:?}", config_path),
                &format!("Listen:   {}", listen),
                &format!("Panel:    http://10.1.0.1:{}/{}/ (through the VPN)", panel_port, webpath),
                &format!("          or: ssh -L {p}:127.0.0.1:{p} root@{host}, then http://127.0.0.1:{p}/{w}/", p = panel_port, host = host, w = webpath),
                &format!("Username: {}", username),
                &format!("Password: {}", password),
            ]);
            println!();
            if wizard_yn("Bind a domain name: HTTPS on 443 for clients and the panel (Let's Encrypt)?", false) {
                https_for = Some(actual_path.clone());
            }
        }

        // -- RELAY (Linux only) ----------------------------------------
        #[cfg(unix)]
        "4" => {
            const TOTAL: usize = 3;

            wizard_step(1, TOTAL, "Listen & upstream");
            let listen   = wizard_prompt("Listen address (host:port)", "0.0.0.0:50000");
            let upstream = wizard_prompt("Upstream server address (host:port)", "");
            if upstream.is_empty() { anyhow::bail!("the upstream address is required"); }

            wizard_step(2, TOTAL, "Saving configuration");
            // The relay authenticates nothing, so it needs no keys.
            let relay_json = serde_json::json!({
                "mode": "relay",
                "config_version": ostp_client::migrate::CURRENT_VERSION,
                "listen": listen,
                "upstream_tcp": upstream,
                "upstream_udp": upstream,
                "debug": false
            });

            let actual_path = wizard_save_config(config_path, &relay_json)?;

            wizard_step(3, TOTAL, "Service registration");
            wizard_register_systemd(&actual_path)?;

            println!();
            wizard_summary(&[
                "Done.",
                &format!("Config:    {:?}", config_path),
                &format!("Listen:    {}", listen),
                &format!("Upstream:  {}", upstream),
                "Start: ostp",
            ]);
        }

        _ => unreachable!()
    }

    Ok(https_for)
}

#[cfg(unix)]
fn wizard_register_systemd(config_path: &std::path::Path) -> Result<()> {
    let reg = wizard_yn("Register as systemd service (auto-start on boot)?", true);
    if !reg { return Ok(()); }

    let unit_path = service_cmd::UNIT;
    match service_cmd::write_unit(config_path) {
        Ok(_) => {
            service_cmd::systemctl_visible(&["daemon-reload"]);
            service_cmd::systemctl_visible(&["enable", "ostp"]);
            wizard_ok(&format!("Wrote {}; start with `systemctl start ostp`, logs: `journalctl -u ostp -f`", unit_path));
        }
        Err(e) => {
            wizard_warn(&format!("Cannot write {}: {} (run as root?). Service not registered.", unit_path, e));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn wizard_register_windows_service(config_path: &std::path::Path) -> Result<()> {
    use std::process::Command;
    let reg = wizard_yn("Register as Windows Service (auto-start on boot)?", true);
    if !reg { return Ok(()); }

    let binary = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from(r"C:\opt\ostp\ostp.exe"));
    let bin_str    = binary.to_string_lossy();
    let config_str = config_path.to_string_lossy();
    let cmd_line   = format!("\"{}\" --config \"{}\"", bin_str, config_str);

    let status = Command::new("sc")
        .args(["create", "ostp", "binPath=", &cmd_line, "start=", "auto", "DisplayName=", "OSTP VPN Service"])
        .status();

    match status {
        Ok(s) if s.success() => {
            wizard_ok("Service 'ostp' created; start with `sc start ostp`, stop with `sc stop ostp`");
        }
        Ok(_) | Err(_) => {
            wizard_warn("Cannot register the service (run as Administrator?). Service not registered.");
        }
    }
    Ok(())
}

struct ServerConfigSections {
    dns: Option<ostp_server::dns::DnsConfig>,
    overnet: Option<ostp_server::OvernetConfig>,
    warp: Option<ostp_server::warp::WarpConfig>,
}

// These sections are untyped in ServerConfig so ostp-client does not depend on
// ostp-server. Check them the same way when starting and when saving a config.
fn parse_server_config_sections(
    config: &ostp_client::config::ServerConfig,
) -> Result<ServerConfigSections> {
    let dns = config
        .dns
        .clone()
        .map(serde_json::from_value)
        .transpose()
        .context("Invalid 'dns' section in server config")?;
    let overnet = config
        .overnet
        .clone()
        .map(serde_json::from_value)
        .transpose()
        .context("Invalid 'overnet' section in server config")?;
    ostp_server::rooms::RoomsConfig::from_value(config.rooms.as_ref())
        .map_err(|e| anyhow!("Invalid 'rooms' section in server config: {e}"))?;
    let warp = config
        .warp
        .clone()
        .map(serde_json::from_value)
        .transpose()
        .context("Invalid 'warp' section in server config")?;
    Ok(ServerConfigSections { dns, overnet, warp })
}

fn validate_panel_server_config(value: serde_json::Value) -> std::result::Result<(), String> {
    let config: UnifiedConfig =
        serde_json::from_value(value).map_err(|e| format!("Invalid server config: {e}"))?;
    config.validate().map_err(|e| e.to_string())?;
    let AppMode::Server(server) = config.mode else {
        return Err("Invalid config: mode must be 'server'".into());
    };
    parse_server_config_sections(&server)
        .map(|_| ())
        .map_err(|e| format!("{e:#}"))
}

async fn run_app() -> Result<()> {
    let raw_args = Args::parse();
    let mut args = LegacyArgs {
        config: raw_args.config.clone(),
        init: None,
        setup: false,
        force: false,
        links: false,
        check: false,
        url: None,
        update: false,
        update_branch: "stable".to_string(),
        target_version: None,
        import: None,
        proxy_env: false,
        proxy_env_clear: false,
        migrate: false,
        migrate_dry_run: false,
        rooms: Vec::new(),
        room_nick: None,
    };

    if let Some(cmd) = raw_args.command {
        match cmd {
            Commands::Setup { init, force } => { args.setup = true; args.init = init; args.force = force; }
            Commands::Init { mode, force } => { args.init = Some(mode); args.force = force; }
            Commands::HashPassword { password } => {
                let password = match password {
                    Some(p) => p,
                    None => {
                        print!("Password: ");
                        use std::io::Write as _;
                        std::io::stdout().flush().ok();
                        let mut buf = String::new();
                        std::io::stdin().read_line(&mut buf)?;
                        buf.trim_end_matches(['\r', '\n']).to_string()
                    }
                };
                if password.is_empty() {
                    anyhow::bail!("password must not be empty");
                }
                // The same format api.rs checks at sign-in.
                let hash = ostp_server::password::hash(&password);
                println!();
                println!("Add this to the \"api\" section of your config:");
                println!();
                println!("  \"password_hash\": \"{hash}\"");
                println!();
                return Ok(());
            }
            Commands::GenerateKey { format, count, add } => return key_cmd::gen(&args.config, &format, count, add),
            Commands::Links { view: Some(_), all } => return cmd_links_qr(&args.config, all),
            Commands::Links { view: None, .. } => { args.links = true; }
            Commands::Check => { args.check = true; }
            Commands::Connect { url, rooms, nick } => { args.url = Some(url); args.rooms = rooms; args.room_nick = nick; }
            Commands::Uninstall { yes, purge } => return cmd_uninstall(&args.config, yes, purge),
            Commands::Update { branch, version } => { args.update = true; args.update_branch = branch; args.target_version = version; }
            Commands::Import { url } => { args.import = Some(url); }
            Commands::ProxyEnv => { args.proxy_env = true; }
            Commands::ProxyEnvClear => { args.proxy_env_clear = true; }
            Commands::Migrate { dry_run } => { args.migrate = true; args.migrate_dry_run = dry_run; }
            Commands::Cert { action } => return cert_cmd::run(action, &args.config).await,
            Commands::Sub { action } => return sub_cmd::run(action, &args.config),
            Commands::Panel { action } => return panel_cmd::run(action, &args.config),
            Commands::Manage { json, action } => manage_cmd::run(action, &args.config, manage_cmd::wants_json(json)),
            Commands::Dns { action } => return dns_cmd::run(action, &args.config).await,
            Commands::Overnet { action } => return overnet_cmd::run(action, &args.config),
            Commands::Rooms { action } => return rooms_cmd::run(action, &args.config),
            Commands::Warp { action } => return warp_cmd::run(action, &args.config).await,
            Commands::Key { action } => return key_cmd::run(action, &args.config),
            Commands::Start => return service_cmd::run(service_cmd::Action::Start),
            Commands::Stop => return service_cmd::run(service_cmd::Action::Stop),
            Commands::Restart => return service_cmd::run(service_cmd::Action::Restart),
            Commands::Status => return service_cmd::status(&args.config),
            Commands::Log { action: Some(action), .. } => return log_cmd::run(action, &args.config),
            Commands::Log { lines, follow, action: None } => return service_cmd::log(lines, follow),
            Commands::Changelog { all, last, version, lang } => {
                return changelog_cmd::run(changelog_cmd::Options { all, last, version, lang });
            }
        }
    }

    if args.update {
        return cmd_update(args.update_branch, args.target_version);
    }

    if args.migrate {
        return cmd_migrate(&args.config, args.migrate_dry_run);
    }

    if args.setup {
        if !keep_copy_before_replacing(&args.config, args.force, true)? {
            return Ok(());
        }
        if let Some(path) = run_setup_wizard(&args.config)? {
            cert_cmd::issue_interactive(&path, cert_cmd::IssueArgs::default()).await?;
        }
        return Ok(());
    }
    // No config and no other command: start the wizard.
    if !args.config.exists()
        && args.init.is_none()
        && args.url.is_none()
        && args.import.is_none()
        && !args.check
        && !args.links
        && !args.proxy_env
        && !args.proxy_env_clear
    {
        if let Some(path) = run_setup_wizard(&args.config)? {
            cert_cmd::issue_interactive(&path, cert_cmd::IssueArgs::default()).await?;
        }
        return Ok(());
    }

    if args.proxy_env {
        let mut port = 1080;
        if args.config.exists() {
            if let Ok(content) = fs::read_to_string(&args.config) {
                let mut stripped = json_comments::StripComments::new(content.as_bytes());
                if let Ok(config) = serde_json::from_reader::<_, UnifiedConfig>(&mut stripped) {
                    if let AppMode::Client(c) = config.mode {
                        if let Some(bind) = c.socks5_bind {
                            if let Some(p) = bind.split(':').last().and_then(|s| s.parse::<u16>().ok()) {
                                port = p;
                            }
                        }
                    }
                }
            }
        }
        println!("export http_proxy=\"socks5://127.0.0.1:{}\"", port);
        println!("export https_proxy=\"socks5://127.0.0.1:{}\"", port);
        println!("export all_proxy=\"socks5://127.0.0.1:{}\"", port);
        return Ok(());
    }

    if args.proxy_env_clear {
        println!("unset http_proxy");
        println!("unset https_proxy");
        println!("unset all_proxy");
        return Ok(());
    }

    if let Some(import_url) = args.import {
        let import_url = if import_url.trim().to_ascii_lowercase().starts_with("https://") {
            println!("{} Fetching subscription", "[ostp]".cyan().bold());
            // The device ID goes out only when the config says `send_hwid: true`.
            let device = if existing_send_hwid(&args.config) {
                Some(ostp_client::hwid::local_device(&import_url).map_err(|e| anyhow!("Subscription Error: {e}"))?)
            } else {
                None
            };
            let doc = ostp_client::subscription::fetch_with_device(&import_url, device.as_ref())
                .await
                .map_err(|e| match ostp_client::subscription::device_error(&e) {
                    Some(d) if d.code() == "hwid_required" => anyhow!(
                        "Subscription Error: {d}\n  This subscription limits devices and needs a device ID, but sending it is off. \
                         To turn it on, set \"send_hwid\": true at the top level of {} and run the import again. \
                         The ID is a hash made for this server; it is sent only when a subscription is fetched.",
                        args.config.display()
                    ),
                    _ => anyhow!("Subscription Error: {e}"),
                })?;
            let links = doc.valid_links();
            println!("  {} — {} link(s), refresh every {} h", doc.name.bold(), links.len(), doc.update_interval_hours);
            if let Some(u) = &doc.usage {
                let limit = u.limit_bytes.map(ostp_core::fmt_bytes).unwrap_or_else(|| "unlimited".into());
                println!("  Traffic: {} of {limit}", ostp_core::fmt_bytes(u.used_bytes));
            }
            for (i, l) in links.iter().enumerate() {
                println!("  [{}] {}", i + 1, l.name.clone().unwrap_or_else(|| l.server()));
            }
            let pick = if links.len() > 1 && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                wizard_prompt("Which one", "1").trim().parse::<usize>().unwrap_or(1).clamp(1, links.len())
            } else {
                1
            };
            links[pick - 1].to_uri()
        } else {
            import_url
        };
        println!("{} Importing share link", "[ostp]".cyan().bold());
        let mut client_cfg = parse_ostp_link(&import_url)
            .map_err(|e| anyhow!("Share Link Error: {e}"))?;
        prompt_client_options(&mut client_cfg);
        // Importing writes a fresh config: keep the owner's choice about the device ID.
        if existing_send_hwid(&args.config) {
            client_cfg.send_hwid = Some(true);
        }
        let unified = UnifiedConfig {
            mode: AppMode::Client(client_cfg),
            log_level: Some("info".to_string()),
            config_version: Some(ostp_client::migrate::CURRENT_VERSION),
        };
        let content = serde_json::to_string_pretty(&unified)?;
        if let Some(parent) = args.config.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        ostp_server::config_io::save_config(&args.config, &content, false).map_err(|e| anyhow!(e))?;
        println!("{} Saved to {:?}", "[ostp]".green().bold(), args.config);
        return Ok(());
    }

    if let Some(url) = args.url {
        println!("{} Connecting", "[ostp]".cyan().bold());
        let mut client_cfg = parse_ostp_link(&url)
            .map_err(|e| anyhow!("Share Link Error: {e}"))?;
        prompt_client_options(&mut client_cfg);
        if !args.rooms.is_empty() {
            client_cfg.rooms = Some(args.rooms.clone());
            client_cfg.room_nick = args.room_nick.clone();
        }

        return run_client_directly(client_cfg).await;
    }

    if args.check {
        if !args.config.exists() {
            anyhow::bail!("{:?} not found", args.config);
        }
        let content = fs::read_to_string(&args.config)?;
        let mut stripped = json_comments::StripComments::new(content.as_bytes());
        match serde_json::from_reader::<_, UnifiedConfig>(&mut stripped) {
            Ok(config) => {
                config.validate()?;
                match &config.mode {
                    AppMode::Server(s) => {
                        println!("{} Config OK: server mode", "[ostp]".green().bold());
                        println!("  Listen: {}", s.listen.primary().as_str().cyan());
                        println!("  Access keys: {}", s.access_keys.len().to_string().yellow());
                        if let Some(api) = &s.api {
                            println!("  API: {} (bind: {})",
                                if api.enabled.unwrap_or(false) { "enabled" } else { "disabled" },
                                api.bind.as_deref().unwrap_or("127.0.0.1:9090"));
                        }
                        if let Some(outbound) = &s.outbound {
                            println!("  Outbound proxy: {} ({})",
                                if outbound.enabled { "enabled" } else { "disabled" },
                                outbound.protocol);
                        }
                        if let Some(fb) = &s.fallback {
                            println!("  Fallback: {} ({} -> {})",
                                if fb.enabled.unwrap_or(false) { "enabled" } else { "disabled" },
                                fb.listen.as_deref().unwrap_or("0.0.0.0:443"),
                                fb.target.as_deref().unwrap_or("127.0.0.1:8080"));
                        }
                        if let Some(d) = s.domain.as_deref().filter(|d| !d.is_empty()) {
                            println!("  Domain: {}", d.cyan());
                        }
                        match s.tls.as_ref().filter(|t| t.is_enabled()) {
                            Some(t) => println!("  HTTPS: enabled ({} frontend, certificate: {}) - details: ostp cert status",
                                t.frontend(), t.cert_source()),
                            None => println!("  HTTPS: disabled (set up with: ostp cert issue)"),
                        }
                        println!("  Local access: {}", if s.local_access {
                            "on (clients reach this server's services and private networks)".yellow().to_string()
                        } else {
                            "off (clients reach the internet, the panel and DNS)".to_string()
                        });
                        let ov: ostp_server::OvernetConfig = match s.overnet.clone() {
                            Some(o) => serde_json::from_value(o).map_err(|e| anyhow!("Invalid 'overnet' section: {e}"))?,
                            None => Default::default(),
                        };
                        ov.validate()?;
                        if ov.enabled {
                            println!("  overnet: .ov for clients {}, exit {} - details: ostp overnet status",
                                if ov.entry { format!("on (gateway {})", ov.gateway) } else { "off".into() },
                                if ov.exit { format!("on ({})", ov.exit_listen) } else { "off".into() });
                        } else {
                            println!("  overnet: disabled (.ov sites for clients: ostp overnet install, then ostp overnet enable)");
                        }
                        warp_cmd::print_check_line(s.warp.clone())?;
                        let rooms = ostp_server::rooms::RoomsConfig::from_value(s.rooms.as_ref())
                            .map_err(|e| anyhow!("Invalid 'rooms' section: {e}"))?;
                        if rooms.list.is_empty() && !rooms.user_rooms {
                            println!("  Rooms: none (private networks between users: ostp rooms add, or ostp rooms users on)");
                        } else {
                            println!(
                                "  Rooms: {} of the owner, rooms made by users {} ({}) - details: ostp rooms",
                                rooms.list.len(),
                                if rooms.user_rooms { "on" } else { "off" },
                                rooms.subnet
                            );
                        }
                    }
                    AppMode::Client(c) => {
                        println!("{} Config OK: client mode", "[ostp]".green().bold());
                        println!("  Server: {}", c.server.cyan());
                        if let Some(rooms) = c.rooms.as_ref().filter(|r| !r.is_empty()) {
                            println!("  Rooms joined once connected: {}", rooms.join(", "));
                        }
                        println!("  Key: {}...", &c.access_key[..8.min(c.access_key.len())].yellow());
                    }
                    AppMode::Relay(r) => {
                        println!("{} Config OK: relay mode", "[ostp]".green().bold());
                        println!("  Listen: {}", r.listen.primary().cyan());
                        println!("  Upstream TCP: {}", r.upstream_tcp.cyan());
                        println!("  Upstream UDP: {}", r.upstream_udp.cyan());
                        if !r.upstream_api_url.is_empty() {
                            println!("  {}", "upstream_api_url is ignored; remove it".yellow());
                        }
                    }
                }
            }
            Err(e) => {
                anyhow::bail!("config parse error: {}", e);
            }
        }
        return Ok(());
    }

    if let Some(ref mode_str) = args.init {
        if !keep_copy_before_replacing(&args.config, args.force, false)? {
            return Ok(());
        }
        let is_server = mode_str == "server";
        let key = generate_secure_key("hex");
        let content = if is_server {
            format!(r#"{{
  // OSTP Server Configuration
  "mode": "server",
  "config_version": {cv},
  "log_level": "info",
  
  // The address and port the server listens on for incoming OSTP connections.
  "listen": "0.0.0.0:50000",
  
  // List of valid keys. Clients must use one of these to connect.
  // sub_id is the user's subscription link token (random; `ostp manage
  // user-set <user> --new-sub-id` replaces it).
  "access_keys": [
    {{ "access_key": "{}", "sub_id": "{sid}" }}
  ],
  
  // Optional proxy for outbound traffic.
  "outbound": {{
    "enabled": false,
    "protocol": "socks5",
    "address": "127.0.0.1",
    "port": 9050,
    // default_action: 'proxy' (all through proxy) or 'direct' (bypass proxy by default).
    "default_action": "proxy",
    "rules": [
      {{
        "domain_suffix": [".onion"],
        "action": "proxy"
      }}
    ]
  }},
  
  // Web control panel & Management API
  "api": {{
    "enabled": false,
    "bind": "0.0.0.0:9090",
    // Static API token for Relay servers (optional)
    "token": "",
    // Secret URL path to hide panel from scanners (e.g. "mySecret123")
    "webpath": "",
    // Login credentials for web panel (password stored as SHA256 hash)
    "username": "",
    "password_hash": ""
  }},
  
  // Fallback TCP proxy: unrecognized connections are proxied to a web server (anti-DPI).
  "fallback": {{
    "enabled": false,
    "listen": "0.0.0.0:443",
    // Target web server (e.g., local nginx or caddy)
    "target": "127.0.0.1:8080"
  }},

  // Domain & HTTPS - easiest via `ostp cert issue`. The domain goes into share
  // links. With tls enabled OSTP accepts TLS on its own port too; the builtin
  // frontend also serves 443 (and 80 for Let's Encrypt) itself, while nginx /
  // apache / caddy forward the secret ws_path to it.
  "domain": "",
  "tls": {{
    "enabled": false,
    "frontend": "builtin",
    "ws_path": "{ws}",
    "cert": "acme",
    "public_port": 443,
    "acme": {{ "email": "", "staging": false }}
  }},

  // Subscriptions (needs tls + domain): every key gets
  // https://<domain><path>/<token>, which apps re-fetch to pick up changes.
  // The path is random so it does not tell a scanner where to look.
  // `ostp links` prints the URLs.
  "subscription": {{
    "enabled": false,
    "path": "{sub_path}",
    "update_interval_hours": 12,
    "include": ["tls", "udp"]
  }},

  // overnet (github.com/ospab/overnet): .ov sites for this server's clients
  // through the local overnet gateway, and an optional exit for overnet users.
  // Off until you turn it on: `ostp overnet install`, then `ostp overnet enable`.
  "overnet": {{
    "enabled": false,
    "entry": true,
    "gateway": "127.0.0.1:9150",
    "exit": false,
    "exit_listen": "127.0.0.1:9151"
  }},

  // Cloudflare WARP as this server's exit (a WireGuard client inside this
  // process, reached through a local SOCKS5 proxy). Off until you turn it on:
  // `ostp warp register --accept-terms`, then `ostp warp enable --all`.
  "warp": {{
    "enabled": false,
    "mode": "rules",
    "listen": "127.0.0.1:40000",
    "endpoint": ""
  }},

  // Wire protocol. server_key is this server's private key (a secret: keep
  // this file readable by root only); `ostp key` shows the public half, which
  // links carry as pk=. accept_v5 keeps legacy clients (older than 0.5.0)
  // working next to current ones; `ostp key legacy off` ends it.
  "protocol": {{
    "server_key": "{pk}",
    "accept_v5": true
  }},

  "debug": false
}}"#, key, ws = cert_cmd::random_path(), cv = ostp_client::migrate::CURRENT_VERSION,
            sid = ostp_core::subscription::new_sub_id(), sub_path = ostp_core::subscription::random_prefix(),
            pk = key_cmd::new_section()["server_key"].as_str().unwrap_or_default())
        } else if mode_str == "relay" {
            r#"{
  // OSTP Relay Node Configuration
  "mode": "relay",
  "config_version": {cv},
  "listen": "0.0.0.0:50000",
  "upstream_tcp": "TARGET_SERVER_IP:50000",
  "upstream_udp": "TARGET_SERVER_IP:50000",
  // The relay forwards transparently and holds no keys: sessions are
  // authenticated end-to-end by the target server, which drops anything that
  // fails. Nothing else needs configuring here.
  "debug": false
}"#.replace("{cv}", &ostp_client::migrate::CURRENT_VERSION.to_string())
        } else {
            format!(r#"{{
  // OSTP Client Configuration
  "mode": "client",
  "config_version": {cv},
  "log_level": "info",
  
  // Address of the remote OSTP server
  "server": "127.0.0.1:50000",
  
  // Must match one of the access_keys on the server
  "access_key": "{}",
  
  // The local port for HTTP/SOCKS5 proxying
  "socks5_bind": "127.0.0.1:1088",
  
  // Virtual network adapter settings
  "tun": {{
    "enable": false,
    "wintun_path": "./wintun.dll",
    "ipv4_address": "10.1.0.2/24",
    "dns": "1.1.1.1"
  }},
  
  // Bypass tunnel for these domains/IPs
  "exclude": {{
    "domains": ["localhost", "127.0.0.1"],
    "ips": [],
    "processes": []
  }},
  
  // Carrier under OSTP: "udp" (default) or "uot" (OSTP over TCP, optionally in TLS)
  "carrier": {{
    "mode": "udp"
  }},
  
  "mux": {{
    "enabled": false,
    "sessions": 1
  }},
  "debug": false
}}"#, key, cv = ostp_client::migrate::CURRENT_VERSION)
        };
        if let Some(parent) = args.config.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        ostp_server::config_io::save_config(&args.config, &content, false).map_err(|e| anyhow!(e))?;
        println!("[ostp] Configuration written to {:?}", args.config);
        
        if is_server {
            let mut stripped = json_comments::StripComments::new(content.as_bytes());
            if let Ok(config) = serde_json::from_reader::<_, UnifiedConfig>(&mut stripped) {
                if let AppMode::Server(s) = &config.mode {
                    let key = &s.access_keys[0];
                    let host = get_or_ask_public_ip(&args.config);
                    let link = ostp_core::share_link::ShareLink::new(key.key(), &host, listen_addr_port(&s.listen.primary()))
                        .with_pk(s.server_public_key().ok().flatten());
                    println!("\n  Share link for client distribution:");
                    println!("  {}", link.to_uri());
                }
            }
        }
        return Ok(());
    }

    if !args.config.exists() {
        anyhow::bail!(
            "{:?} not found. Create one with `ostp setup` or `ostp init server|client`, or pass --config PATH",
            args.config
        );
    }

    let config_content = fs::read_to_string(&args.config)?;
    let mut stripped = json_comments::StripComments::new(config_content.as_bytes());
    let config: UnifiedConfig = serde_json::from_reader(&mut stripped)
        .map_err(|e| anyhow!("config parse error: {}", e))?;

    config.validate()?;
    let current = ostp_client::migrate::CURRENT_VERSION;
    match config.config_version {
        Some(v) if v > current => println!(
            "{} {:?} was written by a newer ostp (schema v{v}, this one knows v{current}); settings it doesn't know are ignored.",
            "[warn]".yellow().bold(), args.config
        ),
        Some(v) if v == current => {}
        // Only when a migration step applies to this kind of config: a newer
        // schema can add steps for servers alone.
        _ => {
            let mut raw = String::new();
            use std::io::Read;
            let has_steps = json_comments::StripComments::new(config_content.as_bytes())
                .read_to_string(&mut raw)
                .ok()
                .and_then(|_| serde_json::from_str(&raw).ok())
                .and_then(|v| ostp_client::migrate::migrate(v).ok())
                .is_some_and(|m| !m.steps.is_empty());
            if has_steps {
                println!(
                    "{} {:?} predates config schema v{current}; `ostp migrate --dry-run` shows what would change.",
                    "[note]".cyan().bold(), args.config
                );
            }
        }
    }

    if args.links {
        match config.mode {
            AppMode::Server(server_cfg) => {
                println!("\n  Client share links from {:?}:", args.config);
                for (idx, key) in server_cfg.access_keys.iter().enumerate() {
                    for (label, link) in share_links_for(&server_cfg, &key.key(), &args.config) {
                        println!("  [{}] {label:<3}  {}", idx + 1, link.to_uri());
                    }
                    if let Some(url) = subscription_url_for(&server_cfg, &key.sub_token()) {
                        println!("  [{}] SUB  {url}", idx + 1);
                    }
                }
                return Ok(());
            }
            AppMode::Client(_) => {
                anyhow::bail!("`ostp links` needs a server config; this one is a client config");
            }
            AppMode::Relay(_) => {
                anyhow::bail!("`ostp links` needs a server config; this one is a relay config");
            }
        }
    }

    match config.mode {
        AppMode::Server(server_cfg) => {
            let sections = parse_server_config_sections(&server_cfg)?;
            let listen_addrs = server_cfg.listen.addresses();
            println!("{} Starting server on {:?}", "[ostp]".cyan().bold(), listen_addrs);
            let privacy = ostp_client::config::LogCfg::resolve(server_cfg.log.as_ref(), server_cfg.debug.unwrap_or(false));
            // The service's own startup lines already follow the mode.
            ostp_core::logpriv::set_privacy(privacy);
            let outbound = server_cfg.outbound.map(|o| ostp_server::OutboundConfig {
                enabled: o.enabled,
                protocol: o.protocol,
                address: o.address,
                port: o.port,
                username: o.username,
                password: o.password,
                rules: o
                    .rules
                    .into_iter()
                    .map(|r| ostp_server::OutboundRule {
                        domain_suffix: r.domain_suffix.unwrap_or_default(),
                        ip_cidr: r.ip_cidr.unwrap_or_default(),
                        protocol: r.protocol,
                        action: parse_outbound_action(r.action),
                        send_from: r.send_from,
                    })
                    .collect(),
                default_action: parse_outbound_action(o.default_action),
            });
            let api_config = server_cfg.api.map(|a| ostp_server::ApiConfig {
                enabled: a.enabled.unwrap_or(false),
                bind: a.bind.unwrap_or_else(|| "127.0.0.1:9090".to_string()),
                token: a.token.clone(),
                webpath: a.webpath.unwrap_or_default(),
                username: a.username.unwrap_or_default(),
                password_hash: a.password_hash.unwrap_or_default(),
                config_validator: Some(validate_panel_server_config),
            });
            let fallback_config = server_cfg.fallback.map(|f| ostp_server::FallbackConfig {
                enabled: f.enabled.unwrap_or(false),
                listen: f.listen.unwrap_or_else(|| "0.0.0.0:443".to_string()),
                target: f.target.unwrap_or_else(|| "127.0.0.1:8080".to_string()),
            });

            let access_keys_meta = server_cfg.access_keys.into_iter().map(|uc| {
                (uc.key(), ostp_server::api::UserMeta {
                    name: uc.name(),
                    limit_bytes: uc.limit(),
                    max_devices: uc.max_devices(),
                    expires_at: uc.expires_at(),
                    sub_id: uc.sub_id(),
                })
            }).collect::<Vec<_>>();
            let domain = server_cfg.domain.clone().filter(|d| !d.is_empty());
            // With a domain there is nothing to ask: never prompt from a service.
            let host = domain.clone().unwrap_or_else(|| get_or_ask_public_ip(&args.config));
            let tls = server_cfg
                .tls
                .as_ref()
                .filter(|t| t.is_enabled())
                .map(|t| resolve_tls_settings(t, domain.clone(), &args.config));
            let subscription = server_cfg.subscription.as_ref().filter(|s| s.is_enabled()).map(|s| {
                ostp_server::SubscriptionSettings {
                    prefix: s.path(),
                    name: s.name.clone().filter(|n| !n.is_empty()).or_else(|| domain.clone()).unwrap_or_else(|| "OSTP".into()),
                    update_interval_hours: s.update_interval_hours(),
                    include_tls: s.includes("tls"),
                    include_udp: s.includes("udp"),
                }
            });
            let wire = match &server_cfg.protocol {
                Some(p) => ostp_server::WireSettings {
                    server_key: p.private_key().map_err(|e| anyhow!("Invalid 'protocol' section in server config: {e}"))?,
                    accept_v5: p.accept_v5,
                },
                None => ostp_server::WireSettings { server_key: None, accept_v5: true },
            };
            ostp_server::run_server(ostp_server::ServerParams {
                bind_addrs: listen_addrs,
                server_public_ip: Some(host),
                bind_ip: server_cfg.bind_ip,
                access_keys: access_keys_meta,
                outbound,
                api_config,
                fallback_config,
                privacy,
                dns_config: sections.dns,
                config_path: Some(args.config),
                tls,
                subscription,
                overnet: sections.overnet,
                warp: sections.warp,
                local_access: server_cfg.local_access,
                wire,
            })
            .await?;
        }
        AppMode::Client(client_cfg) => {
            run_client_directly(client_cfg).await?;
        }
        AppMode::Relay(relay_cfg) => {
            let listen_addrs = relay_cfg.listen.addresses();
            ostp_core::logpriv::set_privacy(ostp_client::config::LogCfg::resolve(relay_cfg.log.as_ref(), relay_cfg.debug.unwrap_or(false)));
            println!("{} Starting relay node on {:?}", "[ostp]".cyan().bold(), listen_addrs);
            println!("{} Upstream TCP: {}", "[ostp]".cyan().bold(), relay_cfg.upstream_tcp);
            println!("{} Upstream UDP: {}", "[ostp]".cyan().bold(), relay_cfg.upstream_udp);
            let relay_config = ostp_server::RelayConfig {
                listen_addrs,
                upstream_tcp: relay_cfg.upstream_tcp,
                upstream_udp: relay_cfg.upstream_udp,
            };
            ostp_server::relay_node::run_relay_node(relay_config).await?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn cmd_uninstall(config_path: &std::path::Path, yes: bool, purge: bool) -> Result<()> {
    use std::io::IsTerminal;
    let config_dir = config_dir_of(config_path);
    if !yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("`ostp uninstall` removes the service and the program; pass --yes to confirm (and --purge to delete the configuration too)");
        }
        print!(
            "This removes the OSTP service and program{}. Type yes to continue: ",
            if purge { format!(", and deletes {} with every user key", config_dir.display()) } else { String::new() }
        );
        std::io::Write::flush(&mut std::io::stdout()).ok();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !answer.trim().eq_ignore_ascii_case("yes") {
            println!("[ostp] Nothing was removed.");
            return Ok(());
        }
    }

    println!("[ostp] Uninstalling");

    // 1-2. Stop and disable the systemd service, remove its unit (best-effort)
    service_cmd::remove_unit()?;

    // 3. Remove binary
    let bin_path = std::path::Path::new("/opt/ostp/ostp");
    if bin_path.exists() {
        fs::remove_file(bin_path)?;
        println!("[ostp] Removed {}", bin_path.display());
    }

    // 4. Remove install directory
    let install_dir = std::path::Path::new("/opt/ostp");
    if install_dir.exists() {
        fs::remove_dir_all(install_dir)?;
        println!("[ostp] Removed {}", install_dir.display());
    }

    // 5. Take the OSTP site back out of nginx/apache/caddy, if one was added
    webserver::uninstall(&config_dir);

    // 6. The configuration (certificates included) only with --purge. The
    // directory goes whole only when it is the install's own; for a config
    // kept somewhere shared, just the config file and its copy.
    if purge {
        if config_dir == std::path::Path::new("/etc/ostp") {
            if config_dir.exists() {
                fs::remove_dir_all(&config_dir)?;
                println!("[ostp] Removed {}", config_dir.display());
            }
        } else if config_path.exists() {
            fs::remove_file(config_path)?;
            let _ = fs::remove_file(config_path.with_extension("json.bak"));
            println!("[ostp] Removed {} (the directory {} is left as it is)", config_path.display(), config_dir.display());
        }
    } else {
        println!("[ostp] Configuration kept in {} (delete it with --purge).", config_dir.display());
    }

    println!("[ostp] Done.");
    Ok(())
}

#[cfg(not(unix))]
fn cmd_uninstall(_config_path: &std::path::Path, _yes: bool, _purge: bool) -> Result<()> {
    anyhow::bail!("`ostp uninstall` works on Linux only");
}

#[cfg(unix)]
fn cmd_update(branch: String, version: Option<String>) -> Result<()> {
    use std::process::Command;

    println!("[ostp] Updating (branch={branch})");

    // Branch and version go in as arguments, not into the shell text. The script
    // checks the downloaded archive against the SHA-256 GitHub publishes for it;
    // -f makes an HTTP error fail instead of feeding an error page to bash.
    let mut script_args = vec![
        "-c".to_string(),
        "bash <(curl -fLs --proto '=https' https://raw.githubusercontent.com/ospab/ostp/master/scripts/install.sh) \"$@\"".to_string(),
        "ostp-update".to_string(),
        "--branch".to_string(),
        branch,
    ];
    if let Some(v) = version {
        script_args.push("-v".to_string());
        script_args.push(v);
    }

    let status = Command::new("bash")
        .args(&script_args)
        .status()
        .map_err(|e| anyhow!("cannot run bash: {e}"))?;

    if !status.success() {
        anyhow::bail!("the install script failed ({status})");
    }
    Ok(())
}

#[cfg(not(unix))]
fn cmd_update(_branch: String, _version: Option<String>) -> Result<()> {
    anyhow::bail!("`ostp update` works on Linux only; download a release from GitHub");
}

/// `ostp migrate`; the field mapping lives in `ostp_client::migrate`.
fn cmd_migrate(config_path: &std::path::Path, dry_run: bool) -> Result<()> {
    use ostp_client::migrate::{self, Change};
    if !config_path.exists() {
        anyhow::bail!("{:?} not found", config_path);
    }

    let raw = fs::read_to_string(config_path)?;
    let mut stripped = json_comments::StripComments::new(raw.as_bytes());
    let mut content = String::new();
    {
        use std::io::Read;
        stripped.read_to_string(&mut content)?;
    }
    let had_comments = content != raw;
    let parsed: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| anyhow!("{:?} is not valid JSON: {}", config_path, e))?;

    let m = migrate::migrate(parsed)?;
    let tag = "[ostp]".cyan().bold();

    for u in &m.unknown_keys {
        let hint = u.suggestion.as_ref().map(|s| format!(" - did you mean \"{s}\"?")).unwrap_or_default();
        println!("{} unknown setting \"{}\" is ignored by ostp{hint}", "[warn]".yellow().bold(), u.path);
    }
    // Never done by the migration: a sub_id changes the user's link.
    let legacy = m.output["access_keys"]
        .as_array()
        .map_or(0, |a| a.iter().filter(|e| ostp_core::access_keys::sub_id_of(e).is_none()).count());
    if m.kind == migrate::ConfigKind::Server && legacy > 0 {
        println!(
            "{} {legacy} user(s) have the old kind of subscription link (a hash of the access key, not revocable). \
             `ostp manage sub-ids --assign-missing` gives them random ones; their current links then stop working.",
            "[info]".cyan().bold()
        );
    }

    if m.is_up_to_date() {
        println!("{tag} {:?} is a current {} config (schema version {}), nothing to migrate.",
            config_path, m.kind.as_str(), migrate::CURRENT_VERSION);
        return Ok(());
    }

    println!("{tag} {} config, schema version {} -> {}",
        m.kind.as_str(), m.from_version, migrate::CURRENT_VERSION);
    for step in &m.steps {
        println!("  {} (from v{})", step.title.bold(), step.from);
        for note in &step.notes {
            println!("    - {note}");
        }
    }
    println!("  Changes:");
    for c in &m.changes {
        let line = c.to_string();
        let line = match c {
            Change::Added { .. } => line.green(),
            Change::Removed { .. } => line.red(),
            Change::Changed { .. } => line.yellow(),
        };
        println!("    {line}");
    }
    if had_comments {
        println!("{} comments are not kept in the rewritten file; the original stays in the backup.", "[note]".cyan().bold());
    }

    if dry_run {
        println!("\n{tag} Dry run: nothing written. Run without --dry-run to apply.");
        return Ok(());
    }

    let backup_path = config_path.with_extension("json.bak");
    fs::copy(config_path, &backup_path)?;
    let mut out = serde_json::to_string_pretty(&m.output)?;
    out.push('\n');
    ostp_server::config_io::save_config(config_path, &out, false).map_err(|e| anyhow!(e))?;
    println!("\n{tag} Migrated {:?}; the original is in {:?}.", config_path, backup_path);
    println!("{tag} Check it with `ostp check`.");
    Ok(())
}

#[cfg(target_os = "windows")]
fn ensure_elevated_for_tun() -> Result<()> {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
        fn ShellExecuteW(h: *mut std::ffi::c_void, op: *const u16, f: *const u16, p: *const u16, d: *const u16, s: i32) -> isize;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    let is_admin = unsafe { IsUserAnAdmin() != 0 };
    if is_admin {
        return Ok(());
    }

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    let exe = std::env::current_exe()?;
    let exe_wstr: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let verb_wstr: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();

    // Reconstruct arguments so the elevated relaunch runs the same command.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let params_str = args.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(" ");
    let params_wstr: Vec<u16> = OsStr::new(&params_str).encode_wide().chain(Some(0)).collect();

    let cwd = std::env::current_dir()?;
    let cwd_wstr: Vec<u16> = cwd.as_os_str().encode_wide().chain(Some(0)).collect();

    println!("{}", "[ostp] TUN needs administrator rights; asking for elevation".yellow());

    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_wstr.as_ptr(),
            exe_wstr.as_ptr(),
            params_wstr.as_ptr(),
            cwd_wstr.as_ptr(),
            1, // SW_SHOWNORMAL
        )
    };

    // A declined UAC prompt returns 1223, which is above the usual "<= 32 is an error" range.
    if ret == 1223 {
        anyhow::bail!("elevation was declined; TUN needs administrator rights");
    }
    if ret <= 32 {
        let win_err = unsafe { GetLastError() };
        anyhow::bail!(
            "cannot request elevation (ShellExecuteW ret={}, GetLastError={}); run ostp as Administrator instead",
            ret, win_err
        );
    }
    std::process::exit(0);
}

async fn run_client_directly(client_cfg: ClientConfig) -> Result<()> {
    let is_tun_enabled = client_cfg.tun.as_ref().map(|t| t.enable).unwrap_or(false);
    let mode_str = if is_tun_enabled { "tun" } else { "proxy" };
    println!("{} Client starting (mode={}, server={})", "[ostp]".cyan().bold(), mode_str.yellow(), client_cfg.server.cyan());

    // Creating the WinTun adapter needs administrator rights.
    #[cfg(target_os = "windows")]
    if is_tun_enabled {
        ensure_elevated_for_tun()?;
    }

    // One conversion for every front end; the CLI has no GUI section to pass on.
    let mut client_conf = client_cfg.to_runtime();
    client_conf.gui = None;

    ostp_client::runner::run_client(client_conf).await?;
    Ok(())
}

#[cfg(test)]
mod config_guard_tests {
    use super::*;

    fn temp_config(body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ostp-guard-{}-{}", std::process::id(), rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn panel_config_uses_startup_schema_and_section_validation() {
        let valid = serde_json::json!({
            "mode": "server",
            "listen": "127.0.0.1:50000",
            "access_keys": ["test-key"]
        });
        assert!(validate_panel_server_config(valid.clone()).is_ok());

        let mut wrong_type = valid.clone();
        wrong_type["access_keys"] = serde_json::json!([{"name": "missing the key"}]);
        assert!(validate_panel_server_config(wrong_type).is_err());
        let mut wrong_dns = valid;
        wrong_dns["dns"] = serde_json::json!(false);
        let error = validate_panel_server_config(wrong_dns).unwrap_err();
        assert!(error.contains("Invalid 'dns' section"), "{error}");
    }

    #[test]
    fn init_without_force_leaves_an_existing_config_alone() {
        let path = temp_config(r#"{ "mode": "server", "access_keys": ["a", "b", "c"] }"#);
        let err = keep_copy_before_replacing(&path, false, false).unwrap_err().to_string();
        assert!(err.contains("3 access key(s)"), "{err}");
        assert!(err.contains("--force"), "{err}");
        let copies = fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(copies, 1, "nothing is written when the config is kept");
    }

    #[test]
    fn force_keeps_a_dated_copy_first() {
        let body = r#"{ "mode": "server", // keys
            "access_keys": ["a", { "access_key": "b", "name": "bob" }] }"#;
        let path = temp_config(body);
        assert_eq!(count_access_keys(&path), Some(2));
        assert!(keep_copy_before_replacing(&path, true, false).unwrap());
        let copy = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p != &path)
            .expect("a copy");
        assert_eq!(fs::read_to_string(copy).unwrap(), body);
    }

    #[test]
    fn a_missing_config_needs_no_copy() {
        let path = std::env::temp_dir().join(format!("ostp-guard-none-{}", rand::random::<u64>())).join("config.json");
        assert!(keep_copy_before_replacing(&path, false, false).unwrap());
    }

    #[test]
    fn dated_copies_do_not_overwrite_each_other() {
        let p = Path::new("/etc/ostp/config.json");
        assert_ne!(dated_copy_path(p, 1), dated_copy_path(p, 2));
        assert_eq!(dated_copy_path(p, 7), Path::new("/etc/ostp/config.json.7.bak"));
    }
}
