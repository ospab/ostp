//! `ostp-tiny`: a small OSTP client for routers and boards (MikroTik containers,
//! OpenStick, Linux ARM). Client only. TUN gateway or a local proxy, every
//! carrier the client has, an `ostp://` link or a subscription URL.
//!
//! The arguments are read by hand (no clap) to keep the binary small. Every
//! option can also come from an environment variable, because RouterOS
//! containers are configured by environment lists.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, bail, Context, Result};
use ostp_client::config::{AppMode, ClientFileConfig, TunConfig, UnifiedConfig};

const ROOMS: bool = cfg!(feature = "rooms");

const HELP_BASE: &str = "\
ostp-tiny: a small OSTP client (no server)

Usage:
  ostp-tiny connect [LINK] [options]
  ostp-tiny --version | --help

LINK is an ostp:// link or an https:// subscription URL (the first link of the
subscription is used). Options, with the environment variable of each:
  --mode tun|proxy   tun: a gateway, all traffic of the host goes through the
                     tunnel (default); proxy: a local SOCKS5/HTTP proxy only
                                                                 OSTP_MODE
  --listen ADDR      address of the local proxy, host:port (default
                     127.0.0.1:1088; in a container 0.0.0.0:1088)  OSTP_LISTEN
  --config FILE      a client config (JSON, as `ostp` reads it) instead of a
                     LINK                                          OSTP_CONFIG
  --exclude CIDR     an address or network that does not go through the
                     tunnel; repeat for several (OSTP_EXCLUDE, separated by
                     commas). As a gateway, exclude the LAN it serves, or the
                     answers to its hosts go into the tunnel     OSTP_EXCLUDE
  (the link itself)                                                OSTP_LINK
";

const HELP_ROOMS: &str = "\
  --room NAME        join a room once connected; repeat for several (OSTP_ROOM,
                     names separated by commas); needs --mode tun
  --nick NAME        the display name in rooms                     OSTP_NICK
";

const HELP_END: &str = "
An option on the command line wins over its variable. An empty variable counts
as not set. Logs go to stdout; RUST_LOG sets the level (default info).
The client never changes its carrier by itself; it reconnects on the same one.
";

fn help() -> String {
    let mut s = String::from(HELP_BASE);
    if ROOMS {
        s.push_str(HELP_ROOMS);
    }
    s.push_str(HELP_END);
    s
}

fn version_line() -> String {
    format!("ostp-tiny {}{}", ostp_client::updates::version(), if ROOMS { " (rooms)" } else { "" })
}

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Version,
    Connect(Options),
}

#[derive(Debug, Default, PartialEq, Clone)]
struct Options {
    link: Option<String>,
    mode: Option<Mode>,
    listen: Option<String>,
    config: Option<PathBuf>,
    rooms: Vec<String>,
    nick: Option<String>,
    exclude: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Tun,
    Proxy,
}

fn parse_mode(v: &str) -> Result<Mode, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "tun" => Ok(Mode::Tun),
        "proxy" => Ok(Mode::Proxy),
        other => Err(format!("mode must be tun or proxy, not '{other}'")),
    }
}

/// Reads the command line (without the program name) and the environment.
/// `rooms`: whether this build has the rooms feature.
fn parse_args(args: &[String], env: &dyn Fn(&str) -> Option<String>, rooms: bool) -> Result<Command, String> {
    let env = |k: &str| env(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let mut it = args.iter();
    let Some(first) = it.next() else {
        return Err("no command (try: ostp-tiny connect, or --help)".to_string());
    };
    match first.as_str() {
        "-h" | "--help" | "help" => return Ok(Command::Help),
        "-V" | "--version" | "version" => return Ok(Command::Version),
        "connect" => {}
        other => return Err(format!("unknown command '{other}' (try --help)")),
    }

    let mut o = Options::default();
    let mut rest: Vec<String> = Vec::new();
    let mut pending: Option<String> = None;
    for a in it {
        if let Some(name) = pending.take() {
            rest.push(format!("{name}={a}"));
            continue;
        }
        if a == "-h" || a == "--help" {
            return Ok(Command::Help);
        }
        if a == "-V" || a == "--version" {
            return Ok(Command::Version);
        }
        if a.starts_with("--") && !a.contains('=') {
            pending = Some(a.clone());
        } else {
            rest.push(a.clone());
        }
    }
    if let Some(name) = pending {
        return Err(format!("{name} needs a value"));
    }

    let (mut mode, mut listen, mut config, mut nick) = (None, None, None, None);
    let mut room_list: Vec<String> = Vec::new();
    let mut exclude: Vec<String> = Vec::new();
    for a in rest {
        if let Some((name, value)) = a.strip_prefix("--").and_then(|s| s.split_once('=')) {
            let value = value.to_string();
            match name {
                "mode" => mode = Some(value),
                "listen" => listen = Some(value),
                "config" => config = Some(value),
                "exclude" => exclude.push(value),
                "room" | "nick" if !rooms => {
                    return Err(format!("--{name}: this build has no rooms (build ostp-tiny with --features rooms)"));
                }
                "room" => room_list.push(value),
                "nick" => nick = Some(value),
                _ => return Err(format!("unknown option --{name} (try --help)")),
            }
        } else if a.starts_with('-') {
            return Err(format!("unknown option '{a}' (try --help)"));
        } else if o.link.is_none() {
            o.link = Some(a);
        } else {
            return Err("more than one link given".to_string());
        }
    }

    if !rooms && (env("OSTP_ROOM").is_some() || env("OSTP_NICK").is_some()) {
        return Err("OSTP_ROOM or OSTP_NICK is set, but this build has no rooms (build ostp-tiny with --features rooms)".to_string());
    }

    let link = o.link.or_else(|| env("OSTP_LINK"));
    let mode = mode.or_else(|| env("OSTP_MODE")).map(|m| parse_mode(&m)).transpose()?;
    let listen = listen.or_else(|| env("OSTP_LISTEN"));
    if let Some(l) = &listen {
        if l.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("--listen must be host:port with an IP address, like 127.0.0.1:1088 (got '{l}')"));
        }
    }
    let config = config.or_else(|| env("OSTP_CONFIG")).map(PathBuf::from);
    if room_list.is_empty() {
        if let Some(v) = env("OSTP_ROOM") {
            room_list = v.split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        }
    }
    let nick = nick.or_else(|| env("OSTP_NICK"));
    if exclude.is_empty() {
        if let Some(v) = env("OSTP_EXCLUDE") {
            exclude = v.split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        }
    }
    if let Some(bad) = exclude.iter().find(|c| ostp_client::tunnel::exclusion::parse_cidr(c).is_none()) {
        return Err(format!("--exclude takes an IP address or a network like 192.168.88.0/24 (got '{bad}')"));
    }

    match (&link, &config) {
        (Some(_), Some(_)) => return Err("give a link or a config file, not both".to_string()),
        (None, None) => return Err("no link and no config file (a LINK argument, OSTP_LINK, --config or OSTP_CONFIG)".to_string()),
        _ => {}
    }
    if !room_list.is_empty() && mode == Some(Mode::Proxy) {
        return Err("rooms need --mode tun".to_string());
    }

    Ok(Command::Connect(Options { link, mode, listen, config, rooms: room_list, nick, exclude }))
}

/// A client config from a client config file.
fn load_config(path: &std::path::Path) -> Result<ClientFileConfig> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let stripped = json_comments::StripComments::new(raw.as_bytes());
    let config: UnifiedConfig = serde_json::from_reader(stripped).with_context(|| format!("{} is not a valid config", path.display()))?;
    config.validate()?;
    match config.mode {
        AppMode::Client(c) => Ok(c),
        _ => bail!("{} is not a client config (mode must be \"client\")", path.display()),
    }
}

/// What stops a start: `Fatal` ends the program (a bad link or config),
/// `Retry` is tried again later (the network: the subscription, the server's
/// name, the connection).
enum StartError {
    Fatal(anyhow::Error),
    Retry(anyhow::Error),
}

/// A client config from a link, or from the first link of a subscription.
async fn config_from_link(link: &str) -> std::result::Result<ClientFileConfig, StartError> {
    let link = if link.trim().to_ascii_lowercase().starts_with("https://") {
        // No device ID is sent: ostp-tiny has no config of its own to say it may.
        let doc = ostp_client::subscription::fetch_with_device(link.trim(), None).await.map_err(|e| {
            match ostp_client::subscription::device_error(&e) {
                Some(d) => StartError::Fatal(anyhow!(
                    "subscription: {d}
  ostp-tiny sends no device ID. Use an ostp:// link of this subscription (from the `ostp` app or the panel)."
                )),
                None => StartError::Retry(anyhow!("subscription: {e}")),
            }
        })?;
        let links = doc.valid_links();
        let Some(first) = links.first() else {
            return Err(StartError::Fatal(anyhow!("subscription '{}' has no usable link", doc.name)));
        };
        println!("[ostp-tiny] subscription '{}': {} link(s), using the first", doc.name, links.len());
        first.to_uri()
    } else {
        link.trim().to_string()
    };
    ostp_client::link::parse_ostp_link(&link).map_err(|e| StartError::Fatal(anyhow!("link: {e}")))
}

/// Runs the client, and starts it again after a failure the network may
/// mend. A router starts the container before its DNS or its uplink is up,
/// and RouterOS does not restart a container that exited, so giving up at the
/// first failed lookup would leave the tunnel down until someone notices.
/// Reconnecting stays on the same server and carrier.
async fn connect(o: Options) -> Result<()> {
    ostp_client::logging::init_stdout("info");
    let mut wait = std::time::Duration::from_secs(5);
    loop {
        match start(&o).await {
            Ok(()) => return Ok(()),
            Err(StartError::Fatal(e)) => return Err(e),
            Err(StartError::Retry(e)) => {
                eprintln!("ostp-tiny: {e:#}; trying again in {} s", wait.as_secs());
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(std::time::Duration::from_secs(60));
            }
        }
    }
}

async fn start(o: &Options) -> std::result::Result<(), StartError> {
    let o = o.clone();
    let from_link = o.link.is_some();
    let mut cfg = match (&o.link, &o.config) {
        (Some(link), None) => config_from_link(link).await?,
        (None, Some(path)) => load_config(path).map_err(StartError::Fatal)?,
        _ => return Err(StartError::Fatal(anyhow!("give a link or a config file, not both"))),
    };

    // A link means a gateway unless told otherwise; a config file keeps its own choice.
    let tun = match o.mode {
        Some(m) => Some(m == Mode::Tun),
        None if from_link => Some(true),
        None => None,
    };
    if let Some(enable) = tun {
        cfg.tun
            .get_or_insert_with(|| TunConfig {
                enable,
                wintun_path: None,
                ipv4_address: Some("10.1.0.2/24".to_string()),
                dns: None,
                stack: None,
                kill_switch: Some(false),
            })
            .enable = enable;
    }
    if let Some(listen) = o.listen {
        cfg.socks5_bind = Some(listen);
    }
    if !o.rooms.is_empty() {
        cfg.rooms = Some(o.rooms);
        cfg.room_nick = o.nick;
    }

    let mode = if cfg.tun.as_ref().is_some_and(|t| t.enable) { "tun" } else { "proxy" };
    println!("[ostp-tiny] {}: mode={mode}, server={}", version_line(), cfg.server);
    if mode == "proxy" {
        println!("[ostp-tiny] SOCKS5 and HTTP proxy on {}", cfg.socks5_bind.as_deref().unwrap_or("127.0.0.1:1088"));
    }

    let mut runtime = cfg.to_runtime();
    runtime.gui = None;
    runtime.exclusions.ips.extend(o.exclude.iter().cloned());
    // A router or a board has no desktop proxy settings to change.
    ostp_client::sysproxy::set_system_proxy_allowed(false);
    ostp_client::runner::run_client(runtime).await.map_err(StartError::Retry)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |k: &str| std::env::var(k).ok();
    match parse_args(&args, &env, ROOMS) {
        Ok(Command::Help) => {
            print!("{}", help());
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("{}", version_line());
            ExitCode::SUCCESS
        }
        Ok(Command::Connect(o)) => {
            // Two worker threads are enough for a router, and use less memory.
            let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("ostp-tiny: cannot start the runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(connect(o)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ostp-tiny: {e:#}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(e) => {
            eprintln!("ostp-tiny: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn connect_of(r: Result<Command, String>) -> Options {
        match r.expect("a command") {
            Command::Connect(o) => o,
            other => panic!("not connect: {other:?}"),
        }
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse_args(&args(&["--help"]), &no_env, false), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["--version"]), &no_env, false), Ok(Command::Version));
        assert_eq!(parse_args(&args(&["connect", "--help"]), &no_env, false), Ok(Command::Help));
        assert!(parse_args(&[], &no_env, false).is_err());
        assert!(parse_args(&args(&["serve"]), &no_env, false).is_err());
    }

    #[test]
    fn a_link_and_options_on_the_command_line() {
        let o = connect_of(parse_args(
            &args(&["connect", "ostp://k@h:1", "--mode", "proxy", "--listen=0.0.0.0:1088"]),
            &no_env,
            false,
        ));
        assert_eq!(o.link.as_deref(), Some("ostp://k@h:1"));
        assert_eq!(o.mode, Some(Mode::Proxy));
        assert_eq!(o.listen.as_deref(), Some("0.0.0.0:1088"));
    }

    #[test]
    fn exclusions_come_from_options_or_the_environment_and_are_checked() {
        let none = |_: &str| None;
        let o = connect_of(parse_args(&args(&["connect", "a", "--exclude", "192.168.88.0/24", "--exclude=10.0.0.5"]), &none, false));
        assert_eq!(o.exclude, ["192.168.88.0/24", "10.0.0.5"]);
        let env = |k: &str| if k == "OSTP_EXCLUDE" { Some("192.168.88.0/24, 172.16.0.0/12".to_string()) } else { None };
        let o = connect_of(parse_args(&args(&["connect", "a"]), &env, false));
        assert_eq!(o.exclude, ["192.168.88.0/24", "172.16.0.0/12"]);
        assert!(parse_args(&args(&["connect", "a", "--exclude", "lan"]), &none, false).is_err());
    }

    #[test]
    fn everything_can_come_from_the_environment() {
        let env = |k: &str| match k {
            "OSTP_LINK" => Some("https://example.org/sub/t".to_string()),
            "OSTP_MODE" => Some("proxy".to_string()),
            "OSTP_LISTEN" => Some("0.0.0.0:1088".to_string()),
            "OSTP_ROOM" => Some("a, b".to_string()),
            "OSTP_NICK" => Some("me".to_string()),
            _ => None,
        };
        // Rooms are refused in proxy mode, so check them with tun.
        assert!(parse_args(&args(&["connect"]), &env, true).is_err());
        let env_tun = |k: &str| if k == "OSTP_MODE" { Some("tun".to_string()) } else { env(k) };
        let o = connect_of(parse_args(&args(&["connect"]), &env_tun, true));
        assert_eq!(o.link.as_deref(), Some("https://example.org/sub/t"));
        assert_eq!(o.mode, Some(Mode::Tun));
        assert_eq!(o.rooms, ["a", "b"]);
        assert_eq!(o.nick.as_deref(), Some("me"));
    }

    #[test]
    fn the_command_line_wins_and_empty_variables_are_unset() {
        let env = |k: &str| match k {
            "OSTP_LINK" => Some("ostp://env@h:1".to_string()),
            "OSTP_MODE" => Some("  ".to_string()),
            _ => None,
        };
        let o = connect_of(parse_args(&args(&["connect", "ostp://cli@h:1"]), &env, false));
        assert_eq!(o.link.as_deref(), Some("ostp://cli@h:1"));
        assert_eq!(o.mode, None);
    }

    #[test]
    fn mistakes_are_refused() {
        let ok = args(&["connect", "ostp://k@h:1"]);
        assert!(parse_args(&ok, &no_env, false).is_ok());
        assert!(parse_args(&args(&["connect"]), &no_env, false).is_err(), "no link");
        assert!(parse_args(&args(&["connect", "a", "b"]), &no_env, false).is_err(), "two links");
        assert!(parse_args(&args(&["connect", "a", "--config", "f.json"]), &no_env, false).is_err(), "link and config");
        assert!(parse_args(&args(&["connect", "a", "--mode", "vpn"]), &no_env, false).is_err());
        assert!(parse_args(&args(&["connect", "a", "--listen", "localhost"]), &no_env, false).is_err());
        assert!(parse_args(&args(&["connect", "a", "--listen"]), &no_env, false).is_err());
        assert!(parse_args(&args(&["connect", "a", "--what", "x"]), &no_env, false).is_err());
        assert!(parse_args(&args(&["connect", "a", "-x"]), &no_env, false).is_err());
    }

    #[test]
    fn rooms_options_need_the_feature() {
        let with = args(&["connect", "a", "--room", "r", "--nick", "n"]);
        assert!(parse_args(&with, &no_env, false).is_err());
        let o = connect_of(parse_args(&with, &no_env, true));
        assert_eq!(o.rooms, ["r"]);
        let env = |k: &str| (k == "OSTP_ROOM").then(|| "r".to_string());
        assert!(parse_args(&args(&["connect", "a"]), &env, false).is_err());
        assert!(parse_args(&args(&["connect", "a", "--mode", "proxy", "--room", "r"]), &no_env, true).is_err());
    }

    #[test]
    fn a_config_file_instead_of_a_link() {
        let o = connect_of(parse_args(&args(&["connect", "--config", "/etc/ostp.json"]), &no_env, false));
        assert_eq!(o.config, Some(PathBuf::from("/etc/ostp.json")));
        assert_eq!(o.link, None);
    }
}
