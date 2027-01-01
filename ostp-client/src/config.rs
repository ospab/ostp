use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Runtime configuration the engine runs on. The CLI builds it from `config.json`
/// and passes it to `runner::run_client`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub mode: String,
    #[serde(default)]
    pub debug: bool,
    /// `log.privacy` of the config file. Absent: `debug` decides (see
    /// [`ClientConfig::privacy`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_privacy: Option<ostp_core::logpriv::Privacy>,
    pub ostp: OstpConfig,
    pub local_proxy: LocalProxyConfig,
    /// The carrier under OSTP (UDP, or UoT/TCP with optional TLS). The Rust
    /// name stays `transport`; JSON from the apps may say `carrier`.
    #[serde(default, alias = "carrier")]
    pub transport: TransportConfig,
    #[serde(default)]
    pub exclusions: ExclusionConfig,
    #[serde(default)]
    pub multiplex: MultiplexConfig,
    pub dns_server: Option<String>,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub kill_switch: bool,
    /// Send a device ID (a hash made for the server) when fetching a subscription.
    /// Off unless the owner turns it on.
    #[serde(default)]
    pub send_hwid: bool,
    /// Rooms this client joins once connected (`rooms` of the config file,
    /// `--room` of `ostp connect`). Empty unless the user asked: a client
    /// never joins a room by itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rooms: Vec<String>,
    /// The display name other members of a room see (1 to 24 letters, digits,
    /// spaces, - and _). Chosen by the user, never taken from anywhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_nick: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui: Option<serde_json::Value>,
}

fn default_tun_stack() -> String { "system".to_string() }

impl ClientConfig {
    /// What this run's log may say: `log.privacy` when the config has it, else
    /// `debug` for the old `debug: true`, else `normal`.
    pub fn privacy(&self) -> ostp_core::logpriv::Privacy {
        use ostp_core::logpriv::Privacy;
        self.log_privacy.unwrap_or(if self.debug { Privacy::Debug } else { Privacy::Normal })
    }

    /// Makes `debug` agree with [`ClientConfig::privacy`], for a config that did
    /// not come through `ClientFileConfig::to_runtime` (the Android app's JSON).
    pub fn settle_privacy(&mut self) {
        self.debug = self.privacy() == ostp_core::logpriv::Privacy::Debug;
    }
}

/// The `log` section of a config file (client, server and relay alike).
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct LogCfg {
    /// `strict`, `normal` (the default) or `debug`; see `ostp_core::logpriv`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<ostp_core::logpriv::Privacy>,
}

impl LogCfg {
    /// The mode a config asks for, `log` section and the old `debug` flag together.
    pub fn resolve(log: Option<&LogCfg>, legacy_debug: bool) -> ostp_core::logpriv::Privacy {
        ostp_core::logpriv::Privacy::resolve(log.and_then(|l| l.privacy), legacy_debug)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExclusionConfig {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiplexConfig {
    pub enabled: bool,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OstpConfig {
    pub server_addr: String,
    pub local_bind_addr: String,
    #[serde(alias = "auth_token")]
    pub access_key: String,
    /// The server's public key (base64url) when the profile is v6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pk: Option<String>,
    pub handshake_timeout_ms: u64,
    pub io_timeout_ms: u64,
    /// The datagram size: found by the session (`"auto"`, and what a missing
    /// field means) or a fixed number of bytes.
    #[serde(default)]
    pub mtu: MtuSetting,
    #[serde(default = "default_keepalive")]
    pub keepalive_interval_sec: u64,
}

fn default_keepalive() -> u64 { 5 }

/// The `mtu` setting: `"auto"` (the default: a v6 session on a datagram
/// carrier finds the largest datagram the path carries, see
/// `ostp_core::pmtu`), or a number of bytes, which is the datagram size as it
/// always was. A config written before `auto` existed has a number or none and
/// loads as it did (a number) or as auto (none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MtuSetting {
    #[default]
    Auto,
    Fixed(usize),
}

impl MtuSetting {
    /// The MTU of the TUN device and the size local reads are cut to. Those
    /// are set once, so with `auto` they take the size every session carries
    /// (1140 plus the frame overhead fits the 1200-byte starting datagram).
    pub const AUTO_TUN_MTU: usize = 1140;
    /// What the congestion window counts a packet as, with `auto` on a v6
    /// session: the datagram size the session finds is at most 1452.
    pub const AUTO_PACKET_UNIT: usize = 1350;

    pub fn tun_mtu(self) -> usize {
        match self {
            MtuSetting::Auto => Self::AUTO_TUN_MTU,
            MtuSetting::Fixed(n) => n,
        }
    }

    pub fn is_auto(self) -> bool {
        self == MtuSetting::Auto
    }
}

impl std::fmt::Display for MtuSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MtuSetting::Auto => f.write_str("auto"),
            MtuSetting::Fixed(n) => write!(f, "{n}"),
        }
    }
}

impl Serialize for MtuSetting {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            MtuSetting::Auto => s.serialize_str("auto"),
            MtuSetting::Fixed(n) => s.serialize_u64(*n as u64),
        }
    }
}

impl<'de> Deserialize<'de> for MtuSetting {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = MtuSetting;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("\"auto\" or a number of bytes")
            }
            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<MtuSetting, E> {
                usize::try_from(n).map(MtuSetting::Fixed).map_err(E::custom)
            }
            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<MtuSetting, E> {
                u64::try_from(n).map_err(|_| E::custom("the mtu cannot be negative")).and_then(|n| self.visit_u64(n))
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<MtuSetting, E> {
                let s = s.trim();
                // An empty field, as an app's text box gives it, is auto.
                if s.is_empty() || s.eq_ignore_ascii_case("auto") {
                    return Ok(MtuSetting::Auto);
                }
                s.parse::<usize>().map(MtuSetting::Fixed).map_err(|_| E::custom("the mtu is \"auto\" or a number of bytes"))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalProxyConfig {
    pub bind_addr: String,
    pub connect_timeout_ms: u64,
}

/// The runtime settings of the carrier, what lies under OSTP (the name
/// `TransportConfig` is older and stays in the code). `mode` is "udp" (default)
/// or "uot" (OSTP over TCP). UoT can run inside real TLS to the server's own
/// domain (`tls`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportConfig {
    /// "udp" or "uot"
    #[serde(default = "default_transport_mode")]
    pub mode: String,
    // `tcp_fragmentation`, `frag_chunk`, `frag_sleep`, `junk_pc` and `junk_ps`
    // were removed in 0.4.7; older config files that still have them load fine
    // (unknown fields are ignored).
    /// TTL-desync (UDP only): before the handshake, send decoy datagrams with a
    /// lowered IP TTL so they reach an on-path DPI box but expire before the server.
    #[serde(default)]
    pub ttl_desync: bool,
    /// TTL the decoy datagrams are sent with. Set it to one or two hops past the
    /// injector distance the prober reports, so decoys die just beyond the DPI.
    #[serde(default = "default_ttl_desync_ttl")]
    pub ttl_desync_ttl: u8,
    /// How many decoy datagrams to send per handshake.
    #[serde(default = "default_ttl_desync_count")]
    pub ttl_desync_count: u8,
    /// Measure the hop distance to the server (see ttl_probe) and use it instead of
    /// `ttl_desync_ttl`. Turn off to pin the value.
    #[serde(default = "default_true")]
    pub ttl_desync_auto: bool,
    /// Wrap UoT in TLS (UoT only). The certificate is verified against the
    /// public web PKI unless `tls_insecure` is set.
    #[serde(default)]
    pub tls: bool,
    /// TLS server name; defaults to the host part of `server_addr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
    /// Accept any server certificate. For testing only: anyone can impersonate the server.
    #[serde(default)]
    pub tls_insecure: bool,
    /// Secret HTTP-upgrade path, needed when a web server (nginx/apache/caddy)
    /// on 443 forwards to OSTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
}

fn default_true() -> bool { true }

fn default_transport_mode() -> String { "udp".to_string() }
fn default_ttl_desync_ttl() -> u8 { 8 }
fn default_ttl_desync_count() -> u8 { 2 }

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            mode: default_transport_mode(),
            ttl_desync: false,
            ttl_desync_ttl: default_ttl_desync_ttl(),
            ttl_desync_count: default_ttl_desync_count(),
            ttl_desync_auto: true,
            tls: false,
            tls_sni: None,
            tls_insecure: false,
            ws_path: None,
        }
    }
}

impl Default for OstpConfig {
    fn default() -> Self {
        Self {
            server_addr: "127.0.0.1:50000".to_string(),
            local_bind_addr: "0.0.0.0:0".to_string(),
            access_key: String::new(),
            server_pk: None,
            handshake_timeout_ms: 5000,
            io_timeout_ms: 2500,
            mtu: MtuSetting::default(),
            keepalive_interval_sec: default_keepalive(),
        }
    }
}

impl Default for LocalProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:1088".to_string(),
            connect_timeout_ms: 15000,
        }
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            mode: "proxy".to_string(),
            debug: false,
            log_privacy: None,
            ostp: OstpConfig::default(),
            local_proxy: LocalProxyConfig::default(),
            transport: TransportConfig::default(),
            exclusions: ExclusionConfig::default(),
            multiplex: MultiplexConfig::default(),
            dns_server: None,
            tun_stack: "system".to_string(),
            kill_switch: false,
            send_hwid: false,
            rooms: Vec::new(),
            room_nick: None,
            gui: None,
        }
    }
}

impl Default for MultiplexConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sessions: 1,
        }
    }
}

impl ClientConfig {
    /// Reads `config.json` next to the running binary (hot reload). Goes through the
    /// same `ClientFileConfig::to_runtime` as the CLI and the GUI, so a reload cannot
    /// disagree with a fresh start about any default.
    pub fn reload_from_json_near_binary() -> Result<Self> {
        let exe = std::env::current_exe().context("cannot resolve binary path")?;
        let dir = exe.parent().context("cannot resolve binary directory")?;
        let path = dir.join("config.json");

        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let mut stripped = json_comments::StripComments::new(raw.as_bytes());
        let unified: UnifiedConfig = serde_json::from_reader(&mut stripped)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        match unified.mode {
            AppMode::Client(client) => Ok(client.to_runtime()),
            _ => anyhow::bail!("{} is not a client config", path.display()),
        }
    }
}

impl OstpConfig {
    /// The server's public key when this profile is v6. A key that does not
    /// decode is an error, never a silent v5 profile.
    pub fn server_public_key(&self) -> Result<Option<[u8; 32]>> {
        self.server_pk
            .as_deref()
            .map(|k| ostp_core::server_key::decode_key(k).map_err(|e| anyhow::anyhow!("the profile's server key (pk) is invalid: {e}")))
            .transpose()
    }
}

impl ClientFileConfig {
    /// The one place the file's client section becomes the runtime config, and so the
    /// one set of defaults: CLI, GUI and hot reload all call it and override only what
    /// they deliberately set.
    pub fn to_runtime(&self) -> ClientConfig {
        let tun = self.tun.as_ref();
        let ostp = OstpConfig {
            server_addr: self.server.clone(),
            access_key: self.access_key.clone(),
            server_pk: self.server_pk.clone().filter(|k| !k.trim().is_empty()),
            mtu: self.mtu.unwrap_or_default(),
            ..OstpConfig::default()
        };
        let local_proxy = LocalProxyConfig {
            bind_addr: self.socks5_bind.clone().unwrap_or_else(|| LocalProxyConfig::default().bind_addr),
            ..LocalProxyConfig::default()
        };
        let log_privacy = self.log.as_ref().and_then(|l| l.privacy);
        ClientConfig {
            mode: if tun.map_or(false, |t| t.enable) { "tun" } else { "proxy" }.to_string(),
            // The verbose lines follow the privacy mode: `debug` only in `debug`.
            debug: ostp_core::logpriv::Privacy::resolve(log_privacy, self.debug.unwrap_or(false))
                == ostp_core::logpriv::Privacy::Debug,
            log_privacy,
            ostp,
            local_proxy,
            transport: self.carrier_settings().to_runtime(),
            exclusions: ExclusionConfig {
                domains: self.exclude.as_ref().and_then(|e| e.domains.clone()).unwrap_or_default(),
                ips: self.exclude.as_ref().and_then(|e| e.ips.clone()).unwrap_or_default(),
                processes: self.exclude.as_ref().and_then(|e| e.processes.clone()).unwrap_or_default(),
            },
            multiplex: MultiplexConfig {
                enabled: self.mux.as_ref().and_then(|m| m.enabled).unwrap_or(false),
                sessions: self.mux.as_ref().and_then(|m| m.sessions).unwrap_or(1),
            },
            dns_server: tun.and_then(|t| t.dns.clone()),
            tun_stack: tun
                .and_then(|t| t.stack.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(default_tun_stack),
            kill_switch: tun.and_then(|t| t.kill_switch).unwrap_or(false),
            send_hwid: self.send_hwid.unwrap_or(false),
            rooms: self.rooms.clone().unwrap_or_default(),
            room_nick: self.room_nick.clone().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()),
            gui: self.gui.clone(),
        }
    }
}

// On-disk config.json shapes. `ClientFileConfig` is the file's client section; the
// `ClientConfig` above is what the engine runs on.

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum AppMode {
    Server(ServerConfig),
    Client(ClientFileConfig),
    Relay(RelayServerConfig),
}

#[derive(Debug, Deserialize, Serialize)]
pub struct UnifiedConfig {
    #[serde(flatten)]
    pub mode: AppMode,
    pub log_level: Option<String>,
    /// Schema version the file was written for (see `migrate::CURRENT_VERSION`).
    /// Absent in files from before 0.4.6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<u32>,
}

impl UnifiedConfig {
    pub fn validate(&self) -> Result<()> {
        match &self.mode {
            AppMode::Server(cfg) => {
                if cfg.access_keys.is_empty() {
                    anyhow::bail!("a server config needs at least one access key");
                }
                // A subscription id is a URL token: it must have the shape the
                // server looks up and belong to one user only.
                let mut ids = std::collections::HashSet::new();
                for k in &cfg.access_keys {
                    if let Some(id) = k.sub_id() {
                        if !ostp_core::subscription::is_valid_sub_id(&id) {
                            anyhow::bail!("access_keys: sub_id must be 32 lowercase hex characters (got '{id}')");
                        }
                        if !ids.insert(id.clone()) {
                            anyhow::bail!("access_keys: sub_id {id} is given to more than one user");
                        }
                    }
                }
                if let Some(outbound) = &cfg.outbound {
                    if outbound.enabled {
                        // The server reads an absent default_action as "proxy"
                        // (`parse_outbound_action`); this used to say "direct",
                        // and operators wrote rules for the proxy expecting the
                        // rest to go direct while everything went through it.
                        match outbound.default_action.as_deref() {
                            None => println!(
                                "[warn] outbound proxy is enabled and default_action is not set: everything not matched by a rule goes through the proxy. Write default_action \"direct\" if only the rules should use it."
                            ),
                            Some("direct") if outbound.rules.is_empty() => println!(
                                "[warn] outbound proxy is enabled, but default_action is 'direct' and there are no rules: nothing will use the proxy. Set default_action to 'proxy' or add rules."
                            ),
                            _ => {}
                        }
                    }
                }
                if let Some(d) = cfg.domain.as_deref().filter(|d| !d.is_empty()) {
                    validate_domain(d)?;
                }
                if let Some(tls) = &cfg.tls {
                    let webpath = cfg.api.as_ref().and_then(|a| a.webpath.as_deref());
                    tls.validate(cfg.domain.as_deref(), webpath)?;
                }
                if let Some(sub) = &cfg.subscription {
                    let webpath = cfg.api.as_ref().and_then(|a| a.webpath.as_deref());
                    sub.validate(cfg.domain.as_deref(), cfg.tls.as_ref(), webpath)?;
                }
                if let Some(p) = &cfg.protocol {
                    p.private_key()?;
                }
            }
            AppMode::Client(cfg) => {
                if cfg.access_key.is_empty() {
                    anyhow::bail!("a client config needs an access_key");
                }
                if let Some(pk) = cfg.server_pk.as_deref() {
                    ostp_core::server_key::decode_key(pk).map_err(|e| anyhow::anyhow!("server_pk is not a valid server public key: {e}"))?;
                }
            }
            AppMode::Relay(cfg) => {
                // The relay forwards to a fixed next hop on both carriers.
                if cfg.upstream_tcp.is_empty() {
                    anyhow::bail!("a relay config needs upstream_tcp (the next hop's TCP/UoT address)");
                }
                if cfg.upstream_udp.is_empty() {
                    anyhow::bail!("a relay config needs upstream_udp (the next hop's UDP address)");
                }
            }
        }
        Ok(())
    }
}

/// An `access_keys` entry: a bare key or `{ access_key, name, limit_bytes }`.
pub use ostp_core::access_keys::AccessKeyEntry as UserConfig;

#[derive(Debug, Deserialize, Serialize)]
pub struct ServerConfig {
    pub listen: ListenConfig,
    pub bind_ip: Option<String>,
    pub access_keys: Vec<UserConfig>,
    pub debug: Option<bool>,
    /// What the log may say about clients and destinations (`log.privacy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<LogCfg>,
    pub outbound: Option<OutboundConfig>,
    pub api: Option<ApiConfig>,
    pub fallback: Option<FallbackCfg>,
    pub transport: Option<TransportConfigRaw>,
    // Untyped so ostp-client need not depend on ostp-server; the CLI parses it into
    // `ostp_server::dns::DnsConfig`.
    pub dns: Option<serde_json::Value>,
    /// Public name of the server; used in share links, with or without TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsServerCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<SubscriptionCfg>,
    /// overnet: `.ov` for clients and the overnet exit. Untyped for the same
    /// reason as `dns`; the CLI reads it as `ostp_server::OvernetConfig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overnet: Option<serde_json::Value>,
    /// warp: Cloudflare WARP as the server's exit. Untyped like `overnet`; the
    /// CLI reads it as `ostp_warp::WarpConfig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warp: Option<serde_json::Value>,
    /// rooms: private UDP networks between chosen users (a game hosted on one
    /// member's computer). Untyped like `overnet`; the CLI reads it as
    /// `ostp_server::rooms::RoomsConfig`. Absent: no rooms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rooms: Option<serde_json::Value>,
    /// Clients may reach this server's own services (beyond the panel and
    /// DNS) and private networks, e.g. a home LAN behind a router running
    /// OSTP. Off: only the internet. Cloud metadata stays closed either way.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_access: bool,
    /// Wire protocol settings (v6): the server key and the transitional mode.
    /// Absent: v5 only, as in 0.4.x.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ProtocolCfg>,
}

/// The `protocol` section of a server config.
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ProtocolCfg {
    /// The server's static X25519 private key, base64url (43 characters).
    /// A secret like the access keys: the file is written readable by root
    /// only, and the key is never printed or logged. Absent: no v6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
    /// Keep accepting v5 clients next to v6 (the transitional mode; goes away
    /// in 0.6). Ignored while there is no `server_key`.
    #[serde(default = "default_true")]
    pub accept_v5: bool,
}

impl Default for ProtocolCfg {
    fn default() -> Self {
        Self { server_key: None, accept_v5: true }
    }
}

/// Never prints the private key, so a `{:?}` of a whole config cannot leak it.
impl std::fmt::Debug for ProtocolCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolCfg")
            .field("server_key", &self.server_key.as_ref().map(|_| "<hidden>"))
            .field("accept_v5", &self.accept_v5)
            .finish()
    }
}

impl ServerConfig {
    /// The public half of the server key: what goes into links as `pk`.
    /// `None` when the server has no key (v5 only).
    pub fn server_public_key(&self) -> Result<Option<[u8; 32]>> {
        Ok(match &self.protocol {
            Some(p) => p.private_key()?.map(|k| ostp_core::crypto::noise::server_public_key(&k)),
            None => None,
        })
    }
}

impl ProtocolCfg {
    /// The private key as bytes; an error names the section, never the value.
    pub fn private_key(&self) -> Result<Option<[u8; 32]>> {
        self.server_key
            .as_deref()
            .map(|k| ostp_core::server_key::decode_key(k).map_err(|e| anyhow::anyhow!("protocol.server_key is not a valid key: {e}")))
            .transpose()
    }
}

/// Per-user subscription URLs: `https://<domain>[:port]<path>/<token>`
/// returns that user's current links, so clients follow server changes
/// (new port, new path, rotated certificate settings) without a new link.
/// Served only over the TLS carrier: the token must not travel in clear.
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct SubscriptionCfg {
    pub enabled: Option<bool>,
    /// URL prefix, "/sub" by default.
    pub path: Option<String>,
    /// Title shown in apps; the domain by default.
    pub name: Option<String>,
    /// How often clients re-fetch, in hours (default 12).
    pub update_interval_hours: Option<u32>,
    /// Which links to hand out: "tls", "wss", "udp" (default TLS and UDP).
    pub include: Option<Vec<String>>,
}

impl SubscriptionCfg {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(false)
    }

    pub fn path(&self) -> String {
        let p = self.path.as_deref().unwrap_or("/sub").trim_end_matches('/');
        if p.is_empty() { "/sub".into() } else { p.to_string() }
    }

    pub fn update_interval_hours(&self) -> u32 {
        self.update_interval_hours.unwrap_or(12).clamp(1, 24 * 30)
    }

    pub fn includes(&self, kind: &str) -> bool {
        self.include.as_ref().map_or(matches!(kind, "tls" | "udp"), |v| v.iter().any(|k| k == kind))
    }

    pub fn validate(&self, domain: Option<&str>, tls: Option<&TlsServerCfg>, webpath: Option<&str>) -> Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        let tls = tls.filter(|t| t.is_enabled());
        let Some(tls) = tls else {
            anyhow::bail!("subscription needs the HTTPS carrier: enable \"tls\" first (ostp cert issue)");
        };
        if domain.unwrap_or("").is_empty() {
            anyhow::bail!("subscription needs \"domain\" to be set");
        }
        let p = self.path();
        let url_safe = p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~'));
        if !p.starts_with('/') || p.len() < 2 || !url_safe || p.contains("//") {
            anyhow::bail!("subscription.path must look like \"/sub\" (got '{p}')");
        }
        if p.starts_with("/.well-known") {
            anyhow::bail!("subscription.path must not be under /.well-known/");
        }
        let ws = tls.ws_path.as_deref().unwrap_or("");
        let panel = format!("/{}", webpath.filter(|w| !w.is_empty()).unwrap_or("panel").trim_matches('/'));
        for (other, what) in [(ws, "tls.ws_path"), (panel.as_str(), "the panel path")] {
            if !other.is_empty() && (other == p || other.starts_with(&format!("{p}/")) || p.starts_with(&format!("{other}/"))) {
                anyhow::bail!("subscription.path {p} overlaps {what}");
            }
        }
        if self.includes("wss") && ws.is_empty() {
            anyhow::bail!("subscription.include wss requires tls.ws_path");
        }
        if let Some(v) = &self.include {
            if let Some(bad) = v.iter().find(|k| !matches!(k.as_str(), "tls" | "wss" | "udp")) {
                anyhow::bail!("subscription.include accepts \"tls\", \"wss\" and \"udp\" (got '{bad}')");
            }
            if v.is_empty() {
                anyhow::bail!("subscription.include must name at least one link kind");
            }
        }
        Ok(())
    }
}

/// Optional HTTPS carrier: real TLS on a real domain, either terminated by
/// OSTP itself ("builtin", on 443/80) or by a local web server that hands
/// the secret upgrade path to OSTP.
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct TlsServerCfg {
    pub enabled: Option<bool>,
    /// "builtin" | "nginx" | "apache" | "caddy"
    pub frontend: Option<String>,
    /// Secret HTTP-upgrade path, e.g. "/Xk3...".
    pub ws_path: Option<String>,
    /// "acme" | "manual" | "none" (caddy manages its own certificate)
    pub cert: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub acme: Option<AcmeCfg>,
    pub https_listen: Option<ListenConfig>,
    pub http_listen: Option<ListenConfig>,
    /// Port put in share links (443 unless the frontend listens elsewhere).
    pub public_port: Option<u16>,
    /// Run after a renewal so a web-server frontend picks up the new files.
    pub reload_command: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct AcmeCfg {
    pub email: Option<String>,
    pub staging: Option<bool>,
    /// Directory URL override (another CA, or a test server).
    pub directory: Option<String>,
    /// Local HTTP-01 responder a web-server frontend proxies challenges to.
    pub responder: Option<String>,
    pub renew_days_before: Option<u32>,
}

impl TlsServerCfg {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(false)
    }

    pub fn frontend(&self) -> &str {
        self.frontend.as_deref().unwrap_or("builtin")
    }

    /// Caddy always manages its own certificate.
    pub fn cert_source(&self) -> &str {
        if self.frontend() == "caddy" {
            "none"
        } else {
            self.cert.as_deref().unwrap_or("acme")
        }
    }

    pub fn validate(&self, domain: Option<&str>, webpath: Option<&str>) -> Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        if !matches!(self.frontend(), "builtin" | "nginx" | "apache" | "caddy") {
            anyhow::bail!("tls.frontend must be one of builtin, nginx, apache, caddy (got '{}')", self.frontend());
        }
        let ws = self.ws_path.as_deref().unwrap_or("");
        if !ws.starts_with('/') || ws.len() < 9 || ws.contains(['?', '#', ' ']) {
            anyhow::bail!("tls.ws_path must be a secret path like \"/Xk3pQ9aZ...\" (at least 8 characters after '/')");
        }
        if ws.starts_with("/.well-known/") {
            anyhow::bail!("tls.ws_path must not be under /.well-known/");
        }
        let panel = format!("/{}", webpath.filter(|w| !w.is_empty()).unwrap_or("panel").trim_matches('/'));
        if ws == panel || ws.starts_with(&format!("{panel}/")) {
            anyhow::bail!("tls.ws_path must not be under the panel path {panel}");
        }
        match self.cert_source() {
            "acme" => {
                let d = domain.unwrap_or("");
                if d.is_empty() {
                    anyhow::bail!("tls.cert = \"acme\" needs \"domain\" to be set");
                }
            }
            "manual" => {
                if self.cert_path.as_deref().unwrap_or("").is_empty() || self.key_path.as_deref().unwrap_or("").is_empty() {
                    anyhow::bail!("tls.cert = \"manual\" needs both tls.cert_path and tls.key_path");
                }
            }
            "none" => {}
            other => anyhow::bail!("tls.cert must be acme, manual or none (got '{other}')"),
        }
        Ok(())
    }
}

/// A bare host name: no scheme, port, path or spaces.
pub fn validate_domain(domain: &str) -> Result<()> {
    let ok = !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !ok {
        anyhow::bail!("\"{domain}\" is not a valid domain name (expected something like vpn.example.com)");
    }
    Ok(())
}

/// Relay-node config.json shape.
#[derive(Debug, Deserialize, Serialize)]
pub struct RelayServerConfig {
    /// Listen address(es) (UDP + TCP UoT)
    pub listen: ListenConfig,
    /// Upstream address for TCP (UoT) traffic
    pub upstream_tcp: String,
    /// Upstream address for UDP traffic
    pub upstream_udp: String,
    // Ignored: the target server authenticates sessions. Kept so old relay configs still parse.
    #[serde(default)]
    pub upstream_api_url: String,
    #[serde(default)]
    pub upstream_api_token: String,
    #[serde(default)]
    pub sync_interval_secs: u64,
    pub debug: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<LogCfg>,
}

/// Supports both a single string "0.0.0.0:50000" and an array
/// ["0.0.0.0:50000", "[::]:50000"].
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(untagged)]
pub enum ListenConfig {
    Single(String),
    Multiple(Vec<String>),
}

impl ListenConfig {
    pub fn addresses(&self) -> Vec<String> {
        match self {
            ListenConfig::Single(s) => vec![s.clone()],
            ListenConfig::Multiple(v) => v.clone(),
        }
    }

    pub fn primary(&self) -> String {
        match self {
            ListenConfig::Single(s) => s.clone(),
            ListenConfig::Multiple(v) => v.first().cloned().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ApiConfig {
    pub enabled: Option<bool>,
    pub bind: Option<String>,
    pub token: Option<String>,
    pub webpath: Option<String>,
    pub username: Option<String>,
    pub password_hash: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FallbackCfg {
    pub enabled: Option<bool>,
    pub listen: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ClientFileConfig {
    pub server: String,
    pub access_key: String,
    /// The server's static public key, base64url (the link's `pk`). With it
    /// this profile speaks protocol v6 and checks the server; without it, v5.
    /// The client never switches between the two by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pk: Option<String>,
    /// `"auto"` (also when absent) or a number of bytes: see [`MtuSetting`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<MtuSetting>,
    pub socks5_bind: Option<String>,
    pub tun: Option<TunConfig>,
    pub debug: Option<bool>,
    /// What the log may say about destinations (`log.privacy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<LogCfg>,
    pub exclude: Option<ExcludeConfig>,
    pub mux: Option<MuxConfig>,
    /// What lies under OSTP: `udp`, or `uot` (TCP, optionally TLS). What new
    /// configs write. See [`ClientFileConfig::carrier_settings`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<TransportConfigRaw>,
    /// The old name of `carrier`, read forever (old configs and subscriptions);
    /// new configs do not write it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportConfigRaw>,
    /// Send a device ID when fetching a subscription; absent means off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_hwid: Option<bool>,
    /// Rooms to join once connected, by name: `["factorio"]`. Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rooms: Option<Vec<String>>,
    /// The display name in rooms (see `ClientConfig::room_nick`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_nick: Option<String>,
    pub gui: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct TransportConfigRaw {
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_desync: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_desync_ttl: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_desync_count: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_desync_auto: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_insecure: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
}

impl ClientFileConfig {
    /// The carrier settings of the file: the `carrier` section, with the old
    /// `transport` section filling in every field `carrier` leaves out. A file
    /// with only one of them (all real files) reads as that one.
    pub fn carrier_settings(&self) -> TransportConfigRaw {
        let (c, t) = (self.carrier.clone().unwrap_or_default(), self.transport.clone().unwrap_or_default());
        TransportConfigRaw {
            mode: c.mode.or(t.mode),
            ttl_desync: c.ttl_desync.or(t.ttl_desync),
            ttl_desync_ttl: c.ttl_desync_ttl.or(t.ttl_desync_ttl),
            ttl_desync_count: c.ttl_desync_count.or(t.ttl_desync_count),
            ttl_desync_auto: c.ttl_desync_auto.or(t.ttl_desync_auto),
            tls: c.tls.or(t.tls),
            tls_sni: c.tls_sni.or(t.tls_sni),
            tls_insecure: c.tls_insecure.or(t.tls_insecure),
            ws_path: c.ws_path.or(t.ws_path),
        }
    }
}

impl TransportConfigRaw {
    /// The runtime carrier settings this file section describes.
    pub fn to_runtime(&self) -> TransportConfig {
        let d = TransportConfig::default();
        TransportConfig {
            mode: self.mode.clone().unwrap_or(d.mode),
            ttl_desync: self.ttl_desync.unwrap_or(d.ttl_desync),
            ttl_desync_ttl: self.ttl_desync_ttl.unwrap_or(d.ttl_desync_ttl),
            ttl_desync_count: self.ttl_desync_count.unwrap_or(d.ttl_desync_count),
            ttl_desync_auto: self.ttl_desync_auto.unwrap_or(d.ttl_desync_auto),
            tls: self.tls.unwrap_or(false),
            tls_sni: self.tls_sni.clone().filter(|s| !s.is_empty()),
            tls_insecure: self.tls_insecure.unwrap_or(false),
            ws_path: self.ws_path.clone().filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TunConfig {
    pub enable: bool,
    pub wintun_path: Option<String>,
    pub ipv4_address: Option<String>,
    pub dns: Option<String>,
    /// TUN packet stack; "system" when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    pub kill_switch: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct OutboundConfig {
    pub enabled: bool,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// SOCKS5 username, for an upstream proxy that requires authentication
    /// (e.g. a residential-proxy service). Empty/absent = no-auth SOCKS5.
    #[serde(default)]
    pub username: String,
    /// SOCKS5 password (paired with `username`).
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub rules: Vec<OutboundRule>,
    pub default_action: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct OutboundRule {
    pub domain_suffix: Option<Vec<String>>,
    pub ip_cidr: Option<Vec<String>>,
    pub protocol: Option<String>,
    pub action: Option<String>,
    /// Local source IP to egress from when this rule matches (overrides the
    /// server's global `bind_ip` for this rule). Lets one destination leave via
    /// one address and another via a different one.
    pub send_from: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ExcludeConfig {
    pub domains: Option<Vec<String>>,
    pub ips: Option<Vec<String>>,
    pub processes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct MuxConfig {
    pub enabled: Option<bool>,
    pub sessions: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loads a config.json the way the daemon does: parse, then validate.
    fn load(json: &str) -> Result<UnifiedConfig> {
        let cfg: UnifiedConfig = serde_json::from_str(json)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn server_with(extra: &str) -> String {
        format!(r#"{{"mode":"server","listen":"0.0.0.0:50000","access_keys":["k"]{extra}}}"#)
    }

    #[test]
    fn server_tls_configs_validate() {
        load(&server_with(
            r#","domain":"vpn.example.com","tls":{"enabled":true,"ws_path":"/Xk3pQ9aZr2","acme":{"email":"a@b.c"}}"#,
        ))
        .expect("builtin + acme with a domain loads");
        load(&server_with(
            r#","tls":{"enabled":true,"frontend":"caddy","ws_path":"/Xk3pQ9aZr2"}"#,
        ))
        .expect("caddy needs no certificate settings");
        load(&server_with(r#","tls":{"enabled":false}"#)).expect("a disabled section is not validated");
    }

    #[test]
    fn server_tls_configs_are_rejected_with_a_reason() {
        for (extra, why) in [
            (r#","tls":{"enabled":true,"ws_path":"/Xk3pQ9aZr2"}"#, "acme without domain"),
            (r#","domain":"vpn.example.com","tls":{"enabled":true}"#, "missing ws_path"),
            (r#","domain":"vpn.example.com","tls":{"enabled":true,"ws_path":"/short"}"#, "short ws_path"),
            (r#","domain":"vpn.example.com","tls":{"enabled":true,"ws_path":"/panel/Xk3pQ9aZr2"}"#, "ws_path under panel"),
            (r#","domain":"vpn.example.com","tls":{"enabled":true,"ws_path":"/Xk3pQ9aZr2","frontend":"iis"}"#, "unknown frontend"),
            (r#","tls":{"enabled":true,"ws_path":"/Xk3pQ9aZr2","cert":"manual"}"#, "manual without paths"),
            (r#","domain":"https://vpn.example.com","tls":{"enabled":false}"#, "domain with scheme"),
        ] {
            assert!(load(&server_with(extra)).is_err(), "{why} must be rejected");
        }
    }

    /// The wizard and `ostp init relay` write no `upstream_api_url`, so it must not be required.
    #[test]
    fn relay_config_without_api_url_loads() {
        let json = r#"{
            "mode": "relay",
            "listen": "0.0.0.0:50000",
            "upstream_tcp": "203.0.113.10:50000",
            "upstream_udp": "203.0.113.10:50000",
            "debug": false
        }"#;
        load(json).expect("a transparent-relay config must load without upstream_api_url");
    }

    /// Both upstreams are required.
    #[test]
    fn relay_config_missing_upstream_udp_is_rejected() {
        let json = r#"{
            "mode": "relay",
            "listen": "0.0.0.0:50000",
            "upstream_tcp": "203.0.113.10:50000",
            "upstream_udp": "",
            "debug": false
        }"#;
        assert!(load(json).is_err(), "a relay with no UDP upstream must be rejected");
    }

    /// An `upstream_api_url` left in an old config is ignored.
    #[test]
    fn relay_config_with_leftover_api_url_still_loads() {
        let json = r#"{
            "mode": "relay",
            "listen": "0.0.0.0:50000",
            "upstream_tcp": "203.0.113.10:50000",
            "upstream_udp": "203.0.113.10:50000",
            "upstream_api_url": "http://old.example:8080",
            "debug": false
        }"#;
        load(json).expect("a stale api_url must be tolerated, not rejected");
    }

    fn client_file(json: &str) -> ClientFileConfig {
        match serde_json::from_str::<UnifiedConfig>(json).expect("parses").mode {
            AppMode::Client(c) => c,
            _ => panic!("not a client config"),
        }
    }

    /// Every front end gets these defaults from the single conversion.
    #[test]
    fn client_to_runtime_defaults() {
        let rt = client_file(r#"{"mode":"client","server":"example.org:443","access_key":"k"}"#).to_runtime();
        assert_eq!(rt.mode, "proxy");
        assert_eq!(rt.ostp.server_addr, "example.org:443");
        assert_eq!(rt.ostp.mtu, MtuSetting::Auto, "no mtu in the file is auto");
        assert_eq!(rt.ostp.io_timeout_ms, 2500);
        assert_eq!(rt.ostp.handshake_timeout_ms, 5000);
        assert_eq!(rt.local_proxy.connect_timeout_ms, 15000);
        assert_eq!(rt.local_proxy.bind_addr, "127.0.0.1:1088");
        assert_eq!(rt.tun_stack, "system");
        assert!(!rt.kill_switch && !rt.multiplex.enabled);
        assert!(!rt.send_hwid, "the device ID is opt-in");
        assert!(rt.rooms.is_empty(), "no room is joined unless the config names one");
        assert_eq!(rt.multiplex.sessions, 1);
        assert_eq!(rt.transport.mode, "udp");
    }

    /// The file's own values win over the defaults, including `mtu` and `tun.stack`.
    #[test]
    fn client_to_runtime_honours_file_values() {
        let rt = client_file(
            r#"{"mode":"client","server":"s:1","access_key":"k","mtu":1280,"socks5_bind":"127.0.0.1:9",
                "tun":{"enable":true,"dns":"1.1.1.1","stack":"gvisor","kill_switch":true},
                "mux":{"enabled":true,"sessions":3},
                "send_hwid":true,
                "exclude":{"domains":["a.b"]},
                "transport":{"mode":"uot","tls":true,"tls_sni":""}}"#,
        )
        .to_runtime();
        assert_eq!(rt.mode, "tun");
        assert_eq!(rt.ostp.mtu, MtuSetting::Fixed(1280));
        assert_eq!(rt.local_proxy.bind_addr, "127.0.0.1:9");
        assert_eq!(rt.tun_stack, "gvisor");
        assert_eq!(rt.dns_server.as_deref(), Some("1.1.1.1"));
        assert!(rt.kill_switch);
        assert!(rt.send_hwid);
        assert!(rt.multiplex.enabled);
        assert_eq!(rt.multiplex.sessions, 3);
        assert_eq!(rt.exclusions.domains, vec!["a.b".to_string()]);
        assert_eq!(rt.transport.mode, "uot");
        assert!(rt.transport.tls);
        assert_eq!(rt.transport.tls_sni, None, "an empty SNI means unset");
    }

    /// `mtu` is "auto" or a number: a number is a fixed size as it always was,
    /// an old config without the field is auto, and nonsense is refused.
    #[test]
    fn the_mtu_is_auto_or_a_fixed_number() {
        let mtu = |frag: &str| {
            serde_json::from_str::<ClientFileConfig>(&format!(r#"{{"server":"s:1","access_key":"k"{frag}}}"#)).map(|c| c.to_runtime().ostp.mtu)
        };
        assert_eq!(mtu("").unwrap(), MtuSetting::Auto);
        assert_eq!(mtu(r#","mtu":"auto""#).unwrap(), MtuSetting::Auto);
        assert_eq!(mtu(r#","mtu":"AUTO""#).unwrap(), MtuSetting::Auto);
        assert_eq!(mtu(r#","mtu":"""#).unwrap(), MtuSetting::Auto, "an empty text box");
        assert_eq!(mtu(r#","mtu":1350"#).unwrap(), MtuSetting::Fixed(1350));
        assert_eq!(mtu(r#","mtu":"1280""#).unwrap(), MtuSetting::Fixed(1280));
        assert!(mtu(r#","mtu":"big""#).is_err());
        assert!(mtu(r#","mtu":-5"#).is_err());
        assert!(mtu(r#","mtu":1.5"#).is_err());

        // What is written reads back the same, and `auto` is what a runtime
        // config of an app holds.
        for s in [MtuSetting::Auto, MtuSetting::Fixed(1200)] {
            let json = serde_json::to_string(&s).unwrap();
            assert_eq!(serde_json::from_str::<MtuSetting>(&json).unwrap(), s, "{json}");
        }
        assert_eq!(serde_json::to_string(&MtuSetting::Auto).unwrap(), r#""auto""#);
        assert_eq!(serde_json::to_string(&MtuSetting::Fixed(1200)).unwrap(), "1200");
        let ostp: OstpConfig = serde_json::from_str(
            r#"{"server_addr":"s:1","local_bind_addr":"0.0.0.0:0","access_key":"k","handshake_timeout_ms":1,"io_timeout_ms":1}"#,
        )
        .unwrap();
        assert_eq!(ostp.mtu, MtuSetting::Auto, "a runtime config without mtu");
        // The TUN and the local reads keep the size they always had under auto.
        assert_eq!(MtuSetting::Auto.tun_mtu(), 1140);
        assert_eq!(MtuSetting::Fixed(1280).tun_mtu(), 1280);
    }

    /// The new `carrier` section reads like the old `transport` one.
    #[test]
    fn the_carrier_section_is_read_and_the_old_transport_section_still_is() {
        let new = client_file(
            r#"{"mode":"client","server":"s:1","access_key":"k",
                "carrier":{"mode":"uot","tls":true,"tls_sni":"a.example","ws_path":"/x"}}"#,
        )
        .to_runtime();
        let old = client_file(
            r#"{"mode":"client","server":"s:1","access_key":"k",
                "transport":{"mode":"uot","tls":true,"tls_sni":"a.example","ws_path":"/x"}}"#,
        )
        .to_runtime();
        for rt in [&new, &old] {
            assert_eq!(rt.transport.mode, "uot");
            assert!(rt.transport.tls);
            assert_eq!(rt.transport.tls_sni.as_deref(), Some("a.example"));
            assert_eq!(rt.transport.ws_path.as_deref(), Some("/x"));
        }
        // Neither section: UDP, as before.
        assert_eq!(client_file(r#"{"mode":"client","server":"s:1","access_key":"k"}"#).to_runtime().transport.mode, "udp");
    }

    /// A file that has both (hand-edited): `carrier` wins field by field, and
    /// `transport` fills in what `carrier` leaves out.
    #[test]
    fn carrier_wins_over_transport_field_by_field() {
        let rt = client_file(
            r#"{"mode":"client","server":"s:1","access_key":"k",
                "transport":{"mode":"uot","tls":true,"tls_sni":"old.example"},
                "carrier":{"mode":"udp","tls_sni":"new.example"}}"#,
        )
        .to_runtime();
        assert_eq!(rt.transport.mode, "udp");
        assert_eq!(rt.transport.tls_sni.as_deref(), Some("new.example"));
        assert!(rt.transport.tls, "taken from transport: carrier does not say");
    }

    /// New configs write `carrier` only, and what they write reads back.
    #[test]
    fn a_config_written_with_carrier_has_no_transport_section() {
        let f = client_file(r#"{"mode":"client","server":"s:1","access_key":"k","carrier":{"mode":"uot"}}"#);
        let text = serde_json::to_string(&f).unwrap();
        assert!(text.contains("\"carrier\"") && !text.contains("\"transport\""), "{text}");
    }

    /// The Android app hands the core a runtime ClientConfig; `carrier` is read there too.
    #[test]
    fn the_runtime_config_accepts_carrier_as_an_alias() {
        let rt = client_file(r#"{"mode":"client","server":"s:1","access_key":"k","carrier":{"mode":"uot","tls":true}}"#).to_runtime();
        let mut v = serde_json::to_value(&rt).unwrap();
        let t = v.as_object_mut().unwrap().remove("transport").unwrap();
        v["carrier"] = t;
        let back: ClientConfig = serde_json::from_value(v).unwrap();
        assert_eq!(back.transport.mode, "uot");
        assert!(back.transport.tls);
    }

    #[test]
    fn rooms_are_joined_only_when_the_config_names_them() {
        let rt = client_file(r#"{"mode":"client","server":"s:1","access_key":"k","rooms":["factorio","lan"]}"#).to_runtime();
        assert_eq!(rt.rooms, ["factorio", "lan"]);
        // The runtime config an app passes along keeps them, and omits the key when there are none.
        let v = serde_json::to_value(&rt).unwrap();
        assert_eq!(v["rooms"][0], "factorio");
        let none = serde_json::to_value(client_file(r#"{"mode":"client","server":"s:1","access_key":"k"}"#).to_runtime()).unwrap();
        assert!(none.get("rooms").is_none());
        // A server config may carry the section; it is kept untyped.
        load(r#"{"mode":"server","listen":"0.0.0.0:50000","access_keys":["k"],"rooms":{"list":[{"name":"x","ports":["udp/1"]}]}}"#)
            .expect("a server config with rooms must load");
    }

    /// The minimal client and server shapes the template emits must also load,
    /// so this test guards all three modes against generator/validator drift.
    #[test]
    fn minimal_client_and_server_configs_load() {
        load(r#"{"mode":"client","server":"127.0.0.1:50000","access_key":"k"}"#)
            .expect("minimal client config must load");
        load(r#"{"mode":"server","listen":"0.0.0.0:50000","access_keys":["k"]}"#)
            .expect("minimal server config must load");
    }
}
