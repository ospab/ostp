use std::sync::{Arc, RwLock};
use tokio::net::TcpStream;
use anyhow::Result;
use crate::outbound::{OutboundConfig, connect_target, connect_target_named};
use crate::dns::DnsServer;
use crate::overnet::{Overnet, OvernetConfig, Route};
use crate::target_policy::TargetPolicy;

#[derive(Clone)]
pub struct Router {
    pub outbound_cfg: Arc<RwLock<Option<OutboundConfig>>>,
    pub bind_ip: Option<String>,
    pub dns_server: Arc<DnsServer>,
    /// Loopback listener answering DNS over TCP with `dns_server`: client
    /// connections to any :53 are sent here instead.
    pub dns_tcp: Arc<std::sync::OnceLock<std::net::SocketAddr>>,
    /// The `.ov` zone and the overnet exit; off unless configured, and even
    /// then `.ov` never goes to the internet.
    pub overnet: Arc<RwLock<Arc<Overnet>>>,
    /// `local_access` and the panel's port: see `target_policy`.
    pub local: Arc<RwLock<(bool, Option<u16>)>>,
    pub debug: bool,
    /// Whether this machine can reach IPv6 destinations at all. Without it,
    /// DNS answers for IPv6 addresses (AAAA) that clients ask through the
    /// tunnel are empty (see `ostp_dns::empty_answer_for_aaaa`).
    pub ipv6_egress: bool,
    /// What the server tells a client about itself inside the tunnel.
    pub info: Arc<crate::server_info::ServerInfoState>,
    /// Names clients were given for addresses, so `domain_suffix` rules
    /// match traffic sent to an address (see `ip_names`).
    pub ip_names: Arc<crate::ip_names::IpNames>,
    /// The rooms (see `rooms`); none unless the owner configured some.
    pub rooms: Arc<crate::rooms::RoomHub>,
}

/// Whether an IPv6 socket can be made and routed to a public address. A UDP
/// `connect` sends nothing: it only binds a route, so it fails at once with
/// "address family not supported" when the kernel has IPv6 off and with
/// "network unreachable" when there is no IPv6 route.
pub fn has_ipv6_egress() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:4860:4860::8888]:53"))
        .is_ok()
}

impl Router {
    pub fn new(outbound_cfg: Option<OutboundConfig>, bind_ip: Option<String>, dns_server: Arc<DnsServer>, debug: bool) -> Self {
        let ipv6_egress = has_ipv6_egress();
        if !ipv6_egress {
            tracing::info!(
                "No IPv6 on this server: DNS answers for IPv6 addresses (AAAA) asked through the tunnel are empty, so clients use IPv4"
            );
        }
        Self {
            ipv6_egress,
            outbound_cfg: Arc::new(RwLock::new(outbound_cfg)),
            bind_ip,
            dns_server,
            dns_tcp: Arc::new(std::sync::OnceLock::new()),
            overnet: Arc::new(RwLock::new(Overnet::new(OvernetConfig::default()))),
            local: Arc::new(RwLock::new((false, None))),
            debug,
            info: Arc::new(crate::server_info::ServerInfoState::default()),
            ip_names: Arc::new(crate::ip_names::IpNames::default()),
            rooms: Arc::new(crate::rooms::RoomHub::default()),
        }
    }

    /// What this server reports about itself (`ServerInfo`, `server`).
    pub fn facts(&self) -> crate::server_info::ServerFacts {
        crate::server_info::ServerFacts {
            version: crate::api::build_version().to_string(),
            carriers: self.info.carriers(),
            log_privacy: ostp_core::logpriv::privacy().as_str().to_string(),
            ipv6: self.ipv6_egress,
            dns_filtering: self.dns_server.enabled(),
        }
    }

    /// `local_access` from the config and the port the panel listens on.
    pub fn set_local_policy(&self, local_access: bool, panel_port: Option<u16>) {
        *self.local.write().unwrap_or_else(|e| e.into_inner()) = (local_access, panel_port);
    }

    /// Where clients may connect: the internet, plus on this machine the
    /// panel and DNS (port 53 and the DNS-over-TCP listener), unless the
    /// owner opened everything with `local_access`.
    pub fn policy(&self) -> TargetPolicy {
        let (local_access, panel_port) = *self.local.read().unwrap_or_else(|e| e.into_inner());
        let mut loopback_ports = vec![53];
        loopback_ports.extend(panel_port);
        loopback_ports.extend(self.dns_tcp.get().map(|a| a.port()));
        TargetPolicy { local_access, loopback_ports, closed_networks: self.rooms.closed_network().into_iter().collect() }
    }

    pub fn overnet(&self) -> Arc<Overnet> {
        self.overnet.read().unwrap().clone()
    }

    /// TCP Target Routing
    pub async fn route_tcp(&self, target: &str, client: std::net::IpAddr) -> Result<TcpStream> {
        // `.ov` (by name, or by the fake address the DNS gave for it) goes to
        // the overnet gateway on this machine, or nowhere.
        let overnet = self.overnet();
        if let Route::Gateway(ov_target) = overnet.route(target)? {
            let gateway = overnet.config().gateway.clone();
            return crate::outbound::connect_via_socks5(&gateway, &ov_target, None, "", "")
                .await
                .map_err(|e| anyhow::anyhow!("overnet gateway {gateway}: {e}"));
        }
        let cfg = {
            let lock = self.outbound_cfg.read().unwrap();
            lock.clone()
        };
        // A connection by name goes through the server's DNS when filtering is
        // on: blocked names are refused, local names (rewrites) are used, the
        // rest is resolved (and logged) here. With the outbound proxy on, the
        // name is passed to it as is so its domain rules keep working, but a
        // blocked name is still refused.
        let target = match target.rsplit_once(':') {
            Some((host, port)) if host.parse::<std::net::IpAddr>().is_err() && !host.starts_with('[') => {
                let proxied = cfg.as_ref().is_some_and(|c| c.enabled);
                let resolved = self.dns_server.resolve_host(host, client).await;
                if let Ok(Some(ip)) = resolved {
                    // QUIC to the same address then matches this name's rule.
                    self.ip_names.remember(client, ip, host);
                }
                match resolved {
                    Err(reason) => return Err(anyhow::anyhow!("{host}: {reason}")),
                    Ok(Some(ip)) if !proxied || self.dns_server.explain(host).outcome == ostp_dns::Outcome::Rewritten => {
                        // 10.1.0.1 is the server itself as clients see it.
                        let ip = if ip == std::net::IpAddr::from([10, 1, 0, 1]) { std::net::IpAddr::from([127, 0, 0, 1]) } else { ip };
                        std::net::SocketAddr::new(ip, port.parse().unwrap_or(0)).to_string()
                    }
                    Ok(_) => target.to_string(),
                }
            }
            _ => target.to_string(),
        };
        // The server itself (10.1.0.1 as clients see it, i.e. its loopback:
        // the panel, panel.ostp) is always reached directly. The outbound
        // proxy cannot reach this machine's loopback, and a socket bound to
        // bind_ip is not meant for it either.
        if let Ok(addr) = target.parse::<std::net::SocketAddr>() {
            let ip = if addr.ip() == std::net::IpAddr::from([10, 1, 0, 1]) { std::net::IpAddr::from([127, 0, 0, 1]) } else { addr.ip() };
            if ip.is_loopback() {
                let addr = std::net::SocketAddr::new(ip, addr.port());
                self.policy().check(addr)?;
                return match tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr)).await {
                    Ok(r) => Ok(r?),
                    Err(_) => Err(anyhow::anyhow!("connect to {addr} timed out")),
                };
            }
        }
        // A target by address takes the rule of a name the client was given
        // for that address, if any (a TUN client without the SNI, say).
        let known_name = cfg
            .as_ref()
            .filter(|c| crate::outbound::has_domain_rules(c, "tcp"))
            .and_then(|_| self.ip_names.name_for_target(client, &target));
        connect_target_named(&target, known_name.as_deref(), cfg.as_ref(), self.bind_ip.as_deref(), self.debug, Some(&self.policy())).await
    }

    /// Whether a connection to `target` would be made by the upstream proxy
    /// (which then resolves the name on its own machine) rather than from
    /// this server.
    pub async fn resolves_remotely(&self, target: &str) -> bool {
        let cfg = self.outbound_cfg.read().unwrap().clone();
        match cfg {
            Some(c) if c.enabled => {
                crate::outbound::select_outbound_action(target, "tcp", &c, self.debug).await.0
                    == crate::outbound::OutboundAction::Proxy
            }
            _ => false,
        }
    }

    /// A connection for the overnet exit. The target is already checked (see
    /// `overnet::vet_exit_target`): unlike `route_tcp`, nothing here is
    /// special-cased to reach this machine.
    pub async fn route_tcp_exit(&self, target: &str) -> Result<TcpStream> {
        let cfg = self.outbound_cfg.read().unwrap().clone();
        if let Some((host, _)) = target.rsplit_once(':') {
            if host.parse::<std::net::IpAddr>().is_err() {
                // Only names the proxy resolves get here; the blocklists apply.
                let me = std::net::IpAddr::from([127, 0, 0, 1]);
                if let Err(reason) = self.dns_server.resolve_host(host, me).await {
                    return Err(anyhow::anyhow!("{host}: {reason}"));
                }
            }
        }
        // The public internet only, whatever `local_access` says.
        connect_target(target, cfg.as_ref(), self.bind_ip.as_deref(), self.debug, Some(&TargetPolicy::public_only())).await
    }

    /// UDP Target Routing
    pub async fn route_udp(&self, target: &str, server_udp: std::sync::Arc<tokio::net::UdpSocket>) -> Result<crate::outbound::UdpProxySocket> {
        let cfg = {
            let lock = self.outbound_cfg.read().unwrap();
            lock.clone()
        };
        crate::outbound::connect_udp_target(target, cfg.as_ref(), self.bind_ip.as_deref(), self.debug, server_udp).await
    }
    
    /// A UDP session router with the proxy set up now, on `server_udp`, which
    /// also carries the direct datagrams of `UdpSessionRouter::send_to`.
    /// `client` is the client's address, whose remembered names (see
    /// `ip_names`) the rules match datagrams to an address against.
    pub async fn route_udp_associate(&self, server_udp: std::sync::Arc<tokio::net::UdpSocket>, client: std::net::IpAddr) -> UdpSessionRouter {
        let session = self.udp_session(Some(server_udp.clone()), client);
        let _ = session.proxy.get_or_init(|| session.connect_proxy(Some(server_udp))).await;
        session
    }

    /// A UDP session router that has opened nothing: no socket of its own and
    /// no connection to the outbound proxy. The caller sends direct datagrams
    /// from sockets it connects to the address `UdpSessionRouter::plan` names;
    /// the SOCKS5 UDP ASSOCIATE is made by the first datagram `plan` sends to
    /// the proxy, and by none otherwise.
    pub fn route_udp_lazy(&self, client: std::net::IpAddr) -> UdpSessionRouter {
        self.udp_session(None, client)
    }

    fn udp_session(&self, server_udp: Option<std::sync::Arc<tokio::net::UdpSocket>>, client: std::net::IpAddr) -> UdpSessionRouter {
        let cfg = {
            let lock = self.outbound_cfg.read().unwrap();
            lock.clone()
        };
        UdpSessionRouter {
            direct: server_udp,
            policy: self.policy(),
            proxy: tokio::sync::OnceCell::new(),
            cfg,
            bind_ip: self.bind_ip.clone(),
            debug: self.debug,
            ip_names: self.ip_names.clone(),
            client,
        }
    }

    /// Unified DNS Routing and Resolution (AdBlock / Custom Domains / DoH)
    pub async fn route_dns(&self, client_ip: std::net::IpAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let answer = self.dns_server.handle(payload, client_ip).await;
        if let Some(a) = &answer {
            self.ip_names.remember_dns_answer(client_ip, a);
        }
        answer
    }
}


/// A wildcard UDP socket on `bind_ip` (else on any address of the family of
/// `like`, or IPv6 first when that is not given).
pub async fn bind_wildcard_udp(bind_ip: Option<&str>, like: Option<std::net::IpAddr>) -> std::io::Result<tokio::net::UdpSocket> {
    if let Some(ip) = bind_ip {
        return tokio::net::UdpSocket::bind(format!("{ip}:0")).await;
    }
    match like {
        Some(std::net::IpAddr::V4(_)) => tokio::net::UdpSocket::bind("0.0.0.0:0").await,
        Some(std::net::IpAddr::V6(_)) => tokio::net::UdpSocket::bind("[::]:0").await,
        None => match tokio::net::UdpSocket::bind("[::]:0").await {
            Ok(s) => Ok(s),
            Err(_) => tokio::net::UdpSocket::bind("0.0.0.0:0").await,
        },
    }
}

/// Where a datagram of an association goes out.
pub enum UdpEgress {
    /// Through the outbound proxy (the rules say so, and its association is up).
    Proxy(Arc<crate::outbound::UdpProxySocket>),
    /// Straight from this server to this address (checked by the policy).
    Direct(std::net::SocketAddr),
}

pub struct UdpSessionRouter {
    /// The association's own socket; none for a lazy session.
    direct: Option<Arc<tokio::net::UdpSocket>>,
    policy: TargetPolicy,
    /// Set up by the first datagram that needs the proxy: `None` inside is a
    /// failed (or impossible) setup, which is not retried within the session.
    proxy: tokio::sync::OnceCell<Option<Arc<crate::outbound::UdpProxySocket>>>,
    cfg: Option<OutboundConfig>,
    bind_ip: Option<String>,
    debug: bool,
    ip_names: Arc<crate::ip_names::IpNames>,
    client: std::net::IpAddr,
}

impl UdpSessionRouter {
    /// The SOCKS5 UDP ASSOCIATE with the outbound proxy. With `shared` it uses
    /// that socket as it is; without, it makes a socket for the proxy alone
    /// and connects it to the relay address the proxy names, so the kernel
    /// shows it as established and takes datagrams from the relay only.
    async fn connect_proxy(&self, shared: Option<Arc<tokio::net::UdpSocket>>) -> Option<Arc<crate::outbound::UdpProxySocket>> {
        let c = self.cfg.as_ref().filter(|c| c.enabled)?;
        if c.protocol != "socks5" {
            tracing::warn!(
                "Upstream proxy protocol is '{}', which cannot carry UDP. UDP matching \
                 a Proxy rule will be DROPPED. Use a socks5 upstream for UDP, or add an \
                 explicit udp rule with action \"direct\" or \"block\" to make the \
                 intent explicit.",
                c.protocol
            );
            return None;
        }
        let proxy_addr = format!("{}:{}", c.address, c.port);
        let own = shared.is_none();
        let sock = match shared {
            Some(s) => s,
            None => {
                let like = tokio::net::lookup_host(&proxy_addr).await.ok().and_then(|mut a| a.next()).map(|a| a.ip());
                match bind_wildcard_udp(self.bind_ip.as_deref(), like).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        tracing::warn!("SOCKS5 UDP ASSOCIATE to {proxy_addr} failed: no UDP socket: {e}. UDP that the outbound rules route through the proxy will be DROPPED.");
                        return None;
                    }
                }
            }
        };
        match crate::outbound::connect_udp_via_socks5(&proxy_addr, sock.clone(), self.bind_ip.as_deref(), &c.username, &c.password).await {
            Ok(p) => {
                if own {
                    if let crate::outbound::UdpProxySocket::Socks5 { proxy_bnd_addr, .. } = &p {
                        // Best effort: a relay that answers from another
                        // address than it announced still works unconnected.
                        if !proxy_bnd_addr.ip().is_unspecified() {
                            if let Err(e) = sock.connect(*proxy_bnd_addr).await {
                                tracing::debug!("UDP socket of the SOCKS5 association not connected to {proxy_bnd_addr}: {e}");
                            }
                        }
                    }
                }
                Some(Arc::new(p))
            }
            // Warn unconditionally, not only under `debug`. Every UDP
            // flow the rules want proxied is now dropped instead of
            // sent, so an operator who cannot see this has a session
            // where TCP works and UDP silently does not.
            Err(e) => {
                tracing::warn!(
                    "SOCKS5 UDP ASSOCIATE to {proxy_addr} failed: {e}. UDP that the \
                     outbound rules route through the proxy will be DROPPED (it is not \
                     sent directly, which would expose this server's address)."
                );
                None
            }
        }
    }

    pub async fn send_to(&self, data: &[u8], target: &str) -> Result<usize> {
        match self.plan(target).await? {
            UdpEgress::Proxy(p) => p.send_to(data, target).await,
            UdpEgress::Direct(addr) => match &self.direct {
                Some(sock) => sock.send_to(data, addr).await.map_err(Into::into),
                None => Err(anyhow::anyhow!("{target}: this association has no socket of its own")),
            },
        }
    }

    /// Which way a datagram to `target` goes out, or why it is dropped. A
    /// datagram for the proxy sets its association up first, once.
    pub async fn plan(&self, target: &str) -> Result<UdpEgress> {
        if target.rsplit_once(':').is_some_and(|(h, _)| crate::overnet::is_ov(h)) {
            return Err(anyhow::anyhow!("{target}: overnet carries TCP only"));
        }
        if let Some(cfg) = &self.cfg {
            if cfg.enabled {
                // QUIC names no host: a name the client was given for the
                // address picks the rule (a QUIC Initial's SNI is not read).
                let known_name = crate::outbound::has_domain_rules(cfg, "udp")
                    .then(|| self.ip_names.name_for_target(self.client, target))
                    .flatten();
                let (action, _rule_src) =
                    crate::outbound::select_outbound_action_named(target, known_name.as_deref(), "udp", cfg, self.debug).await;
                if action == crate::outbound::OutboundAction::Block {
                    return Err(anyhow::anyhow!("blocked by outbound udp rule: {}", target));
                }
                if action == crate::outbound::OutboundAction::Proxy {
                    let proxy = self.proxy.get_or_init(|| self.connect_proxy(None)).await.clone();
                    return match proxy {
                        Some(p) => Ok(UdpEgress::Proxy(p)),
                        // FAIL CLOSED. This used to fall through to the direct
                        // socket, so whenever the UDP proxy was unavailable —
                        // the SOCKS5 UDP ASSOCIATE failed, or the upstream is an
                        // HTTP proxy, which cannot carry UDP at all — every UDP
                        // datagram silently egressed from the server's own
                        // address while TCP still went through the proxy. The
                        // session then had two different exit IPs, which is what
                        // Google flags and why YouTube (QUIC, i.e. UDP/443)
                        // geolocated to the server instead of the proxy exit.
                        //
                        // A rule that says "proxy" must never be satisfied by
                        // sending in the clear: a dropped datagram is visible and
                        // debuggable, a deanonymising leak is neither.
                        None => Err(anyhow::anyhow!(
                            "outbound rule requires the proxy for UDP to {target}, but no UDP \
                             proxy is available (SOCKS5 UDP ASSOCIATE failed, or the upstream \
                             is an HTTP proxy, which cannot carry UDP) - dropping rather than \
                             leaking the server's own address"
                        )),
                    };
                }
            }
        }
        // Resolved and checked here rather than by send_to, so a name that
        // points at this machine or a private network is refused too.
        let addr = match target.parse::<std::net::SocketAddr>() {
            Ok(a) => a,
            Err(_) => {
                // getaddrinfo has no timeout of its own; the sends of one
                // association are sequential, so a hung lookup holds them all.
                let mut addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::lookup_host(target))
                    .await
                    .map_err(|_| anyhow::anyhow!("resolving {target} timed out"))??
                    .collect();
                addrs.sort_by_key(|a| a.is_ipv6());
                addrs.into_iter().next().ok_or_else(|| anyhow::anyhow!("no addresses for {target}"))?
            }
        };
        self.policy.check(addr)?;
        Ok(UdpEgress::Direct(addr))
    }

    /// The proxy's association, if one is up (none before the first datagram
    /// that goes to the proxy).
    pub fn get_proxy_sock(&self) -> Option<Arc<crate::outbound::UdpProxySocket>> {
        self.proxy.get().and_then(|p| p.clone())
    }
}



#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OutboundAction;

    /// The panel through the tunnel: with every connection sent to an
    /// outbound proxy (a dead one here) and a bind_ip set, the server's own
    /// services are still reached.
    #[tokio::test]
    async fn the_server_itself_bypasses_outbound_and_bind_ip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let outbound = OutboundConfig {
            enabled: true,
            protocol: "socks5".into(),
            address: "127.0.0.1".into(),
            port: 1,
            username: String::new(),
            password: String::new(),
            rules: Vec::new(),
            default_action: OutboundAction::Proxy,
        };
        let router = Router::new(Some(outbound), Some("192.0.2.1".into()), DnsServer::new(Default::default(), None), false);
        router.set_local_policy(false, Some(port));
        let me: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        assert!(router.route_tcp(&format!("127.0.0.1:{port}"), me).await.is_ok());
        assert!(router.route_tcp(&format!("10.1.0.1:{port}"), me).await.is_ok());
        // Other services on this machine are closed to clients.
        let other = port.wrapping_add(1);
        let e = router.route_tcp(&format!("127.0.0.1:{other}"), me).await.unwrap_err().to_string();
        assert!(e.contains("server itself"), "{e}");
        router.set_local_policy(true, Some(port));
        assert!(!router.route_tcp(&format!("127.0.0.1:{other}"), me).await.is_err_and(|e| e.to_string().contains("server itself")));
        // Anything else still goes where the rules say: the dead proxy.
        assert!(router.route_tcp("198.51.100.7:80", me).await.is_err());
    }

    fn warp_for_google(proxy_port: u16) -> OutboundConfig {
        OutboundConfig {
            enabled: true,
            protocol: "socks5".into(),
            address: "127.0.0.1".into(),
            port: proxy_port,
            username: String::new(),
            password: String::new(),
            rules: vec![crate::outbound::OutboundRule {
                domain_suffix: vec!["googlevideo.com".into(), "youtube.com".into()],
                ip_cidr: Vec::new(),
                protocol: None,
                action: OutboundAction::Proxy,
                send_from: None,
            }],
            default_action: OutboundAction::Direct,
        }
    }

    /// QUIC to an address the client was given for a name with a proxy rule,
    /// and no UDP proxy: dropped, never sent from the server's own address,
    /// so the browser falls back to TCP. Another client's datagrams to the
    /// same address are not affected.
    #[tokio::test]
    async fn udp_to_a_remembered_address_follows_the_name_rule_and_fails_closed() {
        // Nothing listens on the proxy port: the UDP ASSOCIATE fails.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let router = Router::new(Some(warp_for_google(dead_port)), None, DnsServer::new(Default::default(), None), false);
        let me: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let other: std::net::IpAddr = "203.0.113.6".parse().unwrap();
        router.ip_names.remember(me, "198.51.100.7".parse().unwrap(), "rr1---sn-abc.googlevideo.com");

        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mine = router.route_udp_associate(udp.clone(), me).await;
        assert!(mine.get_proxy_sock().is_none());
        let e = mine.send_to(b"quic", "198.51.100.7:443").await.unwrap_err().to_string();
        assert!(e.contains("no UDP proxy"), "{e}");

        // Not this client's name: the default (direct) applies. A direct
        // send may fail on a machine without a route, but not as a proxy drop.
        let theirs = router.route_udp_associate(udp.clone(), other).await;
        if let Err(e) = theirs.send_to(b"quic", "198.51.100.7:443").await {
            assert!(!e.to_string().contains("no UDP proxy"), "{e}");
        }
    }

    /// With a UDP proxy, the same datagram goes to it (SOCKS5 UDP header
    /// with the address as the destination).
    #[tokio::test]
    async fn udp_to_a_remembered_address_goes_through_the_proxy() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_addr = ctl.local_addr().unwrap();
        let (keepalive, _) = tokio::join!(tokio::net::TcpStream::connect(ctl_addr), ctl.accept());
        let server_udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy = crate::outbound::UdpProxySocket::Socks5 {
            tcp_keepalive: keepalive.unwrap(),
            udp_sock: server_udp.clone(),
            proxy_bnd_addr: relay.local_addr().unwrap(),
        };
        let me: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let names = Arc::new(crate::ip_names::IpNames::default());
        names.remember(me, "198.51.100.7".parse().unwrap(), "www.youtube.com");
        let r = UdpSessionRouter {
            direct: Some(server_udp),
            policy: TargetPolicy::public_only(),
            proxy: tokio::sync::OnceCell::new_with(Some(Some(Arc::new(proxy)))),
            cfg: Some(warp_for_google(1)),
            bind_ip: None,
            debug: false,
            ip_names: names,
            client: me,
        };
        r.send_to(b"quic", "198.51.100.7:443").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), relay.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], &[0, 0, 0, 1, 198, 51, 100, 7, 1, 187, b'q', b'u', b'i', b'c']);
    }
}
