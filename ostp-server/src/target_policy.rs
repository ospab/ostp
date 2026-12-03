//! Where a client's connection may go from this server.
//!
//! The internet: always. This machine's loopback: only the services meant
//! for clients (the panel, DNS), unless the owner sets `local_access`.
//! Private networks (the provider's internal network, a home LAN): only with
//! `local_access`. Link-local addresses, which include the cloud metadata
//! service at 169.254.169.254 with the instance's credentials, and other
//! special ranges: never.
//!
//! Checked on the address actually dialled, after name resolution, so a name
//! pointing at 127.0.0.1 or 169.254.169.254 is refused like the address is.

use std::net::SocketAddr;

#[derive(Debug, Clone, Default)]
pub struct TargetPolicy {
    /// Clients may reach this machine's own services and private networks.
    pub local_access: bool,
    /// Loopback ports open to clients without `local_access`.
    pub loopback_ports: Vec<u16>,
    /// IPv4 networks (address, prefix) that no connection leaves for, even
    /// with `local_access`: the room network, whose addresses mean a member
    /// and nothing else.
    pub closed_networks: Vec<(std::net::Ipv4Addr, u8)>,
}

// One classification for the whole workspace (client, CLI, overnet exit).
use ostp_core::net::{is_loopback, is_private, is_special};

impl TargetPolicy {
    /// The strictest policy: the public internet only (the overnet exit).
    pub fn public_only() -> Self {
        Self::default()
    }

    pub fn allows(&self, addr: SocketAddr) -> bool {
        let ip = addr.ip();
        if is_special(ip) || self.in_closed_network(ip) {
            return false;
        }
        if is_loopback(ip) {
            return self.local_access || self.loopback_ports.contains(&addr.port());
        }
        if is_private(ip) {
            return self.local_access;
        }
        true
    }

    fn in_closed_network(&self, ip: std::net::IpAddr) -> bool {
        let v4 = match ip {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4,
                None => return false,
            },
        };
        self.closed_networks.iter().any(|&(net, prefix)| {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
            u32::from(v4) & mask == u32::from(net) & mask
        })
    }

    pub fn check(&self, addr: SocketAddr) -> anyhow::Result<()> {
        if self.allows(addr) {
            return Ok(());
        }
        let ip = addr.ip();
        let why = if self.in_closed_network(ip) {
            "the room network: it reaches members of a room and nothing else"
        } else if is_special(ip) {
            "a link-local or reserved address (cloud metadata lives there)"
        } else if is_loopback(ip) {
            "a service on the server itself"
        } else {
            "a private network address"
        };
        anyhow::bail!("{addr}: {why}, closed to clients (\"local_access\": true in the server config opens it)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_policy() {
        let p = TargetPolicy { local_access: false, loopback_ports: vec![9090, 53], ..Default::default() };
        assert!(p.allows(a("93.184.216.34:443")));
        assert!(p.allows(a("[2606:4700::1111]:443")));
        assert!(p.allows(a("127.0.0.1:9090")), "the panel");
        assert!(p.allows(a("127.0.0.1:53")));
        assert!(!p.allows(a("127.0.0.1:6379")), "other local services");
        assert!(!p.allows(a("[::1]:22")));
        assert!(!p.allows(a("[::ffff:127.0.0.1]:6379")), "v4-mapped loopback");
        assert!(!p.allows(a("169.254.169.254:80")), "cloud metadata");
        assert!(!p.allows(a("10.0.0.5:5432")));
        assert!(!p.allows(a("192.168.1.1:80")));
        assert!(!p.allows(a("100.100.100.200:80")));
        assert!(!p.allows(a("[fd00:ec2::254]:80")));
        assert!(!p.allows(a("[fe80::1]:80")));
        assert!(!p.allows(a("0.0.0.0:80")));
        assert!(!p.allows(a("224.0.0.1:80")));
    }

    #[test]
    fn the_room_network_is_closed_even_with_local_access() {
        let p = TargetPolicy {
            local_access: true,
            loopback_ports: vec![],
            closed_networks: vec![(std::net::Ipv4Addr::new(10, 88, 0, 0), 16)],
        };
        assert!(!p.allows(a("10.88.3.4:34197")));
        assert!(!p.allows(a("[::ffff:10.88.3.4]:34197")));
        assert!(p.allows(a("10.89.0.1:34197")), "the rest of the private ranges is the owner's choice");
        assert!(p.check(a("10.88.3.4:1")).unwrap_err().to_string().contains("room network"));
    }

    #[test]
    fn local_access_opens_this_machine_and_lans_but_never_metadata() {
        let p = TargetPolicy { local_access: true, loopback_ports: vec![], ..Default::default() };
        assert!(p.allows(a("127.0.0.1:6379")));
        assert!(p.allows(a("192.168.1.1:80")));
        assert!(!p.allows(a("169.254.169.254:80")));
    }
}
