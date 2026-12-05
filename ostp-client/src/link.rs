//! A share link (`ostp://...`) as a client config. Shared by the `ostp` CLI and
//! `ostp-tiny`, so both read a link the same way.

use anyhow::Result;

use crate::config::{ClientFileConfig, TransportConfigRaw, TunConfig};

/// The client config a share link describes: the server, the key, the server's
/// public key when the link has one (v6), the carrier, and TUN as the link asks.
pub fn parse_ostp_link(link: &str) -> Result<ClientFileConfig> {
    let l = ostp_core::share_link::ShareLink::parse(link)?;
    Ok(ClientFileConfig {
        server: l.server(),
        access_key: l.key.clone(),
        server_pk: l.pk.as_ref().map(ostp_core::server_key::encode_key),
        mtu: None,
        carrier: Some(link_carrier(&l)),
        transport: None,
        socks5_bind: Some("127.0.0.1:1088".to_string()),
        tun: Some(TunConfig {
            enable: l.tun,
            wintun_path: Some("./wintun.dll".to_string()),
            ipv4_address: Some("10.1.0.2/24".to_string()),
            dns: l.dns.clone(),
            stack: None,
            kill_switch: Some(false),
        }),

        debug: Some(false),
        log: None,
        exclude: None,
        mux: None,
        send_hwid: None,
        rooms: None,
        room_nick: None,
        gui: None,
    })
}

/// The carrier section a link describes (`type=` of the link is the carrier).
pub fn link_carrier(l: &ostp_core::share_link::ShareLink) -> TransportConfigRaw {
    TransportConfigRaw {
        mode: Some(l.transport.as_str().to_string()),
        tls: l.tls.then_some(true),
        tls_sni: l.sni.clone(),
        tls_insecure: l.insecure.then_some(true),
        ws_path: l.path.clone(),
        ..Default::default()
    }
}
