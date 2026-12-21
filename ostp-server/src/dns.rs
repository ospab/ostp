//! The server's DNS: the filtering resolver from `ostp-dns`, answering the
//! port-53 queries clients send through the tunnel. It is never reachable
//! from the internet.

pub use ostp_dns::{Dns as DnsServer, DnsSettings as DnsConfig};

/// DoH and list downloads go through the outbound proxy when it is on.
pub fn proxy_url(outbound: Option<&crate::outbound::OutboundConfig>) -> Option<String> {
    let o = outbound.filter(|o| o.enabled)?;
    let auth = if o.username.is_empty() { String::new() } else { format!("{}:{}@", o.username, o.password) };
    match o.protocol.to_ascii_lowercase().as_str() {
        "socks5" => Some(format!("socks5h://{auth}{}:{}", o.address, o.port)),
        "http" => Some(format!("http://{auth}{}:{}", o.address, o.port)),
        // An enabled but invalid proxy must not silently restore direct DNS.
        // An invalid URL causes the DNS upstream setup to fail closed.
        _ => Some("unsupported-outbound-proxy://invalid".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{OutboundAction, OutboundConfig};

    fn outbound(protocol: &str) -> OutboundConfig {
        OutboundConfig {
            enabled: true,
            protocol: protocol.into(),
            address: "127.0.0.1".into(),
            port: 40000,
            username: String::new(),
            password: String::new(),
            rules: vec![],
            default_action: OutboundAction::Proxy,
        }
    }

    #[test]
    fn enabled_proxy_never_silently_disables_dns_proxy() {
        assert_eq!(proxy_url(Some(&outbound("SOCKS5"))).as_deref(), Some("socks5h://127.0.0.1:40000"));
        assert_eq!(proxy_url(Some(&outbound("HTTP"))).as_deref(), Some("http://127.0.0.1:40000"));
        assert!(proxy_url(Some(&outbound("unknown"))).is_some());
        assert_eq!(proxy_url(None), None);
    }
}

/// Serves DNS over TCP on a loopback port with the resolver; the relay sends
/// clients' TCP connections to port 53 here, so they are filtered too.
pub async fn spawn_tcp_listener(
    dns: std::sync::Arc<DnsServer>,
    overnet: std::sync::Arc<std::sync::RwLock<std::sync::Arc<crate::overnet::Overnet>>>,
) -> std::io::Result<std::net::SocketAddr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut s, peer)) = listener.accept().await else {
                // Out of descriptors, say: retrying at once is a busy loop.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            };
            let dns = dns.clone();
            let overnet = overnet.clone();
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 2];
                    if tokio::time::timeout(std::time::Duration::from_secs(30), s.read_exact(&mut len)).await.is_err()
                        || len == [0, 0]
                    {
                        break;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(30), s.read_exact(&mut q)).await, Ok(Ok(_))) {
                        break;
                    }
                    let ov = overnet.read().unwrap().answer_dns(&q);
                    let a = match ov {
                        Some(a) => a,
                        None => match dns.handle(&q, peer.ip()).await {
                            Some(a) => a,
                            None => break,
                        },
                    };
                    let mut out = Vec::with_capacity(a.len() + 2);
                    out.extend_from_slice(&(a.len() as u16).to_be_bytes());
                    out.extend_from_slice(&a);
                    if s.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(addr)
}
