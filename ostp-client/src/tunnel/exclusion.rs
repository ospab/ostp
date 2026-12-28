use crate::config::ExclusionConfig;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Clone)]
pub struct ExclusionMatcher {
    pub domain_suffix: Vec<String>,
    pub cidrs: Vec<Cidr>,
    pub processes: Vec<String>,
    pub physical_if_index: Option<u32>,
    pub physical_if_name: Option<String>,
    /// Everything this matcher is asked about goes direct: set for one
    /// connection whose program is excluded.
    pub bypass_all: bool,
}

impl ExclusionMatcher {
    pub fn new(
        exclusions: &ExclusionConfig,
        physical_if_index: Option<u32>,
        physical_if_name: Option<String>,
    ) -> Self {
        let mut cidrs = Vec::new();
        for ip in &exclusions.ips {
            if let Some(cidr) = parse_cidr(ip) {
                cidrs.push(cidr);
            }
        }

        let processes = exclusions.processes.iter()
            .map(|p| p.trim().to_lowercase())
            .filter(|p| !p.is_empty())
            .collect();

        Self {
            domain_suffix: exclusions
                .domains
                .iter()
                .map(|d| normalize_domain(d.trim_start_matches(['.', '*'])))
                .filter(|d| !d.is_empty())
                .collect(),
            cidrs,
            processes,
            physical_if_index,
            physical_if_name,
            bypass_all: false,
        }
    }

    /// Return the exact target permitted to go direct. DNS answers may
    /// contain both included and excluded addresses or change between calls.
    pub async fn direct_target(&self, target: &str, limit: Duration) -> Option<String> {
        if self.bypass_all {
            return Some(target.to_owned());
        }
        let (host, port) = ostp_core::net::split_host_port(target)?;
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return self.match_ip(&ip).then(|| std::net::SocketAddr::new(ip, port).to_string());
        }
        if self.match_domain(&host) {
            return Some(target.to_owned());
        }
        if self.cidrs.is_empty() {
            return None;
        }
        let addrs = timeout(limit, tokio::net::lookup_host((host, port))).await.ok()?.ok()?;
        self.excluded_address(addrs)
    }

    fn excluded_address(&self, mut addrs: impl Iterator<Item = std::net::SocketAddr>) -> Option<String> {
        addrs.find(|addr| self.match_ip(&addr.ip())).map(|addr| addr.to_string())
    }

    pub fn match_domain(&self, host: &str) -> bool {
        if self.domain_suffix.is_empty() {
            return false;
        }
        self.domain_suffix.iter().any(|suffix| ostp_core::net::domain_matches_suffix(host, suffix))
    }

    pub fn match_ip(&self, ip: &std::net::IpAddr) -> bool {
        // The network of a joined room exists nowhere but in the tunnel: an
        // exclusion that happens to cover it (a whole 10.0.0.0/8, say) must
        // not send the room's traffic out of it.
        #[cfg(feature = "rooms")]
        if crate::rooms::in_active_network(ip) {
            return false;
        }
        self.cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    /// The name of the program owning the local socket `local`, when that
    /// program is excluded. Looks the owner up only when process exclusions
    /// are configured, since the lookup reads the system's socket tables.
    pub async fn excluded_process(
        &self,
        proto: crate::tunnel::process_lookup::Proto,
        local: std::net::SocketAddr,
    ) -> Option<String> {
        if self.processes.is_empty() {
            return None;
        }
        let name = tokio::task::spawn_blocking(move || {
            crate::tunnel::process_lookup::process_owning(proto, local)
        })
        .await
        .ok()
        .flatten();
        match name {
            Some(name) if self.match_process(&name) => Some(name),
            Some(name) => {
                tracing::debug!("{local} belongs to {name}, not excluded");
                None
            }
            None => {
                tracing::debug!("no process found for {local}");
                None
            }
        }
    }

    pub fn match_process(&self, process_name: &str) -> bool {
        if self.processes.is_empty() {
            return false;
        }
        let p = canonical_process_name(process_name);
        self.processes.iter().any(|ex| {
            let ex = canonical_process_name(ex);
            // Linux reports `comm`, cut at 15 bytes: a longer exclusion matches its prefix.
            ex == p || (cfg!(target_os = "linux") && p.len() == 15 && ex.len() > p.len() && ex.starts_with(&p))
        })
    }
}

/// Executable name for comparison: lower case, no directory, no `.exe`.
fn canonical_process_name(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    base.strip_suffix(".exe").unwrap_or(base).to_string()
}

// Shared with the server so a rule means the same on both sides.
pub use ostp_core::net::{normalize_domain, parse_cidr, Cidr};

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(domains: &[&str]) -> ExclusionMatcher {
        let cfg = ExclusionConfig {
            domains: domains.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        };
        ExclusionMatcher::new(&cfg, None, None)
    }

    #[test]
    fn internationalized_domains_match_their_punycode() {
        let m = matcher(&["пример.рф", ".Госуслуги.РФ"]);
        assert!(m.match_domain("xn--e1afmkfd.xn--p1ai"));
        assert!(m.match_domain("www.xn--e1afmkfd.xn--p1ai."));
        assert!(m.match_domain("пример.рф"));
        assert!(m.match_domain("lk.xn--c1aapkosapc.xn--p1ai"));
        assert!(!m.match_domain("xn--p1ai"));
    }

    #[test]
    fn ascii_domains_match_suffixes_only_at_a_label() {
        let m = matcher(&["Example.com", "*.test.org"]);
        assert!(m.match_domain("example.com"));
        assert!(m.match_domain("a.b.EXAMPLE.com."));
        assert!(!m.match_domain("badexample.com"));
        assert!(m.match_domain("x.test.org"));
    }

    fn process_matcher(procs: &[&str]) -> ExclusionMatcher {
        let cfg = ExclusionConfig {
            processes: procs.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        };
        ExclusionMatcher::new(&cfg, None, None)
    }

    #[test]
    fn process_names_match_exactly() {
        let m = process_matcher(&["ssh", "Chrome.exe"]);
        assert!(m.match_process("ssh"));
        assert!(m.match_process("SSH.EXE"));
        assert!(m.match_process("chrome"));
        assert!(m.match_process("C:\\Program Files\\Chrome.exe"));
        assert!(!m.match_process("sshd"));
        assert!(!m.match_process("ssh-agent"));
        assert!(!m.match_process("chromedriver.exe"));
    }

    #[test]
    fn truncated_linux_comm_matches_long_exclusion() {
        let m = process_matcher(&["NetworkManager-dispatcher"]);
        assert_eq!(m.match_process("networkmanager-"), cfg!(target_os = "linux"));
        assert!(!m.match_process("networkmanager-dispatch"));
        assert!(!m.match_process("network"));
    }

    #[test]
    fn only_the_excluded_dns_answer_can_go_direct() {
        let mut m = matcher(&[]);
        m.cidrs.push(parse_cidr("192.0.2.0/24").unwrap());
        let addrs = ["198.51.100.1:443", "192.0.2.4:443"].into_iter().map(|s| s.parse().unwrap());
        assert_eq!(m.excluded_address(addrs).as_deref(), Some("192.0.2.4:443"));
    }

    #[tokio::test]
    async fn an_excluded_program_bypasses_everything() {
        let mut m = matcher(&[]);
        let t = Duration::from_millis(10);
        assert_eq!(m.direct_target("example.com:443", t).await, None);
        m.bypass_all = true;
        assert_eq!(m.direct_target("example.com:443", t).await.as_deref(), Some("example.com:443"));
    }
}
