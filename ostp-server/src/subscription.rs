//! `GET <prefix>/<token>`: one user's current links, so clients follow
//! server-side changes without being handed a new link.
//!
//! Served by the sniffing listener, only over TLS or from a local web server
//! that terminated TLS: the token is a credential and must not travel in
//! clear. Unknown tokens get the same decoy as any other path; behind a
//! local web server, a bare 404 the web server replaces with its own error
//! page (see `transport::sniff::subscription_answer`).
//!
//! A user's token is its `sub_id`, or the legacy hash of its key when it has
//! none. Devices are recorded by the legacy hash in either case, so a new
//! `sub_id` neither loses nor duplicates them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ostp_core::fmt_bytes;
use ostp_core::share_link::{LinkTransport, ShareLink};
use ostp_core::subscription::{token_for_key, SubscriptionDoc, SubscriptionUsage};

use crate::api::{TlsLink, UserMeta};
use crate::dispatcher::UserStats;
use crate::transport::limiter::FailureLimiter;

/// Lookups that found no key, allowed per source per window. A client with a
/// removed key retries a few times at most; 30 leaves room for many users
/// behind one carrier-grade NAT address. Beyond it the source gets the decoy
/// for the rest of the window.
const MAX_FAILED_LOOKUPS: u32 = 30;
const FAILED_LOOKUP_WINDOW: Duration = Duration::from_secs(600);
/// The token index is rebuilt on a miss no more often than this, so a flood of
/// unknown tokens costs one pass over the keys per interval, not per request.
const INDEX_MIN_AGE: Duration = Duration::from_secs(5);

/// Device records are pruned against the live keys at most this often.
const PRUNE_EVERY: Duration = Duration::from_secs(600);

/// Token-to-key index and the failed-lookup budget of `SubscriptionService`.
pub struct Lookups {
    failures: FailureLimiter,
    /// When the device records were last pruned against the key list.
    last_prune: Mutex<Option<Instant>>,
    index: Mutex<TokenIndex>,
}

#[derive(Default)]
struct TokenIndex {
    by_token: HashMap<String, String>,
    built: Option<Instant>,
    keys_at_build: usize,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            failures: FailureLimiter::new(FAILED_LOOKUP_WINDOW, MAX_FAILED_LOOKUPS),
            index: Mutex::new(TokenIndex::default()),
            last_prune: Mutex::new(None),
        }
    }
}

/// Resolved `subscription` section.
#[derive(Debug, Clone)]
pub struct SubscriptionSettings {
    /// e.g. "/sub"
    pub prefix: String,
    pub name: String,
    pub update_interval_hours: u32,
    pub include_tls: bool,
    pub include_wss: bool,
    pub include_udp: bool,
}

pub struct SubscriptionService {
    pub settings: SubscriptionSettings,
    pub tls: Option<TlsLink>,
    /// Host and port of the plain UDP link.
    pub udp: (String, u16),
    /// The server's static public key (protocol v6); goes into every link as `pk`.
    pub server_pk: Option<[u8; 32]>,
    pub dns: Arc<crate::dns::DnsServer>,
    pub keys: Arc<RwLock<HashMap<String, UserMeta>>>,
    pub stats: Arc<RwLock<HashMap<String, Arc<UserStats>>>>,
    pub lookups: Lookups,
    /// Devices that fetched a subscription, for users with a device limit.
    pub devices: Arc<crate::devices::DeviceStore>,
}

/// What the request asked for.
struct Request {
    token: String,
    json: bool,
    /// A browser (Accept: text/html): a person opened the link, not an app.
    html: bool,
    /// Accept-Language prefers Russian.
    ru: bool,
    head_only: bool,
    /// The device identity from `x-hwid`, `x-device-os` and `x-device-model`;
    /// absent when the app does not send it (or sends garbage).
    hwid: Option<crate::devices::Hwid>,
}

impl SubscriptionService {
    /// Whether the request path is under our prefix at all (cheap check
    /// before a full parse).
    pub fn wants(&self, path: &str) -> bool {
        path.strip_prefix(self.settings.prefix.as_str()).is_some_and(|r| r.starts_with('/'))
    }

    fn parse(&self, head: &[u8]) -> Option<Request> {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        if !matches!(req.parse(head), Ok(httparse::Status::Complete(_))) {
            return None;
        }
        let head_only = match req.method? {
            "GET" => false,
            "HEAD" => true,
            _ => return None,
        };
        let (path, query) = req.path?.split_once('?').unwrap_or((req.path?, ""));
        let token = path.strip_prefix(self.settings.prefix.as_str())?.strip_prefix('/')?;
        if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let header = |name: &str| {
            req.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .unwrap_or("")
                .to_ascii_lowercase()
        };
        let raw = |name: &str| {
            req.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .unwrap_or("")
        };
        let hwid = crate::devices::Hwid::parse(raw("x-hwid"), raw("x-device-os"), raw("x-device-model"));
        let accept = header("accept");
        let json = accept.contains("application/json") || query.split('&').any(|kv| kv == "format=json");
        let html = !json && accept.contains("text/html");
        let ru = prefers_russian(&header("accept-language"));
        Some(Request { token: token.to_ascii_lowercase(), json, html, ru, head_only, hwid })
    }

    /// The access key a token belongs to. A user's token is its `sub_id`, or
    /// for a user without one the legacy hash of the key; a user with a
    /// `sub_id` is found by it only. Tokens come from an index instead of
    /// hashing every key per request. A hit is trusted only while its key
    /// still exists and still has that token (so a replaced `sub_id` stops at
    /// once); on a miss the index is rebuilt when the key count changed or it
    /// is older than `INDEX_MIN_AGE` (a new `sub_id`, or a key replaced by
    /// another, in under that time is picked up on the next miss after it).
    fn key_for(&self, token: &str) -> Option<String> {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let mut index = self.lookups.index.lock().unwrap_or_else(|e| e.into_inner());
        let hit = |index: &TokenIndex| {
            index.by_token.get(token).filter(|k| keys.get(*k).is_some_and(|m| m.sub_token(k) == token)).cloned()
        };
        if let Some(key) = hit(&index) {
            return Some(key);
        }
        let stale = index.built.is_none_or(|t| t.elapsed() >= INDEX_MIN_AGE) || index.keys_at_build != keys.len();
        if !stale {
            return None;
        }
        index.by_token = keys.iter().map(|(k, m)| (m.sub_token(k), k.clone())).collect();
        index.built = Some(Instant::now());
        index.keys_at_build = keys.len();
        hit(&index)
    }

    pub async fn document(&self, key: &str) -> SubscriptionDoc {
        let owndns = self.dns.enabled();
        let dnsall = self.dns.settings().intercept_all_port53;
        let user = self
            .keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .and_then(|m| m.name.clone())
            .filter(|n| !n.is_empty());
        let title = |kind: &str| match &user {
            Some(u) => format!("{} · {u} · {kind}", self.settings.name),
            None => format!("{} · {kind}", self.settings.name),
        };

        let mut links = Vec::new();
        if let (true, Some(t)) = (self.settings.include_tls, &self.tls) {
            let mut l = ShareLink::tls_for(key, &t.host, t.port, t.path.clone(), owndns).with_pk(self.server_pk);
            l.name = Some(title("TLS"));
            l.dnsall = dnsall;
            links.push(l.to_uri());
        }
        if let (true, Some(t)) = (self.settings.include_wss, &self.tls) {
            let mut l = ShareLink::tls_for(key, &t.host, t.port, t.path.clone(), owndns).with_pk(self.server_pk);
            l.transport = LinkTransport::Ws;
            l.name = Some(title("WSS"));
            l.dnsall = dnsall;
            links.push(l.to_uri());
        }
        if self.settings.include_udp {
            let mut l = ShareLink::udp_for(key, &self.udp.0, self.udp.1, owndns).with_pk(self.server_pk);
            l.name = Some(title("UDP"));
            l.dnsall = dnsall;
            links.push(l.to_uri());
        }

        let usage = self.stats.read().unwrap_or_else(|e| e.into_inner()).get(key).map(|s| SubscriptionUsage {
            used_bytes: s.bytes_up.load(std::sync::atomic::Ordering::Relaxed)
                + s.bytes_down.load(std::sync::atomic::Ordering::Relaxed),
            limit_bytes: s.limit_bytes,
        });
        SubscriptionDoc {
            name: self.settings.name.clone(),
            update_interval_hours: self.settings.update_interval_hours,
            links,
            usage,
        }
    }

    /// A complete HTTP response, or `None` when the request is not a valid
    /// subscription fetch (the caller then serves the decoy).
    pub async fn respond(&self, head: &[u8], client: IpAddr) -> Option<Vec<u8>> {
        let req = self.parse(head)?;
        if !self.lookups.failures.allowed(client) {
            return None;
        }
        let Some(key) = self.key_for(&req.token) else {
            self.lookups.failures.record_failure(client);
            return None;
        };
        // The device limit is checked after the token is known good, so an unknown
        // token still gets the decoy and nothing here tells anyone a limit exists.
        let max_devices = self.keys.read().unwrap_or_else(|e| e.into_inner()).get(&key).and_then(|m| m.max_devices);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.prune_devices_sometimes();
        let mut device_notice = false;
        // Devices are recorded per access key (by its legacy hash, never the
        // key itself), not per URL token: a new `sub_id` keeps the record.
        let device_user = token_for_key(&key);
        if let Err(refusal) = self.devices.check_blocking(&device_user, max_devices, req.hwid.clone(), now).await {
            // A person who opened the link in a browser has no device ID to send:
            // a page that says what to do is better than raw JSON. It carries no
            // links; the apps still get the 403 they understand.
            if req.html && refusal == crate::devices::Refusal::HwidRequired {
                device_notice = true;
            } else {
                return Some(self.refuse(&refusal, req.head_only));
            }
        }
        let mut doc = self.document(&key).await;
        if device_notice {
            doc.links.clear();
        }

        let (content_type, body) = if req.json {
            ("application/json", serde_json::to_string(&doc).ok()?)
        } else if req.html {
            ("text/html; charset=utf-8", self.page(&doc, &req.token, req.ru, device_notice))
        } else {
            ("text/plain; charset=utf-8", doc.links.join("\n") + "\n")
        };
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
             Profile-Update-Interval: {}\r\nProfile-Title: {}\r\n",
            body.len(),
            doc.update_interval_hours,
            header_text(&doc.name),
        );
        if req.html {
            out.push_str(
                "X-Robots-Tag: noindex, nofollow\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\
                 X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; \
                 script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n",
            );
        }
        if let Some(u) = &doc.usage {
            out.push_str(&format!(
                "Subscription-Userinfo: upload=0; download={}; total={}; expire=0\r\n",
                u.used_bytes,
                u.limit_bytes.unwrap_or(0)
            ));
        }
        out.push_str("Connection: close\r\n\r\n");
        let mut out = out.into_bytes();
        if !req.head_only {
            out.extend_from_slice(body.as_bytes());
        }
        Some(out)
    }
}

impl SubscriptionService {
    /// 403 with a JSON body the apps read: `error` is a code, `message` is for a person.
    fn refuse(&self, refusal: &crate::devices::Refusal, head_only: bool) -> Vec<u8> {
        let (code, message) = refusal.code_and_message();
        let body = serde_json::json!({ "error": code, "message": message }).to_string();
        let mut out = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        if !head_only {
            out.extend_from_slice(body.as_bytes());
        }
        out
    }

    /// The subscription's own address, as a person would paste it.
    fn url(&self, token: &str) -> String {
        match &self.tls {
            Some(t) => ostp_core::subscription::subscription_url(&t.host, t.port, &self.settings.prefix, token),
            None => format!("{}/{token}", self.settings.prefix),
        }
    }

    /// The page a person sees when they open the subscription in a browser:
    /// what it is, how to connect, the QR code, both languages.
    /// Drops the device records of keys that no longer exist, at most once per
    /// `PRUNE_EVERY`: keys removed by a config edit have no other hook here.
    fn prune_devices_sometimes(&self) {
        {
            let mut last = self.lookups.last_prune.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|t| t.elapsed() < PRUNE_EVERY) {
                return;
            }
            *last = Some(Instant::now());
        }
        let live: std::collections::HashSet<String> =
            self.keys.read().unwrap_or_else(|e| e.into_inner()).keys().map(|k| token_for_key(k)).collect();
        let devices = self.devices.clone();
        // The file write goes to a blocking thread.
        tokio::task::spawn_blocking(move || {
            let n = devices.prune(&live);
            if n > 0 {
                tracing::info!("devices: dropped the record of {n} removed user(s)");
            }
        });
    }

    fn page(&self, doc: &SubscriptionDoc, token: &str, ru: bool, device_notice: bool) -> String {
        let url = self.url(token);
        let qr = qrcode::QrCode::new(url.as_bytes())
            .map(|c| {
                c.render::<qrcode::render::svg::Color>()
                    .min_dimensions(176, 176)
                    .dark_color(qrcode::render::svg::Color("#000000"))
                    .light_color(qrcode::render::svg::Color("#ffffff"))
                    .build()
            })
            .unwrap_or_default();
        // Drop the XML prolog: the SVG is inlined into HTML.
        let qr = match qr.find("<svg") {
            Some(i) => qr[i..].to_string(),
            None => qr,
        };

        let usage = match &doc.usage {
            Some(u) => {
                let (limit_en, limit_ru, bar) = match u.limit_bytes.filter(|l| *l > 0) {
                    Some(l) => {
                        let pct = (u.used_bytes as f64 / l as f64 * 100.0).min(100.0);
                        (
                            format!("of {}", fmt_bytes(l)),
                            format!("из {}", fmt_bytes(l)),
                            format!("<div class=\"bar\"><div style=\"width:{pct:.1}%\"></div></div>"),
                        )
                    }
                    None => ("no limit".into(), "без лимита".into(), String::new()),
                };
                format!(
                    "<section class=\"card\"><h2><span lang=\"ru\">Трафик</span><span lang=\"en\">Traffic</span></h2>\
                     <div class=\"usage-row\"><span><span lang=\"ru\">Использовано</span><span lang=\"en\">Used</span>: <b>{used}</b></span>\
                     <span class=\"muted\"><span lang=\"ru\">{limit_ru}</span><span lang=\"en\">{limit_en}</span></span></div>{bar}</section>",
                    used = fmt_bytes(u.used_bytes),
                )
            }
            None => String::new(),
        };
        let usage = if device_notice {
            format!(
                "<section class=\"card\"><h2><span lang=\"ru\">Нужен ID устройства</span><span lang=\"en\">A device ID is needed</span></h2>\
                 <p class=\"muted\"><span lang=\"ru\">У этой подписки ограничено число устройств, а браузер ID устройства не отправляет. \
                 Добавьте адрес подписки ниже в приложение OSTP, включите в нём отправку ID устройства и обновите подписку: профили придут туда.</span>\
                 <span lang=\"en\">This subscription limits the number of devices, and a browser does not send a device ID. \
                 Add the subscription address below to the OSTP app, turn on sending the device ID there and refresh: the profiles will arrive in the app.</span></p></section>{usage}"
            )
        } else {
            usage
        };

        let links: String = doc
            .links
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let kind = match ShareLink::parse(l) {
                    Ok(s) if s.transport == LinkTransport::Ws && s.tls => "WSS",
                    Ok(s) if s.tls => "TLS",
                    Ok(s) if s.transport == LinkTransport::Uot => "TCP",
                    _ => "UDP",
                };
                format!(
                    "<div class=\"link-row\"><div class=\"muted\">{kind}</div><div class=\"copy\">\
                     <input id=\"link-{i}\" readonly value=\"{v}\" aria-label=\"{kind}\">\
                     <button class=\"btn\" type=\"button\" data-copy=\"link-{i}\"><span lang=\"ru\">Копировать</span><span lang=\"en\">Copy</span></button></div></div>",
                    v = html_escape(l)
                )
            })
            .collect();

        let name = if doc.name.is_empty() { "OSTP".to_string() } else { doc.name.clone() };
        include_str!("subscription_page.html")
            .replace("{{LANG}}", if ru { "ru" } else { "en" })
            .replace("{{RU_PRESSED}}", if ru { "true" } else { "false" })
            .replace("{{EN_PRESSED}}", if ru { "false" } else { "true" })
            .replace("{{NAME}}", &html_escape(&name))
            .replace("{{INTERVAL}}", &doc.update_interval_hours.to_string())
            .replace("{{USAGE}}", &usage)
            .replace("{{LINKS}}", &links)
            .replace("{{QR}}", &qr)
            .replace("{{SUB_URL}}", &html_escape(&url))
    }
}

/// Whether Accept-Language ranks Russian above English (by q, then order).
/// Neither listed: English.
fn prefers_russian(accept_language: &str) -> bool {
    let mut best: Option<(f32, usize, bool)> = None;
    for (i, part) in accept_language.split(',').enumerate() {
        let mut it = part.split(';');
        let tag = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = it
            .find_map(|p| p.trim().strip_prefix("q=").and_then(|v| v.trim().parse::<f32>().ok()))
            .unwrap_or(1.0);
        let is_ru = tag == "ru" || tag.starts_with("ru-");
        if !(is_ru || tag == "en" || tag.starts_with("en-")) || q <= 0.0 {
            continue;
        }
        let better = match best {
            None => true,
            Some((bq, bi, _)) => q > bq || (q == bq && i < bi),
        };
        if better {
            best = Some((q, i, is_ru));
        }
    }
    best.is_some_and(|(_, _, ru)| ru)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Header-safe title: plain ASCII as is, anything else as `base64:...`,
/// the form subscription clients already understand.
fn header_text(s: &str) -> String {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        s.to_string()
    } else {
        use base64::Engine;
        format!("base64:{}", base64::engine::general_purpose::STANDARD.encode(s))
    }
}

/// Two users without `sub_id` (`key-a` named alice with a 1000-byte limit,
/// `key-b`) under the prefix `/sub`; for this module's tests and the sniffer's.
#[cfg(test)]
pub(crate) fn service_for_tests() -> SubscriptionService {
    tests::service()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn service() -> SubscriptionService {
        let mut keys = HashMap::new();
        keys.insert("key-a".to_string(), UserMeta { name: Some("alice".into()), limit_bytes: Some(1000), max_devices: None, expires_at: None, sub_id: None });
        keys.insert("key-b".to_string(), UserMeta { name: None, limit_bytes: None, max_devices: None, expires_at: None, sub_id: None });
        let stats = HashMap::from([("key-a".to_string(), Arc::new(UserStats::new(Some(1000))))]);
        stats["key-a"].bytes_up.store(10, std::sync::atomic::Ordering::Relaxed);
        stats["key-a"].bytes_down.store(32, std::sync::atomic::Ordering::Relaxed);
        SubscriptionService {
            settings: SubscriptionSettings {
                prefix: "/sub".into(),
                name: "vpn.example.com".into(),
                update_interval_hours: 6,
                include_tls: true,
                include_wss: false,
                include_udp: true,
            },
            tls: Some(TlsLink { host: "vpn.example.com".into(), port: 443, path: Some("/s3cr3tpath".into()) }),
            udp: ("vpn.example.com".into(), 50000),
            server_pk: None,
            dns: crate::dns::DnsServer::new(Default::default(), None),
            keys: Arc::new(RwLock::new(keys)),
            stats: Arc::new(RwLock::new(stats)),
            lookups: Lookups::default(),
            devices: Arc::new(crate::devices::DeviceStore::in_memory()),
        }
    }

    fn client() -> IpAddr {
        "203.0.113.5".parse().unwrap()
    }

    fn get(path: &str, accept: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: vpn.example.com\r\nAccept: {accept}\r\n\r\n").into_bytes()
    }

    fn get_with_device(path: &str, hwid: Option<&str>) -> Vec<u8> {
        let mut head = format!("GET {path} HTTP/1.1
Host: vpn.example.com
Accept: */*
");
        if let Some(h) = hwid {
            head.push_str(&format!("x-hwid: {h}
x-device-os: Windows 11
x-device-model: PC
"));
        }
        head.push_str("
");
        head.into_bytes()
    }

    #[tokio::test]
    async fn a_device_limit_refuses_a_missing_hwid_and_a_surplus_device_with_codes() {
        let svc = service();
        svc.keys.write().unwrap().get_mut("key-a").unwrap().max_devices = Some(1);
        let path = format!("/sub/{}", token_for_key("key-a"));
        let text = |r: Vec<u8>| String::from_utf8(r).unwrap();

        let r = text(svc.respond(&get_with_device(&path, None), client()).await.unwrap());
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        assert!(r.contains("\"error\":\"hwid_required\""), "{r}");

        let one = "0123456789abcdef0123456789abcdef";
        let two = "fedcba9876543210fedcba9876543210";
        let r = text(svc.respond(&get_with_device(&path, Some(one)), client()).await.unwrap());
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        // The same device again is fine; another one is over the limit.
        let r = text(svc.respond(&get_with_device(&path, Some(one)), client()).await.unwrap());
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        let r = text(svc.respond(&get_with_device(&path, Some(two)), client()).await.unwrap());
        assert!(r.starts_with("HTTP/1.1 403") && r.contains("\"error\":\"device_limit\""), "{r}");

        // A user without a limit is not asked for an HWID.
        let free = format!("/sub/{}", token_for_key("key-b"));
        let r = text(svc.respond(&get_with_device(&free, None), client()).await.unwrap());
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    }

    #[tokio::test]
    async fn a_browser_on_a_limited_subscription_gets_a_page_not_json() {
        let svc = service();
        svc.keys.write().unwrap().get_mut("key-a").unwrap().max_devices = Some(1);
        let path = format!("/sub/{}", token_for_key("key-a"));
        let r = String::from_utf8(svc.respond(&get(&path, "text/html"), client()).await.unwrap()).unwrap();
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        assert!(r.contains("text/html"), "{r}");
        assert!(r.contains("A device ID is needed"), "{r}");
        assert!(!r.contains("ostp://"), "no links without a device ID: {r}");
        // An app (no HTML in Accept) still gets the code it reads.
        let r = String::from_utf8(svc.respond(&get(&path, "*/*"), client()).await.unwrap()).unwrap();
        assert!(r.starts_with("HTTP/1.1 403") && r.contains("hwid_required"), "{r}");
    }

    #[tokio::test]
    async fn an_unknown_token_gets_the_decoy_even_with_an_hwid() {
        let svc = service();
        let path = format!("/sub/{}", token_for_key("nope"));
        assert!(svc.respond(&get_with_device(&path, Some("0123456789abcdef0123456789abcdef")), client()).await.is_none());
    }

    #[tokio::test]
    async fn serves_links_for_a_known_token() {
        let svc = service();
        let resp = svc.respond(&get(&format!("/sub/{}", token_for_key("key-a")), "*/*"), client()).await.unwrap();
        let resp = String::from_utf8(resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.contains("Profile-Update-Interval: 6\r\n"));
        assert!(resp.contains("Subscription-Userinfo: upload=0; download=42; total=1000; expire=0\r\n"));
        let body = resp.splitn(2, "\r\n\r\n").nth(1).unwrap();
        let doc = SubscriptionDoc::parse(body).unwrap();
        let links = doc.valid_links();
        assert_eq!(links.len(), 2);
        assert!(links[0].tls && links[0].port == 443 && links[0].path.as_deref() == Some("/s3cr3tpath"));
        assert_eq!(links[0].key, "key-a");
        assert!(links[0].name.as_deref().unwrap().contains("alice"));
        assert!(!links[1].tls && links[1].port == 50000);
    }

    #[tokio::test]
    async fn links_carry_the_server_key_only_when_the_server_has_one() {
        let mut svc = service();
        let none = svc.document("key-a").await;
        assert!(none.valid_links().iter().all(|l| l.pk.is_none()), "no key: v5 profiles");
        assert!(none.links.iter().all(|l| !l.contains("pk=")));
        let (_, public) = ostp_core::crypto::noise::generate_server_key();
        svc.server_pk = Some(public);
        let doc = svc.document("key-a").await;
        let links = doc.valid_links();
        assert_eq!(links.len(), 2);
        assert!(links.iter().all(|l| l.pk == Some(public)), "TLS and UDP links are both v6 profiles");
    }

    #[tokio::test]
    async fn a_source_that_keeps_missing_is_refused_even_with_a_valid_token() {
        let svc = service();
        let bad = get(&format!("/sub/{}", token_for_key("nope")), "*/*");
        for _ in 0..MAX_FAILED_LOOKUPS {
            assert!(svc.respond(&bad, client()).await.is_none());
        }
        let good = get(&format!("/sub/{}", token_for_key("key-a")), "*/*");
        assert!(svc.respond(&good, client()).await.is_none(), "the budget is spent");
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(svc.respond(&good, other).await.is_some(), "other sources are unaffected");
    }

    #[tokio::test]
    async fn a_key_added_later_is_found() {
        let svc = service();
        assert!(svc.key_for(&token_for_key("key-a")).is_some());
        svc.keys.write().unwrap().insert("key-c".into(), UserMeta { name: None, limit_bytes: None, max_devices: None, expires_at: None, sub_id: None });
        assert_eq!(svc.key_for(&token_for_key("key-c")).as_deref(), Some("key-c"));
        svc.keys.write().unwrap().remove("key-a");
        assert!(svc.key_for(&token_for_key("key-a")).is_none(), "a removed key stops working at once");
    }

    #[tokio::test]
    async fn a_user_with_a_sub_id_is_found_by_it_only() {
        let svc = service();
        let id = ostp_core::subscription::new_sub_id();
        svc.keys.write().unwrap().get_mut("key-a").unwrap().sub_id = Some(id.clone());
        assert_eq!(svc.key_for(&id).as_deref(), Some("key-a"));
        assert!(svc.key_for(&token_for_key("key-a")).is_none(), "the legacy hash no longer works");
        // A user without one keeps the legacy token.
        assert_eq!(svc.key_for(&token_for_key("key-b")).as_deref(), Some("key-b"));
        let ok = svc.respond(&get(&format!("/sub/{id}"), "*/*"), client()).await.unwrap();
        assert!(ok.starts_with(b"HTTP/1.1 200 OK"));
        assert!(svc.respond(&get(&format!("/sub/{}", token_for_key("key-a")), "*/*"), client()).await.is_none());
    }

    #[tokio::test]
    async fn a_new_sub_id_retires_the_old_one_at_once_and_keeps_the_devices() {
        let svc = service();
        let first = ostp_core::subscription::new_sub_id();
        {
            let mut keys = svc.keys.write().unwrap();
            let m = keys.get_mut("key-a").unwrap();
            m.sub_id = Some(first.clone());
            m.max_devices = Some(1);
        }
        let hwid = "0123456789abcdef0123456789abcdef";
        let r = svc.respond(&get_with_device(&format!("/sub/{first}"), Some(hwid)), client()).await.unwrap();
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        assert_eq!(svc.devices.list(&token_for_key("key-a")).len(), 1, "devices are recorded per key");

        let second = ostp_core::subscription::new_sub_id();
        svc.keys.write().unwrap().get_mut("key-a").unwrap().sub_id = Some(second.clone());
        assert!(svc.key_for(&first).is_none(), "the old id is refused even while the index still holds it");
        // The index was built under a second ago: force the rebuild a later miss would do.
        svc.lookups.index.lock().unwrap().built = None;
        assert_eq!(svc.key_for(&second).as_deref(), Some("key-a"));
        // The same device passes on the new link; the slot was not lost or doubled.
        let r = svc.respond(&get_with_device(&format!("/sub/{second}"), Some(hwid)), client()).await.unwrap();
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let other = "fedcba9876543210fedcba9876543210";
        let r = svc.respond(&get_with_device(&format!("/sub/{second}"), Some(other)), client()).await.unwrap();
        assert!(r.starts_with(b"HTTP/1.1 403"), "the limit still counts the first device");
    }

    #[tokio::test]
    async fn json_form_carries_usage() {
        let svc = service();
        let path = format!("/sub/{}?format=json", token_for_key("key-a"));
        let resp = String::from_utf8(svc.respond(&get(&path, "*/*"), client()).await.unwrap()).unwrap();
        assert!(resp.contains("Content-Type: application/json"));
        let doc = SubscriptionDoc::parse(resp.splitn(2, "\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(doc.usage, Some(SubscriptionUsage { used_bytes: 42, limit_bytes: Some(1000) }));
        assert_eq!(doc.update_interval_hours, 6);
    }

    #[tokio::test]
    async fn unknown_tokens_and_other_requests_are_refused() {
        let svc = service();
        assert!(svc.respond(&get(&format!("/sub/{}", token_for_key("nope")), "*/*"), client()).await.is_none());
        assert!(svc.respond(&get("/sub/key-a", "*/*"), client()).await.is_none());
        assert!(svc.respond(&get(&format!("/other/{}", token_for_key("key-a")), "*/*"), client()).await.is_none());
        let post = format!("POST /sub/{} HTTP/1.1\r\n\r\n", token_for_key("key-a"));
        assert!(svc.respond(post.as_bytes(), client()).await.is_none());
    }

    #[tokio::test]
    async fn include_filters_link_kinds() {
        let mut svc = service();
        svc.settings.include_udp = false;
        let doc = svc.document("key-b").await;
        assert_eq!(doc.links.len(), 1);
        assert!(doc.links[0].contains("tls=1"));
        assert_eq!(doc.usage, None);

        svc.settings.include_tls = false;
        svc.settings.include_wss = true;
        let doc = svc.document("key-b").await;
        assert_eq!(doc.links.len(), 1);
        let link = ShareLink::parse(&doc.links[0]).unwrap();
        assert_eq!(link.transport, LinkTransport::Ws);
        assert!(link.tls);
    }

    #[tokio::test]
    async fn a_browser_gets_the_page_and_apps_do_not() {
        let svc = service();
        let path = format!("/sub/{}", token_for_key("key-a"));
        let browser = format!(
            "GET {path} HTTP/1.1\r\nHost: vpn.example.com\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Language: ru-RU,ru;q=0.9\r\n\r\n"
        );
        let resp = String::from_utf8(svc.respond(browser.as_bytes(), client()).await.unwrap()).unwrap();
        assert!(resp.contains("Content-Type: text/html"));
        assert!(resp.contains("Content-Security-Policy: default-src 'none'"));
        assert!(resp.contains("X-Robots-Tag: noindex"));
        let body = resp.splitn(2, "\r\n\r\n").nth(1).unwrap();
        assert!(body.contains("<html lang=\"ru\">"));
        let want = format!("value=\"https://vpn.example.com/sub/{}\"", token_for_key("key-a"));
        assert!(body.contains(&want), "{want} not in: {}", body.lines().find(|l| l.contains("sub-url")).unwrap_or("<no sub-url line>"));
        assert!(body.contains("<svg"));
        assert!(body.contains("github.com/ospab/ostp"));
        assert!(body.contains("из 1000 B") || body.contains("из 1000"));
        assert!(!body.contains("{{"), "every placeholder is filled");

        // Apps and subscription managers keep getting links.
        let app = format!("GET {path} HTTP/1.1\r\nAccept: */*\r\n\r\n");
        let resp = String::from_utf8(svc.respond(app.as_bytes(), client()).await.unwrap()).unwrap();
        assert!(resp.contains("Content-Type: text/plain"));
        let json = format!("GET {path} HTTP/1.1\r\nAccept: application/json, text/html\r\n\r\n");
        let resp = String::from_utf8(svc.respond(json.as_bytes(), client()).await.unwrap()).unwrap();
        assert!(resp.contains("Content-Type: application/json"));
    }

    #[test]
    fn language_follows_accept_language_priorities() {
        assert!(prefers_russian("ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"));
        assert!(!prefers_russian("en-US,en;q=0.9,ru;q=0.8"));
        assert!(prefers_russian("uk-UA,uk;q=0.9,ru;q=0.8,en;q=0.7"));
        assert!(prefers_russian("en;q=0.5, ru;q=0.9"));
        assert!(!prefers_russian("de-DE,de;q=0.9"));
        assert!(!prefers_russian(""));
        assert!(!prefers_russian("ru;q=0, en"));
    }

    #[test]
    fn page_escapes_the_title() {
        assert_eq!(html_escape("<b>\"x\"</b>"), "&lt;b&gt;&quot;x&quot;&lt;/b&gt;");
    }

    #[test]
    fn header_text_is_ascii_safe() {
        assert_eq!(header_text("vpn"), "vpn");
        assert!(header_text("впн").starts_with("base64:"));
    }
}
