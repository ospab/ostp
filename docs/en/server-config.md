# Server configuration

Applies to OSTP 0.5.0.

This page lists every field of the server's `config.json`. The same file is read by the `ostp` daemon, the `ostp manage` commands, the web panel and `ostp check`. OSTP server = the `ostp` binary in server mode.

## Where the file is

- `ostp` takes `--config PATH`. Without it the path is `/etc/ostp/config.json` on Linux, macOS, FreeBSD and other Unix systems, and `config.json` in the current directory on Windows. `ostp init server` writes this file.
- The file is JSON. `//` line comments and `/* ... */` block comments are allowed. Unknown keys are ignored; a key with a wrong type or a bad value makes `ostp check` and `ostp` fail.
- `mode` is `"server"`. It selects the server configuration shape. The other values are `"client"` and `"relay"` (see [Relay mode](#relay-mode)).
- `config_version` is an integer, the schema version this file was written for. Current version: `6`. A file without it loads as an older version. Nothing upgrades the file by itself; `ostp migrate` rewrites it, `ostp migrate --dry-run` shows what would change.

`ostp check` validates the file and prints a summary. `ostp` re-reads parts of the file on the fly (see [What takes effect without a restart](#what-takes-effect-without-a-restart)).

## What the server reads at start

Everything below is read once at start, except the fields listed in [What takes effect without a restart](#what-takes-effect-without-a-restart).

## Full example

A server config with every section filled in. Fields you leave out take the defaults listed under each field. Secret values are examples; replace them.

```json
{
  // OSTP Server Configuration
  "mode": "server",
  "config_version": 6,

  "listen": ["0.0.0.0:50000", "[::]:50000"],
  "bind_ip": null,

  // Real servers list access keys in the shape below. `access_key` is a secret.
  "access_keys": [
    {
      "access_key": "3f8a… (64 hex characters from `ostp key gen` or `ostp init`)",
      "name": "alice",
      "limit_bytes": null,
      "max_devices": null,
      "expires_at": null,
      "sub_id": "0123456789abcdef0123456789abcdef"
    }
  ],

  "debug": false,
  "log": { "privacy": "normal" },

  "outbound": {
    "enabled": false,
    "protocol": "socks5",
    "address": "127.0.0.1",
    "port": 9050,
    "username": "",
    "password": "",
    "default_action": "proxy",
    "rules": [
      {
        "domain_suffix": [".onion"],
        "ip_cidr": [],
        "protocol": null,
        "action": "proxy",
        "send_from": null
      }
    ]
  },

  "api": {
    "enabled": false,
    "bind": "127.0.0.1:9090",
    "token": "",
    "webpath": "",
    "username": "",
    "password_hash": ""
  },

  "fallback": {
    "enabled": false,
    "listen": "0.0.0.0:443",
    "target": "127.0.0.1:8080"
  },

  "transport": null,

  "domain": "vpn.example.com",

  "tls": {
    "enabled": false,
    "frontend": "builtin",
    "ws_path": "/Xk3pQ9aZr2m8fV0aW3q",
    "cert": "acme",
    "cert_path": null,
    "key_path": null,
    "acme": {
      "email": "ops@example.com",
      "staging": false,
      "directory": null,
      "responder": "127.0.0.1:50080",
      "renew_days_before": null
    },
    "https_listen": ["0.0.0.0:443"],
    "http_listen": ["0.0.0.0:80"],
    "public_port": 443,
    "reload_command": null
  },

  "subscription": {
    "enabled": false,
    "path": "/sub",
    "name": null,
    "update_interval_hours": 12,
    "include": ["tls", "udp"]
  },

  "dns": {
    "enabled": false,
    "intercept_all_port53": false,
    "upstreams": ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"],
    "upstream_mode": "fallback",
    "cache_size": 10000,
    "cache_min_ttl": 60,
    "cache_max_ttl": 86400,
    "blocking_mode": "nxdomain",
    "blocked_ttl": 300,
    "lists": [
      { "name": "AdGuard DNS filter", "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "enabled": true }
    ],
    "allowlists": [],
    "update_interval_hours": 24,
    "user_rules": [],
    "rewrites": [],
    "safe_search": false,
    "block_doh_bypass": true,
    "blocked_services": [],
    "query_log_size": 1000
  },

  "overnet": {
    "enabled": false,
    "entry": true,
    "gateway": "127.0.0.1:9150",
    "exit": false,
    "exit_listen": "127.0.0.1:9151"
  },

  "warp": {
    "enabled": false,
    "mode": "rules",
    "listen": "127.0.0.1:40000",
    "endpoint": ""
  },

  "local_access": false,

  "protocol": {
    "server_key": "… (43 base64url characters; a secret)",
    "accept_v5": true
  },

  "server_info": {
    "name": "Example VPN",
    "location": "Frankfurt",
    "contact": "ops@example.com",
    "about": "Markdown text about this server."
  }
}
```

## Top-level fields

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `mode` | `"server"` | required | Selects this configuration shape. |
| `listen` | string or array of strings | required | Addresses the server listens on, `host:port`. `"0.0.0.0:50000"`, `"[::]:50000"`, `["0.0.0.0:50000", "[::]:50000"]`. The same port takes UDP and TCP (UoT); TLS uses the address in `tls.https_listen`. The first entry is used in share links when no `domain` is set. Change it when you need another port or address family, then restart. `ostp check` fails on a bad address. |
| `bind_ip` | string (IP address) or `null` | `null` | Source address for connections the server opens outward. Set it on a machine with several addresses to pick the exit address. Per-rule `outbound.rules[].send_from` overrides it for matching traffic. Not validated by `ostp check`; an address that does not exist makes outgoing connections fail. |
| `access_keys` | array | required, at least one entry | Users. See [access_keys](#access_keys). |
| `debug` | boolean or `null` | `null` (= `false`) | Legacy switch. `true` means log everything (same as `log.privacy = "debug"`). An explicit `log.privacy` wins over it. `ostp log privacy debug` writes `log.privacy`. |
| `log` | object or `null` | `null` | `{ "privacy": ... }`. See [log](#log). |
| `outbound` | object or `null` | `null` (nothing goes through a proxy; connections leave directly) | Upstream proxy for the server's own outgoing connections. See [outbound](#outbound). |
| `api` | object or `null` | `null` | Web panel and management API. See [api](#api). |
| `fallback` | object or `null` | `null` | What non-OSTP traffic is answered. See [fallback](#fallback). |
| `transport` | object or `null` | `null` | Accepted for compatibility, then ignored. Nothing reads it in server mode. Carrier settings are not a server setting; see `tls` and `protocol`. |
| `domain` | string or `null` | `null` | Public domain name, no scheme, no port, no path, no spaces, must contain a dot; letters, digits and `-` per label; `ostp check` rejects anything else. Put into share links, used for the TLS certificate (`tls.cert = "acme"`), as the subscription host, and as `http` Host for clients. Empty string = not set. |
| `tls` | object or `null` | `null` | HTTPS carrier (OSTP over TLS on 443). See [tls](#tls). |
| `subscription` | object or `null` | `null` | Per-user subscription links. See [subscription](#subscription). |
| `dns` | object or `null` | `null` | Filtering DNS resolver for clients. See [dns](#dns). |
| `overnet` | object or `null` | `null` | `.ov` sites through a local overnet process. See [overnet](#overnet). |
| `warp` | object or `null` | `null` | Cloudflare WARP as the server's exit. See [warp](#warp). |
| `local_access` | boolean | `false` | `true`: clients may also reach this machine's own services (beyond panel and DNS) and private networks behind it. `false`: only the internet. Cloud metadata addresses stay closed either way. Change it when you want a router or LAN access; restart. |
| `protocol` | object or `null` | `null` | Wire protocol. See [protocol](#protocol). |
| `server_info` | object or `null` | `null` | Operator info sent to clients inside the tunnel. See [server_info](#server_info). Read by `ostp-server` straight from the JSON; `ostp check` does not validate it. |
| `config_version` | integer or `null` | `null` | Schema version. Currently `6`. `ostp migrate` uses it. |

## access_keys

Array; `ostp check` fails when empty. Each entry is either:

- a bare string `"access_key"`, or
- an object with `access_key` (non-empty string, required, a secret; generated keys are 32 random bytes, 64 hex characters), and optional:
  - `name` — display name for the panel and `ostp manage`, `null` by default;
  - `limit_bytes` — traffic limit in bytes for this key, `null` = no limit. Counts up+down, carried across restarts;
  - `max_devices` — how many devices a subscription may serve at once for this key (by HWID), `null` = no limit. Only meaningful with `subscription.enabled`;
  - `expires_at` — Unix time in seconds (UTC); after it the key stops working; `null` = never. The `ostp manage` commands accept `YYYY-MM-DD`, `<N>d`, `never`;
  - `sub_id` — subscription URL token, 32 lowercase hex characters; `null` = the legacy token, a hash of `access_key`. `ostp check` rejects a `sub_id` of another shape and a `sub_id` given to two users. `ostp manage user-set <user> --new-sub-id` replaces it. `sub_id` appears in the subscription URL; `access_key` never does.

A key that appears twice is one user. `access_key` values are hot-reloaded. Traffic for a key that disappears from the file is forgotten.

## log

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `privacy` | `"strict"` \| `"normal"` \| `"debug"` | `"normal"` | What log lines may say. See below. `ostp log privacy [strict\|normal\|debug]`. |

- `normal`: no destinations (hosts, ports, SNI, DNS names, relay targets) in any log; client addresses are cut to `/24` (IPv4) or `/48` (IPv6); error texts are reduced to their kind.
- `strict`: like `normal`, plus a client address becomes a tag `peer-XXXXXXXX`, an HMAC-SHA256 keyed by a random salt made fresh each UTC day and kept in memory only. Same client, same tag for the day; nothing links two days.
- `debug`: everything in full, like the old `debug: true`. Only on request. `debug: true` without `log.privacy` means `debug`.

## outbound

Optional object; when `null`, connections leave the server directly (still using `bind_ip`). When `enabled` is `false`, everything leaves directly. When `enabled` is `true`, connections are routed per `rules` and `default_action`.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean | required inside the section | `false` = bypass the proxy. |
| `protocol` | string | required | `"socks5"` or `"http"`, case-insensitive. `http` = HTTP CONNECT upstream. An unknown protocol string never silently sends traffic directly; the connection fails. |
| `address` | string | required | Upstream proxy host. |
| `port` | integer 0–65535 | required | Upstream proxy port. |
| `username` | string | `""` | SOCKS5 username. Empty = no authentication. Used only for `socks5`. |
| `password` | string | `""` | SOCKS5 password. |
| `rules` | array | `[]` | Ordered rules. First matching rule wins. A rule with empty `domain_suffix` and empty `ip_cidr` matches everything. |
| `default_action` | string or `null` | `null` = `"proxy"` | `"proxy"`, `"direct"`, `"block"`. Unknown value = `"proxy"`. With `enabled` and no `default_action`, `ostp check` prints a warning: everything not matched by a rule goes through the proxy. |

Rule object:

| Field | Type | Default | What it does |
|---|---|---|---|
| `domain_suffix` | array of strings | `[]` | Domain suffixes; `.onion` matches `x.onion`. Matched against the name, also against a name known for an address. |
| `ip_cidr` | array of strings | `[]` | IP networks (`10.0.0.0/8`, `2001:db8::/32`, plain addresses). |
| `protocol` | string or `null` | `null` | `"tcp"` or `"udp"`, case-insensitive; `null`/`""` = both. |
| `action` | `"proxy"` \| `"direct"` \| `"block"` | `"proxy"`; unknown = `"proxy"` | `direct` = leave the server directly; `block` = refuse. |
| `send_from` | string (IP) or `null` | `null` = `bind_ip` | Local source address for this rule only. Works for `proxy`, `direct`. |

SOCKS5 and HTTP upstreams get no destination for blocked rules; `block` stops before connecting. `protocol` and `domain_suffix`/`ip_cidr` combine.

## api

Web panel + REST management API, off by default. Enabling it also serves the panel on the HTTPS site when `tls.frontend` is `builtin`, under `webpath`, and panel pages are proxied to `bind`.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean or `null` | `null` (= `false`) | `ostp panel enable`. |
| `bind` | string or `null` | `"127.0.0.1:9090"` | Where the API listens. `0.0.0.0` exposes it; then use `webpath`, `token`, and `username`/`password_hash`. `ostp panel set --bind`. |
| `token` | string or `null` | `null` (= `""`) | Static API token. `ostp panel token`. Kept separate from `access_keys`. |
| `webpath` | string or `null` | `null` (= `""`, panel at `/panel`) | Secret URL prefix. `ostp panel set --webpath`. A panel without a secret webpath is not served on the HTTPS site. |
| `username` | string or `null` | `null` (= `""`) | Panel login name. `ostp panel passwd`. |
| `password_hash` | string or `null` | `null` (= `""`) | Panel password, stored hashed. `pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>`, 300 000 iterations; made by `ostp panel passwd` or `ostp hash-password`. A bare 64-hex-character SHA-256 digest from before 0.4.7 is still accepted at sign-in. |

## fallback

Anti-probing. Every TCP listener (`listen`, `tls.https_listen`, `tls.http_listen`, `fallback.listen`) looks at the first bytes. What is not an OSTP client, not an OSTP HTTP upgrade, not a subscription request, not a panel request is treated as an ordinary web server: with `fallback.enabled`, HTTP and TLS traffic is spliced to `target`, otherwise a plain 404 is returned. Nothing is said about OSTP.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean or `null` | `null` (= `false`) | `fallback` also adds `listen` as one more sniffing listener and splices non-OSTP traffic to `target`. |
| `listen` | string or `null` | `"0.0.0.0:443"` | Extra TCP address. `ostp check` does not check collisions; a failed bind stops the server. |
| `target` | string or `null` | `"127.0.0.1:8080"` | `host:port` of a real web server (nginx, caddy, anything). Connection timeout 8 s; idle timeout 120 s. |

## tls

HTTPS carrier: real TLS on a real domain, terminated by OSTP itself (`builtin`) or by a local web server (`nginx`, `apache`, `caddy`) that forwards the secret `ws_path`. Only read when `enabled` is `true`. `ostp check` validates it. `ostp cert issue` sets it up (`cert` `acme` by default).

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean or `null` | `null` (= `false`) | `fallback` independent. |
| `frontend` | `"builtin"` \| `"nginx"` \| `"apache"` \| `"caddy"` | `"builtin"` | `builtin`: OSTP listens on `https_listen`/`http_listen`. Otherwise a web server on 443 forwards `ws_path` to OSTP's TCP `listen`, serves `/.well-known/acme-challenge` (for `cert = "acme"` with a non-caddy frontend) to `acme.responder`, and everything else to `fallback.target`. |
| `ws_path` | string | required when `enabled` | Secret HTTP-upgrade path. Starts with `/`, at least 8 characters after it, no `?`, `#`, space; not under `/.well-known/`; not under `/<api.webpath>`; no overlap with `subscription.path`. Client `carrier.ws_path` must match. For `frontend = "builtin"`, `ostp` does not put it in share links, but the server still requires it. |
| `cert` | `"acme"` \| `"manual"` \| `"none"` | `"acme"` | `acme`: Let's Encrypt. `manual`: `cert_path`+`key_path`. `none`: no certificate by OSTP (caddy manages its own; `frontend = "caddy"` forces `none`). |
| `cert_path` | string or `null` | `<config_dir>/certs/<domain>/fullchain.pem` | PEM chain, `manual`. `<config_dir>` = directory of `config.json`. |
| `key_path` | string or `null` | `<config_dir>/certs/<domain>/privkey.pem` | PEM private key, `manual`. `cert = "manual"` requires both. |
| `acme` | object or `null` | `null` | Let's Encrypt. Requires `domain` when `cert = "acme"`. |
| `acme.email` | string or `null` | `null` | Account email. |
| `acme.staging` | boolean or `null` | `null` (= `false`) | Let's Encrypt staging environment. |
| `acme.directory` | string or `null` | `null` | Another ACME directory URL. |
| `acme.responder` | string or `null` | `"127.0.0.1:50080"` | Local HTTP-01 responder a web-server frontend proxies `/.well-known/acme-challenge` to. |
| `acme.renew_days_before` | integer or `null` | `null` | Renew N days before expiry. |
| `https_listen` | string or array of strings or `null` | `["0.0.0.0:443"]` | `builtin` only: TLS listen addresses. |
| `http_listen` | string or array of strings or `null` | `["0.0.0.0:80"]` | `builtin` only: plain HTTP listener (ACME challenges, redirects, same sniffing). |
| `public_port` | integer 0–65535 or `null` | `443` | Port put into share links and subscriptions. Set when a proxy in front listens on another port. |
| `reload_command` | string or `null` | `null` | Shell command run after a renewal (non-caddy frontend picks up new files). |

## subscription

Per-user HTTPS URL `https://<domain>[:port]<path>/<token>` returning that user's current links, so clients follow server changes without a new link. Only served over the TLS carrier, only for `GET` with `via_tls` or a trusted local proxy, token never over plain HTTP. Requires `tls.enabled`, `domain`, and a working certificate; otherwise `ostp check` fails / subscriptions are off.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean or `null` | `null` (= `false`) | `ostp sub enable`. |
| `path` | string or `null` | `"/sub"` | URL prefix. Must start with `/`, length ≥ 2, only letters, digits, `/`, `-`, `_`, `.`, `~`, no `//`, not under `/.well-known`, no overlap with `tls.ws_path` or `/<api.webpath>`. |
| `name` | string or `null` | `null` = `domain`, else `"OSTP"` | Title shown in apps. |
| `update_interval_hours` | integer or `null` | `null` (= `12`) | Suggested refetch interval, clamped 1..=720. |
| `include` | array of strings or `null` | `null` = `["tls", "udp"]` | Link kinds to hand out: `"tls"`, `"udp"`. `ostp check` rejects other values and an empty list. |

## dns

Filtering resolver. Only read when `dns` is present; `dns.enabled` `false` still forwards port-53 queries unfiltered (so they don't leave from the server's address). The section is `ostp_dns::DnsSettings`. `ostp dns ...` edits it. `ostp check` validates upstreams, rewrites, `blocked_services`, `cache_min_ttl ≤ cache_max_ttl`, and `upstreams` non-empty when `enabled`. Requires no restart; see reloading.

Serves only what clients send inside the tunnel; never reachable from the internet. Clients must resolve through it: `tun.dns`, share-link `dnsall`, or `dns` (in the link `dnsall=true` is declared).

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean | `false` | Filtering on. |
| `intercept_all_port53` | boolean | `false` | Answer every port-53 query in the tunnel whichever resolver it was sent to, instead of only queries to the server itself. With `enabled` also `block_doh_bypass`. Takes the resolver choice from users; declared in links (`dnsall`). |
| `upstreams` | array of strings | `["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"]` | `"https://host/dns-query"` (DoH), `"tls://host"` (DoT), `"tcp://ip:53"`, `"udp://ip:53"`, bare IP. Non-empty when `enabled`. |
| `upstream_mode` | `"fallback"` \| `"parallel"` | `"fallback"` | `fallback`: in order, next on failure. `parallel`: all at once, first answer wins. |
| `cache_size` | integer | `10000` | Cached answers; `0` off. |
| `cache_min_ttl` | integer (seconds) | `60` | Lower bound for cached TTLs. |
| `cache_max_ttl` | integer (seconds) | `86400` | Upper bound; must be ≥ `cache_min_ttl`. |
| `blocking_mode` | `"nxdomain"` \| `"null_ip"` \| `"refused"` | `"nxdomain"` | Answer for blocked names: name does not exist / `0.0.0.0`+`::` / REFUSED. |
| `blocked_ttl` | integer (seconds) | `300` | TTL on blocked answers. |
| `lists` | array of `{name, url, enabled}` | one enabled `AdGuard DNS filter` | Block lists, adblock or hosts syntax. `enabled` `true` default. `ostp dns list`. |
| `allowlists` | array of `{name, url, enabled}` | `[]` | Names in them are never blocked. |
| `update_interval_hours` | integer | `24` | List download interval. |
| `user_rules` | array of strings | `[]` | `"||ads.example^"`, `"@@||good.example^"`, `"0.0.0.0 bad.example"`, `"1.2.3.4 host.lan"`. |
| `rewrites` | array of `{domain, answer}` | `[]` | `domain` `x.org`, `*.x.org`; `answer` IPv4/IPv6 or a name (CNAME). |
| `safe_search` | boolean | `false` | Force safe search on Google, YouTube, Bing, DuckDuckGo, Yandex. |
| `block_doh_bypass` | boolean | `true` | Stop browsers bypassing this resolver with their own DoH. Applies only together with `intercept_all_port53`. |
| `blocked_services` | array of strings | `[]` | Service ids (`ostp dns service list`). |
| `query_log_size` | integer | `1000` | Recent queries kept for the panel. |

Older names from before 0.4.6 are still read and folded in: `doh_upstream`, `adblock_urls`, `custom_domains`, `local_port` (`local_port` is dropped). Not written back.

## overnet

`.ov` sites for this server's clients (entry) and clearnet egress for a local overnet node (exit). overnet itself is a separate process (github.com/ospab/overnet) talking to OSTP over local SOCKS5; `ostp overnet install`. OSTP protocol unchanged. `ostp check` validates `gateway`, `exit_listen`. Without `overnet`, `.ov` names are refused, not leaked. Requires restart; hot reload does not cover it.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean | `false` | Section active. |
| `entry` | boolean | `true` | Clients reach `.ov` through this server; `.ov` never reaches DNS upstreams or the internet. |
| `gateway` | string (ip:port) | `"127.0.0.1:9150"` | SOCKS5 address of the local overnet gateway. |
| `exit` | boolean | `false` | Offer a SOCKS5 listener on loopback for the local overnet node's clearnet traffic (same route as client traffic: outbound, `bind_ip`, DNS filtering). Off: an exit answers for what leaves it. |
| `exit_listen` | string (ip:port, loopback only) | `"127.0.0.1:9151"` | No authentication, so loopback only; `ostp check` rejects non-loopback. |

## warp

Cloudflare WARP as the server's exit: OSTP runs a WireGuard client to Cloudflare inside the process and reaches it through a local SOCKS5 proxy, then points `outbound` at it. Registration (`ostp warp register --accept-terms`) writes `warp.json` next to `config.json`; the section below only says what to use. Requires restart.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enabled` | boolean | `false` | `ostp warp enable`. |
| `mode` | `"all"` \| `"rules"` | `"rules"` | `all`: everything the server opens outwards goes through WARP (outbound rewritten: socks5 to `listen`, `default_action = "proxy"`, no rules). `rules`: only what `outbound` rules send to the proxy goes through WARP (proxy replaced by `listen`, `default_action = "direct"`). Unknown value rejected. |
| `listen` | string (ip:port, loopback only) | `"127.0.0.1:40000"` | Local SOCKS5 without a password; loopback only; fixed port. |
| `endpoint` | string | `""` | `host:port` of Cloudflare's endpoint replacing the one registration gave; empty = registered one. |

## rooms

Private IPv4 networks between chosen users of this server: friends and a game one of them hosts, a LAN party. Whole IP packets (TCP, UDP, ICMP) go between members inside the tunnels. Off unless the section lists a room or `user_rooms` is on: without them the server has no rooms and treats the room network like any other address. Nothing opens a port. The section is re-read with the config every 5 seconds (hot reload) and `ostp check` validates it. How it works: [server.md](server.md#rooms-a-private-network-between-users); `ostp rooms` edits it.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `subnet` | string | `"10.88.0.0/16"` | The room network, `a.b.c.d/p`, p from 8 to 24, inside a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10) and not containing 10.1.0.1 (the server's own address in the tunnel). Every member gets one address in it. While rooms are on, no client connection can leave this server for an address in it, `local_access` or not, and a packet leaves a room only for a member of the same room. Change it only when it collides with a network your members use. |
| `list` | array of rooms | `[]` | The owner's rooms (below). |
| `user_rooms` | bool | `false` | Any client with a valid key may make rooms (name, password, listed or hidden), list them, join with a password, and manage the ones it made. Turning it off removes the rooms users made, after telling their members. |
| `banned` | array of strings | `[]` | Users (`name` or `sub_id`) who may do nothing with rooms: no list, no join, no make; the apps do not show the Rooms button; a member is taken out on the next reload and the others see it leave. `ostp rooms ban USER`. |
| `limits` | object | see below | The limits of rooms made by users, and of all room traffic. |

A room of the owner:

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `name` | string | required | 1 to 32 letters, digits, space, `-`, `_`, `.`; unique, not case sensitive. What a client gives to join. |
| `members` | array of strings | `[]` | Who may join without a password: the `name` or the `sub_id` of a user in `access_keys`. An entry that matches no user, or more than one, is skipped with a warning in the log (in `strict` log mode only a count). |
| `password` | string | absent | A salted PBKDF2 hash (`ostp rooms password ROOM`, never the password): any client with a valid key that knows the password may join, next to the members. |
| `listed` | bool | `false` | The room is in every user's list. Off: only its members, and those who know its name, find it. |
| `ports` | array of strings | `[]` | The port filter. Empty: everything passes (all protocols and ports, ICMP included). Otherwise `udp/34197`, `tcp/25565`, `icmp` (at most 32): a TCP or UDP packet passes when its source or destination port is listed (the answer of a service has its port as the source), an ICMP one when `icmp` is listed; everything else, and IP fragments, is dropped. |

`limits` (every one has a default; the values are checked at start and by `ostp check`):

| Field | Default | What it limits |
|---|---|---|
| `min_password` | `8` | Shortest password of a room a user makes, characters. |
| `max_rooms_per_key` | `3` | Rooms one key may have made at once. |
| `max_members` | `16` | Members of one room. |
| `max_rooms` | `100` | Rooms users made, on the server. |
| `join_attempts_per_minute` | `5` | Wrong joins (and creations) per minute, per key and per room name, before a lockout. |
| `lockout_seconds` | `60` | The first lockout; it doubles with every repeat, at most an hour; a quiet hour forgives it. |
| `idle_ttl_hours` | `24` | A room a user made with nobody connected for this long is deleted. The owner's rooms are never deleted. |
| `packets_per_second` | `2000` | Room packets per second one member may send (a burst of one second's worth). |
| `bytes_per_second` | `4194304` | Room bytes per second one member may send. |
| `password_iterations` | `300000` | PBKDF2-HMAC-SHA256 iterations for new room passwords (the same as the panel's); the cost is kept in each hash. |

A packet is at most 1400 bytes (the room MTU). Rooms made by users, their members' display names and addresses, and the hashes of their passwords are kept in `rooms.json` next to `config.json`; it is read at start and rewritten on every change.

```jsonc
"rooms": {
  "subnet": "10.88.0.0/16",
  "user_rooms": true,
  "banned": ["mallory"],
  "limits": { "max_members": 8 },
  "list": [
    { "name": "factorio", "members": ["alice", "bob"], "ports": ["udp/34197"] },
    { "name": "lan party", "password": "pbkdf2-sha256$300000$...", "listed": true }
  ]
}
```

A member's address in the owner's rooms is a hash of the room's name and the entry as written, so it stays the same across restarts and when other rooms or members change; a member who joined with a password, or a member of a room a user made, keeps the address it was given.

## protocol

Wire protocol. `protocol.server_key` read at start; a change takes a restart. Absent section: v5 only, as in 0.4.x. `ostp check` validates `server_key`. `ostp key server`, `ostp key server new`, `ostp key legacy` edit it; `ostp key status` prints `pk`. Never logged; `Debug` hides it.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `server_key` | string or `null` | `null` | Server's static X25519 private key, base64url, 43 characters. A secret like `access_keys`. With it the server speaks protocol v6 (Noise NKpsk0); public half goes into links as `pk=`. Without it, v5 only. |
| `accept_v5` | boolean | `true` | Keep accepting protocol-v5 clients (older than 0.5.0, links without `pk`) next to v6. Ignored without `server_key`. `ostp key legacy off`. Planned to end in 0.6. |

A server with no `server_key` still accepts v5 clients. A v6 client never falls back to v5. Same port, same `access_keys`.

## server_info

Operator info for clients, inside the tunnel only (`ServerInfo`), never reachable before an authenticated session. Every field optional; `null` section = nothing. One-line fields are trimmed, control characters removed, cut to 128 characters; empty = not set. `about` is Markdown, cut to 8192 bytes, line breaks kept, control characters other than tab/newline dropped. Unknown keys ignored; malformed section ignored. Hot-reloaded.

| Field | Type | Default |
|---|---|---|
| `name` | string or `null` | `null` |
| `location` | string or `null` | `null` |
| `contact` | string or `null` | `null` |
| `about` | string or `null` | `null` |

## What takes effect without a restart

The server re-reads `config.json` every 5 seconds. Only if `mode` is `"server"` and the JSON parses, it re-applies:

- `access_keys` (all fields; keys removed from the file stop working; traffic counters of removed keys are dropped; limits updated);
- `server_info`;
- `rooms` (members who are no longer listed are told and leave their room, the others see the change).

Everything else — `listen`, `bind_ip`, `debug`/`log`, `outbound`, `api`, `fallback`, `tls`, `subscription`, `dns`, `overnet`, `warp`, `local_access`, `protocol`, `domain`, `config_version` — is read at start; change it and restart. The CLI `ostp manage ...` and `ostp panel` commands edit the file under a lock and write it atomically; `access_keys` changes take effect within 5 seconds on a running server, everything else needs `ostp restart`.

## Relay mode

`mode = "relay"`, `ostp init relay`. A relay node in front of an OSTP server. Clients point at the relay; the relay forwards every byte to a fixed upstream OSTP server unchanged. `Client -> relay -> target server`.

**No authentication on the relay.** The relay makes no security decisions: no access keys, no handshake checks, nothing parsed or rewritten. Sessions are authenticated end-to-end by the target server (Noise with a PSK derived from `access_key`); anything that fails is dropped there. The relay holds no keys. It forwards only to one fixed upstream and replies to the recorded client address. UDP response size depends on the upstream. `access_key`, `protocol`, `tls`, `dns`, `outbound`, `api`, `fallback`, `subscription`, `warp`, `overnet`, `local_access`, `server_info` are not read in relay mode.

The relay does bound resource use: at most 4096 concurrent UDP sessions and 4096 concurrent TCP connections; each transport admits 200 new sessions per second with a burst of 200 across all listeners; an idle UDP session is reclaimed after 120 s; upstream resolve timeout 5 s (UDP) / connect timeout 8 s (TCP).

**UDP.** One upstream socket per client `host:port`; the client's datagrams are forwarded verbatim; replies from the upstream go back to that client only. Sessions are isolated by listener and client address. Same listen port as TCP.

**TCP.** Every incoming TCP connection is spliced byte-for-byte to `upstream_tcp`, `TCP_NODELAY` on both sides, no parsing. This carries plain UoT and TLS-on-TCP unchanged (the relay never sees inside TLS; the target's TLS listener terminates it).

**No hot reload.** Config is read at start. Log privacy as `log.privacy`, `debug` as legacy.

```json
{
  "mode": "relay",
  "config_version": 6,
  "listen": "0.0.0.0:50000",
  "upstream_tcp": "TARGET_SERVER_IP:50000",
  "upstream_udp": "TARGET_SERVER_IP:50000",
  "debug": false,
  "log": { "privacy": "normal" }
}
```

| Field | Type | Default | What it does |
|---|---|---|---|
| `listen` | string or array of strings | required | UDP + TCP addresses. |
| `upstream_tcp` | string | required, non-empty | Next hop `host:port` for UoT/TCP. |
| `upstream_udp` | string | required, non-empty | Next hop `host:port` for UDP. |
| `upstream_api_url` | string | `""` | Read, ignored; `ostp check` suggests removing it. |
| `upstream_api_token` | string | `""` | Read, ignored. |
| `sync_interval_secs` | integer | `0` | Read, ignored. |
| `debug` | boolean or `null` | `null` | `log.privacy = "debug"` unless `log.privacy` set. |
| `log` | object or `null` | `null` | `privacy`. |
| `config_version` | integer or `null` | `null` | Schema version. |

## Where files are

Next to `config.json`: `warp.json`, `devices.json`, `<name>.json.bak`, `<name>.json.7.bak`, `<config>.lock`, `<config>.<pid>.xxxxxxxx.tmp`, `certs/<domain>/{fullchain.pem,privkey.pem}`, ACME state, `logs`. See `tls.cert_path`. The `protocol.server_key` lives inside `config.json`, readable by root only.
