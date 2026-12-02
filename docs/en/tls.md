# Domains and TLS

Applies to OSTP 0.5.0.

OSTP can be bound to a domain name and reached over real HTTPS on port 443, with a Let's Encrypt certificate that renews itself. This is optional: plain UDP and UoT on the server's own port (50000 by default) keep working exactly as before.

This is not protocol mimicry. The server has a real certificate for a real domain and terminates real TLS, so what an observer sees is an ordinary HTTPS site. The OSTP stream travels inside that TLS unchanged. To an active prober that isn't a client, the domain looks like a web server that returns 404 (or your own site, if a fallback target is configured).

## What goes over the wire

**OSTP terminates TLS itself** (no web server on the machine, or a client connecting to the OSTP port directly):

```
TCP → TLS 1.3 (certificate for vpn.example.com)
        └─ [u16 length][OSTP datagram] [u16 length][OSTP datagram] …
```

**A web server (nginx / apache / caddy) owns 443:**

```
client ──TLS──► nginx :443 ──loopback TCP──► OSTP 127.0.0.1:50000

inside TLS:
  GET /<secret path> HTTP/1.1          Upgrade: websocket, Connection: Upgrade
  ◄ HTTP/1.1 101 Switching Protocols   (answered by OSTP, relayed by nginx)
  [u16 length][OSTP datagram] …        the same UoT frames as above
```

Only the handshake is WebSocket-shaped, because that is what makes the web server turn a request into a byte tunnel. After the `101` there is no WebSocket framing, just UoT frames. This works through nginx, apache and caddy, which relay bytes blindly after `101`. It does **not** work through CDNs that inspect WebSocket frames.

What an observer sees either way: a TLS handshake with `SNI=vpn.example.com` and `ALPN=http/1.1`, then encrypted records. TLS hides the contents; it does not hide the size and timing of the traffic.

## How the server tells connections apart

Every OSTP TCP listener looks at the first byte of a new connection:

| First byte | Meaning | Handling |
|---|---|---|
| `0x00`–`0x05` | raw UoT (high byte of a frame length ≤ 1535) | UoT, as before |
| `0x16` | TLS ClientHello | TLS with the server's certificate, then classified again |
| `A`–`Z` | HTTP request | `GET <ws_path>` with a valid upgrade → `101` + UoT; anything else → decoy |
| other | anything else | handed to the UoT reader, exactly as before |

The decoy is a bare `404`. If `fallback.enabled` is set, it is instead spliced to `fallback.target`, a real site. Classification has a 10 s deadline and an 8 KiB header limit.

The secret path is compared in constant time. A request for the right path with wrong headers gets the same decoy as any other request.

Connections from loopback are treated as a local web server. Their per-client limit (10 new connections per 10 s) is applied to `X-Real-IP` / `X-Forwarded-For`. Those headers are ignored from any other peer.

## Setting it up

On the server, as root:

```bash
ostp cert issue
```

It asks for:

1. **The domain.** Its A/AAAA record must point at this server. The command checks this and warns on a mismatch.
2. **Who serves 443.** It looks for nginx, apache and caddy:
   - **Found one:** after an explicit yes, it adds a site for the domain.
     - **What goes in:** the secret path is upgraded and proxied to OSTP, `/<webpath>/` reaches the panel (when enabled), and `/.well-known/acme-challenge/` goes to OSTP's ACME responder on `127.0.0.1:50080`. Everything else gets a 404.
     - **How it's applied:** the change is backed up, checked with the server's own config test (`nginx -t`, `apachectl configtest`, `caddy validate`) and reloaded. If either step fails, it is rolled back and the web server is left as it was.
   - **None found:** OSTP itself listens on **443** (TLS only: OSTP, the panel under `/<webpath>/`, 404 otherwise) and **80** (ACME challenges, and a redirect to https for everything else).
3. **The certificate:**
   - **caddy:** keeps issuing and renewing its own certificate; OSTP does not touch it.
   - **nginx, apache, or OSTP's own 443:** Let's Encrypt over HTTP-01. You give an optional contact email, accept the Subscriber Agreement, and can choose the staging CA for a first try. To use your own certificate instead, pass `--cert-path/--key-path`.

Then it issues the certificate, prints the share links and offers to restart the service. Non-interactive:

```bash
ostp cert issue --domain vpn.example.com --email admin@example.com --agree-tos --frontend auto --yes
```

The setup wizard (`ostp setup`, server modes) offers the same step at the end.

| Command | What it does |
|---|---|
| `ostp cert status` | domain, frontend, issuer, expiry, next renewal |
| `ostp cert renew [--force]` | renew now; `--force` also when it is not due yet |
| `ostp links` | per key: the TLS link on the domain and the UDP link |
| `ostp uninstall` | also removes the site it added to nginx/apache/caddy |

Ports: open **443/tcp** (and **80/tcp** for Let's Encrypt) in the firewall. `ostp` never changes firewall rules itself.

## Renewal

When `tls.cert` is `"acme"`, the running service keeps the certificate valid.

It issues immediately when:
- there is no certificate yet, or only the self-signed placeholder;
- the certificate is a staging one while config says production, or the other way round;
- the certificate does not name the domain.

Otherwise it renews once a third of the lifetime is left (30 days for a 90-day certificate), or `renew_days_before` days before expiry.

The new certificate is swapped in without a restart. Then `reload_command` runs, so a web-server frontend picks it up.

Failures are logged and retried after 1 h, doubling up to 24 h. Before contacting Let's Encrypt, the server fetches its own challenge URL, so DNS or firewall mistakes fail fast instead of using up Let's Encrypt's failed-validation limit.

Until the first certificate is issued, a self-signed placeholder is served, so TLS and the web server's config test work from the start.

Files live next to the config:
- `certs/<domain>/{fullchain,privkey}.pem` — the key is mode 0600;
- `acme/` — the account, pending challenges, and the lock shared with the CLI.

## Server configuration

```jsonc
"domain": "vpn.example.com",   // used in share links, with or without TLS
"tls": {
  "enabled": true,
  "frontend": "builtin",        // builtin | nginx | apache | caddy
  "ws_path": "/Xk3pQ9aZr2…",     // secret upgrade path (at least 8 characters after "/")
  "cert": "acme",               // acme | manual | none (caddy)
  "cert_path": "…", "key_path": "…",  // default: <config dir>/certs/<domain>/…
  "acme": {
    "email": "admin@example.com",
    "staging": false,
    "directory": null,          // another ACME CA
    "responder": "127.0.0.1:50080",
    "renew_days_before": null
  },
  "https_listen": ["0.0.0.0:443"],  // builtin only
  "http_listen": ["0.0.0.0:80"],    // builtin only
  "public_port": 443,               // port put in share links
  "reload_command": "systemctl reload nginx || nginx -s reload"
}
```

The TLS settings are read at start: restart the service after changing them. `ostp cert issue` offers to. Certificate files are reloaded on their own.

## Clients

Carrier options (UoT only; the `carrier` section of the client config, formerly `transport`, which is still read):

| Field | Meaning |
|---|---|
| `tls` | wrap UoT in TLS |
| `tls_sni` | TLS server name; defaults to the host in the server address |
| `tls_insecure` | accept any certificate. **Testing only**: anyone on the path could impersonate the server |
| `ws_path` | the upgrade path; required when a web server fronts OSTP |

The certificate is checked against the bundled Mozilla root store. This works the same on Android, Windows and minimal Linux.

SNI and `Host` always use the configured name, not the resolved address, including on the NAT64 fallback.

Share links carry the same options: `ostp://KEY@vpn.example.com:443?type=uot&tls=1&path=%2FXk3p…`. See the Share Links page for every parameter. The Android app and the desktop GUI have the same switches in the profile editor, with "don't verify certificate" marked as insecure.

## Subscriptions

With a domain and TLS set up, the server can give every user a subscription URL, `https://vpn.example.com/<path>/<token>`. It returns that user's current links, TLS first, then UDP. Apps re-fetch it periodically, so a new port, path or certificate setting on the server reaches clients without handing out new links.

```jsonc
"subscription": {
  "enabled": true,
  "path": "/k3v9x0q2md",          // URL prefix; "/sub" when absent
  "name": "My VPN",               // title shown in apps; the domain by default
  "update_interval_hours": 12,    // how often apps refresh it
  "include": ["tls", "udp"]       // which links to hand out
}
```

Nothing turns subscriptions on by itself: they have their own command.

```
ostp sub status                       # on or off, settings, what is missing
ostp sub enable [--path /p] [--name "My VPN"] [--interval 12] [--include tls,udp]
ostp sub set --interval 6             # change settings without turning them on or off
ostp sub disable
ostp sub urls [number|name|key]       # users' subscription URLs
```

The path: when `ostp sub enable` turns subscriptions on and the config names no path, it writes a random one, `/` and 10 characters of `[a-z0-9]`, and prints it, so the URL does not tell a scanner where to look. `--path` sets one of your own. A config that already has a path keeps it, `/sub` included, and a config that serves subscriptions without a `path` keeps the default `/sub`: URLs in use never change on their own. `ostp init` writes a random path into a new config.

Each command changes exactly what it names, keeps a copy of the config in `config.json.bak` and restarts a running service to apply it (`--no-restart` skips that). When nginx, apache or caddy holds 443, the subscription path must be forwarded to OSTP. `ostp sub` does not touch the web server on its own: it prints the block to add, and with `--vhost` it rewrites the site OSTP created (config test first, rollback on failure).

`ostp links` and `ostp links qr` print the URL of every key too, and the web panel shows it in the Share dialog.

Opened in a browser, the subscription URL shows a page for a person instead of raw links: what the link is and why not to share it, traffic used, how to connect (get the app, paste the address or scan the QR code), the individual links for manual setup, and a link to the repository. It is in Russian and English, picked from the browser's language. Apps and subscription managers get what they always got.

- The token is the user's `sub_id` in `access_keys`: 32 random lowercase hex characters, unrelated to the access key. New users get one when they are created (`ostp manage user-add`, the panel, bulk create, `ostp key gen --add`, the setup wizards). The key never appears in the URL, so it stays out of web-server logs, but the token still unlocks the links: treat a subscription URL as carefully as a key.
- A new link: `ostp manage user-set WHO --new-sub-id`, or *New subscription link* in the panel's Share dialog (API: `POST /users/{key}/sub-id`). The old link stops working at once; the access key and the user's devices stay as they are.
- Users from before `sub_id` existed have none, and their token is still a hash of the access key, so their links keep working. Such a token cannot be revoked without changing the key, and anyone with the key can compute it. `ostp manage sub-ids` lists these users; `ostp manage sub-ids --assign-missing` gives each a `sub_id` and lists who changed. Their old links then stop working, so hand out the new ones. Nothing assigns them by itself. Once a user has a `sub_id`, only it works.
- Subscriptions are served only inside TLS, or to a local web server (nginx, apache, caddy) that terminated TLS itself. They are never answered in plain HTTP on the OSTP port.
- An unknown token (or a request other than GET/HEAD under the path, or a source that ran out of failed lookups) gets the same decoy as any other path when OSTP serves TLS itself.
- Behind nginx, apache or caddy, OSTP answers such a request with an empty `404`, and the route OSTP writes or prints makes the web server put its own 404 page in its place, so the subscription path answers like any other path on the site: nginx `proxy_intercept_errors on` with `error_page 404` to a location that does `return 404`; Apache `ProxyErrorOverride On 404` in a `<Location>` (Apache before 2.4.47 cannot list codes and replaces every error there, including the device-limit 403 body); Caddy a `handle_response` for status 404 with `error 404`. Only 404 is replaced: the 403 of a valid token reaches the app unchanged. A site written by an older version lacks this; `ostp sub status` says so, and `ostp sub set --vhost` rewrites the OSTP-managed site.
- By default the answer is one link per line. With `Accept: application/json` or `?format=json` it is JSON with the name, update interval, links and traffic usage. The `Profile-Update-Interval`, `Profile-Title` and `Subscription-Userinfo` headers are understood by third-party subscription managers too.

### Device limit

A user can have `max_devices` (in `access_keys`, in the panel's user form, or `ostp manage user-limit WHO --devices N`; 0 removes it). The limit is checked when a subscription is fetched. The app sends a device ID in the headers `x-hwid`, `x-device-os` and `x-device-model` when its owner turned that on; the ID is a hash of the platform's identifier made for this server, so it survives a reinstall, and two servers cannot match it to one person.

- A device the server has seen before always passes; a new one takes a free slot.
- With no free slot the answer is HTTP 403 with JSON `{"error": "device_limit", "message": ...}`.
- A user with a limit whose app sends no ID gets 403 `{"error": "hwid_required", ...}`.
- A user without a limit is not asked for an ID, and a device that sends one is only recorded.
- An unknown token still gets the decoy; the limit is never mentioned to someone without a valid token.

The record is `devices.json` next to the config (mode 0600), keyed by a hash of the access key (the old-style token), never by the key and never by `sub_id`: a new subscription link keeps the user's devices. The panel lists a user's devices in the user form and removes one to free its slot; `ostp manage user-devices WHO` prints them.

The desktop and Android apps and `ostp import` send the ID only when the owner turned it on (*Send a device ID to subscriptions*, or `send_hwid` in the client config; see [integrations.md](integrations.md)).

The limit applies to fetching the subscription. Someone who copies the key from a link into another app is not stopped by it: the handshake does not check the device limit (the server only reports the limit to the client inside the tunnel).

Clients: in the Android app and the desktop GUI, import also takes an `https://` subscription URL (typed, from the clipboard or by QR). The subscription gets a card with usage and an update button, and its profiles are rewritten on every update. CLI: `ostp import https://…/sub/…`.
