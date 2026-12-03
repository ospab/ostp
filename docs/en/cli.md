# Command line: `ostp`

Applies to OSTP 0.5.0.

`ostp` is the single binary. With no subcommand it runs the config (client or server, or relay). `ostp --version`, `ostp --help`, `ostp <command> --help`.

Global flag: `--config PATH` (`-c`), default `/etc/ostp/config.json` on Unix, `config.json` in the current directory on Windows. Every command takes it. `--config` is `global`, so it can come before or after the subcommand.

Config file handling, everywhere it applies: JSON with `//` and `/* */` comments; writes are atomic (temp file + rename); on Unix the file is written readable by root only; a previous copy is kept as `config.json.bak`; a `<config>.lock` file serializes writers; `--dry-run` where offered prints without writing.

**Root.** Reading a client config and running a client needs no root. A server needs root (or the rights to bind the port); `ostp setup`, `ostp init` (writing `/etc/ostp`), `ostp start/stop/restart`, `ostp uninstall`, `ostp overnet install`, `ostp warp register`, `ostp cert issue`, `ostp panel`, `ostp dns`, `ostp sub`, `ostp key`, `ostp manage`, `ostp log privacy` need root or write access to the config directory; `ostp update` re-runs an installer that needs root; `systemctl` may ask for a password through polkit.

**Service.** On Linux `ostp setup` writes `/etc/systemd/system/ostp.service` (or `/lib/systemd/system/ostp.service` counts as registered), `systemctl enable --now ostp`. The unit runs `ostp --config <path>`, `Restart=always`. Only `ostp start/stop/restart/status` need the unit. On Windows and macOS there is no service; `start/stop/restart` fail, `status` says so. A server-editing command applies changes by restarting a *running* service; a stopped service is left stopped; `--no-restart` (where offered) skips; `ostp manage` uses a quieter restart and checks it came back; nothing is restarted when `--no-restart`.

## What happens without a subcommand

`ostp` reads `--config`, then:

- **mode server** — `ostp check`-style validation, then the server (`ostp-server`); hot reload of `access_keys` and `server_info` every 5 s; prints `[ostp] Starting server on ...`. On a server `ostp links` prints links instead of running; see below.
- **mode client** — runs the client: local SOCKS5/HTTP on `socks5_bind` (default `127.0.0.1:1088`); with `tun.enable`, TUN. Prints `[ostp] TUN interface is up...` when TUN is up. Ctrl+C stops.
- **mode relay** — relay node (see `server-config.md`, Relay mode).
- missing config file — error suggesting `ostp setup`, `ostp init`, `--config`.

## Commands

### No subcommand

Runs the config. See above.

### `ostp setup`

Interactive wizard. Asks client (with optional share-link import, local proxy, TUN, kill switch, mux, DNS, exclusions) or server (listen address, number of keys, generated keys, outbound proxy, panel, ...); on Linux registers a systemd service, on Windows registers a service; `--init client|server|relay|4` picks a mode without asking; `--force` replaces an existing config without asking; a dated copy is kept before replacing. Writes `config_version`, `mode`. Also offers `ostp cert issue` after a server. Needs root where it writes system files. Changes `config.json`. Restarts nothing else.

Flags:

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--init <mode>` `-i` | `client\|server\|relay\|4` | asks | Preselect mode; `4` = relay on Linux; on Windows only client/server. |
| `--force` | flag | off | Replace an existing config without asking. |

Example:

```bash
sudo ostp setup --init server --force
```

### `ostp init <mode>`

Writes a template `config.json`, does not ask. `mode` = `client`, `server`, `relay`. Creates parent directories. Writes a generated access key; server mode generates `protocol.server_key`, a random `sub_id`, a random `tls.ws_path`, random `subscription.path`, a `warp` section (off), prints a share link; `config_version: 6`. An existing file is left alone; `--force` replaces it (a dated copy `config.json.N.bak` is kept). Only `init`, not `setup`, needs `mode`. Root if the path needs it. Nothing restarted.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--force` | flag | off | Replace an existing config. |

```bash
sudo ostp init server --config /etc/ostp/config.json
ostp init client --config ./config.json
ostp init relay --force
```

### `ostp check`

Validate `config.json`; print `Config OK`, mode-specific summary (server: listen, keys, overnet, warp, outbound warnings, TLS/subscription checks, protocol key check; client: server, key prefix, mode; relay: listen + upstreams + `upstream_api_url is ignored`). Does not start anything; does not write; does not check that ports are free or the server reachable. Exit non-zero with `config parse error`.

```bash
ostp check --config /etc/ostp/config.json
```

### `ostp links [qr]`

Server mode only. Prints `ostp://` links for every `access_keys` user: TLS link when `tls` + `domain`, UDP link; `pk=` when `protocol.server_key`; a `SUB` subscription URL when `subscription` is enabled. `ostp links` itself does not read the config again into a running server; no changes; no restart. Nothing printed for a missing key. `ostp check` required validation first.

| Argument | What it does |
|---|---|
| `qr` | Show a QR code per user, one user at a time; interactive. |
| `--all` | With `qr`: print a code for every link, not just the best one. |

```bash
ostp links
ostp links qr --all
```

### `ostp connect <url> [--room NAME --nick NAME]`

Build a client config from one `ostp://` share link, save it to `--config` (asks where when interactive: `prompt_client_options` asks TUN and mux questions on a terminal; non-terminal doesn't), ask nothing else. Validates `pk`. Prints saved path. Nothing about a server changes. Then run `ostp`. (`ostp connect` is `Connect { url, rooms, nick }`.)

`--room NAME` joins that room of the server once connected: a private network with the room's other members (see [client.md](client.md#rooms)). It needs TUN mode (the question `prompt_client_options` asks) and `--nick NAME`, the display name the others see (1 to 24 letters, digits, spaces, `-`, `_`); a join without a name is refused. A room with a password: put the password in the `OSTP_ROOM_PASSWORD` environment variable (not on the command line). Without `--room` no room is joined. The join, the member list and the addresses are printed as `[ostp] Room ...` lines. The client has no local control channel, so listing and making rooms is for the apps; a running `ostp` joins what these flags name.

```bash
ostp connect 'ostp://KEY@vpn.example.com:443?type=uot&tls=1&path=/secret&pk=…'
ostp connect 'ostp://KEY@vpn.example.com:443?pk=…' --room factorio --nick Alice
OSTP_ROOM_PASSWORD='the room password' ostp connect 'ostp://KEY@vpn.example.com:443?pk=…' --room "Game Night" --nick Alice
```

### `ostp import <url>`

`ostp://` link, or `https://…` subscription URL. For a link: same as `connect`. For a subscription URL: fetch it (sends a device id only if `send_hwid` is already `true` in the config; `existing_send_hwid`), picks a profile, writes `server`, `access_key`, `server_pk`, `carrier`, `tun.dns`, `exclude`, and sets `send_hwid` choice; `mode=client`. Hot path uses `import`. `http://` subscription is not fetched for subscriptions (https only). No server changes.

```bash
ostp import 'ostp://KEY@vpn.example.com:50000?type=udp&pk=…'
ostp import 'https://vpn.example.com/sub/<token>'
```

### `ostp proxy-env` / `ostp proxy-env-clear`

Print shell lines; `eval $(ostp proxy-env)`. `proxy-env`: `export http_proxy`, `https_proxy`, `all_proxy` = `socks5://127.0.0.1:PORT`, `PORT` = `socks5_bind` port of a client config, default **1080** if `socks5_bind` is absent (note: the client itself listens on 1088 by default; set `socks5_bind` explicitly). `proxy-env-clear`: `unset` those three. No changes.

```bash
eval $(ostp proxy-env)
eval $(ostp proxy-env-clear)
```

### `ostp uninstall [--yes] [--purge]`

Stop the service, disable it, remove the unit, remove the binary. The config, certificates, keys and `warp.json` stay unless `--purge`. Asks `[y/N]` when on a terminal; without a terminal `--yes` is required. `--yes` skips the question. Root. Prints what it removed. `ostp manage` has no `uninstall`; use this.

| Flag | What it does |
|---|---|
| `--yes` | Do not ask; required with no terminal. |
| `--purge` | Also delete `config.json`, `certs`, keys, `warp.json`, `devices.json`, `logs`, `ostp.log`. |

```bash
sudo ostp uninstall --yes
sudo ostp uninstall --yes --purge
```

### `ostp update [-b stable|beta|alpha] [-v VERSION]`

Re-run the install script to fetch and install another release. `-b`/`--branch`, default `stable`. `-v`/`--version`, exact `0.5.0`, `0.5.0-beta.1`. Requires network; the script checks SHA-256 against GitHub's published checksums; nothing installed if it fails. Does not change `config.json`. Root for installing. Restarts the service afterwards inside the script (re-runs `systemctl restart ostp` where a unit exists). No flag to skip restart. Not available in the apps' own update flow.

```bash
sudo ostp update
sudo ostp update -b beta
sudo ostp update -v 0.5.0
```

### `ostp migrate [--dry-run]`

Upgrade `config_version` to `6`, apply schema steps, strip `null`s, remove dead keys (`tun.wintun_path`, `tun.ipv4_address`, `transport.wss`, `transport.stealth_sni`, `junk_pc`, `junk_ps`, `tcp_fragmentation`, `frag_chunk`, `frag_sleep`, relay `upstream_api_*`...), print `Change::Removed`, `Change::Added`, `Change::Changed`, unknown keys with suggestions, then validate; `nothing was written` if the result doesn't match the schema. Never automatic. `--dry-run` prints without writing. Backup before write (`config.json.bak`). Does not restart anything. Works for client, server and relay shapes.

```bash
ostp migrate --dry-run
ostp migrate
```

### `ostp hash-password [password]` (alias `hp`)

Print a hash for `api.password_hash`. Password as argument (ends up in shell history; don't) or asked without echo from the terminal, or read from stdin when piped. `pbkdf2-sha256$300000$<salt hex>$<hash hex>`. No config change; no restart. `ostp panel passwd` sets it for you.

```bash
ostp hash-password            # asks, no echo
ostp panel passwd             # asks twice, no echo, writes the config
```

### `ostp gk` (hidden; alias `ostp generate-key`)

Old name of `ostp key gen`. Same flags. See `ostp key gen`.

### `ostp key` …

Server mode. `ostp key` with no action prints status (public key, `pk`, legacy on/off, number of access keys); never prints `protocol.server_key`. Backup `config.json.bak` on every write; `config.json.lock`. A running service is restarted after edits unless `--no-restart`; access-key changes don't need a restart anyway (hot reload).

`--json` is not here; see `ostp manage`.

#### `ostp key gen [--format hex|base64] [-n N] [--add]`

Print N new access keys, change nothing (no backup!) unless `--add`. `--add` appends `{"access_key": key, "sub_id": random32hex}` to `access_keys` (server config required; `mode=server`; backup `config.json.bak`; writes; hot reload picks them up in seconds; no restart). Reads the config *before* printing anything. Root if `--add`. `--format hex` (32 bytes as 64 hex, default) or `base64`; N default 1. (`ostp key gen` replaces old `ostp gk`.)

```bash
ostp key gen
ostp key gen --format base64 -n 3
sudo ostp key gen --add
```

#### `ostp key server [new [--yes] [--no-restart]]`

No `new`: print the public key (43-char base64url) alone; error if no key. `new`: generate a fresh X25519 server key, store `protocol.server_key`, print public key. Replacing an existing key requires `--yes`; **every link and subscription made with the old key stops working and must be reissued**. `accept_v5` is not changed. Without `new`, nothing changes. Fresh installs already have a key. `protocol` created if absent. Root; writes `config.json`; restarts unless `--no-restart`. `server_key` is never printed.

```bash
ostp key server
sudo ostp key server new
sudo ostp key server new --yes
```

#### `ostp key legacy on|off [--no-restart]`

Set `protocol.accept_v5`: `on` accept v5 clients (older than 0.5.0, links without `pk`); `off` refuse. `off` fails when there is no server key. Root; writes; restarts unless `--no-restart`.

```bash
sudo ostp key legacy off
```

### `ostp cert` …

Server only. Let's Encrypt, ACME HTTP-01, hot-reload of renewed certificates, `--no-restart`. Writes `domain`, `tls`, `certs/<domain>/{fullchain.pem,privkey.pem}` next to the config, ACME state in `certs/.acme`…; `config.json.bak`; rewrites an OSTP-managed web-server site where `frontend` isn't builtin; prints share links. Root. `ostp cert renew` restarts/not; `ostp cert status` doesn't change. Nothing here restarts in `status`.

#### `ostp cert issue [flags]`

Set `domain`, `tls.enabled`, `frontend`, `ws_path`, `cert`, `public_port`, `acme`, issue a Let's Encrypt certificate now; install web-server config for nginx/apache/caddy when `--frontend`; restart service. Interactive prompts unless `--yes`; DNS check warns (not fatal) when the domain doesn't resolve to this machine. `--agree-tos` accept the Let's Encrypt Subscriber Agreement; without it (and without `--yes`) asks. `frontend` `auto` (default; detects installed web server, asks, or builtin), `builtin`, `nginx`, `apache`, `caddy`. `cert`: `acme`, `manual` (`--cert-path`+`--key-path`, requires each other), `none`. Without a `ws_path` it generates a random one; existing kept. `public_port` 443. `reload_command`. Prints `Share links`, `SUB`, `Panel`. Requires internet to Let's Encrypt; `staging` untrusted.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--domain` | name | asks | Must resolve here. |
| `--email` | string | asks/empty | Let's Encrypt contact. |
| `--staging` | flag | off | Staging CA. |
| `--agree-tos` | flag | off | Accept Subscriber Agreement without asking. |
| `--frontend` | auto\|builtin\|nginx\|apache\|caddy | `auto` | What serves 443. |
| `--cert-path` | path | — | Own certificate (needs `--key-path`); `cert=manual`. |
| `--key-path` | path | — | Needs `--cert-path`. |
| `-y`, `--yes` | flag | off | Answer yes to every confirmation. |
| `--no-restart` | flag | off | Do not restart the service. |

```bash
sudo ostp cert issue --domain vpn.example.com --email ops@example.com --agree-tos --yes
sudo ostp cert issue --domain vpn.example.com --frontend nginx
```

#### `ostp cert status`

Prints domain, frontend, `ws_path`, certificate source, path, issuer, names, days left, renewal due, whether `tls.cert = none`, whether a web server site was installed, then runs self-tests (`Checks:`): OSTP answers upgrade on `127.0.0.1:port`, TLS on `:public_port` forwards `ws_path`, subscription works over TLS when on. No changes.

#### `ostp cert renew [--force]`

Re-issue if due (`acme.renew_days_before`), `cert=acme` only. `--force` renew even if not due. Service picks up new files within a minute; no restart. Root; renewal lock; on failure previous certificate kept. Requires internet.

### `ostp sub` …

Server only. `subscription`. Changes validated, backed up (`config.json.bak`), applied by restarting a running service unless `--no-restart`. Lock. `ostp check`. `subscription.path` handling. `sub enable`/`set` print a snippet for a hand-kept web-server site when a managed site isn't forwarding the prefix, `--vhost` rewrites the OSTP-managed site. Random `subscription.path` on first enable when none configured. Links `https://<domain>[:port]<path>/<token>`, token = `sub_id` or legacy hash. `sub.urls`. 

#### `ostp sub status`

Prints on/off, path, name, refresh, link kinds, requirements (domain, HTTPS, web-server forwards prefix), unknown-token hint, `URLs: ostp sub urls`. No changes.

#### `ostp sub enable [flags]` / `ostp sub set [flags]`

`enable`: `subscription.enabled=true`; `set`: change without toggling; `set` needs at least one flag. Both `SubOpts`. Root; writes; restarts.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--path` | string | `/sub` or random on first enable | URL prefix. |
| `--name` | string | domain | Title in apps. |
| `--interval` | HOURS | `12` | `update_interval_hours`, clamped 1..=720. |
| `--include` | `tls,udp` | `tls,udp` | Link kinds, comma-separated. |
| `--vhost` | flag | off | Rewrite OSTP-managed web-server site. |
| `--no-restart` | flag | off | |

#### `ostp sub disable [--no-restart]`

`enabled=false`, settings kept. Root; writes; restarts.

#### `ostp sub urls [user]`

Print `https://<domain><path>/<token>` for every user, or one by number (as in `ostp links`), name, or access key. Requires subscriptions enabled. No changes.

### `ostp panel` …

Server only. `api`. Backup `config.json.bak`. Restarts running service unless `--no-restart`. Lock. **Passwords are never arguments**: read without echo from the terminal (asked twice), or one line from stdin when piped; ≥8 characters. Root. `api.webpath` secret; `api.username`; `api.password_hash`; `api.token`. `--vhost` rewrites OSTP-managed site to forward `/<webpath>/`. `--no-restart`.

#### `ostp panel status`

Prints on/off, bind, path, sign-in state, API token, warnings (no secret path, no sign-in, `0.0.0.0`, legacy SHA-256, ...), how to open it (local, SSH `ssh -L`, through OSTP `10.1.0.1`, over HTTPS), `Panel` on HTTPS reachability. No changes.

#### `ostp panel enable [--bind] [--webpath] [--user] [--vhost] [--no-restart]`

`api.enabled=true`; fills `bind` (`127.0.0.1:9090`); **random `webpath`** when none; sets `username` (asks, default `admin`, or `admin` when piped); **sets `password_hash`** (asks; or one line from stdin; `--user` name); requires a password (`ostp panel passwd` if not set); with piped empty first line keeps old password. `--bind`, `--webpath`, `--user`. Root; writes; restarts.

```bash
sudo ostp panel enable
sudo ostp panel enable --webpath mySecret123
```

#### `ostp panel disable [--no-restart]`

`api.enabled=false`, settings kept. Root; writes; restarts.

#### `ostp panel set [--bind X] [--webpath W] [--user U] [--vhost] [--no-restart]`

Change without toggling; needs at least one. `--bind` must be `ip:port`. `--webpath` one segment `[A-Za-z0-9._~-]`. Root; writes; restarts.

#### `ostp panel passwd [--user NAME] [--no-restart]`

Asks `New password:` twice without echo (or one line from stdin), ≥8 chars; writes `api.password_hash`; `--user` renames sign-in. Signed-in sessions end on restart. Root; writes; restarts. (This is what the `ostp init` template's "SHA256 hash" comment points at; output is PBKDF2.)

#### `ostp panel token [--new] [--clear] [--no-restart]`

No flag: show `api.token`, `Authorization: Bearer <token>`. `--new`: new random 32-byte hex token. `--clear`: remove token (panel sign-in only). Conflicts. Root for changes; writes; restarts. No restart on show.

```bash
sudo ostp panel token --new
```

### `ostp dns` …

Server only. Filtering resolver. Every change is to `dns`, `DnsSettings::validate`, backup, restart unless `--no-restart`; output `Saved`. `status`. `update`. Root. Clients resolve through it once `enabled` and they send port-53 to the server. `--no-restart` on every changing subcommand. (`ostp manage dns` prints settings read-only.)

#### `ostp dns status`

On/off, `intercept_all_port53`, upstreams + mode, blocked mode + TTL, sources with rule counts, rewrites, services, safe search, who is answered, DoH/DoT blocked, `Some lists are missing or out of date`, `Turn on`. No changes.

#### `ostp dns enable [--no-restart]`

`enabled=true`. Block list `AdGuard DNS filter` when empty. 

#### `ostp dns disable [--intercept-only] [--no-restart]`

`enabled=false`. `--intercept-only`: keep answering port-53 unfiltered (`intercept_all_port53=true`).

#### `ostp dns upstream …`

`list`, `add <upstream>`, `remove <upstream>`, `mode fallback|parallel`. `add` parses `Upstream::parse`, adds if not present. `remove` needs existing. `[--no-restart]`.

Upstream forms: `https://host/dns-query`, `tls://host`, `tcp://ip:53`, `udp://ip:53`, bare IP.

#### `ostp dns list …`

`show`, `presets`, `add <list|preset-id|url> [--name N] [--allow]`, `remove <list>`, `enable <list>`, `disable <list>`. `add`: preset id (adguard, adaway, stevenblack, oisd-small, hagezi-light) or `http(s)://` URL; `--allow` adds to `allowlists`. `remove`/`enable`/`disable` take number (as in `show`, 1-based), name, or URL; block lists first then allow lists. `[--no-restart]`.

#### `ostp dns block <domain>`, `ostp dns allow <domain>`

Add `||domain^`, resp. `@@||domain^`, to `user_rules`, removing the opposite. `[--no-restart]`. Domain must contain a dot.

#### `ostp dns rule list|add|remove`

`list`, `add <rule>`, `remove <rule>`. Adblock/hosts syntax; `add` rejects rules the resolver doesn't apply. `[--no-restart]`.

#### `ostp dns rewrite list|add <domain> <answer>|remove <domain>`

Local names. `answer` IPv4, IPv6, or name (CNAME); `*.lan`. `add` removes an identical pair first. `remove` by domain. `[--no-restart]`. `10.1.0.1` = the server itself through the tunnel.

#### `ostp dns service list|block <id>|unblock <id>`

Services (TikTok, Facebook, …). `block` adds to `blocked_services`. `[--no-restart]`. `ostp dns service list`. 

#### `ostp dns safesearch on|off`, `ostp dns takeover on|off`, `ostp dns doh-bypass on|off`, `ostp dns mode nxdomain|null_ip|refused`, `ostp dns update`

`safesearch`, `takeover`, `doh-bypass`, `mode`, `update` `[--no-restart]`. `takeover` = `intercept_all_port53`; `doh-bypass` only while takeover on. `update` downloads enabled lists now (failed lists keep previous copy). 

#### `ostp dns test <domain>`

Offline explanation from downloaded lists: outcome, rule, source. No changes, no restart. 

### `ostp overnet` …

Server only. `overnet`. `[--no-restart]` on changing subcommands. Lock. Backup. `overnet` is a separate program; `install` (Unix only) runs its own installer as root (`curl ... | bash`) creating `overnet-gateway.service`. `enable`, `exit`, `disable`. Root for `install`. 

#### `ostp overnet status`

Section on/off, `.ov`, exit, `gateway`, whether `overnet` binary + `overnet-gateway` service, whether gateway answers. No changes. 

#### `ostp overnet install`

Runs overnet's installer (gateway role). Unix only. Nothing in OSTP config. Then `ostp overnet enable`. 

#### `ostp overnet enable [--gateway IP:PORT] [--no-restart]`

`enabled=true`, `entry=true`, `gateway` (default `127.0.0.1:9150`); if `!enabled` resets `exit=false`. Warns when nothing answers. `.ov` served. Writes; restarts. 

#### `ostp overnet disable [--no-restart]`

`entry=false`; `enabled=exit`. `.ov` off; exit stays. Writes; restarts. 

#### `ostp overnet exit on|off [--listen IP:PORT] [--no-restart]`

`exit`; `exit_listen` (default `127.0.0.1:9151`, loopback only); `enabled=entry||exit`. Prints `overnet relay --exit socks5://...`. Writes; restarts. 

### `ostp rooms` …

Server only. The `rooms` section and the rooms users made (see [server.md](server.md#rooms-a-private-network-between-users)). No restart: every change is validated, written under the config lock with a backup, and the running server applies it itself within 5 seconds. A member is the `name` or `sub_id` of exactly one user of `access_keys`. Nothing exists until a room is added or `ostp rooms users on`.

#### `ostp rooms [list]`

Every room: the owner's (ports or "all ports", password, listed or hidden, members with their addresses, computed from the config, so this works with the server stopped), the rooms users made, hidden ones included (name, members, listed, idle hours, read from `rooms.json`), whether users may make rooms, and who is banned. Warns about members that name no user.

#### `ostp rooms add NAME [--port udp/34197 …] [--member USER …] [--password] [--listed]`

Creates a room of the owner. Without `--port` everything passes (all protocols and ports, ICMP included); `--port` takes `udp/N`, `tcp/N`, `icmp` and may repeat. `--password` asks for a password (not echoed; at least 8 characters) that lets any client with a valid key in, next to the `--member`s; only its salted hash is written. `--listed` shows the room in every user's list.

#### `ostp rooms remove NAME`

Deletes a room of the owner; its members who are in it are told and leave.

#### `ostp rooms delete NAME`

Deletes a room a user made; its members are told. A running server does it within seconds (the request is left in `rooms-requests.jsonl` next to the config).

#### `ostp rooms member add ROOM USER` / `ostp rooms member remove ROOM USER`

Lets a user join a room without a password / takes it out (a member who is in the room is told and leaves).

#### `ostp rooms ports ROOM [PORT…]`

Replaces the room's port filter; no ports: everything passes.

#### `ostp rooms password ROOM [--remove]`

Sets the password of a room of the owner (asked, not echoed), or removes it.

#### `ostp rooms listed ROOM on|off`

Shows the room in every user's list, or not.

#### `ostp rooms users on|off`

Lets users make rooms (and join them with a password), or stops it. Off: the rooms users made are removed, after their members are told.

#### `ostp rooms ban USER` / `ostp rooms unban USER`

`rooms.banned`: the user can do nothing with rooms (no list, no join, no make), the apps do not show it the Rooms button, and if it is in a room it is taken out on the next reload and the others see it leave. `list` shows the bans.

#### `ostp rooms subnet A.B.C.D/P`

Changes the room network (default `10.88.0.0/16`); members get new addresses.

### `ostp warp` …

Server only (not built on MIPS: `this build of ostp has no WARP`). `warp` + `outbound`. `warp.json` next to config (0600, keys; `saved_outbound`; never in `config.json`, `config.json.bak`). Backup `config.json.bak`. Validate. Restart unless `--no-restart`. Requires network to Cloudflare once. `--no-restart`. 

#### `ostp warp register --accept-terms`

Create a free WARP device at Cloudflare: key pair made locally, public half sent, `warp.json`. Without `--accept-terms` prints what would happen and changes nothing. Cloudflare WARP terms. Requires registration first for other commands. `warp` section not changed. No restart. `ostp warp register` twice refused. 

#### `ostp warp license <key> [--no-restart]`

Attach WARP+ key. Requires registered. `warp.json`. Restarts if `warp.enabled`. 

#### `ostp warp enable --all | --rules [--no-restart]`

One of `--all`/`--rules` required. `warp.enabled=true`, `mode`, rewrites `outbound` (saves previous `outbound` in `warp.json` once; `--rules` requires an `outbound` rule with proxy action; `--all` everything, no direct fallback). Writes; validates; restarts. Requires `ostp warp register`. 

#### `ostp warp disable [--no-restart]`

`warp.enabled=false`, restores `outbound` from `warp.json` (or removes it); note when section was edited since. Writes; restarts. 

#### `ostp warp status`

Registration, mode, `listen`, endpoint, `outbound` points at WARP, tunnel state (`tunnel`, `last handshake`, bytes, connections, UDP drops, `seen outside`), warnings. No changes. 

#### `ostp warp test`

Requires registered + enabled + server running. TCP `https://www.cloudflare.com/cdn-cgi/trace` (`warp=on`) and UDP DNS through the proxy; exit non-zero on failure. No changes. 

#### `ostp warp reset [--yes]`

Forget device (`warp.json` deleted). Asks `[y/N]`. `--yes`. Requires disabled. The device stays at Cloudflare. No restart. 

### `ostp manage` …

Server only. `ostp manage [--json] <action>`. `--json` global on `manage`. **Text at a terminal, JSON otherwise**; `wants_json`: JSON when `--json` or stdout is not a terminal (the apps run it over SSH, no terminal). What changes on disk: `config.json` edits are atomic with backup `config.json.bak`, lock, and validation; user traffic counters are read live; `devices.json`; service restart quietly; `manage` never prints secrets. `mode` relay/client configs rejected. 

`ostp manage` is what `ostp panel`, `ostp dns`, `ostp key`, `ostp sub` don't expose. 

#### `ostp manage install [--port N] [--host H] [--user NAME]`

First install: write server config, generate keys, start service. `--port` default `50000`; `--host` for NAT; `--user` first user default `me`. On a server already set up only makes sure the service runs. Root. Writes. `Shown::Install`. 

#### `ostp manage status`

Service, system, TLS, subscription, panel state. No changes. 

#### `ostp manage users`

Users with links and traffic. No changes. 

#### `ostp manage user-add <name> [--key K] [--limit-bytes N] [--devices N] [--expires WHEN]`

Add a user. `--key` own access key, 8–128 chars; new random otherwise; random `sub_id`. `--limit-bytes` (0=none); `--devices` (0=no limit); `--expires` `YYYY-MM-DD` | `<N>d` | `never`. Writes; hot reload. Prints links. 

#### `ostp manage user-set <user> [--name N] [--limit-bytes N] [--devices N] [--expires WHEN] [--new-sub-id]`

Change in one write; `user` = number (as in `ostp links`) / name / access key. Options left out keep value; `0` removes limit; `--expires never` removes expiry; `--new-sub-id` new random `sub_id` (old subscription URL stops working; `access_key` unchanged, old links with `pk` keep working if `pk` unchanged! `sub_id` is only the subscription token, not the access key). Writes. 


#### `ostp manage user-remove <user>`

Remove user. Writes. `user` number/name/key. 

#### `ostp manage user-rename <user> <name>`

Rename. Writes. 

#### `ostp manage user-limit <user> --devices N`

Set device limit (0 removes). Writes. 

#### `ostp manage sub-ids [--assign-missing]`

List users whose subscription is the legacy token (hash of access key). `--assign-missing` gives each a random `sub_id`; **current subscription links stop working; reissue `ostp sub urls`**. Writes. 

#### `ostp manage user-devices <user>`

Devices that fetched the subscription (`devices.json`). No writes. 

#### `ostp manage dns`

DNS settings read-only (`dns.*`). 

#### `ostp manage server-info [--name N] [--location L] [--contact C] [--about TEXT | --about-file FILE]`

Set `server_info`. Option left out keeps value; empty string removes; `--about` conflicts with `--about-file`. `about` Markdown ≤8 KiB. Writes. Hot reload. 

#### `ostp manage logs [-n N]`

Last `N` service log lines (default 200). No changes. 

#### `ostp manage restart`

Restart service. 

### `ostp changelog` (alias `ostp cl`)

Show what changed, built into the binary. Default the installed version; `--all` every version; `-n/--last N` N recent (conflicts `--all`); `--version X` one version (`0.4.6` means all `0.4.6-beta.*`; conflicts); `--lang en|ru` (default system). No changes. 

```bash
ostp changelog
ostp cl --all --lang ru
```

### `ostp start`, `ostp stop`, `ostp restart`, `ostp status`

Linux only, registered unit. `start` (nothing if already running; waits 3 s for stability; prints log tail and fails if it exits), `stop`, `restart`, `status` (config path, service state, autostart, restarts, last log lines; log path + tail when not registered). Requires systemd + root for systemctl. No config changes. `restart` marks a restart for clients (`RESTART_MARKER`, reconnect). Windows/macOS: `start/stop/restart` fail; `status` prints no service. 

```bash
sudo ostp start
sudo ostp stop
sudo ostp restart
ostp status
```

### `ostp log [-n N] [-f] [log privacy ...]`

Show the log. `-n/--lines` default **50**. `-f/--follow`. On Linux with a unit: `journalctl -u ostp`. Else `ostp.log` (see `ostp_client::logging::log_file_path`; reads last 4 MB; prints last N; `-f` follows; `Ctrl+C`; the client trims the file at start). No changes. Root if needed. 

#### `ostp log privacy [strict|normal|debug] [--no-restart]`

Server. Without mode prints current + explanation. Sets `log.privacy` (`strict`, `normal`, `debug`; validated; `log` created; `debug` flag left but overridden; backup; restarts service unless `--no-restart`; prints `debug:true` note). `log privacy` alone reads. 

```bash
ostp log -n 100 -f
sudo ostp log privacy strict
```

### `ostp migrate` — see above.

## `ostp key` output

`ostp key` has no `--json`; `ostp manage --json status` is the JSON path. `ostp manage user-*` JSON output for apps. 

## Notes on output

Text is plain; `ostp manage` JSON is the machine interface. `--help` everywhere. `-c/--config`. `--version`. `-h/--help`.