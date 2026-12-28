# Client configuration

Applies to OSTP 0.5.0.

This page lists every field of a client's `config.json`. The `ostp` CLI, the apps, and `ostp check` read it; `ostp init client`, `ostp import`, `ostp connect` and `ostp setup` write it. `mode` is `"client"`.

A file written by hand needs `mode`, `server`, `access_key`. `ostp check` requires a non-empty `access_key` and a valid `server_pk` when `server_pk` is present.

## Where the file is

- `ostp --config PATH`. Without it `/etc/ostp/config.json` on Unix, `config.json` in the current directory on Windows.
- JSON; `//` and `/* */` comments are allowed. Unknown keys are ignored. A key with a wrong type or bad value fails. `config_version` currently `6`; `ostp migrate` upgrades.
- `ostp connect <link>` and `ostp import <link>` build this file from an `ostp://` link. `ostp setup` asks questions and writes it. The apps keep their own profile store.

## What takes effect without a restart

Nothing here is re-read while the client runs. A change applies on the next start. Stop and start again. The apps apply profile changes by reconnecting.

## Full example

```json
{
  "mode": "client",
  "config_version": 6,

  "server": "vpn.example.com:50000",
  "access_key": "3f8a… (matches one access_keys entry on the server)",
  "server_pk": "… (43 base64url characters; omit for a v5 profile)",

  "socks5_bind": "127.0.0.1:1088",

  "tun": {
    "enable": false,
    "dns": "1.1.1.1",
    "kill_switch": false
  },

  "exclude": {
    "domains": ["localhost", "127.0.0.1", ".corp.example", "*.local"],
    "ips": ["10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"],
    "processes": ["ssh.exe", "rsync"]
  },

  "carrier": {
    "mode": "udp",
    "ttl_desync": false,
    "ttl_desync_ttl": 8,
    "ttl_desync_count": 2,
    "ttl_desync_auto": true,
    "tls": false,
    "tls_sni": null,
    "tls_insecure": false,
    "ws_path": null
  },

  "mux": { "enabled": false, "sessions": 1 },

  "mtu": "auto",

  "debug": false,
  "log": { "privacy": "normal" },

  "send_hwid": false
}
```

## Top-level fields

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `mode` | `"client"` | required | Selects this configuration shape. |
| `server` | string | required | `host:port` of the OSTP server. Host can be a name, IPv4, `[IPv6]`. Port 1–65535. `ostp://` links are converted, not stored as `server`. |
| `access_key` | string | required, non-empty | One `access_keys` entry on the server. Alias: `auth_token`. `ostp check` fails when empty. |
| `server_pk` | string or `null` | `null` | Server's static public key, base64url, 32 bytes (43 characters, no padding). With it the profile speaks protocol v6 and the client checks the server; `pk=` in links. Without it, protocol v5, server not verified. A value that is not valid base64url of exactly 32 bytes is an error, never a silent v5 profile. The client never switches between v5 and v6 by itself. Empty string = not set. |
| `mtu` | `"auto"` \| integer \| `""` | `"auto"` | Datagram size. `auto` (also when absent, also case-insensitive string `AUTO`, also `""`): on a v6 session over a datagram carrier the session finds the largest datagram the path carries (`pmtu`); TUN MTU is then 1140. A number (string digits accepted) = fixed datagram size in bytes; TUN MTU = the number. On v5 sessions and TCP/TLS carriers `auto` uses 1140 (client) — no discovery. `ostp check` rejects negative, fractional, non-numeric. |
| `socks5_bind` | string or `null` | `"127.0.0.1:1088"` | Local SOCKS5 + HTTP proxy address. Bind `127.0.0.1` to keep it private; `0.0.0.0` exposes it. `null` = default. |
| `tun` | object or `null` | `null` | TUN mode. See [tun](#tun). |
| `exclude` | object or `null` | `null` | What goes direct, not through the tunnel. See [exclude](#exclude). |
| `carrier` | object or `null` | `null` = UDP, everything default | What lies under OSTP. See [carrier](#carrier). Written name. If both `carrier` and `transport` exist, `carrier` wins field by field. |
| `transport` | object or `null` | `null` | Old name of `carrier`. Read forever (old configs, subscriptions); new configs write `carrier`. Nothing rewrites it. |
| `mux` | object or `null` | `null` = disabled, 1 session | `{enabled, sessions}`. Several independent sessions to the same server, each with its own handshake, nonce sequence and congestion controller. A stream stays on one session; a single download gains nothing. `sessions` integer ≥ 1. |
| `debug` | boolean or `null` | `null` (= `false`) | Legacy. `true` = log everything, same as `log.privacy = "debug"`. `log.privacy` wins. |
| `log` | object or `null` | `null` | `{privacy}`. See [log](#log). |
| `send_hwid` | boolean or `null` | `null` (= `false`) | Send a device id (a hash made for the server; see hwid) when fetching a subscription. Only the subscription server sees it. Off unless turned on. |
| `rooms` | array of strings or `null` | `null` (= none) | A room to join once connected, by name: `["factorio"]` (the first one is used). A client joins a room only because this names it (or `ostp connect --room`, or the Rooms page of an app). Needs TUN mode and `room_nick`. A room with a password: put it in the `OSTP_ROOM_PASSWORD` environment variable; a member is let in without one. See [client.md](client.md#rooms). |
| `room_nick` | string or `null` | `null` | The display name other members of a room see: 1 to 24 letters, digits, spaces, `-`, `_`. Chosen by the user (the apps ask for it the first time the Rooms page opens); never taken from the key or the user name. A join without it is refused. |
| `gui` | any JSON or `null` | `null` | Passed through, read by the apps; ignored by the core. Not written by the CLI. |
| `config_version` | integer or `null` | `null` | Schema version. Currently `6`. `ostp migrate`. |

Fields that are not in a client file (runtime only, used by apps embedding the core): `local_proxy.connect_timeout_ms` (15000 ms), `ostp.handshake_timeout_ms` (5000 ms), `ostp.io_timeout_ms` (2500 ms), `ostp.local_bind_addr` (`0.0.0.0:0`), `mode` runtime `proxy`/`tun`, `dns_server`. A client file cannot set them; `tun.dns` sets `dns_server` in TUN mode.

## tun

`tun.enable` `true` = TUN mode; everything else in `tun` applies then. Off by default. Requires the needed privileges (root/Administrator); on Windows `wintun.dll` next to the binary.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `enable` | boolean | required inside `tun` | `true` = TUN. |
| `dns` | string or `null` | `null` = `"1.1.1.1"` (written by `ostp setup`) | DNS server set on the TUN interface; queries to it go through the tunnel. Server-side filtering is `dns.` on the server. `null` = system choice. |
| `kill_switch` | boolean or `null` | `null` (= `false`) | Windows uses temporary Windows Filtering Platform rules across retries. Linux and macOS use routes. Windows TUN has an optional kill switch. It keeps IPv4 and IPv6 blocked outside the tunnel during reconnects. Only explicit IPv4 exclusions apply. |

TUN also captures IPv6, not when the server itself is reached over IPv6; exclusions still apply. On Windows DNS and IPv6 leaks outside the tunnel are blocked with firewall rules regardless. Not in the config: TUN address, MTU (`mtu`, default 1140; IPv6 never below 1280), IPv6 address `fd00:1:fd00:1:fd00:1:fd00:1`.

## exclude

Only applies in TUN mode; excluded targets go direct. `null` lists = empty. Matching:

- `domains`: domain suffix; `example.com` matches `example.com` and `*.example.com`; leading `.` and `*` are stripped; case-insensitive. Excluded names are also resolved and their addresses excluded.
- `ips`: `1.2.3.4`, `10.0.0.0/8`, `2001:db8::/32`. Invalid entries are ignored. A name target is resolved and matched. The server itself always bypasses.
- `processes`: process name (no path needed), case-insensitive; Windows and Linux. A matching program's whole connection goes direct. Unknown names match nothing.

## carrier

What lies under OSTP. `null` = all defaults. Old `transport` = `carrier`; if both, `carrier` wins field by field.

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `mode` | string | `"udp"` | `"udp"`, or `"uot"` (OSTP over TCP, optionally in TLS); `"tcp"` is accepted as `uot`. `tls = true` or `ws_path` forces the TCP path. `ostp check` does not check the value; an unknown value falls back to UDP behavior. |
| `ttl_desync` | boolean | `false` | UDP only: before the handshake send decoy datagrams with a lowered IP TTL so they reach on-path DPI but expire before the server. No-op on TCP/TLS. |
| `ttl_desync_ttl` | integer 0–255 | `8` | TTL of decoys. Set one or two hops past the injector distance `ostp-prober` reports. |
| `ttl_desync_count` | integer 0–255 | `2` | Decoys per handshake. |
| `ttl_desync_auto` | boolean | `true` | Measure hop distance to the server and use it instead of `ttl_desync_ttl`. `false` pins `ttl_desync_ttl`. |
| `tls` | boolean | `false` | UoT only: wrap in real TLS. Certificate verified against public web PKI unless `tls_insecure`. |
| `tls_sni` | string or `null` | `null` | TLS server name; default host part of `server`. Empty string = unset. `carrier.tls_sni` in a link `sni=`. |
| `tls_insecure` | boolean | `false` | **Testing only:** accept any server certificate. Anyone can impersonate the server. Link `insecure=1`. |
| `ws_path` | string or `null` | `null` | Secret HTTP-upgrade path when a web server (nginx/apache/caddy) on 443 forwards to OSTP; must match server `tls.ws_path`. Empty string = unset. Link `path=`. |

Removed in 0.4.7, ignored if present. `ostp migrate` removes them under `transport`: `tcp_fragmentation`, `frag_chunk`, `frag_sleep`, `junk_pc`, `junk_ps`. `type=` in a link is separate from `carrier.mode`: `udp`, `uot`, `tcp`, `http` (= uot), `tls=1`, `path=`, `sni=`, `insecure=1`.

## log

| Field | Type | Default | What it does and when to change it |
|---|---|---|---|
| `privacy` | `"strict"` \| `"normal"` \| `"debug"` | `"normal"` | `normal`: no destinations in any log; client addresses cut to `/24` or `/48`. `strict`: also client address becomes a `peer-XXXXXXXX` tag, random salt per UTC day, memory only. `debug`: everything. `log.privacy` wins over `debug`. `ostp log privacy`. |

## ostp check

`ostp check` loads and validates: `mode`, non-empty `access_key`, `server_pk`, `config_version`, `dns` not relevant client-side. Then prints the server, key prefix, mode. `ostp` itself also applies `to_runtime` defaults listed above.

## migrate

`ostp migrate [--dry-run]` upgrades `config_version` to 6, deletes removed keys, strips `null`s, removes `tun.wintun_path`, `tun.ipv4_address`, `transport.wss`, `transport.stealth_sni`; prints unknown keys with suggestions. Never automatic. A dated copy is kept when replacing (`*.json.7.bak`). Not needed for reading: unknown keys are ignored anyway.
