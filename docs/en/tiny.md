# ostp-tiny: a small client for routers and boards

Applies to OSTP 0.5.1 and later.

`ostp-tiny` is a separate, small OSTP client for devices with little memory and storage: MikroTik routers that run containers (RouterOS 7), OpenStick modems and other Linux ARM boards. It speaks the same protocol as `ostp` and takes the same links and subscriptions.

## What it is and is not

It is a client only. It has two modes:

- `tun` (default): a gateway. All traffic of the host goes through the tunnel. On a router this is how the LAN is sent through the tunnel (see [routing the LAN](#routing-the-lan-into-the-container)).
- `proxy`: a local SOCKS5/HTTP proxy. Nothing else on the host changes.

It supports every carrier the client has (UDP, UoT, TLS and the others in [client.md](client.md)), an `ostp://` link, and an `https://` subscription URL. The client never changes carrier by itself; after a lost path it reconnects on the same one. Server and key information reaches it only inside an established tunnel.

It is not a server, it has no setup wizard, no QR code, no colored output, no update check, no network prober and no config editing. It is configured by command-line options or environment variables, and it only reads a config file (`--config`), never writes one. It sends no device ID when it fetches a subscription; for a subscription that limits devices, use an `ostp://` link from it instead.

## Variants

Optional parts ("plugins") are Cargo features chosen when the binary is built. Nothing is loaded at run time, and a variant has only the code it was built with.

| Variant | Feature | What it adds | Files |
|---|---|---|---|
| base | none | the client as above | `ostp-tiny-linux-<arch>.tar.gz` |
| rooms | `rooms` | private networks between users of one server: `--room`, `--nick` (needs `--mode tun`) | `ostp-tiny-rooms-linux-<arch>.tar.gz` |

The base build behaves toward the server as one with no rooms: it does not announce the rooms feature and ignores room frames. It does not break the connection to a server that has rooms.

`<arch>` is `arm64`, `armv7` or `amd64`. Each archive holds the static binary (musl, no libraries needed), `ostp-tiny.service` (systemd) and `ostp-tiny.env.example`. The MikroTik images are `ostp-tiny-mikrotik-arm64.tar`, `ostp-tiny-mikrotik-arm.tar` and `ostp-tiny-mikrotik-amd64.tar` (base variant only). All of them are on the [Releases](https://github.com/ospab/ostp/releases) page.

To build it yourself: `cargo build --profile release-tiny -p ostp-tiny [--features rooms]` (add `--target` for another architecture). The profile `release-tiny` optimizes for size, links with fat LTO, strips symbols and aborts on a panic instead of unwinding; the supervisor (systemd, RouterOS) restarts the process.

## Size

Stripped binary, `x86_64-unknown-linux-musl`, profile `release-tiny`, as CI builds it:

| Variant | Size |
|---|---|
| base | 3,672,208 bytes (3.5 MiB) |
| rooms | 3,741,936 bytes (3.6 MiB) |

The ARM sizes are close to these but were not measured. The container image adds the `ip` command (see below) and is a few megabytes larger.

## Usage

```
ostp-tiny connect [LINK] [options]
ostp-tiny --version
ostp-tiny --help
```

`LINK` is an `ostp://` link or an `https://` subscription URL. For a subscription the first link is used.

| Option | Variable | Meaning |
|---|---|---|
| `LINK` | `OSTP_LINK` | the link or the subscription URL |
| `--mode tun\|proxy` | `OSTP_MODE` | default `tun` for a link; with `--config` the file's own setting unless given |
| `--listen ADDR` | `OSTP_LISTEN` | the local proxy's `host:port` (default `127.0.0.1:1088`) |
| `--config FILE` | `OSTP_CONFIG` | a client config (JSON, see [client-config.md](client-config.md)) instead of a link |
| `--exclude CIDR` | `OSTP_EXCLUDE` | an address or network kept out of the tunnel; repeat the option, or separate by commas in the variable. A gateway must exclude the LAN it serves (see below) |
| `--room NAME` | `OSTP_ROOM` | rooms build only; repeat the option, or separate names by commas in the variable |
| `--nick NAME` | `OSTP_NICK` | rooms build only; the display name |

An option on the command line wins over its variable; an empty variable counts as not set. A link and a config file together are refused. In a build without rooms, `--room`, `--nick` and the two variables are an error, not ignored. Logs go to stdout; `RUST_LOG` sets the level (default `info`). The link holds the access key: keep it out of shared logs and files.

The client still writes a few lines of important events (connect, reconnect) to `ostp.log` next to the binary, as `ostp` does. Where the storage is flash, mount that directory on a RAM disk or in a place you accept wear on.

## Linux ARM boards (systemd)

TUN mode runs the `ip` command, so install iproute2 (`apt install iproute2`, `apk add iproute2`, `opkg install ip-full`). The device must have `/dev/net/tun`.

```
tar xzf ostp-tiny-linux-arm64.tar.gz && cd ostp-tiny-linux-arm64
sudo install -m 755 ostp-tiny /usr/local/bin/ostp-tiny
sudo install -d -m 700 /etc/ostp-tiny
sudo install -m 600 ostp-tiny.env.example /etc/ostp-tiny/ostp-tiny.env
sudoedit /etc/ostp-tiny/ostp-tiny.env        # set OSTP_LINK
sudo install -m 644 ostp-tiny.service /etc/systemd/system/
sudo systemctl enable --now ostp-tiny
journalctl -u ostp-tiny -f
```

For a board that gives internet to other devices (OpenStick as a Wi-Fi hotspot), TUN mode sends the board's own traffic through the tunnel; traffic forwarded from the hotspot also needs IP forwarding (`sysctl -w net.ipv4.ip_forward=1`) and the board's routing to send it to the TUN device. This was not tried.

## MikroTik RouterOS 7

This was not run on a real MikroTik by the author; see [what is not verified](#what-is-not-verified). The commands follow MikroTik's documentation for containers; check them against your RouterOS version.

The device must be arm64, arm (32-bit ARM) or x86 (`/system/resource print` shows `architecture-name`), with the `container` package in RouterOS 7 and storage for the image (a USB or an internal disk; the image is a few megabytes).

1. Enable containers. This needs physical access to the device:

   ```
   /system/device-mode/update container=yes
   ```

   RouterOS asks you to confirm within a short time by pressing the reset button, or by turning the power off and on, depending on the model. Follow what it prints. The device restarts.

2. Download `ostp-tiny-mikrotik-<arm64|arm|amd64>.tar` for your architecture from the Releases page and copy it to the router (Files in WinBox, or scp).

3. Make the network for the container (a veth in its own bridge):

   ```
   /interface/veth/add name=veth-ostp address=172.17.0.2/24 gateway=172.17.0.1
   /interface/bridge/add name=br-ostp
   /ip/address/add address=172.17.0.1/24 interface=br-ostp
   /interface/bridge/port/add bridge=br-ostp interface=veth-ostp
   /ip/firewall/nat/add chain=srcnat action=masquerade src-address=172.17.0.0/24 out-interface-list=WAN
   ```

   The last rule lets the container reach the server through the router's uplink; `WAN` is the name of the interface list your uplink is in (the default configuration has it).

4. Put the settings in an environment list. `OSTP_LINK` is the access key's link, so treat it as a secret:

   ```
   /container/envs/add list=ostp key=OSTP_LINK value="ostp://..."
   /container/envs/add list=ostp key=OSTP_MODE value=tun
   ```

   RouterOS 7.20 and later call the list `list=`; older versions call it `name=`. A `?` typed in the terminal opens help instead of being entered: write it as `\?` inside the link.

   For proxy mode: `OSTP_MODE=proxy` and `OSTP_LISTEN=0.0.0.0:1088`.

5. Add and start the container. `dns=` is the resolver the container uses; it is needed only when the link names the server by a domain:

   ```
   /container/add file=ostp-tiny-mikrotik-arm64.tar interface=veth-ostp envlist=ostp root-dir=disk1/ostp-tiny dns=1.1.1.1 logging=yes start-on-boot=yes
   /container/start 0
   ```

   `logging=yes` puts the container's stdout (the client's log) in the router's log (`/log print where topics~"container"`). The `0` is the container's number in `/container/print`.

## Routing the LAN into the container

In TUN mode the container makes all traffic that reaches it go through the tunnel. To send LAN hosts through it, the router must forward their packets to the container (`172.17.0.2`) and must not send the packets to the OSTP server that way: the client's own connection to the server has to leave through the normal uplink, or the tunnel would run through itself. The container's own traffic (source `172.17.0.2`) is never marked below, so it already goes out normally, and the client also keeps a route to the server outside the tunnel in the container.

A routing table and a mangle rule (RouterOS 7). `192.168.88.0/24` is the LAN, `203.0.113.10` is the OSTP server's IP address (replace both):

```
/routing/table/add name=via-ostp fib
/ip/route/add dst-address=0.0.0.0/0 gateway=172.17.0.2 routing-table=via-ostp
/ip/firewall/mangle/add chain=prerouting action=mark-routing new-routing-mark=via-ostp \
    passthrough=no src-address=192.168.88.0/24 dst-address=!203.0.113.10 \
    dst-address-type=!local in-interface-list=LAN
```

In TUN mode the client routes everything in the container into the tunnel except the server. The answers to the LAN's hosts would then go into the tunnel too: exclude the LAN, `/container/envs/add list=ostp key=OSTP_EXCLUDE value=192.168.88.0/24`.

To send only some hosts, narrow `src-address` (one host, or an address list). Traffic of the LAN to the router itself and to the server stays on the main table. If the server has several addresses, or the link uses a domain name that resolves to several, exclude each, for example with an address list in `dst-address-list=!ostp-server`. Add a `forward` firewall rule accepting traffic from the LAN to `br-ostp` and back if your filter drops by default.

Inside the container, forwarding must be on for packets that arrive on the veth to be routed into the TUN device. The client does not set it. Whether RouterOS lets you set it is not verified (see below).

### Proxy mode instead

If a gateway is not needed, or the container cannot make a TUN device, use proxy mode: `OSTP_MODE=proxy`, `OSTP_LISTEN=0.0.0.0:1088`. Then set `172.17.0.2:1088` as the SOCKS5 or HTTP proxy in the programs or devices that should use the tunnel, or send chosen traffic to that address with a redirect rule. Only what you point at the proxy uses the tunnel. This needs neither `/dev/net/tun` nor forwarding in the container, and the container needs no `ip` command; it is the safer first test.

## What is not verified

The following was not checked on a real MikroTik, and the author cannot promise it works:

- Whether `/dev/net/tun` is available inside a RouterOS container. TUN mode needs it. If it is missing, TUN mode fails at start and the log says so; use proxy mode.
- Whether packet forwarding can be enabled inside the container, and whether the forwarded LAN traffic reaches the TUN device and the replies return. TUN gateway mode depends on it.
- The RouterOS commands above, on any RouterOS version (they follow the documentation); in particular the mangle rule, the `dns=` setting and the NAT rule.
- The container image (Alpine with the binary and `ip`) was built by the release workflow only; it was not imported into a router.
- The ARM binaries were not run on ARM hardware. The x86_64 build is what CI builds and starts with `--version`.

What CI does check: the client builds and its tests pass without the rooms feature, the two variants of `ostp-tiny` build for `x86_64-unknown-linux-musl`, the argument parsing is tested, and the binaries start.
