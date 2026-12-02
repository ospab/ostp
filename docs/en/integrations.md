# Integrations

Applies to OSTP 0.5.0.

`ostp-core` does no I/O of its own. Each host application links it and supplies the sockets, the TUN adapter and the interface, as described below.

## Android: Flutter app and JNI
`ostp-flutter` is the mobile app (Flutter; Android only for now). It embeds the Rust client engine on Android through `ostp-jni`, a dedicated crate exporting a small JNI surface (`Java_net_ostp_client_OstpClientSdk_*`) consumed by the app's Kotlin layer (`OstpClientSdk.kt`, `OstpVpnService.kt`, `MainActivity.kt`): start/stop the client, metrics, logs, network changes, the prober, subscriptions, update checks, and `serversCall` for server management (below).

- **Runtime**: `ostp-jni` runs its own multithreaded Tokio runtimes in the app process, and the Kotlin side calls it from background threads, so tunnel I/O does not block the UI thread.
- **Polling**: metrics, logs and the output of server commands are read through plain getter calls; there is no push channel.
- **Split tunneling** is per app (Android's `VpnService` allow/deny lists); process-name exclusions do not exist on Android.

- **Exports** (`Java_net_ostp_client_OstpClientSdk_*`, declared as `external fun` in `OstpClientSdk.kt`): `startClient`, `stopClient`, `getMetrics`, `getLogs`, `addLog`, `notifyNetworkChanged`, `updateExclusions`, `runProberMatrix`, `runProberTtlScan`, `runProberDpiBattery`, `fetchSubscription` (with the device ID fields, see below), `buildTag`, `checkForUpdates`, `getServerInfo`, `requestServerInfo` and `serversCall`. `nativeStartClient`, `nativeStopClient`, `nativeGetMetrics` and `nativeGetLogs` are the Rust names behind the first four.
- **Metrics** carry the path RTT and the queue delay as separate numbers (see [client.md](client.md#rtt-and-queue-delay)).

## Desktop GUI
`ostp-gui` is a Tauri v2 desktop application (Windows and Linux) that drives the same client engine in-process for proxy mode and through a helper for TUN mode. It has one dark theme and two buttons in the top bar: the network prober and settings.

### TUN privileges
Creating a TUN adapter needs elevated rights, and the app should not run elevated. TUN setup is therefore done by `ostpd`, a small process the app starts and controls over a local command channel (start and stop, with a config and token). Only the helper runs elevated (UAC on Windows, polkit/pkexec on Linux). The actual adapter creation code lives in the shared `ostp-tun` crate, used by both the helper and the CLI's own native TUN path (see [`client.md`](client.md)).

The helper's command channel is a TCP socket on `127.0.0.1` (port and token come in a single-use file given with `--args-file`; the helper refuses to run without a token and exits if the app does not connect within 60 s). Each line in either direction is one JSON object. The app sends `start` and `reload` (each with the client config and the token), `stop` and `info` (ask the server for its information again); a wrong token is answered with an error. The helper sends `status`, `metrics` (bytes sent and received, RTT, queue delay), `log`, `error` and `server_info`. When the app disconnects, the helper stops the tunnel and exits. On Windows the app starts the helper through a Scheduled Task that is created once (one UAC prompt) and reused, and falls back to a direct elevated launch when the task is missing.

### Updates
The app checks GitHub for a newer stable or beta release when it opens (this can be turned off in settings) and on "Check for updates now". It only tells the user; nothing is downloaded until they press "Update now". Then the app downloads its own build from the release, checks it against the SHA-256 that GitHub publishes for every release file (no hash or a different one: nothing is installed), stops the tunnel and installs it:

- Windows, installed with the setup program: the new setup runs as an update (`/P /R /UPDATE`: a progress bar, no questions, shortcuts and data kept, the app restarts). Windows asks for consent once, because the app is installed for all users.
- Windows portable, Linux and macOS: the files next to the app (`ostp-gui`, `ostpd`, `wintun.dll`) are replaced and the app restarts. The old files are renamed to `.old` first, put back if anything fails, and removed on the next start. The folder has to be writable by the user.

If the install fails, the dialog shows why and offers the release page instead.

The update check offers the newest stable release and, if it is newer than that, the newest beta. Alpha releases are never offered. The build's own channel comes from the release state committed with each release, not from the version number.

### Protocol version in a link (0.5.0)
A link or subscription entry may carry `pk=<base64url>`: the server's static public key, 32 bytes, 43 characters without padding. A profile with `pk` speaks protocol v6 and the client checks the server by that key; a profile without it speaks v5. A link whose `pk` is not valid base64url of exactly 32 bytes is refused, not read as a v5 profile. An app keeps `pk` on the profile and writes it back when the profile is shared. The prober commands take the same value as an optional `server_pk`. A v6 profile never falls back to v5 by itself; if the server does not answer, the error says the server is older than 0.5.0 or its key was replaced, and the link has to be reissued.

### Servers that filter DNS
A share link or subscription link carries `owndns=true` when the server runs its own resolver (10.1.0.1), and `dnsall=true` when the operator answers every DNS query whichever resolver it was sent to and refuses encrypted DNS (DoT, DoH). Both apps keep these flags on the profile and write them back when the profile is shared.

On the first connection to such a profile, before the tunnel starts, the app shows a notice that the operator's resolver filters domain names by block lists and sees the names looked up (with `dnsall`, also that a public DNS does not change that on this server). The three buttons stay disabled for 5 seconds, and the notice cannot be closed except by choosing:

- *Use the operator's DNS*: the DNS for this profile is 10.1.0.1.
- *Use a public DNS*: the app's own DNS setting if it is set, otherwise 1.1.1.1.
- *Keep my settings*: nothing changes, the app's DNS setting is used.

The choice is stored with the profile (it survives restarts and subscription updates) and is not asked again. It can be changed in the profile editor, *DNS of this server*: *Ask on the next connection*, *Operator's DNS*, *Public DNS*, *My settings*. Profiles without these flags are not affected.

The Android app does the same with its APK: it downloads the build for the phone's architecture, checks the size and the SHA-256, and opens the system installer, which installs it over the current app because both are signed with the same key. If the app may not install apps yet, it opens that setting first.

### Subscriptions that limit devices
A server can give a user `max_devices` (see [tls.md](tls.md), *Device limit*) and count the devices that fetch that user's subscription. For that the app has to send a device ID. Both apps have a switch for it in the settings, *Send a device ID to subscriptions* (Android: *More settings*; desktop: *More settings*, *Application*), and it is **off** by default. Nothing about the device is sent while it is off.

When it is on, a subscription request carries three headers: `x-hwid`, `x-device-os` (such as `Windows 11` or `Android 14`) and `x-device-model` (the CPU architecture on desktop, the phone's model on Android; never the computer's name). The ID is `hex(HMAC-SHA256(key = the system's machine identifier, message = "ostp-hwid:" + the server's host))` cut to 32 characters. It is made per server, so two servers cannot tell that one person is behind both IDs, and the machine identifier itself (`MachineGuid`, `IOPlatformUUID`, `/etc/machine-id`, `ANDROID_ID`) never leaves the device. The ID survives a reinstall of the app, which is what lets the server recognise the device again. It is sent only when a subscription is fetched, never with the tunnel's traffic.

Two answers of the server have their own handling:

- *The subscription needs a device ID* (`hwid_required`): after a fetch you started (adding a subscription, the update button), a dialog asks "This subscription limits devices. The server needs this device's ID to count it. Send it?"; *Send and retry* turns the switch on and tries once more, *Cancel* leaves it off. A background refresh never asks: the subscription card says `Device ID needed: turn on "Send a device ID to subscriptions" in settings`.
- *The limit is reached* (`device_limit`): the server's own message is shown on the subscription card and in the toast or snackbar. The owner of the server frees a slot by removing a device in the panel.

The CLI sends the ID only with `"send_hwid": true` in the config (see [client.md](client.md)).

### Subscriptions and updates through the tunnel

The setting *Use the tunnel for subscriptions and updates* (on by default, in both apps) sends the app's own requests (subscription refresh, update check, update download) through the core's local SOCKS5 proxy while the tunnel is up; see [client.md](client.md#the-apps-own-requests-through-the-tunnel). On Android the app is excluded from the VPN, so without it these requests leave from the real address. The method channel takes `viaTunnel` on `fetchSubscription`, `checkForUpdates` and `downloadUpdate`; `MainActivity` turns it into the proxy address only while `OstpVpnService.isRunning`. `OstpClientSdk.fetchSubscription` and `checkForUpdates` take that address as their last argument (empty: direct), and `AppUpdater` uses a `java.net.Proxy` of type SOCKS for the download. On the desktop the Tauri commands `fetch_subscription`, `check_updates` and `install_update` take `viaTunnel` and `socks`. A failed request through the tunnel is an error; it is not repeated direct.

### Server info and key expiry

A server sends its info to a connected client only inside the tunnel (see [specification.md](specification.md#83-server-info-v5-and-v6)). The client asks for it once after each connection when the server says it supports it, and on demand:

- Rust (desktop, Tauri): `ostp_client::app::server_info() -> Option<String>` returns the latest JSON (`operator`, `server`, `key`), `None` before it arrived or with a server that does not support it; it is cleared when a new connection starts and kept after the tunnel stops. `ostp_client::app::request_server_info() -> bool` asks again (false, nothing sent, while no connected server supports it); `BridgeCommand::RequestServerInfo` does the same through the bridge's command channel.
- Android: `OstpClientSdk.getServerInfo(): String` (the JSON, or `""`) and `OstpClientSdk.requestServerInfo(): Boolean`.

A key that has expired is closed by the server with reason 6; the stop reason the apps show says that the access key has expired and to ask the server owner to extend it.

### Profile lists, the information window and trust warnings

- **Lists.** Without subscriptions the profiles are one flat list. With subscriptions, each subscription is a folding group of its profiles and the profiles added by hand are one more group. A search field (name and server) appears once profiles and subscriptions together number 9 or more.
- **Information window** (the *i* button): the operator's section (shown with "Not given by the operator" for empty fields), the server (version, carriers, log privacy, IPv6, DNS filtering) and the user's key (traffic used and limit, expiry, device limit). The data comes from the tunnel, never from the subscription document, and the app keeps the last copy with the subscription, so the window also works offline. A server that does not send information is said not to.
- **No server key.** A profile without `pk` (protocol v5) is marked with a warning: anyone who has the key can pose as that server. Connecting is not blocked.
- **Key pinning.** A subscription refresh does not replace a server's key silently. The server is the same by host, port and carrier. A new key where there was none (v5 to v6) is taken without asking. A different key, or none any more, keeps the old profile and the subscription card asks whether to accept the new key or keep the old one; a key already refused is not asked about again.

## Your own server from the apps

Both apps can install OSTP on a VPS and manage it afterwards, for people who have bought a server and do not want to learn Linux. The SSH work is done by the `ostp-ssh` crate, shared by the desktop app (Tauri commands in `ostp-gui/src-tauri/src/servers.rs`) and Android (`serversCall` in `ostp-jni`).

**First run.** When the app has no profiles or subscriptions it opens on *Let's get started*:
- *I have a link*: an `ostp://` link or a subscription URL (on Android also by QR code).
- *I have a server*: address, SSH port, login, and a password or a private key (OpenSSH, PEM or PuTTY `.ppk`, with its passphrase). The app connects, checks the system (architecture, systemd, root or sudo), downloads the install script for its own release channel (`master`, `beta` or `alpha`) and runs `install.sh -y`, which installs OSTP, writes a config with one user and starts the service. The first user's links become profiles in the app. Every step and the server's output are shown as it runs.

**Server management** (*Settings → Server management*), per server:
- *Status*: service state, version, running time, connected sessions, users, OS, load, memory, disk; restart and update OSTP.
- *Users*: add, rename, revoke; traffic (kept across restarts and updates) and who is online; add a user's links to this app; share as a QR code.
- *Connection*: UDP/TCP port, TLS on 443 with the domain and certificate expiry, getting a certificate (`ostp cert issue`), subscriptions on or off.
- *DNS*: the server's DNS filter (block lists, safe search), shown from `ostp manage dns`. Switches for the filter, the takeover (the server answers every DNS query of its clients, whichever resolver they ask; by default it answers only queries sent to its own address, 10.1.0.1), blocking encrypted DNS (DoT/DoH, which has an effect only while the takeover is on) and safe search, and *Update lists*. The upstream resolvers, the lists with their state and the counts of rewrites and own rules are read-only here (change them in the web panel). Each change asks first, because the service restarts and connected clients drop for a few seconds. A server whose OSTP is too old for `manage dns` is told so, and nothing else is offered.
- *Management*: the web panel (turn on with a sign-in, open, turn off), the server log, the SSH host key, rename, reboot, uninstall OSTP, forget the server.

*Users* also edit limits in one write: traffic limit, device limit (`max_devices`), expiry (`expires_at`, a date or a number of days), and give a user a new random subscription link (the old one stops working). The devices that fetched a user's subscription are listed (a device is removed in the web panel). The app runs only `ostp manage` subcommands from a fixed list (`status`, `users`, `user-add`, `user-set`, `user-remove`, `user-rename`, `user-limit`, `user-devices`, `dns`, `server-info`, `logs`, `restart`) and a fixed set of actions (update, restart, reboot, uninstall, panel, certificate, subscriptions, overnet, DNS switches).

Changes that restart the service are refused while this device's VPN goes through the same server, since the answer would never arrive.

**How it talks to the server.** Everything runs over one SSH connection per server, kept open while the app runs. Commands run as root: directly when signed in as root, otherwise through `sudo -S` with the sign-in password on stdin, so it never appears on a command line. State and changes go through `ostp manage` (JSON, see [`server.md`](server.md#traffic-statistics-and-ostp-manage)); longer operations (install, update, certificate) stream their output line by line.

**Opening the web panel.** The app forwards a local port on `127.0.0.1` to the panel's port on the server's loopback through the SSH connection and opens it in the browser (an in-app browser tab on Android, so the app stays in the foreground and the forward alive). No port has to be opened on the server. The app also shows the panel's address through the VPN, `http://10.1.0.1:<port>/<webpath>/`, which works in any browser on a device connected through that server.

**Security.**
- The server's SSH host key is pinned by its SHA-256 fingerprint on the first connection; a different key later is refused ("host key changed"), not silently accepted.
- A password or key is kept only when the user asks. It is sealed with ChaCha20-Poly1305 in `servers.json` under a random 32-byte master key; the master key lives in the system credential store (Windows Credential Manager, Secret Service on Linux, the Android Keystore wraps it on Android). Without a usable store nothing secret is written and the app asks at each connection.
- The app runs only a fixed set of commands on the server (`ostp manage` subcommands, update, restart, reboot, uninstall, panel, certificate, subscriptions); the page cannot send arbitrary shell.

## System interfaces
- **Windows system proxy** (`sysproxy.rs`): writes and restores the WinINet proxy values; excluded domains go into its bypass list in both punycode and readable form.
- **TUN adapters** (`ostp-tun`): Wintun on Windows, native TUN devices on Linux/macOS; a userspace `netstack-smoltcp` stack reconstructs TCP/UDP flows from the raw IP packets the adapter delivers.
- **Process-based exclusion** (`process_lookup.rs`): finds the program behind a local socket through `GetExtendedTcpTable`/`GetExtendedUdpTable` on Windows and `/proc/net` on Linux, in both TUN and proxy mode, so per-process bypass rules (§[`client.md`](client.md)) work without a kernel driver.
