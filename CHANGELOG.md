# Changelog

What changed in each release, newest first. Russian version: [CHANGELOG.ru.md](CHANGELOG.ru.md).
The same text is built into the binary: `ostp changelog` (or `ostp cl`) shows the installed version's changes, `ostp cl --all` shows everything.

Versions are `X.Y.Z` for stable releases and `X.Y.Z-beta.N` / `X.Y.Z-alpha.N` for pre-releases (see [CONTRIBUTING.md](CONTRIBUTING.md#branch-strategy)).
Older history is on the [Releases](https://github.com/ospab/ostp/releases) page and in `git log`.

## [Unreleased]

- Added a dedicated WSS profile option, carrier labels in client and server logs, and opt-in WSS links in subscriptions.
## [0.5.2-beta.3] - 2027-01-01

- Added WebSocket and WSS carriers to the server and clients. Existing UoT links keep their framing after HTTP Upgrade.
- Added an Android Start VPN at boot switch that starts the saved profile after the first unlock and waits for a network.
- Windows waits for the physical route and retries transient network errors during startup.


- Android can start the saved profile through system Always-on VPN. If the in-process core stops, Android keeps routes up and shows a blocked state.
- Windows TUN refuses partial DNS and IPv6 firewall setup. Kill Switch limits its server exception to the selected transport and executable.
- Reject unknown explicit carrier values in links. Share carrier operations across UDP and UoT while preserving their wire formats.


- Documented the proposed carrier adapter interface and the compatibility checks required when adding a transport.

- Added Send feedback in Android More settings, using the same address and subject as desktop.

## [0.5.2-beta.2] - 2026-12-29

- Fixed the relay startup test so an occupied UDP port does not accidentally select a port already occupied by TCP.
- Keep the standard desktop layout throughout the supported resize range.
- Added a desktop feedback button that opens an email draft with basic device information and the app version.
- Windows TUN keeps blocking IPv4 and IPv6 after a helper crash. Added emergency recovery in Settings and speed and time scales to the desktop traffic chart.

## [0.5.2-beta.1] - 2026-12-28

### Added
- Windows TUN has an optional kill switch. It keeps IPv4 and IPv6 blocked outside the tunnel during reconnects. Only explicit IPv4 exclusions apply.

### Changed
- The profile editor keeps Save and Cancel visible and places TLS options beside the connection fields in wide windows.
- Updated desktop navigation, profiles, room search and address copying, server management, diagnostics, logs, settings and dialogs. The connection screen shows a minute of traffic, pending settings and a separate blocked state. Windows and Linux TUN no longer bypass shared CDN addresses for domain rules. Long process names require an exact match outside Linux.
- The desktop connection screen uses a single profile picker and shows queue delay separately when it is high. Profile search stays visible, and the log toolbar separates filters from actions.
- Desktop now uses a sidebar and separate screens for connection, profiles, rooms, servers, network checks, logs and settings. The connection log includes live core events and can be filtered, paused and copied.

### Fixed
- Proxy IP exclusions use the exact matched DNS result for direct connections. The desktop applies display preferences at startup, keeps navigation visible in small windows and warns before interrupting protection on a manual reconnect.
- Relay startup now requires both TCP and UDP listeners. UDP replies use the original listener, upstream resolution runs outside the receive loop, and both transports enforce concurrent session and admission limits across listeners.

## [0.5.1] - 2026-12-22

## [0.5.1-beta.2] - 2026-12-22

### Fixed
- Release promotion preserves beta iteration numbers and promotes the tested beta to stable.

### Fixed
- Connection statistics wrap long queue delays on narrow desktop and Android screens.

### Fixed
- Prevented DNS from falling back to direct queries when an enabled outbound proxy has an uppercase or unsupported protocol.

### Fixed
- TCP connections required to use an outbound proxy such as WARP no longer retry by IP after the proxy fails. IPv4 outbound CIDR rules also match IPv4-mapped IPv6 destinations for TCP and UDP.
- Android signals the core when network access returns on the same network and requests one extra recovery after 30 seconds of reconnecting in the background.

### Added
- `docs/ru/gost/`: design documentation of OSTP in Russian, laid out as GOST 7.32-2017 requires (draft). Written so far: title page, abstract, terms, abbreviations, introduction, section 1 (purpose and requirements) and section 2 (composition and architecture). The other sections are planned in the folder's README.

## [0.5.1-alpha.5] - 2026-12-06

### Added
- `ostp-tiny --exclude CIDR` (`OSTP_EXCLUDE`, separated by commas): addresses and networks kept out of the tunnel. As a gateway in TUN mode the client routed the answers to the LAN's hosts into the tunnel as well; excluding the LAN sends them back the way they came.

### Fixed
- TUN mode on Linux sent nothing through the tunnel when the host's own default route had metric 0, as in a MikroTik container (`default via 172.17.0.1`): it beat the tunnel's default route of metric 1, and in a container forwarding for the LAN every packet went back to the router, which sent it to the container again. The client now also routes `0.0.0.0/1` and `128.0.0.0/1` through the TUN, which win over any default route; the routes to the server and the excluded networks stay more specific. Checked by hand on a hAP ax³ (RouterOS container, TUN mode, one LAN host routed through it by a mangle rule) with the same two routes added.
- `ostp-tiny` exited when the server's name could not be resolved at start (on a MikroTik the container starts before DNS answers, and RouterOS does not restart a container that exited). It now tries again after 5 s, doubling to 60 s, for anything the network may mend (the subscription, the name, the connection); a bad link or config still ends it at once. A subscription with no usable link is an error instead of a crash.
- `ostp-tiny` in proxy mode printed the desktop hints `socks5://127.0.0.1:1088` and `eval $(ostp proxy-env)`, wrong in a container; it now prints the address it listens on and does not try to set a desktop proxy.

## [0.5.1-alpha.4] - 2026-12-05

### Added
- `ostp-tiny`: a separate small client for weak devices (MikroTik RouterOS 7 containers, OpenStick and other Linux ARM boards). Client only: a TUN gateway (default) or a local SOCKS5/HTTP proxy (`--mode tun|proxy`, `--listen`), every carrier the client has, an `ostp://` link or an `https://` subscription URL (its first link), or a client config file (`--config`). `ostp-tiny connect` reads every option from an environment variable too (`OSTP_LINK`, `OSTP_MODE`, `OSTP_LISTEN`, `OSTP_CONFIG`, `OSTP_ROOM`, `OSTP_NICK`), as RouterOS container settings need; logs go to stdout. Optional parts are Cargo features chosen at build time, nothing is loaded at run time; the first is `rooms` (`--room`, `--nick`). Built with the new profile `release-tiny` (size, fat LTO, stripped, abort on panic). Releases carry `ostp-tiny-linux-<arm64|armv7|amd64>.tar.gz` and `ostp-tiny-rooms-linux-<arm64|armv7|amd64>.tar.gz` (the binary, a systemd unit, an example env file) and the MikroTik container images `ostp-tiny-mikrotik-<arm64|arm|amd64>.tar`. See [docs/en/tiny.md](docs/en/tiny.md). Not checked on a real MikroTik or on ARM hardware: whether `/dev/net/tun` and forwarding work inside a RouterOS container, and the container image.
- `ostp-client` has a `rooms` feature (on by default, so nothing changes for the apps and `ostp`). Built without it, the client does not announce the rooms feature and ignores room frames, as for a server with no rooms; the wire is unchanged.

### Changed
- CI: the Windows job ran the tests, the desktop app check and a release build one after another (about 12 minutes whenever `Cargo.lock` changed, as its cache key did not survive that). They are now three jobs side by side, each with a dependency cache that survives a `Cargo.lock` change, and Windows test builds carry no debug info.
- Reading a share link into a client config (`parse_ostp_link`) moved from the `ostp` command into `ostp-client`, so `ostp` and `ostp-tiny` share one implementation. Behaviour is the same.

## [0.5.1-alpha.3] - 2026-12-05

### Added
- Server panel: a Rooms page. It lists the rooms with who is in them and online, creates the owner's rooms (members, password, ports, listed), deletes any room (a user's too), turns user rooms on or off and bans or unbans a user from rooms.

### Fixed
- Rooms on Windows: nothing a member sent reached the room. The route to the room network went through the tunnel's address `10.1.0.1`, so Windows sent room packets from `10.1.0.2` instead of the member's room address, and the server dropped them as spoofed. The route is now on-link on the tunnel adapter, and the room address is the source; a room route left behind, through `10.1.0.1` or on-link, is removed before the new one is added. Checked by hand on two Windows machines with the route changed the same way: Factorio connects across the room.
- Console client: a room asked for with `--room` that cannot be joined (the server has no rooms, no display name, not TUN mode) now says why in the output instead of nothing.

## [0.5.1-alpha.2] - 2026-12-04

### Fixed
- Desktop app: the Rooms page always said "Connect to a server to use its rooms" while connected: its three commands (`rooms_state`, `rooms_request`, `rooms_set_nick`) were missing from the app's list of allowed commands, so every call was refused. Three commands removed earlier (`get_config`, `get_autostart`, `list_running_processes`) are gone from the list too.
- The Linux MIPS (mipsel) build of 0.5.1-alpha.1 did not compile: the rooms and UDP association code used 64-bit atomics, which 32-bit MIPS lacks. They now use `portable-atomic`, as the rest of the code does.

## [0.5.1-alpha.1] - 2026-12-04

### Added
- Rooms: a private IPv4 network between chosen users of one server (friends and a game one of them hosts, a LAN party). Whole IP packets (TCP, UDP, ICMP) go between members inside the tunnels. Needs TUN mode: the client takes packets for the room network out of the TUN before the userspace network stack and sends them whole as `RoomPacket` datagrams; the server passes a packet on only from the sender's own room address to a joined member of the same room (IPv4 unicast, at most 1400 bytes, within the member's rate limit, through the room's optional port filter, off by default), and the room network never leaves the server for the internet; the receiving client writes it into its TUN. While joined, the TUN interface carries the member's room address and the network has a route into the tunnel (Windows `netsh`, Linux `ip addr`, macOS `ifconfig alias`); both go on leave or disconnect. On Android the VPN interface is established again with the extra address and route and the running tunnel moves to it: the connection to the server stays, programs' open connections drop for a moment. Rooms of the owner (the `rooms` section: members by user name or sub_id, or a password instead of a member list, `listed`) and, with `rooms.user_rooms`, rooms made by users: any client with a key can, inside the tunnel, make a room (name, password, listed or hidden), list the listed rooms (name, members, password or not, whether it is in it; never a key, a sub_id or a user name), join with a password, leave, and as creator change the password, remove a member or delete the room. Members see each other by a display name the user chose (1 to 24 characters, asked the first time the Rooms page opens, saved as `room_nick`), never by the key's user name; a join without one is refused, and a name is unique in a room. Limits (`rooms.limits`): password at least 8 characters, stored as a salted PBKDF2 hash only, never logged or sent back; 5 wrong joins a minute per key and per room name, then a lockout of 60 s that doubles (an hour at most), the same answer for a wrong password and a missing hidden room; 3 rooms per key, 16 members per room, 100 rooms; 2000 packets and 4 MiB a second per member; a room of a user with nobody connected for 24 hours is deleted; rooms of users, their members and password hashes are kept in `rooms.json` next to the config. In `strict` log mode no room or member name is logged. Owner: `ostp rooms` lists every room (hidden and users' too), deletes any, `users on|off`, `ban USER` / `unban USER` (a banned key can do nothing with rooms, the apps do not show the button, a member is taken out on the next reload), `password`, `listed`; the same through the API (`/rooms`, `/room-admin/...`). Hot reload applies it. Apps: a button with a people icon on the subscription card, only while connected to a server whose info, received inside the tunnel, says rooms are available, opens the Rooms page (the list with locks and counts, join with a password, make a room, the current room with your address and a copy button, members and their state, leave, and for the creator change password, remove, delete; errors in words). `ostp connect LINK --room NAME --nick NAME` in the CLI. On the wire: `Features` bit 4 (announced by every client, answered only by a server that has rooms) and the frames `RoomRequest`, `RoomEvent`, `RoomPacket` (16 to 18); rooms need a v6 session; older v6 peers skip the frames. The server info gets a `rooms` object (`available`, `user_rooms`). The helper `ostpd` now passes the server's info and the rooms state to the desktop app. Tests: the frames; the hub (anti-spoofing, a stranger and a wrong room, broadcast and multicast, the port filter, nothing leaves for the internet, delivery across shards, password hashing and never echoed, rate limit and lockout, the same answer for a wrong password and a missing hidden room, the limits, names, the TTL, the state file round trip, creator-only actions, `user_rooms` off, bans applied live, display names); the client (packets taken before the netstack and others not, packets written to the TUN, the requests, a reconnect); the whole chain with a real server and real clients (two members exchange UDP, TCP-shaped and ICMP packets through the server; a stranger, a wrong password, a spoofed source, a banned key and proxy mode get nothing; rooms made by users); the desktop and Android pages. Not yet checked on a real machine: the TUN address and route changes on each system, and the Android interface re-establish.

### Fixed
- Thousands of "listening" UDP ports on the server (`ss -lun` showed 40000 to 60000) and a UDP socket held for each such flow. For every UDP flow of a client the server opened an unconnected socket at once and kept it until the client closed the flow (5 minutes), even for DNS that the server answers itself; with an outbound SOCKS5 proxy (WARP) it also opened a proxy association (a local socket plus a TCP connection) per flow. Such a socket accepts datagrams from any address on the internet and passed them into the client. Now nothing is opened for a flow; the first datagram that really has to leave makes a socket connected to its target (the kernel lists it as established and drops datagrams from other addresses), and it is closed after 60 s idle (15 s for port 53). A flow that sends to several targets keeps one socket per target (up to 16). The proxy association is made only by the first datagram the rules send to the proxy, its socket is connected to the relay, and it is closed after 60 s idle or with the flow. The client closes UDP flows to port 53 after 15 s idle instead of 300 s. No change on the wire. Tests: a datagram from another address is not forwarded, an association whose traffic goes direct makes no connection to the SOCKS5 proxy, DNS answered by the server opens no socket. Not yet checked on a real server.

## [0.5.1-beta.1] - 2026-12-02

### Security
- A repeated first handshake message no longer reveals the server. To spare a client whose reply was lost a second session, the server kept its reply for 300 s and sent it to whoever repeated the handshake, from any address. A censor that copied a client's first datagram could send it from its own address within those 5 minutes and get an answer: confirmation that an OSTP server listens there. The reply now goes only to the address the handshake first came from; from anywhere else the server stays silent, as for anything it cannot verify. A client whose NAT mapping changed in the middle of a handshake makes a new one. No change on the wire. Test: the repeat from the same address gets the same reply, from another address nothing.

### Changed
- Server: packet processing now runs on one loop per CPU core instead of a single loop, so throughput scales with cores (at 1 Gbit/s over UDP with 16 clients on 4 vCPU: 456 to 879 Mbit/s, ping under load 1.6 s to 47 ms; the busiest server thread went from 99% to 41%). Sessions are spread across the loops; limits, replay protection, roaming and restart notices work server-wide as before. The wire format is unchanged. Not yet checked under load per loop: key, traffic and device limits, key expiry, hot reload; the speed spread between clients is wider (23 to 188 Mbit/s in the test).
- Documentation: one layout for the site that publishes it (docs.ospab.org/ostp): `docs/<lang>/` for the pages, the design notes of v6, WARP and carriers moved to `docs/<lang>/design/` as the history of the decisions, every page starts with the version it applies to, and the index is grouped into reference, guides, how it works, design history and development. The GitHub wiki is no longer part of the repository (it was a submodule); the documentation and the forum are on ospab.org.
- Development: CI and the release no longer build the dead `ostp-control` panel (the panel is `ostp-server/panel`); three desktop-app commands nothing called (`get_config`, `get_autostart`, `list_running_processes`) and an unused function in `ostp-warp` are removed.

## [0.5.0] - 2026-11-29

## [0.5.0-beta.3] - 2026-11-28

## [0.5.0-beta.2] - 2026-11-27

### Fixed
- Delay of seconds under upload. Two causes, found with a load test (100 Mbit/s, 40 ms, ten clients uploading: 2 s of ping over UDP, 1.5 s over TCP). UDP: every 10 s the congestion controller took the current round trip as the path's floor even with a queue standing, so the queue became the floor, four times more was then allowed, and the delay grew window after window. It now drains first (a few packets for 200 ms, as BBR's ProbeRTT) and takes the floor over the last minute. TCP and TLS: the client's upload goes into a TCP connection whose own congestion control fills the provider's buffer; the client now applies the delay signal to its upload there too (the server's sending is unchanged).
- A server restart no longer disconnects clients. `ostp` (every command that restarts the service, `ostp restart`, and the install script on an update) leaves a marker in `/run` right before the restart; the server that stops with it tells its clients "restarting" (close reason 1) instead of "shutting down" (5). A client told 1 keeps the tunnel up and makes a new session every second until the server answers, for up to 2 minutes, then stops with a message; the programs' connections of the old session are reset, since the server's state is gone. A real stop (`systemctl stop`, a stop without the marker) is still "shutting down" and stops the clients. Clients before this version stop on either reason. Tested: the marker's age check in a unit test; not yet on a real server.
- Android: the Quick Settings tile and the notification say Connected only once the server answers (Connecting… until then), and the tile now really updates while the shade is open (the refresh call the service used works only for active tiles, so it did nothing). If the connection ends on its own while the app is closed (the server closed the session, the key expired), the VPN turns off within a few seconds instead of staying on with no traffic. Development: CI compiles the Android app (debug APK, arm64) and runs its unit tests. Tested in CI only; not yet on a phone.
- Server outbound rules by domain (`domain_suffix`, e.g. WARP for google.com and youtube.com) now apply to clients in TUN mode (Android, desktop TUN). The client sent only the destination address, so a domain rule never matched and Google saw the server's own address (over IPv6 on a server that has it) instead of WARP's. The client now sends the site name from the TLS handshake (it also reads a ClientHello that arrives in two segments, as Chrome's and Firefox's post-quantum ones do); if the server cannot connect by that name within 3 s, the client retries once by address. For UDP and QUIC the server matches an address by the names it saw for that client in DNS answers and connections by name (10 minutes per name, at most 50,000); a datagram whose rule needs a proxy that cannot carry UDP is dropped, and the browser falls back to TCP where the name is known. Tested with unit tests; not yet on a device or with WARP.
- Windows TUN: DNS no longer leaks outside the tunnel. While connected the adapter always has a resolver (`tun.dns`, else 1.1.1.1) and the lowest metric, and Windows Firewall rules (`OSTP DNS guard ...`) block DNS (ports 53 and 853, UDP and TCP) to every address except the tunnel's resolver. When IPv6 is not carried by the tunnel, outbound IPv6 is blocked too (the server stays reachable). The rules go when the tunnel stops and are cleared before the next start. A reconnect uses the server's last known addresses when its name cannot be resolved, since DNS then only works through the tunnel. Tested: rule construction in unit tests on Windows CI; not on a real network.
- The apps' own requests (subscription refresh, update check and download) go through the tunnel while it is connected, so the provider and GitHub no longer see the real address. New setting "Use the tunnel for subscriptions and updates", on by default, in both apps; with the tunnel off they go direct as before. If the tunnel is on and the request fails, the app shows an error and does not send it directly. Unit tests with a fake SOCKS5 proxy; not tried on a device.
- Android Quick Settings tile: a tap now connects. It looked for the server and key at the top of the saved config, where they are not (they sit under `ostp`), so it always opened the app instead. On Android 14 and later opening the app from the tile crashed it (the Intent form of `startActivityAndCollapse` is refused there); it uses a PendingIntent now. The tile shows the profile name, "Connecting…" while the core starts, "No profile" when there is nothing to connect to, uses a monochrome icon instead of the coloured launcher one, and asks to unlock first on a locked phone. The notification is one quiet line: the profile name, Connected or Connecting, and one action; no sound, vibration, badge or time. Checked in code only, not on a device.
- Android: the tunnel's DNS is only the one chosen (the user's, the server's, or 1.1.1.1 by default). 1.1.1.1 and 8.8.8.8 were always added as fallbacks, so with the server's resolver or the user's own the phone still asked Cloudflare and Google, past the server's filtering. Not tested on a device.
- Overnet no longer cuts off name resolution. While a server served `.ov` (overnet entry on), it refused encrypted DNS to public resolvers on its own (DoT on 853, DoH to a resolver's address on 443, also over UDP) so devices would fall back to plain DNS. A device whose Private DNS names a resolver, or a browser with a DoH provider set by hand, cannot fall back and lost all name resolution ("could not resolve host"); `https://1.1.1.1` did not open either. Found on a server with overnet entry on. Overnet now answers `.ov` on plain DNS only and refuses nothing; blocking encrypted DNS is only the operator's explicit `ostp dns takeover`. A device that resolves over DoH or DoT does not see `.ov` names.
- `ostp warp enable --rules` sent everything through WARP, not only what the rules name. It kept the `default_action` of the operator's `outbound` section, and an absent one (which the server reads as "proxy") or "proxy" meant every connection went to WARP: every site saw WARP's address, and DNS to public resolvers went through WARP's SOCKS5 UDP too, which on one server left clients with "could not resolve host". `--rules` now writes `default_action: "direct"`, and refuses a section whose only "proxy" is the default (that is `--all`). Run `ostp warp enable --rules` again to fix an existing config. The config check said an absent `default_action` meant "direct"; it now warns that it means "proxy". Tests: rules with a default of "proxy" or none come out with "direct".

### Added
- Apps: a profile whose link has no server key (protocol v5, the server is not verified) is marked with a warning that says anyone with the key can pose as that server; connecting is not blocked.
- Apps: a subscription refresh no longer replaces a server's key silently. When the key of a server changes or disappears, the old profile is kept and the subscription card asks whether to accept the new key or keep the old one (a key that appears where there was none, v5 to v6, is taken without asking). This is how SSH treats a changed host key: a subscription intercepted on the way can no longer swap the server unnoticed.
- Apps: the server information window always shows the operator's section ("Not given by the operator" for empty fields) and says when a server does not send information about itself (it needs OSTP 0.5.0-beta.1 or newer).
- Development: CI runs the apps' tests too (`flutter test`, `node --test` for the desktop JavaScript); only static checks ran before.

### Security
- Subscription links can be replaced and no longer come from the access key. A new user gets a random subscription id (`sub_id`); before, the link's token was a hash of the access key, so it could not be revoked without changing the key and anyone with the key could compute it. `ostp manage user-set WHO --new-sub-id`, or "New subscription link" in the panel (`POST /users/{key}/sub-id`), gives a user a new link and the old one stops working at once; the key and the user's devices stay. Existing users keep their links; `ostp manage sub-ids` lists them and `--assign-missing` moves them to random ids only when you run it (their old links then stop working, and the command prints the new ones).
- Behind nginx, Apache or Caddy a wrong subscription link no longer reveals OSTP: it got OSTP's own answer while any other path got the web server's 404, and comparing the two showed what was behind the path. OSTP now answers a bare 404 and the web server replaces it with its own error page, the site's own one included (nginx `proxy_intercept_errors` with `recursive_error_pages`, Apache `ProxyErrorOverride`, Caddy `handle_response`). Rewrite an OSTP-managed site with `ostp sub set --vhost`; a site kept by hand needs the new block printed by `ostp sub enable` (`ostp sub status` warns when the site is older). With OSTP's own TLS a wrong link gets the same decoy as any other path, as before.
- `ostp sub enable` and `ostp init` pick a random subscription path (`/` and 10 characters) when none is set, so a scanner does not know where to look; existing paths, `/sub` included, are kept.
- Tested: unit tests and the request path through the listener in the same process. Not tested: real nginx, Apache and Caddy, the panel button in a browser. A link given a new id may not open for up to 5 s while the server's lookup index catches up.

### Fixed
- Android app, server management: the five tabs (Status, Users, Connection, DNS, Management) did not fit a phone screen and were cut off; the tab bar now scrolls sideways.

## [0.5.0-beta.1] - 2026-11-22

### Added
- Access keys can expire: `expires_at` (Unix seconds, UTC) in an `access_keys` entry, `ostp manage user-add/user-set --expires YYYY-MM-DD|<N>d|never`, a date field in the panel, and in the apps' user editor (server management). A client with an expired key is told so inside the tunnel (new close reason 6, "the access key has expired") and does not reconnect; clients before alpha.6 see a plain close, 0.4.x clients are refused as with a used-up traffic limit. Subscriptions are served as before. Covered by unit and end-to-end tests; the panel field is not tested.
- A server can describe itself to its clients, and nothing of it is visible before connecting: a `server_info` section in the server config (name, location, contact, an "about" text in Markdown), editable with `ostp manage server-info`, in the panel and in the apps. Together with what the server reports about itself (version, carriers, log privacy, IPv6, DNS filtering) and the key's traffic, limit, expiry and device limit, it is sent only inside the tunnel, on request (new relay messages `InfoRequest`/`ServerInfo`, offered with a `Features` bit; older peers never see them), at most once per 10 s per session. The specification describes them.
- Apps: an "i" on each subscription in the settings opens its server's information: the operator's own words (marked as such; the "about" text in a safe Markdown subset, no HTML, links opened only after confirmation), what the server reports (with a plain note on what `debug` logging means) and the key. It arrives while connected and the last copy stays with the subscription, so it opens offline too. A subscription shows until when its key is valid, "N days left" in the last week, or "expired"; profiles of an expired subscription are marked unavailable.
- Apps: profiles are grouped under their subscription (those added by hand in their own group); groups fold and remember it, the one with the selected profile is open, and a search field appears for long lists.

### Changed
- Development: CI also compiles the desktop app's backend and its privileged helper (`ostpd`), which only the release built before.

### Fixed
- Server, UDP: a failed receive on the UDP socket ended its receive loop for good, so the server stopped taking any UDP (handshakes included) from every client until a restart, while TCP and TLS kept working. On Windows this happens routinely: a datagram to a client socket that has closed (a client that moved to a new socket, quit or reconnected) comes back as ICMP port unreachable, and the next receive fails with `ConnectionReset`. A failed receive is now skipped (logged and retried after 10 ms when it is not a reset). Found by the roaming test on Windows, which failed now and then for this reason.
- A server without IPv6 (switched off in the kernel, or no IPv6 route) and a device with IPv6: the tunnel carries the device's IPv6 too (Android routes `::/0` into it), so apps connected to the IPv6 addresses DNS gave them. The device's network stack accepts a connection at once and only then the server tries the target, so the app saw an IPv6 connection succeed, sent its request and got a reset, then waited and retried; pages and videos loaded in fits. A server's log showed it as bursts of `CONNECT failed ... failed` (`Address family not supported by protocol`). The server now checks at start whether it can reach IPv6 at all and, if not, answers DNS queries for IPv6 addresses (AAAA) that come through the tunnel with an empty answer, so apps use IPv4 from the start; the log says so at start. Apps with their own encrypted DNS are not covered. Test: an AAAA query gets an empty NOERROR answer with the same id, other queries are left alone.
- Server log: such a failure now reads `no IPv6 on this server` instead of `failed`. In `debug` the server no longer logs a line per data packet (`Deliver app payload`, about 50,000 lines in 3 minutes of browsing), which buried everything else.

## [0.5.0-alpha.6] - 2026-11-22

### Fixed
- Protocol v6, forward compatibility. An authenticated frame that this version cannot read (a frame kind, `Close` reason or reset reason added by a newer version, or a malformed field) used to be refused before its nonce was recorded: the receiver kept a hole there, the sender resent the frame for minutes, and the session stalled behind it. Such a frame is now recorded, acknowledged and ignored. A `Close` always closes: an unknown reason reads as `Normal`, a text that is too long is cut, and one that is not UTF-8 is read lossily (before, the frame was refused and the session stayed up). An unknown reset reason reads as `Lost`. Tests: a frame of an unknown kind leaves no hole and the data behind it is delivered; each kind of bad `Close` closes the session.
- TLS and TCP carriers: 3 seconds without hearing the peer were taken as a path change on every carrier, so on a byte stream the sender reset its congestion state and resent the whole window (up to 8192 frames) into the same connection, which was about to deliver it anyway. This now happens only on UDP; a real move to another connection still resends. On these carriers an unacknowledged UDP datagram of the tunnel is no longer called lost after 4 RTOs (it is queued, not lost) and no longer cuts the congestion window; it is given up only when its connection is left. Test included.
- UDP with automatic MTU: when black-hole detection lowers the datagram size, frames already in flight at the larger size cannot be resent smaller (a frame's bytes and stream position are fixed), and their streams hung for 5 minutes until the frames were given up. Those streams are now reset at once (the app sees a reset, not a hang); other streams are not affected. The black-hole test checks it.
- UDP: a retransmit timer that runs out is now a congestion signal, as in TCP and QUIC (RFC 5681 §3.1, RFC 9002 §7.8). Before, only NACKs reduced the window, so on a path losing everything the sender kept its full window and resent into it every RTO. One response per tick, at most one reduction per round trip.
- Client: window updates for downloads (`Consumed`) waited in the same queue as upload data and went out only when the upload window had room, so a full upload stalled the download too. They now bypass the queue (they are not ordered with upload data); everything else keeps its order, and at most 64 events are held so local programs still feel the backpressure. The loop's timers (retransmits, keepalives, link checks, metrics) now come before inbound data, which during a busy download could keep them waiting.
- Server, latency under load: the congestion window did not really limit what the server sent. Readers of target connections were told how much the window allowed, but data they had already read and handed to the packet loop was invisible to it, and every ACK handed them the whole window again, so under load the queue in front of a client (and the ping behind it) grew without bound; readers that woke together each took the same budget, so a page with 30 streams sent about 480 KB at once whatever the window said. The budget now counts data taken from targets but not yet sent, and a reader takes its share atomically after reading, for what it read (TCP never has more in flight than its window, RFC 5681, RFC 9002 §7). Tests: 30 readers woken together take exactly the budget; queued frames are not handed out again by an update.
- Server, TCP and TLS carriers: ACKs, handshake replies, resends and stream control messages are no longer dropped from a full queue (only stream and UDP data are); they wait up to 10 s. A client that reads nothing for 30 s is disconnected (the write had no timeout). The drain rate is measured even when the queue keeps emptying, and a new connection starts with a queue of 128 frames instead of 768 (about 2.8 s at 3 Mbit/s, right when a client reconnects). A connection left behind by a session that moved is closed after 30 s.
- Server, streams and sessions: a connection to a target that completes after its stream or session ended is closed instead of keeping the connection, its task and a stream slot until the target closed it; `ConnectOk` now always goes out before the stream's data. A new session that takes the id of one just dropped closes the old session's streams at once (they wrote into the new one). A failed UDP bind in a v6 session is reported to the client and frees the stream. A UDP proxy socket that keeps failing no longer spins a CPU core. Replay-cache and expiry checks run once a second instead of every 10 ms tick (they scanned up to 50,000 entries 100 times a second in the one loop all sessions share).
- Server configuration: writes of `config.json` by the CLI and by the server no longer collide. Each writer has its own temporary file and a lock shared between processes (`<config>.lock`). User changes from the panel are applied to the file on disk instead of rewriting the key list from memory, so a user added with `ostp manage` in the seconds before a reload is no longer lost. A failed save now rolls the change back in memory for delete, edit and limit too (only create did). `PUT /users/{key}` no longer clears the name or the limit when the request does not mention them (an explicit `null` clears).
- `/api/subscribe` returns the server public key, so the profile is v6 (it was a v5 profile for a v6 server), writes `carrier` instead of the old `transport`, and applies the device limit like the subscription page. A browser opening a subscription that needs a device ID gets a page explaining that instead of raw JSON. The panel shows the version with its channel (`0.5.0-alpha.5`, not `0.5.0`); so does `ostp changelog`.
- Panel sign-in attempts are limited per source address (10 a minute, IPv6 per /64, 200 a minute in total) instead of 10 a minute for the whole server, which anyone could use up. Panel files cannot be framed (`X-Frame-Options`, CSP `frame-ancestors`).
- Certificates: a crash between writing the key and the certificate no longer leaves a pair that does not match (the last good pair is kept as `.prev` and used if needed). A failed ACME self-check (no NAT hairpin) is a warning and the CA is still asked. Device records of removed users are pruned.
- CLI and SSH management: `ostp panel enable` with a password on stdin sets it even when one was set before (the apps' new password was ignored). The apps send the panel password over the SSH channel's input, no longer on a command line where `ps` showed it (the access key of `user-add` still is). `ostp uninstall` needs `--yes` (or typing `yes`), honours `--config`, and keeps the configuration unless `--purge`; the apps, which ask first, pass both. The installer is downloaded to a `mktemp` file, not a fixed `/tmp` name. Adding a server that is already saved checks its host key before signing in. A user is found by exact key, then exact name, then number (a user named `2` no longer shadows user number 2). Copies made by `init --force` in the same second no longer overwrite each other.
- Client, TUN: stopping the tunnel stops all its tasks (they kept the device and the userspace stack alive, and a restart in the same process met the old adapter). On Windows a failed default route through the TUN is now an error instead of a tunnel that is "up" while traffic goes direct; cleanup is synchronous and the firewall rules are not added twice. On Linux a default route without a gateway (`default dev ppp0`) is handled, every `ip` and `resolvectl` result is checked, and the route has an explicit metric. A CIDR exclusion installs a route for the whole prefix, not only its first address.
- Client, local proxy: a SOCKS5 domain of 255 bytes no longer crashes the connection; the HTTP proxy handles a body that arrives with the headers, data after a `CONNECT` request, and IPv6 literals; the UDP relay accepts datagrams only from the host of its control connection; a proxy bound to a non-loopback address logs a warning (it has no authentication). UDP sessions outside the tunnel expire after 5 minutes idle (they leaked a socket and a task each), and the first packet after a session expired is delivered. The system proxy settings the user had are saved (also to a file, for a crash) and restored when the tunnel stops. IP fragment reassembly checks the total length with the header and limits each datagram's parts. Process exclusions match the exact program name (`ssh` matched every name containing it).
- Android: a panic in any JNI call no longer takes the app down, and one that happened while the state was locked no longer prevents the next start. A busy proxy port is reported by `startClient` instead of a tunnel that silently does not work. Exclusions can be changed while connected (`updateExclusions`). The app is excluded from backups (access keys were included). A VPN permission request that timed out no longer blocks the next start or starts the VPN late; the tunnel no longer lets apps opt out of it (`allowBypass`); the quick settings tile does not start without a profile and shows the real state; a quick stop and start no longer tears down the new tunnel.
- Desktop app: managing a user with a key, a traffic limit and a device limit at once was refused ("argument is too long"; the limit was 6 arguments); the limit is 10 and the errors for count and length differ. Values from the server's status are escaped. The connect button no longer offers to cancel while it cannot, and after a slow start it shows the real state.

### Added
- Development: CI builds the Android JNI bridge for the host and runs its tests (the Kotlin declarations are checked against its exports); it was built only by the release.

## [0.5.0-alpha.5] - 2026-11-21

### Fixed
- TLS and TCP carriers: after a client moved to a new TCP connection, the server marked everything in flight as due and resent up to 512 frames every 10 ms tick (a quarter of the congestion window, which on a byte stream grows to 8192 frames), straight into the new connection's send queue, past its limit. The queue then dropped frames (a server's journal showed more than 16,000), and on a byte stream a dropped frame is resent only after seconds; streams starved and the session ended with "the control stream was lost". Resends on a reliable carrier are now held to the room the connection's queue has before each tick, as new data is (RFC 9002 §7, RFC 5681 §3.1: retransmissions are subject to the same sending limit), and the rest follow on later ticks, oldest first. Test: after a path change with 20 frames in flight and room for 5, five are resent, none into a full queue, the other fifteen when there is room again, none twice; UDP is unaffected. Not yet run on a real slow link.
- Latency under load on TLS and TCP carriers. A ping or a page waited behind everything a busy download had queued; three parts of that queue are shorter now:
  - The kernel keeps at most 16 KiB unsent for a TCP/TLS client instead of 128 KiB (`TCP_NOTSENT_LOWAT`; about 0.3 s less at 3 Mbit/s). `sendmsg()` adds no new buffers past the mark (kernel ip-sysctl documentation), and data already sent is not limited, so throughput does not depend on it.
  - The server asks for BBR congestion control on these sockets (Linux; the default stays when the kernel has no BBR, and the log says which). BBR paces to the bottleneck's rate instead of filling its buffer until a loss as CUBIC does, so a slow link's queue stays near one round trip.
  - The streams of a session take turns: each read from a target takes at most 16 KiB of the session's send budget and then yields, where the first reader to wake used to take all of it, so a bulk download kept other streams waiting (round robin in the spirit of RFC 8290's flow queueing).
  
  Not measured yet on a real slow link.

### Added
- Development: a CI workflow (`.github/workflows/ci.yml`), so nothing large needs to be built locally. It runs on pushes to `beta` and `master` that change code (changes only to `docs/`, Markdown files and licences start nothing), and by hand for `alpha` or any other branch (the Actions tab, or `gh workflow run ci.yml --ref alpha`). It runs the tests of the core, client, server, CLI and SSH crates on Linux and on Windows (the end-to-end v6 and roaming tests included; the TUN crate on Windows too), builds a Linux x86_64 binary (musl) and a Windows x64 one with `wintun.dll`, kept as run artifacts for 14 days (`gh run download <id> --name ostp-linux-amd64`, `ostp-windows-amd64`), and checks the apps (`node --check` on the desktop JavaScript, `flutter analyze` with errors and warnings fatal). Releases are unchanged (tags, `release.yml`).

## [0.5.0-alpha.4] - 2026-11-19

### Added
- Automatic MTU. `mtu` in the client config is now `"auto"` (the default, also when the field is missing) or a number; a number is a fixed size as before, so existing configs work unchanged. With `auto`, a v6 session over UDP finds the datagram size by itself, per direction (the client for what it sends, the server for what it sends to that client), in the spirit of RFC 8899: it starts at 1200 bytes and probes 1280, 1350, 1400 and 1452 with padded `KeepAlive` frames that the peer must acknowledge. An ACKed probe confirms the size; a rung whose probe is lost three times in a row is the ceiling; frames of one size that are resent three times and lost while smaller ones get through (a black hole) lower the size below the lost one, and the log says so; a ceiling is probed again after 10 minutes and a path change starts over from 1200. A lost probe is not a congestion loss and leaves no hole behind (an `Abandon` closes it). Chunking follows the size found (the client's `max_payload`, the server's readers through a shared handle). Wire compatibility: probes are existing frames (`KeepAlive` with padding), but discovery runs only on v6 sessions: a lost probe on a v5 session would be a hole in the nonce space that a v5 peer cannot close, so v5 keeps its size (1140 under `auto`, as before), and on TCP and TLS the size does not matter and is not probed. With `auto` the TUN device keeps its MTU of 1140 and the local proxy reads whole. The desktop and Android apps: the MTU field is empty for Auto (a number fixes it). Tests: the ladder as a state machine (climbing, ceilings after three losses, re-probing after 10 minutes, black hole evidence with injected time); in the protocol machine over a simulated path (1500, 1300, a path that shrinks from 1452 to 1420, a dead path that is not a black hole, a path change, v5 and reliable carriers stay off); the config (`auto`, a number, an empty field, nonsense); an end-to-end run through a UDP path that drops datagrams above 1300 bytes (only the six 1350-byte probes are lost, a 300 KB echo arrives whole, the largest datagram that went through is exactly 1280). Not covered: a real path with a small MTU, IPv6 paths, the Android app.

### Fixed
- TLS and TCP carriers: the server let the queue toward one client grow to about 15,000 frames (20 MB), and the kernel socket buffer added megabytes more. On a byte stream OSTP sees no loss and its delay signal is off, so nothing held that back: on a link of a few Mbit/s the queue was tens of seconds long, and everything behind it waited that long. The apps' RTT (a ping inside the tunnel) read up to 50 s, and videos froze about a minute in. Now the server measures how fast each TCP/TLS connection drains while frames wait, and lets the queue hold about 100 ms of that rate (at least 64 frames; about 1 MB before the first measurement). On Linux the socket keeps at most 128 KiB unsent in the kernel (`TCP_NOTSENT_LOWAT`). UDP clients are not affected. Tests: the rate counts only time when frames waited, the queue limit follows the rate, a newer connection from the same address keeps its own measurement. Not yet measured on a real slow link.

### Changed
- Stalls no longer wait for the backoff timer. A frame lost on a datagram path waited 0.1, 0.2, 0.4, 0.8, 1.6, 3.2, 6.4 s and then 6.4 s again (the cap was 8 s): tens of seconds in total, during which a v5 session delivers nothing behind it. Now each side treats data in flight with no ACK progress for longer than `max(4 x SRTT, 1 s)` as a stall and resends the oldest unacknowledged frame at once (a tail-loss probe), again every such period until an ACK moves; the probe does not shrink the congestion window. The backoff between two sends of one frame is capped at the same `max(4 x SRTT, 1 s)` (never shorter than the RTO itself, never longer than 8 s), so the whole schedule of one frame is about 8.5 s instead of 38 s on a fast path. A frame that is never resent (a v6 datagram, a path MTU probe) is not probed. On a reliable carrier (TCP, TLS) nothing is resent on a timer, so a stall there is only counted and logged: nothing heard from the peer for more than 5 s while data waits. Stalls are logged at `info` without any address or destination (the number, how long, frames in flight, what was done), the first and then every power of two. The detector acts only inside the session: it never reconnects, moves the session or changes the carrier. Tests: the detector with injected time (threshold, one probe per period, progress ends it, idle time is not a stall, numbering and the power-of-two log, a retracted stall); in the protocol machine for v5 and v6 sessions (the oldest frame is resent once before its timer, an ACK ends it, acknowledged data and an idle session never stall, the threshold follows four SRTTs, a probe alone is not a stall, a reliable carrier counts and resends nothing, a path change forgets the old stall); the backoff cap. Not covered: an end-to-end run over a lossy path, a real mobile network.
- The RTT the apps and the CLI show is now the network path's own round trip, taken from the congestion controller (the smoothed RTT of ACKs of frames never resent, `ProtocolMachine::path_rtt`; with several sessions, the best live one). It used to be the in-tunnel ping, which waits behind every data frame queued ahead of it and so measured the queue as much as the network. The in-tunnel ping stays as a second number, the queue delay (in-tunnel RTT minus path RTT, never negative): the apps show it next to the RTT when it is above 200 ms (`42 ms · queue 1.8 s`; the CLI status line, the Android home screen, the desktop app). `BridgeMetrics` and `UiEvent::Metrics` carry both (`queue_ms` is new; the Android metrics JSON, the desktop `get_metrics` and the `ostpd` helper messages gained it, an older helper without it reads as 0). On a reliable carrier (TLS, UoT) the path RTT includes the TCP connection's own queue: that is the delay a frame really has there. Tests: the controller's RTT is unknown until a real sample, follows samples and is forgotten with the path; best live session, queue delay never negative, the status line; an end-to-end check that a v6 session publishes a path RTT and a small queue delay when idle.
- `ostp -V`, the setup wizard, the log header, the server status the apps show and the desktop tray say the release with its channel (`0.5.0-alpha.3`, `0.5.0-beta.1`) instead of the bare `0.5.0` shared by every alpha and beta.

## [0.5.0-alpha.3] - 2026-11-17

### Added
- `ostp manage user-set USER [--name N] [--limit-bytes N] [--devices N]` changes a user's name and limits in one write; an option left out keeps its value, 0 removes a limit. `ostp manage user-add` takes `--key`, `--limit-bytes` and `--devices`, so a user is created with everything at once. The apps may run `user-set`.
- Apps, server management, Users: a tap (Android) or click (desktop) on a user opens its settings: name, traffic limit in GB, device limit, the access key, subscription and links to copy, traffic, online state, the devices that fetched the subscription, Add to this app, Share and Revoke. Add opens the same form empty: the name (marked *) is required; the access key may be pasted or left empty for a random one; limits are optional. The field above the list searches users by name. A change is saved with one `ostp manage` call; against a server too old for `user-set` or the new `user-add` options the app says to update OSTP on the server.

### Changed
- `ostp manage` answers a person at a terminal in text, like the other commands (a table of users, `✓ pops: at most 1 device(s) on the subscription`, `[error] ...`), and prints JSON as before when there is no terminal, which is how the apps run it over SSH; `--json` asks for JSON at a terminal too. The command is listed in `ostp --help`.
- `ostp manage` names the users when none matches what was given (`no user matches user1. Users: #1, pops`).

### Fixed
- Desktop app, server DNS: the empty upstream list showed a broken character instead of a dash (`servers.js` had one Windows-1252 byte; the file is UTF-8 again).
- Desktop app: reading a user's devices or the DNS settings no longer counts as a change, so it does not block a change on the same server.

## [0.5.0-alpha.2] - 2026-11-17

### Added
- Protocol v6, session layer, stage 2 follow-up: a real TCP RST on a TUN flow. When the stream to the server is reset or aborted, the program's TUN connection now gets a RST instead of the FIN a normal close sends, so a truncated download fails instead of looking complete. The `netstack-smoltcp` crate cannot abort a flow, so the tree carries a copy of it (`third_party/netstack-smoltcp`, version 0.2.4, MIT OR Apache-2.0, used through `[patch.crates-io]` in the root workspace and in the desktop app's) with a `TcpStream::abort`; its README lists the one change. The TUN bridge aborts the flow only when the local SOCKS connection ends with a connection reset; a normal end, and an error on the program's side alone, behave as before. Tests: in the crate, abort emits a RST and no FIN, a drop or `shutdown` emits a FIN and no RST (IPv4 and IPv6, raw packets through the stack); in the client, the bridge aborts on a reset and only on a reset. A whole run through a real TUN device is not covered. See `docs/en/v6-session-design.md`.

### Fixed
- `ostp init server|client` and `ostp setup` replaced an existing config with a new one holding a single fresh access key, with no question and no copy: every user of the old keys was cut off. Now `init` leaves an existing config alone and says so unless given `--force`; `setup` names the file and how many access keys it holds and asks before going on. When the config is replaced, a copy is kept first as `config.json.<unix time>.bak`, which a later run never overwrites (the single `config.json.bak` was overwritten by the next change). When the setup wizard cannot write the config and falls back to `config.json` in the current folder, it no longer overwrites a file already there. To add keys to a config, use `ostp key gen --add`.
- Builds of 0.5.0-alpha.1 reported themselves as 0.4.8-beta.2 (the mobile app's version line, `ostp update`, the release channel the apps install servers from), because `.release-state.json` was not updated for the release. The release workflow now refuses a tag that this file does not describe.
- `ostp check` printed the listen address as `ColoredString { ... }`.
- Tests: a server in the transitional mode (a server key and `accept_v5`) gives no handshake reply to a v5 or v6 client whose key is not in `access_keys`, and a removed v5 key cannot open a new session.

## [0.5.0-alpha.1] - 2026-11-16

### Added
- Protocol v6, session layer, stage 3 (core, server, client, apps; v6 sessions only, a v5 session and the transitional server's v5 client are unchanged): the session `Close` with a reason. The server sends a session that passed authentication a `Close` (stream 0) with a reason byte and an optional text of up to 64 bytes, then forgets it: 2 the key was removed from the config on hot reload, 3 the traffic limit is used up, 4 too many sessions for the key (the oldest is dropped), 5 the server is stopping. The `Close` is resent until the client acknowledges it (at most 5 s); the stop signal now sends the `Close` frames first and waits up to 1.5 s for the acknowledgements. `systemctl stop` and `restart` are the same to the process (both SIGTERM), so 5 is always sent; reason 1 ("the server is restarting") is in the format but nothing sends it yet. Idle expiry, bad frames and packets of unknown sessions still get nothing. On a `Close` the client stops at once (no 10 s of silence), does not reconnect by itself, does not take the failure path, and says the reason in plain words with what to do ("The server closed the connection: your key was revoked or removed. Ask the server owner for a new key."): the banner in the desktop app, the notice in the Android app (`stop_reason` in the JNI metrics). A client that stops sends `Close` with reason 0, and the server frees the session at once instead of after 10 minutes of idle time. Tests: `Close` with each reason in the core, a lost `Close` is resent, v5 never sends one; server: key, limit, per-key cap, shutdown; end to end in `ostp/tests/v6_wire.rs`: after the key is removed the client stops less than a second after the server dropped the session, names the reason and does not reconnect; a client stop frees the server's session at once. See `docs/en/v6-session-design.md`.
- Protocol v6, session layer, stage 2 (server and client, v6 sessions only; a v5 session, including one served by the transitional server, is unchanged): stream ids are 32-bit and come from `StreamIds` (the client's odd ids, at most 1024 open; at the limit a new connection is refused at once with `too many open streams` in the log and a SOCKS error, never left hanging); a stream that is over on both sides is released, so a session no longer stops taking streams after 2048 (a test runs 3200 in one session); a program's end of stream (TCP FIN) is a half-close, `Fin` (relay tag 13), and the reply still arrives, where the stream used to be closed and the reply lost; `Close` is the abort and carries a reason byte; UDP goes in unsequenced `Datagram` frames in both directions, so a datagram lost on the path is lost, not resent (the test blacks the path out, and the datagram sent in it is never delivered, while stream data sent in it is); a reset stream (`StreamReset`, also from the retransmit tick, which used to be dropped) resets the program's SOCKS connection (a TCP RST) and closes the server's target; a reset of stream 0 ends the session; per-stream flow control is part of every v6 stream without the `Features` exchange, and the server's 32 MiB queued-upload reset does not apply to them. Not done: a TCP RST on a TUN flow (the netstack crate cannot abort a flow); see `docs/en/v6-session-design.md`.
- Protocol v6, session layer, stage 1 (`ostp-core`; the server and client do not use it yet, see `docs/en/v6-session-design.md`): a 16-byte frame header with 32-bit stream ids and a `stream_seq`; delivery order per stream, so a loss in one stream no longer holds the others; an unsequenced, never-resent `Datagram` frame for UDP that still counts against the congestion window; a frame the sender gives up on resets only its stream (`StreamReset`, `lost`, carried by a new `Abandon` frame) instead of the receiver skipping the hole; stream id rules (client odd, server even, never reused, at most 1024 open). v5 sessions are unchanged.
- Protocol v6, first part: the client checks the server. The server has a static key (config section `protocol`: `server_key`, the private key, and `accept_v5`); its public half is the `pk` field of `ostp://` links and subscriptions. A profile with `pk` speaks v6 (`Noise NKpsk0`, a masked handshake); a profile without it speaks v5 exactly as before, and a server without a key serves v5 only. The client never switches between them by itself.
- `ostp key` family (server): `ostp key` shows the server's public key, whether legacy clients (older than 0.5.0) are accepted and how many access keys the config has; `ostp key gen [-n N] [--format hex|base64]` prints new access keys and changes nothing (`--add` also appends them to `access_keys` of the server config); `ostp key server` prints the public key alone, `ostp key server new` creates the key or replaces it (replacing needs `--yes` and makes every link and subscription issued so far stop working); `ostp key legacy on|off` keeps or ends the transitional mode in which a server with a key still accepts clients older than 0.5.0 (config field `protocol.accept_v5`, `true` on new installs). A new install creates a key; an existing server gets one only through `ostp key server new`. There is no schema bump and `ostp migrate` does not touch the `protocol` section: a config without it is a server with no key, which speaks the old handshake only, as before. The private key is never printed; a change restarts the service like the other `ostp` commands (`--no-restart` skips it), and the server reads these settings at start (the hot reload covers access keys only). `ostp gk` and `ostp generate-key` stay as hidden aliases of `ostp key gen`, so existing scripts keep working.
- v6 secrets (the PSK, the obfuscation key, the padding range and the keys of the handshake's outer layer) are derived with HKDF-SHA256 (RFC 5869) and public labels instead of the v5-style salt and info taken from the hash of the access key. The v5 derivation is unchanged, so 0.4.x peers are unaffected; a fixed test vector pins the v6 outputs.
- A v6 profile that gets no answer to its handshake now says why: the server is older than 0.5.0 or its key was replaced, so the link has to be reissued, instead of a bare timeout.
- Log privacy: one setting, `log.privacy`, on the server and the client: `strict`, `normal` (the default) or `debug`. In `normal` no log gets destinations (hosts and ports of sites, SNI and DNS names, relay targets), and on the server a client's address is cut to its /24 network (IPv6: /48). `strict` is the same, and a client's address becomes a tag, an HMAC with a random salt that changes every day (UTC) and is held in memory only (the same client has one tag for a day, and nothing links two days); the DNS query log is not kept at all (only the totals stay). `debug` writes everything, as the old `debug` did, only on explicit request; it never turns itself off and clients are not told. Billing data (per-user traffic, last seen, devices and limits) is untouched. The `Relay error: CONNECT failed` line no longer names the target: it says which stream and what kind of error (`timed out`, `name not resolved`...). `ostp log privacy [strict|normal|debug] [--no-restart]` shows or sets the mode (`ostp log` still shows the log); the desktop and Android apps have a *Log privacy* choice for the client's own log in place of the "Debug" switch; the panel shows the server's mode on the overview, read-only. The old `debug: true` and `log_level` keep working: without `log.privacy`, `debug: true` means `debug`. See docs/en/server.md, *Privacy of logs*.

### Changed
- "Carrier" instead of "transport" for what lies under OSTP (UDP, UoT/TCP with optional TLS and HTTP upgrade; later WebSocket and QUIC): OSTP itself is the transport protocol. The client config section is now `carrier` (same fields: `mode`, `tls`, `tls_sni`, `tls_insecure`, `ws_path`, `ttl_desync*`); new configs (`ostp import`, the setup wizard, the apps) write it. The old `transport` section is still read, in old configs and subscriptions; nothing rewrites your file and there is no schema bump (if both exist, `carrier` wins field by field). `type=` in `ostp://` links is unchanged. A client older than 0.5.0 ignores `carrier` and falls back to UDP, so a config written by 0.5.0 needs its section renamed back to `transport` for an older client. The apps say *Carrier* instead of *Transport*, and so do the log and error texts. Internal names (`Transport` in `ostp-client/src/transport/`, the `transport` field of the runtime config, `transport_mode`, the `transport` field of the prober requests) stay as they are.
- Behaviour change: `ostp key gen` (and its hidden aliases `ostp gk`, `ostp generate-key`) no longer adds the new keys to the server config by itself; it only prints them. `--add` does what it used to do, and keeps the previous file as `config.json.bak`. A running server reads access keys again within a few seconds (hot reload), so no restart is needed. A script that relied on `ostp gk` writing to the config now needs `ostp gk --add`.
- `ostp.log`: every line has one shape on the server and the client, time (UTC), level, subsystem, message; the source line number is no longer written, and the lines the client appends itself (`[core]`, `[ostp]`, the connection mark) no longer start with `[local time]`.
- In `normal` the DNS query log keeps a client's network (/24 or /48) instead of its address; the full address only in `debug`.
- v6 handshake resends: each send of the client's handshake is the same Noise message sealed anew (new nonce, new padding in the key-derived range), so repeated datagrams are no longer byte-identical on the wire. A profile without `pk` resends byte for byte as before.

### Fixed
- Desktop and Android apps dropped the `pk` (the server's key) of a link or subscription, so a v6 profile imported into an app connected as v5 and failed against a v6-only server. The apps now keep `pk` in the profile, pass it to the core (and to the network check), write it back when a profile is shared, and show *Protocol: v6* (or v5) in the profile editor. A malformed `pk` is refused with a message (in a subscription the link is skipped, and if nothing else is usable the error says why) instead of silently making a v5 profile. The Android link parser also reports a link with broken `%` escapes as such instead of failing with an unrelated error.
- v6 handshake: the server found its cached reply by a hash of the whole datagram, but the padding is not authenticated, so a copy with a damaged padding was accepted and, if its reply was lost, the clean resend missed the cache and was dropped as a replay: the client never connected (found in wirelab, `hs-corrupt`). The reply is now found by a hash of the Noise message, after one HMAC and one ChaCha20 pass and before any curve operation.

## [0.4.8-beta.2] - 2026-11-15

### Added
- `ostp manage dns` shows the DNS filter's settings as JSON, and the SSH manager of the apps can turn the filter, the takeover, the encrypted-DNS block and safe search on or off and update the lists (`dns-*` actions).
- Desktop and Android apps: a DNS section in server management (a DNS tab). It shows the server's DNS filter and turns the filter, the takeover, the encrypted-DNS block and safe search on or off and updates the lists; every change asks first, because the service restarts and connected clients drop for a few seconds. The resolvers, lists and the counts of rewrites and own rules are shown read-only.

### Fixed
- Windows client, TUN mode: the adapter could not be set up ("The parameter is incorrect", os error 87, five attempts and then a failed start). The MTU was set for IPv4 and IPv6 alike, and IPv6 refuses anything under 1280 while the default is 1140. IPv4 now gets the configured MTU and IPv6 the same but never under 1280.
- A download could stop for good on a link that loses packets in both directions (found at 30% loss each way: 8 of 13 runs of a 500 KB transfer that got connected): the session stayed up, but no packets moved in either direction. A lost ACK leaves a hole in the sequence that no timer resends, and the receiver can only ask for it with a NACK; if that NACK, or the frame sent in answer, was lost too, nothing asked again, because the sender had already been told that everything behind the hole arrived. A receiver now repeats the NACK for a gap that stays open, with pauses that grow from twice the RTO up to 2 seconds. Nothing on the wire changes, so old servers and clients work with it.
- Windows client: when the TUN adapter could not be created, stopping the failed start ended in a panic ("JoinHandle polled after completion") because a finished task was awaited a second time. The task that ended is no longer awaited again, and the real error (the adapter) is what the app reports.
- Desktop and Android apps: "Open the panel" in server management never finished: the SSH manager held its lock on the table of open panels while it took the same lock again, so the call waited for ever (until the app's time limit). Found by driving the app's own SSH manager against a real server.
- WARP: every UDP flow of the server's clients held a socket with 128 KiB of buffers in the tunnel for as long as its client kept the flow (5 minutes after the last datagram), and the relay allocated 64 KiB per association. On a busy server that was thousands of flows, hundreds of megabytes and the tunnel's flow limit (4095), after which UDP, DNS included, stopped working. A flow in the tunnel is now made on the first datagram, given back after 30 seconds of silence and made again when the client sends, its buffers are 24 KiB, and the relay buffer is 2 KiB.

## [0.4.8-beta.1] - 2026-11-12

### Changed
- Server DNS filter: by default it answers only queries sent to the server's own address (`10.1.0.1`) and no longer takes every client's DNS or refuses encrypted DNS (DoT, DoH) on its own. Taking over all DNS is an explicit option, `ostp dns takeover on` (panel: "Answer every DNS query"), and links and subscriptions then carry `dnsall=true`. `ostp migrate` (schema 5) keeps the takeover on servers whose filter was on, so nothing changes for them until the owner turns it off.

### Added
- Device limit per user for subscriptions: `max_devices` (panel user form, `ostp manage user-limit`), checked by the device ID the app sends when its owner turned that on. A new device over the limit gets HTTP 403 `device_limit`, a request without an ID from a limited user gets 403 `hwid_required`. The record is `devices.json` (0600); the panel lists and removes devices, `ostp manage user-devices` prints them.
- Desktop and Android apps and the CLI: the device ID for subscriptions that limit devices. The switch *Send a device ID to subscriptions* (CLI: `send_hwid` in the client config) is off by default; when on, a subscription fetch sends a per-server hash of the system's machine identifier plus the OS and the model or CPU architecture, never the identifier itself and never the computer's name. After a fetch you started, a server that needs the ID makes the apps ask "Send and retry"; a background refresh only writes the reason on the subscription card, and a reached limit shows the server's message.
- Docs: `v6-design.md` and `v6-session-design.md`, the draft plans for protocol v6 / 0.5.0, and `warp-design.md`, the draft plan for `ostp warp` (nothing in them is implemented).
- Desktop and Android apps: a notice on the first connection to a server that filters DNS (links with `owndns=true` or `dnsall=true`). It says that the operator's resolver filters domain names and sees the names looked up, and asks once per profile: the operator's DNS (10.1.0.1), a public DNS, or keep the app's settings. The buttons wait 5 seconds. The choice is kept with the profile and can be changed in the profile editor (*DNS of this server*).
- Both apps keep and re-export the `dnsall` flag of share and subscription links (Android now also keeps `owndns`).
- Docs: `carriers-design.md`, a draft study of carrying OSTP inside WebSocket, QUIC/HTTP3, WebRTC, ICMP and HTTPS long-poll: costs, what censors are known to do, and a recommended order (nothing in it is implemented).
- Server: Cloudflare WARP as the exit, `ostp warp` (`register --accept-terms`, `license`, `enable --all | --rules`, `disable`, `status`, `test`, `reset`). A WireGuard client in the `ostp` process (user space: no tun device, routes or root) with a local SOCKS5 proxy on `127.0.0.1:40000` (TCP and UDP); the `outbound` section is pointed at it. `--all` sends everything the server opens outwards through WARP with no direct fallback, `--rules` only what the outbound rules send to the proxy. Keys are kept only in `warp.json`. New `warp` config section, schema 6 (`ostp migrate` adds it, off). Not built for MIPS. Details: `docs/en/server.md`, `docs/en/warp-design.md`.

### Fixed
- Server DNS filter: with the outbound proxy on, plain UDP, TCP and DoT upstream resolvers no longer go out directly (they are carried as DNS over TCP through the proxy), DoH through a `socks5h://` proxy works (it failed with "unsupported scheme"), and a proxy that cannot be used fails list downloads and upstream queries instead of silently going direct.

## [0.4.7] - 2026-11-12

Summary of 0.4.7 (the details are in the beta entries below). Wire-compatible with 0.4.5 and 0.4.6 (protocol version 5).

### Added
- Desktop and Android apps: "Update now" downloads the release for the device, checks it against the SHA-256 GitHub published and starts the installer. A Reconnect button appears when the profile changed while connected.
- Per-stream flow control: a large upload to a slow site no longer breaks, and a program that reads slowly cannot stall the others.
- Server: an `overnet` section and `ostp overnet` commands (the `.ov` zone through the server), config schema v4 (`ostp migrate` upgrades older files).
- `ostp start`, `ostp stop`, `ostp restart` and a richer `ostp status` for the Linux service.

### Changed
- Reconnects follow one policy instead of five overlapping ones; a silent server is noticed within about 10 seconds, and long outages keep the session and its connections.
- The congestion controller was reworked: speed on lossy links, on short paths and over TLS and UoT no longer collapses or swings between runs.
- The desktop app's privileged helper `ostp-tun-helper` is now `ostpd`; its Windows task is "OSTP Daemon".

### Removed
- Junk packets and TCP fragmentation of the handshake, and the multiplexing option in the apps (the `mux` block of the config file still works).
- The terminal interface (TUI) of the client.
- The kill switch on Windows, which never blocked anything; Linux and macOS keep theirs. A firewall-based one is planned for 0.5.0.

### Fixed
- Linux builds crashed with "Illegal instruction" on CPUs without BMI2 and AVX2 (QEMU virtual CPUs, older servers) in 0.4.7-beta.15 and beta.16: the CI image moved to Ubuntu 26.04, whose compiler targets newer CPUs. The runners are pinned to Ubuntu 24.04 again. Servers on those betas: `ostp update -v 0.4.7-beta.13` or update to 0.4.7.
- TUN mode recovers by itself after a network change on Windows and Linux; Android with two SIM cards, other-VPN takeover and the "Connected" state were corrected.
- Android and desktop "Update now" installs the update (a missing permission and a dismissed dialog's context broke it).
- Many limits and timeouts so that a hung peer, a huge number or a bad file cannot freeze the client, the server, the panel or the apps.

### Security
- Clients can no longer reach the server's own services by default; a client cannot take over another user's session; at most 32 sessions per key; panel passwords are salted (PBKDF2); IPv6 no longer bypasses the tunnel in the desktop apps.
- Installers and `ostp update` check downloads against the SHA-256 GitHub publishes; `/etc/ostp`, `config.json` and `C:\opt\ostp` are no longer readable or writable by every local user.

## [0.4.7-beta.16] - 2026-11-12

### Fixed
- Android: "Update now" downloaded the APK and then did nothing, with no installer dialog. The button's own dialog was already closed when the download ended, and the code that starts the installer gave up because that dialog's context was gone. It now uses the screen's context. An app that is already installed has this bug itself: update it by hand once.

### Changed
- The desktop app's privileged helper `ostp-tun-helper` is now `ostpd` (the crate, the executable and the sidecar), and its Windows scheduled task is "OSTP Daemon". The installer removes the old task and executable. An update of the portable Windows, Linux or macOS build from 0.4.7-beta.15 or older does not copy `ostpd` (that updater only knows the old file name): copy it from the archive by hand, or install the new version over the old one.
- Desktop app: more room between the Servers button and the exclusions on the More settings screen.

## [0.4.7-beta.15] - 2026-11-12

### Changed
- Desktop and Android apps: the Reconnect notice is now a row with a title, the reason and a button that shows "Reconnecting" with a spinner while it works.

### Removed
- The multiplexing option (several sessions to the server) from the desktop and Android apps. A lab run on a 100 Mbit/s, 80 ms, 0.5% loss path gave 5.7 Mbit/s without it and 6.9 Mbit/s with 4 sessions for a download, and a stream stays on one session anyway; each session also takes a place on the server. The `mux` block of the config file still works.
- Junk packets and TCP fragmentation of the handshake (plain TCP only), with their settings in the desktop and Android apps and the `uot_frag` carrier of the network check. The handshake already looks like random bytes, so random filler in front of it changes nothing a classifier of fully encrypted traffic looks at, and a plain OSTP stream has no server name for splitting the first segment to hide; both only made connecting slower. Config files that still have `junk_pc`, `junk_ps`, `tcp_fragmentation`, `frag_chunk` or `frag_sleep` load as before (the fields are ignored), and `ostp migrate` deletes them (client config schema 4). The server still drops marked junk from older clients, and TTL-desync decoys keep their marker, so nothing changes on the wire.

### Fixed
- Kill switch on Windows did nothing: its blackhole route got the loopback interface's metric of 75 on top of its own 10, so the real default route (45 on a Wi-Fi adapter) always won and traffic left outside the tunnel when it dropped. The route is gone, the setting is ignored on Windows with a warning in the log, and the desktop app no longer shows it there. Linux and macOS are unchanged (they remove the default route). A firewall-based kill switch is planned for 0.5.0.
- Desktop app: Update now failed with "Command install_update not allowed by ACL": the command was missing from the app's permission list. The installed beta.12 to beta.14 builds cannot update themselves, so the next version has to be installed by hand once; from it on, Update now works.

## [0.4.7-beta.14] - 2026-11-06

### Added
- Desktop and Android apps: when the selected profile changes, or the profile in use is edited, while connected, the main screen says that the connection still uses the previous one and shows a Reconnect button. It stops and starts the tunnel with the new profile in one step; open connections are reset, as with Disconnect and Connect. Nothing happens until it is pressed.
- Per-stream flow control: a large upload to a site that takes it slowly no longer breaks (the server used to reset the connection once 32 MB waited for the site), and a program on the client that reads a download slowly no longer makes the server buffer it. Each stream gets an 8 MiB window in each direction; the receiver grants more as data reaches the site or the program. The client offers it after the handshake and both sides use it only if the server answers, so 0.4.5 servers and clients work as before. Checked: a 100 MB upload to a site taking 1 MB/s arrives whole with the server at 25 MB of memory.

### Fixed
- TLS and UDP-over-TCP slowed to a quarter of the path when the network got slower after connecting, or behind a deep buffer: the client's own congestion control backed off on the queue that TCP underneath builds anyway, and left TCP with less to send. On these carriers TCP now does the congestion control alone. A path that gets slower while a session sits idle is also no longer taken for a queue (slow start went on from the initial window). Measured on a 35 ms, 300 Mbit/s path with 0.01% loss: TLS 58 to 191 Mbit/s, UDP 119 to 208 Mbit/s.
- Speed on links with random loss (radio, mobile, a lossy hop) swung between runs, for example 43 to 183 Mbit/s on the same 300 Mbit/s path with 0.01% loss: each loss cut the window to 0.7 as if it were congestion, several times a second. A loss while the round-trip time is at its floor (no queue) now costs a milder cut (0.85); one with a queue built up still costs the full one. The same path now gives a steady ~120 Mbit/s.
- Server: a client on TCP or TLS that drained its connection slower than the server sent had frames dropped from its queue, and they then waited out the long retransmit timer of a reliable carrier: TLS downloads crawled. The server now reads from sites only as fast as that connection drains.
- A frame was given up after 10 retransmits, about 30 seconds on a short path, so an outage that the session would otherwise survive lost data. Frames are now given up only after 5 minutes, and a receiver waits as long for a missing one.
- Outages longer than about 15 seconds reset every app connection (a download broke even though the server still kept the session for 10 minutes). The client now keeps the session and its connections while the server does not answer at all, and moves the session when the network comes back; connections are reset only when the server no longer knows the session. Checked with a 30-second cut in the middle of a 100 MB download, over UDP and UoT: the file arrives intact.
- After an outage the connection crawled for tens of seconds: the window that the lost retransmits had shrunk to 2 packets grew back slowly. Both ends now start over on the path and resend what was lost at once, the server also when a client comes back from a new address.
- Speed on short paths: with a server close by (a LAN, the same city, a nearby data centre) a connection stayed at a few Mbit/s. Every RTT sample includes the receiver's ACK delay and the sender's 10 ms tick, so with a 1 ms ping the smoothed RTT read 10 to 15 times the minimum, which the congestion control took for a standing queue and kept halving the window down to 2 packets. The delay signal now compares with at least 20 ms. Measured on loopback with 0.4.7-beta.13: 4.8 Mbit/s.

## [0.4.7-beta.13] - 2026-10-28

### Fixed
- TUN mode on Windows and Linux did not recover by itself after a network change (another Wi-Fi, a cable, a new gateway after sleep): the route to the server and the sockets of excluded traffic stayed on the network the tunnel started on, so every reconnect attempt went nowhere and only pressing Disconnect and Connect helped. Before each recovery step the client now moves those routes to the current gateway, and excluded connections use the current interface.
- Server: a UoT connection the server had already answered was closed 20 seconds after it opened if the client sent nothing in between.

## [0.4.7-beta.12] - 2026-10-28

## [0.4.7-beta.11] - 2026-10-28

### Added
- Android: "Update now" in the update dialog downloads the APK for the phone's architecture from the GitHub release, checks its size and the SHA-256 GitHub publishes for it, and opens the system installer. If installing apps from this source is not allowed yet, the app opens that setting. Nothing is downloaded until the button is pressed.
- Web panel: "Sign out" now ends the session on the server too. A panel session ends after 12 hours without activity and at most 7 days after sign-in.

### Fixed
- Desktop app: the MTU set in the settings was ignored (always 1350). The CLI, the desktop app and a config reload now turn the config file into the same settings with the same defaults (MTU 1140, I/O timeout 2.5 s, connect timeout 15 s); before, a reload changed the MTU and the timeouts of a running tunnel.
- Client without a GUI (`ostp` as a service): a first connection that failed (wrong key, a name that does not resolve) was retried forever; it now stops with the error, like the apps. When the server name has IPv4 and IPv6 addresses, IPv4 is tried first, so a broken IPv6 route no longer blocks the connection.
- Client: an exclusion like `10.0.0.0/33` crashed the client; prefixes are capped. Routing rules on the server with Cyrillic and other non-Latin domains (`пример.рф`) never matched; they do now.
- `ostp setup` could offer a carrier-grade NAT (100.64.0.0/10) or link-local address as the server's public address for links. The same complete check for private addresses is now used everywhere.
- CLI: every command that changes `config.json` writes it atomically and private (0600); a crash in the middle of a write no longer leaves an empty config without keys. Links printed by the setup wizard percent-encode the key and handle IPv6; `ostp init` uses the configured port instead of 50000.
- TUN on Android: a closed or revoked TUN descriptor made the tunnel spin a CPU core until it was stopped.
- Server: UoT connections that do not complete a handshake within 20 seconds are closed, at most 64 of them per source address. The fallback (decoy) connection closes after 120 seconds of silence and no longer blocks new connections. Unauthenticated queues are bounded; the plain HTTP port times out slow requests. The DNS cache no longer scans itself on every miss.
- Server: subscription links are looked up through an index instead of trying every key, and a source with 30 wrong subscription links in 10 minutes is refused for the rest of that time.
- Android: the app's state no longer depends on the wording of log lines.
- Desktop app: share links keep the `tun`, `dns` and `owndns` options on import and export. Temporary token files are created private instead of being made private after writing.
- Byte sizes are shown in binary units everywhere (KiB, MiB, GiB, TiB); the Android home screen showed a terabyte as "1024 GB".

### Security
- `install.sh`, `install.ps1` and `ostp update` check the downloaded archive against the SHA-256 GitHub publishes for it; without a hash or with a different one nothing is installed. `install.ps1` can install beta and alpha releases (`-Branch`, `-Version`), like `install.sh`.
- `ostp.log` is kept under 10 MB.

## [0.4.7-beta.10] - 2026-10-28

### Added
- Desktop app: "Update now" in the update dialog downloads the new release, checks it against the SHA-256 GitHub publishes for the file, stops the tunnel, installs it and restarts the app. An app installed with the setup program updates through the new setup as an update (one Windows consent prompt, shortcuts and settings kept); the portable Windows app and the Linux and macOS apps replace their files in place. Nothing is downloaded until the button is pressed. If the install fails, the dialog says why and offers the release page.

### Fixed
- Desktop app: the tray menu and the "already running" message were in Russian while the rest of the app is in English; they are in English now.

## [0.4.7-beta.9] - 2026-10-28

### Fixed
- Network prober, DPI test: under an allowlist ("white lists", when only allowlisted addresses are reachable) it showed "10% (clean)". Foreign hosts that refuse even a TCP connection counted as "no result" instead of filtering, and every content test talks to Russian hosts, which an allowlist lets through. The test now recognises an allowlist (Russian hosts answer, Hetzner, OVH, Cloudflare, Google and Quad9 refuse TCP), says so first and scores it 100%; an unreachable foreign hosting counts as filtered. The SNI and HTTP Host tests show "not measured" instead of "clean" when no clean baseline answered.
- Network prober, DPI test, reworked so that it reports only what it measured:
  - The SNI and HTTP Host tests started their clock before connecting, so a reset injected right after the request never looked faster than the server and was not counted as a block; a failed connection, before any name was sent, was counted as one.
  - "RST injection" connected to a closed port that the server silently drops and almost never saw anything; a local firewall made it fire falsely. Forged resets are now taken from the tests that see them: a blocked name reset faster than the server could, or a hop before the server resetting.
  - "UDP throttling" judged the spread of ten DNS round trips, which one slow Wi-Fi answer was enough to trip. It measured nothing about throttling and is gone.
  - A CONNECT refused with 403 by the web server itself counted as a hijack; it is now compared with the same request for a clean name. A `Via` header from the site's own CDN no longer counts as a transparent proxy.
  - No answer from 8.8.8.8 showed "DNS not hijacked"; it is "not measured" now, like the CONNECT and reset tests when they have nothing to compare.
  - The score was a sum of hand-picked weights; it is now the level of the worst finding, with a one-line verdict and advice on which OSTP carrier to use (a relay under an allowlist, UDP or UoT when TLS abroad is filtered, TLS when unknown data is dropped).
  - All messages are in English, like the rest of the prober.
- Linux, TUN mode: the client waited for "yes" typed into the log window and crashed on any other input, while the log already said "TUN tunnel established". The prompt is gone; the log says the tunnel is up only after the TUN interface is created.
- TUN mode no longer turns on the system proxy (on Windows it also reset the proxy exclusion list).
- Client reconnects, rewritten as one policy instead of five overlapping ones. A silent server is noticed within about 10 seconds (each multiplex session is watched on its own, so a live session no longer hides a dead one). The client first moves the session to a new socket; if that fails, it reconnects to the same server and transport with pauses of 1, 2, 5, 10, 20 and then 30 seconds until it succeeds or the user stops it. A network change or waking from sleep starts recovery at once. Old streams are reset on every reconnect. This fixes tunnels on Windows that stayed "connected" while nothing went through, and a stop/start swing caused by a delayed automatic toggle. A first connection that fails (wrong key, address or transport) is not retried: the client stops and shows the error.
- Client, UoT and TLS: on a dead TCP path the send queue filled up and blocked the client's main loop, so recovery did not start until the operating system gave up on the connection. A write that makes no progress for 10 seconds now closes the connection and recovery starts.
- Client: lookups of the server name, migration sockets and the local SOCKS5/HTTP handshake had no time limit; a bad clock jump between ping and pong could stretch a migration without bound. A failed `accept` on the local proxy no longer ends the whole client. Data for a local program that stopped reading is capped at 32 MB per connection, then that connection is reset instead of filling memory. "Protocol decrypt error" is logged at most once in 5 seconds.
- Client and core: an MTU of 0 or below 64 in the config caused a division by zero or a panic; it is raised to the smallest workable value. Keepalive intervals, multiplex sessions (32) and junk packet counts from the config are capped.
- Server: an error sending to one client skipped the rest of the tick for all clients and the cleanup of dropped sessions; an error in one datagram dropped the other payloads in it, which corrupted their streams. Each error is now handled on its own.
- Server: handshakes with an upstream SOCKS5 or HTTP proxy had no timeout, so a proxy that accepted and went silent held a client's slot forever (30 seconds now). Idle UDP relay sessions leaked their socket and task. The handshake timestamp check could be bypassed with an overflowing value.
- Server: the filtering DNS caps parallel upstream queries at 256; DNS over TCP and name lookups for UDP targets have timeouts; per-IP connection windows count IPv6 by /64 and keep at most 100,000 sources. A certificate due for renewal right after issuance no longer makes ACME reissue in a loop. Per-packet warnings ("Protocol error for session", "Reorder buffer still full") moved to debug.
- Proxy mode: after 45 seconds without a connection the system proxy is released so the computer keeps internet access, and turned on again when the connection is back.
- Android with two SIM cards: switching mobile data to the other SIM did not move the tunnel to the new network. The app now follows the default network, sets it as the tunnel's underlying network and reconnects after the switch.
- Android: "Connected" is shown only after the server answered the handshake, and stays "Connecting" while the connection is being restored.
- Android: refusing or dismissing the VPN permission dialog showed "service did not start" after 5 seconds, and a permission granted later started the VPN anyway. The app now waits for the answer and says the permission was not granted.
- Android: when another VPN app took over, the tunnel stayed "running" with nothing behind it; it now stops and the app says so. After the system killed the app, the service was restarted without a tunnel and hung; it now stops. A quick stop and start could kill the new tunnel.
- Android: a second tap while connecting or stopping no longer sends the opposite command; every call to the service has a timeout; switching profiles in Settings while connected says the change applies on the next connect instead of showing the new profile's name over the old tunnel.
- Android: negative or huge numbers in Settings (MTU, junk, fragments), a DNS that is not an IP address or a bad local address broke the whole config; they are now kept in range or replaced by defaults. "Only selected apps" with no app selected sent every app through the tunnel; connecting is refused with a message.
- Android: limits on links (4096 characters), profiles (100), subscriptions (20) and links per subscription (50); duplicate profiles are refused. A QR code could close several screens at once. One broken profile entry no longer wipes the whole list. Closing Settings could overwrite a subscription update that finished meanwhile.
- Android: the log screen keeps at most 2000 lines and no longer opens a new error dialog every second when reading fails; the battery optimisation question is asked once, not on every connect.
- Desktop app: "Disconnected" appeared even when stopping failed; the button could be clicked twice while TUN mode waited for the administrator prompt; an error disappeared after 5 seconds; the beta warning was shown for stable versions too. Tab, B, Q and Escape no longer close the app or switch screens; Escape closes the open dialog.
- Desktop app: no longer loads fonts from Google at start.
- Desktop app: a call to the core that never answered froze the window for good; every call now has a time limit, and network checks, subscription downloads and update checks are stopped after 30 to 120 seconds. A command to the TUN helper waits at most 3 seconds.
- Desktop app: "Exit" in the tray left the elevated TUN helper running with its adapter and kill switch; the tunnel is now stopped first. Exit is refused while a server install or change is running, because half an install leaves the server broken.
- Desktop app: when the TUN helper died without a message, the app showed "Disconnected" with no reason; it now says the helper stopped. A damaged `config.json` gives a clear message instead of a parser error, and the config is written atomically.
- Desktop app: limits on profiles (200), subscriptions (20), links per subscription (50), field lengths, exclusion lists (500) and QR pictures (10 MB, 40 megapixels, checked before unpacking). Numbers in settings are kept in range. A subscription deleted while it was downloading no longer comes back; a slow answer from one server tab no longer redraws another; a dialog opened over another no longer leaves the first one waiting forever.
- Desktop app: uptime and speed are measured by the clock, so they stay right after sleep.
- Web panel: clearer error messages, confirmation before deleting, input checks before saving, keyboard access and screen reader labels; the Overview subtitle showed the overnet text.
- Management API: requests that change `config.json` at the same time could lose each other's changes, and the file was not written atomically, so the 5-second reload could read half of it. Writes are now serialized and atomic, and keep the file's permissions. A user created when the config could not be written no longer lives until the next restart. `POST /users` with an existing key returns 409 instead of replacing the user and its statistics.
- Management API limits: request bodies up to 1 MiB, at most 10,000 users, keys of 8 to 128 characters, names up to 100, traffic limits up to 1 PiB, up to 2000 routing rules; a second `dns/update` while one runs is refused. Parallel sign-in attempts can no longer go past the 10-per-minute limit.
- Web panel: a sign-in in a second tab or by a second admin no longer signs the first one out. Requests time out after 15 seconds; polling no longer piles up while the server restarts and pauses in a hidden tab. Saving warns when the user, config or rules were changed on the server since they were loaded. A form open when the session expired comes back after signing in. The user table shows 200 rows at a time. A negative traffic limit no longer silently means "unlimited".
- Routing rules: the `block` action was read as `proxy`, so traffic meant to be blocked went through the tunnel.
- Windows: one-off commands such as `ostp changelog`, `ostp cert` or `ostp manage` could trim the log of a running client.
- CLI: no ASCII banner at start, no "Enable debug mode?" question on connect, shorter error messages that say what to do. The setup wizard asks about service registration and autostart after it has saved the config.
- Docs: the relay is described as what it is, a transparent forwarder without keys (`upstream_api_*` settings are ignored); congestion control is described as CUBIC, as in the code. The client recovery section matches the new reconnect policy.

### Added
- `ostp start`, `ostp stop`, `ostp restart` for the service on Linux; `ostp status` shows whether ostp is running, since when, whether it starts at boot and the last log lines; `ostp log` shows the log (`-n` lines, `-f` to follow): the service journal on Linux, `ostp.log` on Windows and macOS. A start that fails within 3 seconds prints the journal lines that say why.

### Security
- `install.sh` downloaded the release as root into a fixed file in `/tmp`: a local user could replace it or point the write at another file. It now uses a private temporary directory and HTTPS only.
- `install.sh` left `/etc/ostp` and `config.json` (access keys, panel password hash) readable by every local user. The directory is now 700 and the config 600.
- `install.ps1` left `C:\opt\ostp`, which is on the system PATH, writable by every user, so anyone could replace `ostp.exe`. Only administrators and SYSTEM can write there now.
- Server: a client could put line breaks into a destination name and send its own headers to an HTTP upstream proxy; a name longer than 255 bytes broke a SOCKS5 upstream. Such names are refused.
- Server: a client with a key could make the server compare every unacknowledged frame against hundreds of ACK ranges per packet and stall all users. ACK and NACK lookups are now binary searches.
- Server: a client could take over another user's session by reusing its session ID; this is refused now. Sessions dropped between server ticks (too many per key, key deleted) kept their outgoing connections open.
- Server: users created in bulk got 60-bit access keys; they now get 128 bits like users created one by one. Keys issued that way should be reissued.
- Server: saving routing rules from the panel could overwrite a config that has comments with `null`. A config that cannot be parsed is no longer written.
- DNS: queries to a plain UDP upstream used the client's query ID and accepted any answer with that ID; the server now uses a random ID and checks the question.

### Removed
- The terminal interface (TUI in `ostp-client`), the `test_route` tool, an outdated relay config example and an unused icon.

## [0.4.7-beta.8] - 2026-10-07

### Fixed
- After a connection outage of a few seconds (a lift, a switch between Wi-Fi and mobile data) a TCP connection through the tunnel could lose a piece of data without any error: the receiver gave up on a missing frame after 2 to 10 seconds while the sender was still retransmitting it for about 40. The receiver now waits as long as the sender keeps trying.
- Server: data from a client to a website queued without limit while the site accepted it more slowly, so one fast upload to a slow site (or a client doing it on purpose) could take all of the server's memory. Past 32 MB waiting, that connection is reset with an error.
- Panel: too many sign-in attempts showed an English server message in the Russian interface.

## [0.4.7-beta.7] - 2026-10-06

### Fixed
- 0.4.7-beta.6 did not build for 32-bit MIPS routers (`AtomicI64`); that release has no mipsel binary.

## [0.4.7-beta.6] - 2026-10-06

### Fixed
Speed: things that slowed transfers down on purpose or by mistake.
- The server stopped sending to a client for the rest of a 10 ms tick whenever its pacing bucket happened to be empty at the moment the tick looked, although the bucket refills in microseconds; on a fast link that was most ticks. Readers now get a budget for the whole tick, refreshed on every ACK as well, and are woken at once instead of polling every 5 ms.
- The window grew like Reno, one packet per round trip, and lost 30% on every gap: with any random loss on the path it stayed around a hundred packets, tens of Mbit/s on a 300 Mbit/s line. It now follows CUBIC (RFC 9438), the algorithm of Linux, Windows and QUIC, which climbs back to its previous size in seconds.
- Several frames lost from one burst each cut the window again; a standing queue halved it on every ACK until the smoothed RTT came down. Each is now one reduction per round trip.
- The window was capped at 1,024 packets (1.4 MB), ~275 Mbit/s at 40 ms and ~180 Mbit/s at 60 ms however fast the line. The cap is 8,192 packets now, 1 Gbit/s at 90 ms.
- The client's upload waited for the next event, up to 10 ms, when the window had room but the pacing bucket was momentarily empty. It now wakes when the next packet is allowed.
- The server read from websites 4 KiB at a time (three full datagrams and a short one per read); it now reads up to 64 KiB, as much as the session may send.
- Up to 64 retransmissions per 10 ms: after a network change a large window took more than a second to resend. Up to 512 now, paced.
- The server formatted a log line and sent two events nobody read for every data packet.

## [0.4.7-beta.5] - 2026-10-06

The tags v0.4.7-beta.3 and v0.4.7-beta.4 were never released (a test failed in CI); their changes are all here.

### Security
- Clients could connect to any service on the server itself (databases, admin interfaces on 127.0.0.1) and to private networks and the cloud metadata service (169.254.169.254, with the instance's credentials). Now the server's loopback is open to clients only for the panel and DNS, private networks are closed, link-local and reserved ranges always. Checked after name resolution, for TCP and UDP. **A server on a home router that let clients into its LAN needs `"local_access": true` in the config.**
- About 100 garbage datagrams a second from anywhere were enough to keep new clients and roaming clients from connecting. The limits are per source now, and addresses that authenticated in the last day skip the server-wide one.
- One access key could hold all 1,024 sessions and every file descriptor. Now at most 32 sessions per key (a new one drops the oldest) and 4,096 open connections.
- Panel: the password is stored salted (PBKDF2-HMAC-SHA256) instead of a bare SHA-256; an old hash still signs in, and `ostp panel status` asks to set the password again. Failed sign-ins are limited to 10 a minute. `ostp panel enable` picks a random path, and the HTTPS site no longer serves the panel at the default `/panel/`, where it gave the server away to anyone probing it. The setup wizard no longer opens the panel to the internet over plain HTTP (`127.0.0.1` now). The API no longer allows requests from any web origin (CORS).
- Desktop apps (Windows, Linux, macOS): IPv6 went past the tunnel with the user's real address on dual-stack networks. It is routed through the tunnel now, as on Android, unless the server itself is reached over IPv6.
- Removed an unused key generator that made predictable keys from the current time.

### Fixed
- Out-of-order packets were treated as lost: the receiver asked for a frame again the moment a later one arrived first, so the sender retransmitted it and shrank its window although nothing was lost. With 1% of packets reordered (common on Wi-Fi, LTE and multipath routes) a download ran at less than half speed. A gap is now asked for only after a quarter of the RTT; when a frame turns out to have been merely late, that wait grows. In a simulated 40 ms path with 1% reordering: 2.2 to 4.9 Mbit/s, retransmissions from 23 to 2. No protocol change.
- Large uploads from the client corrupted the stream or broke the connection. Data read from a local app (up to 64 KiB at a time) went out as one datagram: over UDP a burst of IP fragments, which many networks drop and where one lost fragment loses the whole datagram; past 65,535 bytes the payload was silently cut and, over TCP and TLS, the length prefix overflowed. The server's downloads went out in 4 KiB datagrams, three fragments each. Both sides now split data into datagrams that fit the configured MTU.
- The congestion controller compared every RTT with a 30 ms guess until a real minimum replaced it, which on paths slower than 30 ms took up to 10 seconds; it could read a normal path as a standing queue and leave slow start early. The first measured RTT now sets the minimum.
- Our own ACKs being acknowledged fed the RTT estimate and the window, although they carry no data and wait for whatever the peer sends next; a download-only side could see seconds-long "RTT". Only data frames count now.
- A replayed or forged copy of an old frame got an ACK, and one far ahead got a NACK, per packet and before it was authenticated. Both are now answered only once they authenticate, at most every 10 ms.
- Retransmissions are paced like new data instead of going out in a burst on top of the rate limit, and the in-flight byte count no longer drifts on losses and on frames the sender gave up on.
- Padding left datagrams up to 2 bytes over the MTU (the overhead was counted as 38 bytes instead of 40).
- Server: a client's DNS query that missed the cache stopped every packet of every client until the upstream answered (up to 4 s per resolver), and so did setting up UDP for a client through an outbound SOCKS5 proxy. Both run in the background now.
- After a side sent Close, everything the peer sent was dropped: the ACK for the Close, data still in flight and the peer's own Close. The session waited for the idle timeout instead of ending; it now ends once its Close is acknowledged.
- The reorder buffer kept up to 8,192 frames a session (about 11 MB). It is bounded by two congestion windows (2,048 frames) now, more than any real reordering or loss leaves waiting.

## [0.4.7-beta.2] - 2026-10-04

### Added
- `ostp overnet`: `install` (overnet's own installer with the gateway role), `enable`, `disable`, `exit on|off`, `status`. The section is still off until the owner turns it on; nothing installs by itself.
- overnet in the web panel (an overnet page, applied live without a restart) and in the desktop and mobile apps (the server's management tab: install the gateway, turn `.ov` and the exit on and off). `ostp check` shows the section.
- Config schema v3: `ostp migrate` writes the `overnet` section, switched off, into an older server config. Client configs have nothing to migrate and no longer get the hint.

### Fixed
- `.ov` did not open in Chrome, Edge or on Android even with the gateway running: with the system DNS at 1.1.1.1 or 8.8.8.8 they switch to their own encrypted DNS, which asks the internet about `.ov`. While `.ov` is served, encrypted DNS to public resolvers is refused, so they fall back to port 53, which the server answers.
- 0.4.7-beta.1 did not build for 32-bit MIPS (`AtomicU64`).

## [0.4.7-beta.1] - 2026-10-04

### Added
- Server: an `overnet` section. With `entry`, clients reach the overnet `.ov` zone through the server: `.ov` connections go to the local overnet gateway over SOCKS5, and in TUN mode the server's DNS gives `.ov` names fake addresses from `198.18.0.0/15` that lead there. `.ov` names never go to the DNS upstreams or the internet, even with the section off. With `exit` (off by default), a loopback-only SOCKS5 listener lets the local overnet node send clearnet traffic out through the server's usual route; the server itself and private networks are refused. No protocol change. See `docs/en/server.md`.

### Fixed
- TLS and UDP-over-TCP: downloads went in bursts with 20–30 s pauses. Over a TCP carrier the protocol still resent frames on its 100 ms timer: the timer measured the queue in front of the TCP socket, fired while frames were merely queued, and every duplicate lengthened that queue (TCP over TCP), until the server's per-client queue overflowed and dropped frames. On TCP carriers frames are now resent only when the peer reports a gap, after the session moved to another connection, or after 5 s unacknowledged. A frame dropped from a full queue is logged instead of disappearing silently.
- Repeated NACKs for the same missing frame each cut the sender's window by 0.7, down to the minimum for a single loss; only the first NACK of a gap counts now.
- overnet: with entry on and the gateway not running, the server's DNS still handed out 198.18.0.0/15 addresses for `.ov`, so `overnet browser` assumed `.ov` was served and the sites did not open. The gateway is now checked every 5 s; while it is down, `.ov` is refused as with entry off.

## [0.4.6] - 2026-09-29

The stable 0.4.6: everything from the betas below. In short:
- TLS on port 443, directly or behind nginx, Apache or Caddy, with `ostp cert` for the domain and certificate.
- Subscriptions in the CLI, the desktop app and Android.
- Seamless roaming: a network change no longer drops the session.
- Your own server from the desktop and Android apps: installed and managed over SSH, no Linux knowledge needed.
- A filtering DNS resolver on the server (`ostp dns`) and a new web panel.
- Wire-compatible with 0.4.5: old clients and servers keep working with new ones.

### Fixed
- `install.sh -b beta` (and `-b alpha`), which the apps also run to install or update a server, took the first tag the GitHub API listed instead of the newest version: it installed v0.4.6-beta.9 after beta.10 was out. It now picks the highest version of the channel.

## [0.4.6-beta.10] - 2026-09-28

### Changed
- Server: per-user traffic, the DNS counters and the DNS query log survive restarts and updates. Traffic is read back from `.ostp_stats.json` on start and written on a clean stop too; DNS activity is kept in `.ostp_dns_activity.json` next to the config (root-only; "Clear" in the panel empties it). A restart no longer resets traffic limits.
- Release builds: the desktop and Android packages reuse compiled dependencies (a cache warmed on master; a release tag could never read the old per-tag caches), and the Windows app is compiled once for both the installer and the portable zip.

## [0.4.6-beta.9] - 2026-09-28

### Changed
- Desktop and Android: the settings screen keeps profiles, subscriptions and the connection; exclusions, app options, obfuscation (desktop), logs (Android), server management and updates moved to "More settings".
- First-run screen, desktop and Android: four choices — a link, a QR code, your own server, the project on GitHub. On the desktop the QR code is read from a picture: choose a file, drop it on the window or paste a screenshot with Ctrl+V.
- Web panel: the DNS query log shows the newest 25 entries instead of 150; "Show more" loads 50 more at a time.
- Adding a server that already runs OSTP no longer updates it on its own: the app asks whether to add it as it is or to update it.
- Adding a user to the app from Server management asks how: as a subscription (follows the server's changes) or as fixed profiles. Right after a user is created the app offers the same, with "Not now" for users meant for someone else.

### Fixed
- Web panel and API: a user's "Sessions" counted every connection since the server started (69 for one person) and a user counted as online forever after the first one. It is now the sessions alive right now. The client tells the server when it disconnects, so the server frees the session at once instead of after 10 idle minutes; with an older client the session still closes on that timeout.
- Desktop app: Server management failed with "Command servers_list not allowed by ACL"; the server commands were missing from the app's permissions.
- The same SSH login added twice (a retried install, the first-run screen after "Add server") no longer shows up twice in the servers list; a changed host key is refused instead of being saved over the old one.
- A subscription added for a server whose profiles were already in the app no longer leaves duplicates: the hand-added profiles it covers are replaced by the subscription's.
- The web panel address through the VPN and "Open the panel" missed the path when no webpath was set (`http://10.1.0.1:9090/` instead of `/panel/`). `ostp manage status` now reports the path the panel is served at.

## [0.4.6-beta.8] - 2026-09-27

### Added
- Desktop app: a first-run screen. Add a link or subscription, or install OSTP on your own VPS over SSH (password or private key) with live progress; the new server's connection is added to the app.
- Desktop app: *Settings → Server management*. Per server: status (service, sessions, load, memory, disk; restart, update), users (add, rename, revoke, traffic, add to the app, share as QR), connection (TLS domain and certificate, subscriptions), management (web panel opened through the SSH connection, server log, reboot, uninstall).
- Android: the same first-run screen (link, QR, subscription or your own server over SSH) and *Settings → Server Management*; saved SSH secrets are sealed under a key wrapped by the Android Keystore; the panel opens in an in-app browser tab.
- Both apps show the web panel's address through the VPN (`http://10.1.0.1:<port>/<path>/`), which opens in any browser on a device connected through that server.
- Documentation: what is public and what is secret in OSTP (Kerckhoffs's principle).
- `ostp manage`: server state and user changes as JSON, what the app runs over SSH. `install.sh -y` installs without questions.
- The server writes per-user traffic to `.ostp_stats.json` next to the config every 30 seconds.

### Fixed
- Web panel on phones: no sideways scrolling; users are shown as cards.

## [0.4.6-beta.7] - 2026-09-27

### Changed
- The management API and web panel do not start without a sign-in (a name and password, or an API token). Before, a config without one served an open panel, and loopback was no protection: every client reaches the server's 127.0.0.1 through the tunnel. Set one with `ostp panel on`.
- The desktop app has one dark theme; the light theme and its switch are gone.
- The desktop app no longer has the "auto-connect" button that tried transports and MTUs one after another; pick them in the profile.
- TLS through a web server: nginx and Apache close a connection after 5 minutes of silence instead of a day.

### Fixed
- Security: an empty `api.token` (what `ostp init server` writes) let a request with an empty `Authorization` header use the API.
- Excluded programs work: in proxy mode (they were never checked there), in TUN mode on Linux (only Windows checked them), on Windows for IPv6 connections and for programs the old lookup could not open.
- Excluded domains with non-Latin names (`пример.рф`) match: they are compared in punycode, as DNS, TLS and browsers send them.
- Server: a TCP or TLS connection that sends nothing for 5 minutes is closed. Dead connections used to stay open until the kernel noticed.

## [0.4.6-beta.6] - 2026-09-27

### Added
- `ostp changelog` (`ostp cl`): shows what changed in the installed version; `--all`, `--last N`, `--version X` and `--lang en|ru`.
- This changelog, `SECURITY.md`, issue and pull request templates, and a documentation index in `docs/README.md`.

### Changed
- README (English and Russian) rewritten to match what the code actually does, with the current command list.
- CONTRIBUTING: real project structure, no references to files on a developer's disk.
- The wiki rewritten against the code: false claims removed, the TLS transport, subscriptions, panel, DNS and roaming described, and an honest section on limitations.

### Fixed
- `ostp.wiki` is a proper submodule again (`.gitmodules` was missing).

## [0.4.6-beta.5] - 2026-09-27

### Added
- Seamless roaming: on a network change, after 10 s without an answer, or when the TCP connection is reset, the client moves the session to a new socket of the same transport. No new handshake, and the apps' connections stay open. A move that gets no answer is reported in the log; the transport is never switched on its own.
- `ostp panel status` shows the panel's address through the tunnel.
- `ostp.log` keeps the previous connection's log next to the current one.

### Fixed
- TLS: with an empty `tls_sni`, the server's name from the address is used for SNI and the `Host` header instead of the resolved IP. The IP made the certificate check fail ("certificate not valid for name") and the web server answer with its default site ("HTTP 200 OK, not an OSTP upgrade answer").
- TLS: a dropped connection is now closed. Every failed handshake or reconnect used to leave one TLS connection open; behind nginx this exhausted its worker connections and every request, subscriptions included, got HTTP 500.
- UDP: the server answers from the socket the client reached. With `127.0.0.1` listed first in `listen` (for a web server in front) every UDP handshake was accepted and never answered.
- Server: a session moves to a new client address only on an authenticated packet with a fresh nonce. A replayed or forged packet from another address used to redirect the session's traffic.
- Client: only an authenticated packet counts as a sign of life, so garbage or duplicates no longer hide a dead connection.
- Client: stops after the first failed session and tells a UDP drop apart from a dead server.
- The server's own tunnel address (10.1.0.1) always connects directly.
- DNS: encrypted DNS to public resolvers' addresses is refused, so it cannot bypass the server's DNS filtering.

## [0.4.6-beta.4] - 2026-09-25

### Added
- `ostp-dns`: a filtering DNS resolver on the server with block lists, rules, rewrites and a cache; managed with `ostp dns` and on a new panel page. Connections by name go through it too.
- The panel generates an access key when a user is added.

### Fixed
- The web-server manifest lost the site when it was rewritten.

## [0.4.6-beta.3] - 2026-09-24

### Added
- Update check for the stable and beta channels, on app start (can be turned off in the Android settings).
- Android: share a subscription as a QR code or link.
- `ostp panel`: turn the web panel and API on or off, set its address, path, sign-in and API token.
- Subscription page for people who open a subscription link in a browser; it picks the language and theme on its own.
- Apps group subscription profiles under their subscription and show the SNI.
- Network prober: locates censorship equipment by TTL; checks for foreign-hosting blocks, freezes, QUIC and the path.
- `ostp cert issue` and `ostp sub` restart the running service.

### Fixed
- Windows TUN: looking up the interface by name always failed.
- The nginx site file is named `ostp-<domain>.conf`.

## [0.4.6-beta.2] - 2026-09-24

### Added
- `ostp sub` manages subscriptions separately; `ostp cert issue` no longer turns them on.

### Fixed
- TLS through a web server: a clear diagnosis for 502, rate limiting, fragmentation.
- Debian: the nginx site goes to `sites-available` with a link in `sites-enabled`.

## [0.4.6-beta.1] - 2026-09-24

### Added
- TLS and HTTP-upgrade carrier: OSTP can be reached over real TLS on port 443, directly or through nginx, Apache or Caddy on a secret path.
- `ostp cert issue|status|renew`: a domain and a Let's Encrypt certificate with automatic renewal and web-server integration; a built-in HTTPS frontend when no web server is used.
- Subscriptions: per-user subscription URLs on the server, import in the CLI, desktop and Android apps; `ostp links qr`.
- A new built-in web panel.
- Versioned config schema and a real migrator (`ostp migrate`).
- Share links carry the TLS settings; the apps have TLS profile options.
- The network prober checks TLS profiles.

### Fixed
- The per-IP UoT connection limiter is pruned.
- The relay no longer panics when a new UDP session dies before its first send.

## [0.4.5] - 2026-09-23

### Added
- Network prober (CLI and Android): tries every transport against the server and locates DPI/TSPU by TTL; a generic DPI fingerprint battery.
- Opt-in TTL-desync decoys on the UDP handshake, with automatic hop calibration; switches in the desktop and Android apps.
- Multi-address egress on the server: a global source IP and per-rule `send_from`; the setup wizard offers the server's addresses.
- SOCKS5 username and password for the upstream proxy.
- The config migrator normalizes any config to a clean, canonical form.
- Debug mode shows non-OSTP bytes received, to diagnose DPI interference.

### Fixed
- Android: asks for a battery-optimization exemption so Doze cannot freeze the VPN.
- TUN: IPv4 fragments are reassembled, so large UDP packets (games) are not dropped; routing no longer fails on connect under load.
- More resilient UDP handshake on lossy mobile links.
- Windows: installer and helper-task fixes (permissions, config location).
