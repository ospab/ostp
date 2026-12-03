# Server modules (plan, not built)

Applies to OSTP 0.5.1.

Design notes, kept as the history of the decisions. What is implemented is described in the other pages and in the [specification](../specification.md).

## Goal

A small server core that does the protocol and nothing a given server does not need, and
optional modules on top of it that cost nothing when they are not installed and next to
nothing when they are.

- **Core (`ostp`)**: the protocol (handshake, sessions, carriers), routing and outbound
  rules, DNS, TLS and ACME, keys and limits, the management API, the CLI.
- **Modules**: rooms (new), the web panel, subscriptions, WARP, overnet.

Decisions made by the owner (2026-12-03):

- Only first-party modules. There is no way to install a module from anyone else: no store,
  no third-party index, no "unverified" flag.
- The index of modules lives on GitHub.
- Rooms are a module, not part of the core.

## The rule that keeps it fast

A module is never on the path of every packet. The core does the per-packet work by rules
a module writes; the module manages the rules. This is how Linux works with `nft` and
`ip route`: a program writes rules, the kernel moves packets.

Consequences:

- A module can be a separate process. Its speed and its language do not matter for the
  traffic.
- With no module installed the core does what it does today. An empty rule table costs one
  check.
- A module that crashes does not take the server down. The rules it wrote keep working
  until it is restarted.
- No WebAssembly engine and no native plugin interface (`.so`) are needed.

Anything that would need to see every packet at full rate is core, not a module.

## What a module is

- A separate binary, `ostp-<name>`, built by our CI in this repository from the same
  commit as the core and released with the same tag.
- A systemd unit `ostp-<name>.service`, `PartOf=ostp.service`, run as its own user with
  `ProtectSystem=strict` and no access to the server's keys.
- It talks to the core only through the **control socket**, `/run/ostp/control.sock`
  (owner root, group `ostp-modules`, mode 0660). The socket is never reachable from the
  network.
- A module listens only on loopback or a Unix socket. It never opens a port to the
  internet: everything a client or an admin reaches goes through the core's listeners.
  A new public port per module would make the server easier to recognise.
- Its configuration is a section of the server config, as today (`warp`, `overnet`,
  `subscription`, `api`, and the new `rooms`), so existing configs keep their meaning.

### Same version as the core

A module and the core come from the same release. The core refuses a module whose version
is not its own and says which one to install. Because of that, the control socket protocol
does not have to stay compatible across releases; it is internal, like a function call
between crates today. This is the main reason first-party only keeps the cost low.

## The control socket

Length-prefixed JSON messages (or the same format the management API uses), request and
response, plus a stream of events the module subscribes to. A first set of calls:

| Call | Used by |
|---|---|
| `hello {module, version}` | all; the core checks the version |
| `users.list`, `users.watch` (keys, `sub_id`, limits, usage, devices) | subscriptions, panel |
| `users.update` | panel |
| `http.route {prefix, target}`: a path on the core's TLS frontend goes to the module's local socket | panel, subscriptions |
| `outbound.socks {name, address}`: a SOCKS5 upstream the outbound rules can name | WARP, overnet entry |
| `dns.zone {suffix, target}`: names in a zone are answered with fake addresses and their connections go to a SOCKS5 upstream | overnet (`.ov`) |
| `inbound.socks {listen}`: a loopback SOCKS5 listener whose connections take the client route | overnet exit |
| `forward.rules {...}`: client to client forwarding (see Rooms) | rooms |
| `client.routes {session, prefixes}`: extra routes sent to a client inside its tunnel | rooms |
| `log`, `status` | all |

Every call is something the core already does for its own features today; the change is
that a module asks for it instead of the core reading a config section.

## The modules

### Rooms (new)

Clients in one room reach each other's tunnel addresses, as on a LAN, filtered by
protocol and port. The case it is for: two friends play Factorio; one hosts the game on
their computer, the other connects to the host's tunnel address, both connected to the same
OSTP server.

- Core: a forwarding table checked when a packet from a client is addressed to another
  client's tunnel address: allowed only when both are in the same room and the packet
  matches the room's filter (for Factorio: UDP 34197). Packets are moved by the core at
  full speed. No room, no forwarding, as today.
- Core, second step: broadcast relay. A broadcast from a room member to a listed port is
  copied to the other members. Needed for games that find LAN servers by broadcast; most
  games, Factorio included, also connect by address, so the first step already works.
- Module: creates and removes rooms, admits and removes members (by key), sets filters,
  writes the table, sends members the room's route.
- Client: installs the route the server sends (inside the tunnel, as all server
  information). Broadcast into the tunnel needs per-OS work and comes with the second step.
- Nothing is on by default. The owner creates a room; a client joins explicitly.

### Web panel

Today the panel page and its sign-in live in `api.rs` and are served on the API port and,
at a secret path, on the TLS frontend.

- The management API stays in the core: the CLI and modules need it.
- The module serves the page and the panel sessions, and calls the API through the control
  socket. The core routes the secret path to it with `http.route`.
- Without the module there is no panel; the API remains (loopback by default).

SSH management is not a server feature: it is the desktop and Android apps installing and
managing a server over SSH (`ostp-ssh`). It stays in the apps. If the apps should come in a
build without it, that is a build option of the apps, decided separately.

### Subscriptions

Today `subscription.rs` answers `GET <prefix>/<token>` on the TLS frontend.

- The module keeps the tokens, the page and the decoy rules; it reads users, usage and
  devices with `users.watch`.
- The core routes the prefix to it with `http.route`. An unknown path still gets the
  core's decoy, so a server without the module looks the same from outside.
- The failure limiter for token guessing moves with it.

### WARP

Today WARP (`ostp-warp`) is a task in the server process that runs the WireGuard client and
a local SOCKS5 proxy the outbound rules point at. The traffic already crosses a loopback
SOCKS5 hop, so a separate process costs nothing extra.

- The module is the same crate as its own binary. It registers its SOCKS5 address with
  `outbound.socks`.
- The core loses the WireGuard and Cloudflare registration code.
- MIPS has no WARP today and still will not.

### overnet

overnet already runs as its own process; the server only bridges to it. What stays in the
core today is the `.ov` zone in DNS, the routing of `.ov` connections to the gateway, and
the exit listener.

- These become two generic core features, `dns.zone` and `inbound.socks`, and the module
  `ostp-overnet` registers them. Nothing about overnet remains in the core.
- With the module absent, `.ov` names are refused as unknown names, not sent to upstream
  resolvers: the core never sends a name it was told nothing about to the internet for a
  zone it does not know is special. To keep that guarantee, `.ov` stays on the core's list
  of names it never resolves upstream.

## Installing

```
ostp module list                 # installed and available, with versions
ostp module install rooms        # download, check signature, install the unit, leave it off
ostp module enable rooms         # start it now and at boot
ostp module disable rooms
ostp module remove rooms
```

- The index is a file in this repository, built by the release workflow: for each module
  and architecture, the release asset and its SHA-256. It is signed with an Ed25519 key
  kept in GitHub secrets; the public key is built into the core. The core installs nothing
  whose signature or hash does not match, and nothing from another source.
- Archives go to the same GitHub release as the core.
- Files: binaries in `/usr/lib/ostp/modules/`, units in `/etc/systemd/system/`, config in
  the server config as today.
- Nothing is installed, enabled or restarted on its own. `install` leaves the module off.

## Upgrading existing servers

A server on 0.5.x may have `warp`, `overnet`, `subscription` or the panel enabled. After an
upgrade to a core without them built in:

- the core starts, logs for each enabled section which module serves it and the command to
  install it, and works without that feature;
- `ostp update` prints the same list before it upgrades.

Open question for the owner: should `ostp update` offer to install these modules in one
step (with a yes from the admin), so that an update does not silently drop a feature a
server uses? Installing them without asking is not an option.

## What the core loses

Expected, to be measured on the release build: the WireGuard client and Cloudflare
registration (WARP), the panel page and its session code, the subscription page and its
document builder, the `.ov` special cases. The core keeps ACME, TLS, DNS and the API.

## Order of work

1. Control socket, `ostp module` commands, signed index, release workflow producing module
   archives, version check. One trivial module to prove the path.
2. WARP: already behind SOCKS5, the easiest move.
3. overnet: `dns.zone` and `inbound.socks` in the core, the bridge as a module.
4. Panel: `http.route`, the page and sessions in the module, the API stays.
5. Subscriptions: `users.watch` and `http.route`.
6. Rooms, step 1: forwarding table, filters, routes to clients.
7. Rooms, step 2: broadcast relay and broadcast into the tunnel on each client OS.

Each step is a release on its own; until a feature moves, it stays in the core.

## Open questions

- Upgrade path for servers that use a feature that becomes a module (above).
- Whether the control socket reuses the management API format or has its own.
- Whether OpenWrt (procd instead of systemd) is supported for modules from the start.
- Whether the apps get a build without SSH management (not part of this plan).
