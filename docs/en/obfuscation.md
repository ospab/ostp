# OSTP Traffic Obfuscation

Applies to OSTP 0.5.0.

## Goal
OpenVPN and WireGuard have recognizable handshakes or fixed headers. OSTP masks every byte from the first one, so that DPI sees nothing but random-looking data. (In a v5 handshake the Noise ephemeral key was visible at a fixed offset; the v6 handshake closes that, see *Protocol v6*.) The limits of that claim are stated below.

---

## Kerckhoffs's principle: what is public and what is secret

OSTP is designed so that it stays secure when everything about it is known: this document, the source code, every constant in it, and the protocol version. The only secrets are per deployment and never appear in the code:

| Secret | Where it lives | What it protects |
|---|---|---|
| The user's access key (128 random bits) | Server config, the user's link | Everything below: the Noise PSK, the header-masking key, padding and junk markers are derived from it (see *Secret derivation*) |
| Noise ephemeral keys | Memory, per session | Forward secrecy of each session's traffic keys |
| The upgrade path (`ws_path`) | Server config, the user's link | Only hides the OSTP endpoint on a web server from scanners; the connection behind it is still authenticated by the access key |
| The server's private key (v6) | Server config (`protocol.server_key`) | That only this server can answer a v6 handshake. Its public half, `pk`, is **public**: it is in every share link |
| Panel login, API token, subscription tokens | Server config | Access to management, not to traffic |

Public by design, and published here on purpose:

- **Algorithms:** Noise `NKpsk0_25519_ChaChaPoly_BLAKE2s` (v6) and `NNpsk0_25519_ChaChaPoly_BLAKE2s` (v5), ChaCha20-Poly1305 (RFC 8439), HKDF-SHA256 (RFC 5869), HMAC-SHA256 (RFC 2104), TLS 1.2/1.3 through rustls.
- **Constants:** the protocol version, frame layouts, padding ranges, timers. The string `258EAFA5-E914-47DA-95CA-C5AB0DC85B11` in `ostp-core/src/http_upgrade.rs` is the WebSocket GUID from RFC 6455 §1.3. Every browser and web server has it; the WebSocket handshake through nginx, Apache or Caddy does not work without it. It is not a key and hides nothing.
- **Code paths:** how the server tells OSTP apart from other traffic, how TTL-desync decoys work, how the prober probes.

What follows for someone who knows all of the above but not an access key:

- They cannot decrypt traffic, forge packets or complete a handshake. The Noise handshake needs the PSK, and the PSK comes only from the access key.
- They cannot unmask headers. The header mask is keyed by a value derived from the access key.
- What they *can* do is statistical: packet sizes, timings, and the fact that there is traffic at all. Padding and the TLS carrier make that harder; they do not make it impossible, and this documentation does not claim otherwise.

Obscurity is used only on top of real security, never instead of it: the secret upgrade path and the panel's `webpath` keep scanners away from endpoints that are authenticated anyway.

---

## Protocol v6 (0.5.0)

v6 changes the handshake and the keys. Everything in the v5 sections below that is not mentioned here stays as it is for a v5 profile, and the data-packet header mask is the same in both.

**Derivation.** `PRK = HKDF-Extract(salt = "ostp v6", IKM = access_key)` and each output is `HKDF-Expand(PRK, label)` under its own public label: `ostp v6 obfuscation` (8 bytes), `ostp v6 psk` (32), `ostp v6 handshake padding` (2, mapped to the same padding range as v5), `ostp v6 handshake mask` (32) and `ostp v6 handshake tag` (32). The labels are public; the access key is the only secret input. There is no version byte in the IKM; the Noise prologue `ostp v6` and the different labels separate v6 from v5.

**Handshake datagram.** `[nonce:12][tag:4][body XOR keystream]`, where the nonce is random, the keystream is ChaCha20 under a key from the handshake-mask key and the direction, and the body is `[session_id:4][noise_len:2][Noise message][random padding]`. In v5 the Noise message was sent as it is, so the ephemeral X25519 key sat in clear at a fixed offset (32 bytes that always form a curve point with the top bit zero). In v6 no byte of the Noise message is visible.

**The 4-byte tag** is the first 4 bytes of `HMAC-SHA256(tag_key, direction || nonce)`. It exists so a server with many keys finds the right one with one HMAC per key instead of one curve operation per key. It is not authentication: it is 32 bits, so a random datagram matches a given key's tag with probability 2^-32, and a captured datagram replays with its tag. Authentication is the Noise `NKpsk0` handshake behind it, which needs the PSK (from the access key) and, for the server's reply, the server's private key.

**The 8-byte obfuscation key** masks the outer header of data datagrams, `session_id || nonce`, exactly as described under *Header masking*. It is 64 bits, derived from a 128-bit access key, so against someone who captured traffic and could search 2^64 keys it is a weaker barrier than the access key itself. What it protects is only that the header looks random; what it hides (a session id and a counter) is not secret, and the header is authenticated as AEAD associated data. Traffic confidentiality and integrity rest on the Noise session keys, not on this mask.

**The server's key.** Noise `NKpsk0` makes the client verify the server: only the holder of the private key behind `pk` can complete the handshake, so a stranger who knows an access key cannot pose as the server. `pk` is not secret and is not a substitute for the access key; a v5 profile has no `pk`, and there the server is not verified.

---

## Secret derivation (v5)

Every protocol secret — the obfuscation key, the Noise PSK, the handshake padding range, and the per-key junk marker (see below) — is derived from the shared `access_key` via a single HKDF-SHA256 pass, domain-separated by a trailing info byte per output:

```
PRK              = HKDF-Extract(salt = SHA-256(access_key)[0..16], IKM = access_key || PROTOCOL_VERSION)
obfuscation_key  = HKDF-Expand(PRK, info = SHA-256(access_key)[16..] || 0x01, 8 bytes)
psk              = HKDF-Expand(PRK, info = SHA-256(access_key)[16..] || 0x02, 32 bytes)
handshake_pad    = HKDF-Expand(PRK, info = SHA-256(access_key)[16..] || 0x03, 2 bytes)
junk_marker(w)   = HKDF-Expand(PRK, info = SHA-256(access_key)[16..] || 0x04 || LE(window), 4 bytes)
```

The wire protocol version is mixed into the IKM, not sent as a plaintext byte: peers on a different protocol version derive an entirely different `obfuscation_key`, so they simply cannot deobfuscate each other's packets and are rejected as unauthorized — a hard version gate with no recognizable marker ever appearing on the wire. No secret is ever transmitted; both sides derive the same values independently from the shared access key.

Unlike the other three secrets, `junk_marker` is **not** a fixed per-key value — it is additionally parameterised by `window`, the current wall-clock time divided into 60-second buckets (`JUNK_MARKER_WINDOW_SECS`). The marker therefore rotates every window even though the access key never changes, so a captured junk packet's marker is only valid for about a minute and carries no static per-user fingerprint an observer could log and correlate across sessions. The server checks both the current and the immediately preceding window when matching junk, to absorb clock skew between client and server.

---

## Header masking

OSTP datagrams are masked "in-place" immediately prior to transmission and right after arrival. The mask itself is **derived from the packet's own ciphertext**, not from a fixed keystream or a counter, so it changes with every packet automatically:

```
mask = HMAC-SHA256(key = obfuscation_key, message = ciphertext[0..min(32, len)])
```

### 1. Handshake Phase Mode (`is_handshake = true`)
The wire packet is `[4-byte session_id][2-byte noise_len][Noise payload]`. The mask is computed over the Noise payload (`raw[6..]`), and its first 6 bytes are XORed onto `session_id || noise_len`.

### 2. Data Transmission Mode (`is_handshake = false`)
The wire packet is `[4-byte session_id][8-byte nonce][AEAD ciphertext]`. The mask is computed over the AEAD ciphertext, and its first 12 bytes are XORed onto `session_id || nonce`.

#### Impact of the Scheme
Because the mask is keyed on both the shared secret and the packet's own ciphertext, no two packets — even consecutive ones from the same session — share a keystream, without needing an explicit counter-based scheme. This breaks all packet header correlations and eliminates repeating byte patterns, rendering statistical fingerprinting futile.

---

## Padding

In addition to header obfuscation, OSTP defends against Traffic Length Analysis (TLA). 
The `AdaptivePadder` calculates dynamic dummy byte quantities to append to the packet payload before it enters the cryptographic step:

- **Dynamic Distributions**: The padding algorithms emulate length profiles commonly seen in whitelisted HTTPS or real-time video streams.
- **Encrypted Overheads**: The appended padding resides within the AEAD cipher scope. Consequently, passive observers cannot distinguish padding bytes from useful application payload, hiding the true message boundary lengths.

---

## Decoys and the junk marker

OSTP does not try to impersonate a known protocol (TLS, HTTP, or otherwise) — a fingerprint-matching filter can always be updated to catch an impersonation attempt. Instead the handshake and every packet carry no recognizable header at all, so there is nothing distinctive to fingerprint in the first place.

The one opt-in exception is not mimicry either: a server bound to a real domain can carry UoT inside **real TLS** with a real certificate (see [Domains and TLS](tls.md)). That is a genuine HTTPS site, not an imitation of one.

- **TTL desync** (UDP only, off by default): before the handshake the client sends a few decoy datagrams with a lowered IP TTL, so they reach a DPI box on the path but expire before the server. Each starts with the 4-byte `junk_marker` above, **derived from the access key** rather than a fixed constant (a fixed marker would be a signature shared by every OSTP deployment); a decoy that does reach the server is recognised and dropped silently, before the "unauthorized probe" logging path. With `ttl_desync_auto` the client measures the hop distance to the server once and picks the decoy TTL from it.

Junk packets and TCP fragmentation of the handshake (plain UoT/TCP only) were removed in 0.4.7. The handshake already looks like random bytes, so random filler in front of it changes nothing a classifier of fully encrypted traffic looks at, and a plain OSTP stream has no server name for splitting the first segment to hide. The server still drops marked junk from older clients.