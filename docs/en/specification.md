# The OSTP Protocol, Version 6

| | |
|---|---|
| **Category** | Independent specification of the OSTP project. Not an IETF document. |
| **Document** | OSTP-SPEC, revision 2.0 |
| **Date** | December 2026 |
| **Describes** | OSTP 0.5.0: wire protocol version 6, and version 5 (OSTP 0.4.x) where the two differ |
| **Author** | Ospab Foundation |

## Status of This Memo

This document is an independent specification published by the OSTP project (Ospab Foundation). It is not an Internet Standards Track document. It has not been reviewed, approved or endorsed by the IETF, the IESG or any other standards body. It is written in the style of an RFC (RFC 7322) so that it can be read and cited the same way.

The text describes the code of the OSTP 0.5.0 Rust implementation. Every constant in it has the value found in the source file named next to it. Where the document says "the reference implementation", it describes what that code does, which a different implementation is free to do otherwise unless a requirement is stated with a key word of Section 2.1.

## Abstract

OSTP (Ospab Stealth Transport Protocol) is an encrypted, multiplexed transport for carrying the traffic of a virtual private network over paths that lose packets and are watched by deep packet inspection. A client and a server share one secret, the access key. From it both derive every key that touches the wire, so that no byte of an OSTP datagram is a constant, a version marker or a magic value. The client authenticates the server by its static public key (Noise `NKpsk0`, version 6) or, in the older version 5, not at all (Noise `NNpsk0`). After the handshake, all traffic of a client travels in one session as authenticated, padded frames. Inside the session the protocol provides its own reliability (selective acknowledgements, retransmission), congestion control, path MTU discovery, per-stream flow control, ordered streams and unordered datagrams. The same datagrams are carried over UDP, over a TCP byte stream with length prefixes, over TLS, or behind an HTTP Upgrade.

## Table of Contents

1. [Introduction](#1-introduction)
2. [Conventions and Terminology](#2-conventions-and-terminology)
3. [Protocol Overview](#3-protocol-overview)
4. [Key Schedule](#4-key-schedule)
5. [Handshake](#5-handshake)
6. [Packet Protection](#6-packet-protection)
7. [Frames](#7-frames)
8. [Relay Messages](#8-relay-messages)
9. [Sessions and Streams](#9-sessions-and-streams)
10. [Acknowledgements, Loss Detection and Retransmission](#10-acknowledgements-loss-detection-and-retransmission)
11. [Congestion Control and Pacing](#11-congestion-control-and-pacing)
12. [Path MTU Discovery](#12-path-mtu-discovery)
13. [Session Close](#13-session-close)
14. [Carriers](#14-carriers)
15. [Connection Migration and Roaming](#15-connection-migration-and-roaming)
16. [Versioning and Extensibility](#16-versioning-and-extensibility)
17. [Security Considerations](#17-security-considerations)
18. [Privacy Considerations](#18-privacy-considerations)
19. [Implementation Status](#19-implementation-status)
20. [Registries](#20-registries)
21. [References](#21-references)
- [Appendix A. Test Vectors](#appendix-a-test-vectors)
- [Author's Address](#authors-address)

---

## 1. Introduction

Common VPN protocols are recognised by inspection systems through fixed magic bytes, fixed handshake sizes and predictable message sequences. OSTP is designed so that a datagram, seen alone or in a sequence, carries nothing of that kind: the bytes on the wire are keyed pseudorandom data whose structure depends on a secret that an observer does not have.

### 1.1 Goals

The protocol has these goals.

- **Confidentiality and integrity.** Everything after the first bytes of a datagram is encrypted and authenticated with ChaCha20-Poly1305. The session keys are forward secret with respect to the access key and, in version 6, to the server's static key.
- **Resistance to passive observation.** No field of a datagram is constant or readable. Sizes are varied by padding. The size distribution of handshakes depends on the access key.
- **Resistance to active probing.** A server answers only what authenticates. Unknown sessions, bad keys, replays and garbage get no reply on UDP. On TCP the server hands anything that is not OSTP to a decoy (Section 14.5).
- **Server authentication (version 6).** A client that holds the server's public key talks only to the holder of the matching private key.
- **Reliability over lossy paths.** The protocol recovers lost datagrams itself, so streams survive loss, reordering and short outages without depending on the carrier.
- **Connection migration.** A session survives a change of the client's address or carrier connection without a new handshake (Section 15).
- **Multiplexing.** Many TCP connections and UDP flows share one session, one set of keys and one congestion controller.

### 1.2 Non-Goals

- **Anonymity.** OSTP does not hide the client from the server or from the server's operator. The server sees the client's address, the access key and every destination.
- **Traffic analysis resistance.** Padding blurs lengths. It does not hide timing, volume or burst structure, and the periodic keepalive of the client is visible as a pattern (Section 17.5).
- **A defence against compromise of an endpoint.**
- **Mimicry of another protocol.** Datagrams are made to look random, not like HTTPS or QUIC. The TLS and HTTP Upgrade carriers (Section 14) are the means of sharing a port with real web traffic.

### 1.3 Scope

This document specifies the wire formats, the state machines that affect interoperability and, as informative text, the algorithms the reference implementation uses for loss recovery and congestion control. It does not specify the management API, the configuration files, the command line, the DNS filtering of the server, the routing of the client's local proxy or TUN device, or the format of subscriptions.

---

## 2. Conventions and Terminology

### 2.1 Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

A MUST in this document states something a peer relies on to interoperate or something the security of the protocol depends on. Behaviour that only affects efficiency (timers, window sizes, queue limits) is described with the values of the reference implementation and marked "informative" or "non-normative".

### 2.2 Notation

- All multi-byte integers are unsigned and in network byte order (big-endian), except where a field says otherwise. The single exception is the window number of the version 5 junk marker (Section 4.3), which is little-endian.
- `a || b` is the concatenation of octet strings. `x[i..j]` is the octets of `x` from `i` up to but not including `j`. A literal like `"ostp v6"` is the ASCII text without a terminator.
- `HMAC` is HMAC-SHA-256 [RFC2104] with a 32-octet output. `HKDF-Extract` and `HKDF-Expand` are those of [RFC5869] with HMAC-SHA-256.
- Bit diagrams number bits from 0 at the most significant bit of the first octet. A field that is longer than a row spans the next rows.
- Sizes in tables are in octets unless "bits" is written. "KiB" and "MiB" are 1024 and 1024 times 1024 octets.

### 2.3 Terms

**Access key.** A secret text string shared by a client and the server. It is the only secret from which version 5 and 6 secrets are derived. It is used as a sequence of octets (its UTF-8 encoding; the reference implementation takes `access_key.as_bytes()`). The server holds a set of access keys, one per user.

**Server key.** The static X25519 key pair of a version 6 server. The public half (32 octets) is part of a client's profile.

**Profile.** What a client is configured with: server address, access key, carrier, and for version 6 the server's public key.

**Carrier.** The means that moves OSTP datagrams between client and server: UDP, a TCP byte stream, TLS over TCP, or an HTTP Upgrade over either (Section 14).

**Datagram.** The unit that a carrier delivers, an octet string. A UDP payload, or one length-prefixed record of a byte stream. Not to be confused with the `Datagram` frame (kind 7), which is written in code font.

**Handshake datagram.** A datagram of the handshake (Section 5). **Data datagram**: a datagram of an established session (Section 6).

**Session.** One handshake's worth of state: a session ID, two transport keys, a nonce counter per direction, streams. A client's traffic travels in one session; a client MAY run several sessions in parallel (Section 9.6).

**Session ID.** A 32-bit identifier chosen at random by the client.

**Nonce.** A 64-bit counter that numbers every data datagram a side sends, from 0, in one direction. It is the AEAD nonce and the sequence number used for acknowledgement. It is not the Noise nonce.

**Frame.** The plaintext inside a data datagram's AEAD: a header, a payload and padding (Section 7).

**Stream.** An ordered, reliable, bidirectional byte pipe between a client and the server inside a session, identified by a stream ID. Stream 0 is the control stream of the session.

**Relay message.** The unit that travels in the payload of a `Data` frame: a tag and its fields (Section 8).

**Tracked frame** (also "retransmittable"). A frame the sender keeps in its history until it is acknowledged, and counts as in flight for congestion control.

**Reliable carrier.** A carrier that is itself reliable and ordered: TCP, TLS (Section 14). **Datagram carrier**: UDP.

**Client**, **server**. The initiator and the responder of the handshake. In Noise terms the client is the initiator and the server the responder.

**v5**, **v6**. Wire protocol versions 5 and 6. There is no version field on the wire (Section 16.1).

---

## 3. Protocol Overview

### 3.1 Layers

```
+----------------------------------------------------------+
| Relay messages: Connect, Data, Fin, Window, Ping, ...    |  Section 8
+----------------------------------------------------------+
| Sessions and streams: stream IDs, flow control, close    |  Sections 9, 13
+----------------------------------------------------------+
| Frames: Data, Datagram, Ack, Nack, Abandon, Close, ...   |  Section 7
+----------------------------------------------------------+
| Packet protection: AEAD, nonce, header masking           |  Section 6
+----------------------------------------------------------+
| Handshake (once): Noise, outer masking of v6             |  Sections 4, 5
+----------------------------------------------------------+
| Carrier: UDP | TCP | TLS | HTTP Upgrade                  |  Section 14
+----------------------------------------------------------+
```

Reliability (Section 10), congestion control (Section 11) and path MTU discovery (Section 12) work on frames and datagrams, below streams. They are the same for every carrier, except where the text says otherwise for a reliable carrier.

### 3.2 Life of a Session

1. The client derives its secrets from the access key (Section 4) and chooses a random session ID.
2. The client sends a handshake datagram. The server finds the access key it belongs to, checks the first Noise message and answers with the second. Both sides now hold two transport keys (Section 5).
3. The client sends a `Features` relay message on stream 0 and may ask for the server's information (Sections 8.4, 8.5).
4. For each TCP connection or UDP flow of the client's programs the client opens a stream with `Connect` or `UdpAssociate` (Section 9). The server connects to the target and answers.
5. Both sides acknowledge every frame, resend what is lost, and keep the session alive with `Ping` messages on stream 0 (Sections 10, 15.3).
6. The session ends with a `Close` frame carrying a reason (Section 13), or by timeout.

---

## 4. Key Schedule

### 4.1 Inputs

All secrets of a session derive from the access key, which is the only secret input a client needs besides the server's public key. The labels and constants below are public ([Kerckhoffs's principle](obfuscation.md#kerckhoffss-principle-what-is-public-and-what-is-secret)): the access key is the only thing an adversary lacks.

A client and a server MUST derive with the same version: the keys of v5 and v6 differ, so a v6 peer cannot read a v5 peer and the reverse (Section 16.1).

### 4.2 Version 6 Derivation

```
PRK = HKDF-Extract(salt = "ostp v6", IKM = access_key)
```

The salt is the 7 ASCII octets `ostp v6`. Source: `ostp-core/src/crypto/obfuscation.rs`, `derive_v6_secrets`.

| Output | `info` (ASCII) | Length | Use |
|---|---|---|---|
| `obfuscation_key` | `ostp v6 obfuscation` | 8 | HMAC key that masks the header of data datagrams (Section 6.3) |
| `psk` | `ostp v6 psk` | 32 | Noise pre-shared key, position 0 (Section 5.4) |
| padding bytes `b0, b1` | `ostp v6 handshake padding` | 2 | Range of handshake padding (below) |
| `mask_key` | `ostp v6 handshake mask` | 32 | Masks the body of the handshake datagram (Section 5.3) |
| `tag_key` | `ostp v6 handshake tag` | 32 | Tag of the handshake datagram (Section 5.3) |

Handshake padding range, the same in v5 and v6:

```
pad_min = 16 + (b0 mod 64)              range 16 .. 79
pad_max = pad_min + 48 + (b1 mod 128)   range pad_min + 48 .. pad_min + 175
```

so that two access keys produce different handshake size distributions.

### 4.3 Version 5 Derivation

Source: `ostp-core/src/crypto/obfuscation.rs`, `derive_all_secrets`.

```
key_hash  = SHA-256(access_key)
salt      = key_hash[0..16]
info_base = key_hash[16..32]
IKM       = access_key || 0x05                  (PROTOCOL_VERSION = 5)
PRK       = HKDF-Extract(salt, IKM)

obfuscation_key = HKDF-Expand(PRK, info_base || 0x01,  8)
psk             = HKDF-Expand(PRK, info_base || 0x02, 32)
padding bytes   = HKDF-Expand(PRK, info_base || 0x03,  2)   (mapped as in Section 4.2)
junk_marker(w)  = HKDF-Expand(PRK, info_base || 0x04 || LE64(w), 4)
```

The version byte is part of the input key material and is never sent. `w` is the junk window, the Unix time in seconds divided by `JUNK_MARKER_WINDOW_SECS` = 60 (rounded down), as a little-endian 64-bit integer. The junk marker exists only in v5 (Section 14.1.1). There is no v6 junk marker.

`PROTOCOL_VERSION_V6` = 6 (same file) names the version. It is not an input of the v6 derivation.

### 4.4 Transport Keys

Both versions run a Noise handshake (Section 5) and then take the two transport keys from the Noise `Split()` function on the final chaining key `ck`, which has absorbed the ephemeral-ephemeral Diffie-Hellman result [NOISE]. The first output protects the direction initiator to responder (client to server), the second the reverse. An implementation MUST NOT take the transport keys from the handshake hash `h`: it does not absorb any Diffie-Hellman result, so keys taken from it would depend only on the pre-shared key and public transcript, and an adversary who later learned the access key could decrypt recorded sessions. Source: `ostp-core/src/crypto/noise.rs`, `NoiseSession::raw_split`.

The implementation does not use the transport mode of its Noise library. It uses the two keys with its own nonces (Section 6.2) because acknowledgement and reordering need explicit nonces.

---

## 5. Handshake

### 5.1 Message Flow

```
   Client                                              Server
     |                                                    |
     | handshake datagram 1: Noise message 1              |
     |    (v6: -> psk, e, es   v5: -> psk, e)             |
     |--------------------------------------------------->|
     |                                                    |
     | handshake datagram 2: Noise message 2 (e, ee)      |
     |<---------------------------------------------------|
     |                                                    |
     | data datagrams                                     |
     |<==================================================>|
```

The client sends first. The server sends nothing before it has read a valid datagram 1. Datagram 2 is sent in answer to datagram 1 only.

### 5.2 Client Handshake Payload

The Noise message 1 carries a payload, built by the client:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                    Timestamp (64 bits)                        +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Session ID (32 bits)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~                 Access Key (variable, UTF-8)                  ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Size | Meaning |
|---|---|---|
| Timestamp | 8 | Unix time in seconds at the client |
| Session ID | 4 | The client's chosen session ID; MUST equal the one outside the Noise message |
| Access Key | variable, to the end | The access key, as sent in the profile |

Source: `ostp-core/src/protocol.rs`, `build_handshake_payload` (test `defaults_and_handshake_payload_layout`). The payload is encrypted by Noise, so it is visible only to the server. The server's message 2 carries no payload (empty, 16 octets of tag only: `ostp-server/src/dispatcher.rs`, `cfg.handshake_payload = vec![]`).

### 5.3 Version 6 Handshake Datagram

Every v6 handshake datagram, in both directions, has this form. Source: `ostp-core/src/crypto/handshake_v6.rs`.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       Nonce (96 bits)                         +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Tag (32 bits)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~             Masked Body (variable, see below)                 ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The unmasked body is:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Session ID (32 bits)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Noise Length (16 bits)   |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                                                               |
~              Noise Message (Noise Length octets)              ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~             Random Padding (to the end of the datagram)       ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Size | Meaning |
|---|---|---|
| Nonce | 12 | Random, new for every datagram a side sends (`HS_NONCE_LEN`) |
| Tag | 4 | First 4 octets of `HMAC(tag_key, dir || Nonce)` (`HS_TAG_LEN`) |
| Masked Body | variable | Body XOR keystream |
| Session ID | 4 | Chosen by the client; the server's reply repeats it |
| Noise Length | 2 | Length of the Noise message |
| Noise Message | Noise Length | One Noise handshake message (Section 5.4) |
| Random Padding | `pad_min .. pad_max` | Random octets, uniform length in `[pad_min, pad_max]` of Section 4.2; not authenticated |

`dir` is one octet: `0x00` for a datagram from client to server, `0x01` from server to client. The keystream is ChaCha20 [RFC8439] with key `HMAC(mask_key, dir)` (32 octets), the 12 octet Nonce of the datagram, and block counter 0, applied to the body. Because the direction is in the tag and in the key, a datagram sent back to its sender is not accepted as the peer's, and the same Nonce never gives the same keystream in the two directions.

**Sealing.** A sender builds the body (Session ID, Noise Length, Noise Message, padding), draws a fresh Nonce, computes the Tag, and masks the body. A sender MUST draw a fresh Nonce for every datagram it sends, including a resend of the same Noise message: the client's second and later copies of message 1 carry the same Noise message with a new Nonce and new padding, so repeated datagrams share no octets (`ProtocolMachine::handshake_resend`).

**Opening.** A receiver computes the expected Tag for the direction it expects and compares it with the one in the datagram in constant time. A datagram with a different Tag, or one that is not longer than 16 octets, MUST be dropped without an answer. Then the receiver unmasks the body. The Tag is a 32-bit filter, not an authenticator: it identifies which access key a datagram belongs to with one HMAC, instead of one Diffie-Hellman operation per key, and a captured datagram carries a valid Tag when replayed. Authentication is the Noise message.

Datagram lengths follow from Noise (Section 5.4): with an access key of `L` octets, datagram 1 is `82 + L + P` octets and datagram 2 is `70 + P`, where `P` is the padding length (Noise message 1 = 32 + 12 + L + 16 octets, message 2 = 48 octets, plus 16 for the nonce and tag and 6 for the session ID and length).

### 5.4 Noise Exchange

| | v6 | v5 |
|---|---|---|
| Protocol name | `Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s` | `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` |
| Prologue | `ostp v6` (7 octets) | empty |
| Pre-shared key | `psk` of Section 4.2 at position 0 | `psk` of Section 4.3 at position 0 |
| Pre-message | `<- s`: the client knows the server's static key | none |
| Message 1 | `-> psk, e, es` with the Section 5.2 payload | `-> psk, e` with the Section 5.2 payload |
| Message 2 | `<- e, ee`, empty payload | `<- e, ee`, empty payload |

Source: `ostp-core/src/crypto/noise.rs`. The names follow the Noise Protocol Framework revision 34 [NOISE]: X25519, ChaCha20-Poly1305, BLAKE2s. The v6 static key is a 32 octet X25519 key. The client has no static key.

In v6 only the holder of the server's private key can read message 1 and answer, so the client authenticates the server. A client MUST NOT proceed with a v6 handshake whose message 2 does not complete (it fails to read, since Noise authenticates it), and MUST NOT fall back to v5 on its own: a profile with a server key is a v6 profile and stays one (`ostp-client/src/wire.rs`). In v5 anyone who holds an access key can act as the server; a v5 client has no means to notice.

### 5.5 Version 5 Handshake Datagram

Source: `ostp-core/src/protocol.rs` (`wrap_datagram_handshake`), `ostp-core/src/crypto/obfuscation.rs` (`obfuscate_packet_inplace`).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Masked Session ID (32 bits)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Masked Noise Length (16)   |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                                                               |
~                Noise Message (cleartext on the wire)          ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
~                      Random Padding                           ~
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The first 6 octets (Session ID and Noise Length) are XORed with `HMAC(obfuscation_key, S)[0..6]`, where `S` is the first 32 octets of everything after octet 6, zero-padded on the right if it is shorter. The Noise message is not masked: its first 32 octets are the sender's ephemeral X25519 key, a curve point whose top bit is zero (an observer can see 32 octets with a fixed bit, at a fixed offset; v6 removes this). The datagram is `66 + L + P` octets for message 1 and `54 + P` for message 2.

A v5 client resends the same datagram byte for byte (`ostp-core/src/protocol.rs`, `handshake_resend` returns `None` for v5). A v5 server does not answer a handshake it has already accepted: its replay cache rejects the repeat (Section 5.6), and it has no reply cache.

### 5.6 Server Processing

A server MUST process a datagram that does not belong to a known session as follows. Source: `ostp-server/src/dispatcher.rs`, `Dispatcher::on_datagram`.

1. **Admission.** A datagram of fewer than 4 octets is dropped. The datagram is checked against the trial limits (Section 17.4); beyond them it is dropped silently.
2. **Candidate keys.** For every configured access key: if the server has a static key, try v6 first (all keys), then, if `accept_v5` is on, v5 (all keys). A server without a static key speaks v5 only whatever `accept_v5` says.
3. **v6 candidate.** Compute the Tag for direction `0x00`. If it does not match, go to the next key. If it matches, unmask the body and compute the *handshake identity*: the session ID and the SHA-256 of the Noise message (the padding is not part of it, so a resealed copy has the same identity). If the *reply cache* holds a reply for this identity, send that reply again and stop; no second session is created.
4. **v5 candidate.** If the first 4 octets equal the key's junk marker of the current or the previous window, drop the datagram as junk (Section 14.1.1). Otherwise unmask the first 6 octets with the key's `obfuscation_key`.
5. **Noise.** Read message 1 with the candidate key's `psk` (and in v6 the server's private key). On failure go to the next key.
6. **Payload checks.** The payload MUST be at least 12 octets. The Session ID inside MUST equal the one outside. The access key inside MUST be byte-identical to the candidate key. The Timestamp MUST be within 300 seconds of the server's clock in either direction; otherwise the handshake is refused. A refused handshake gets no answer.
7. **Replay.** The whole payload is looked up in the *replay cache*. A payload already in it is refused (silently). Otherwise it is inserted with its Timestamp. The cache holds at most `REPLAY_CACHE_MAX` = 50,000 entries; at the limit, entries older than 300 seconds are dropped, and if it is still full the oldest is evicted. Entries older than 300 seconds are purged once per second.
8. **Limits.** If the server already holds `MAX_SESSIONS` = 1024 sessions the handshake is dropped. A session ID that is live under another access key is refused; under the same access key the old session is replaced (a reconnect). If the key already holds `MAX_SESSIONS_PER_KEY` = 32 sessions, its oldest (by last datagram) is closed with reason 4 (Section 13) to make room. A key over its traffic limit is refused. A key that has expired is refused in v5 and, in v6, the handshake completes and the server sends `Close` with reason 6 immediately (so the reason reaches the client only inside the tunnel).
9. **Reply.** The server creates the session, sends message 2 in a handshake datagram with direction `0x01`, and, in v6, stores the reply in the reply cache under the handshake identity together with the Timestamp. Entries are purged after 300 seconds; if the cache holds `REPLAY_CACHE_MAX` entries, expired ones are purged first and a reply that still does not fit is not stored.

A server MUST NOT answer a datagram that fails any step. The client chooses the Session ID. Table 1 lists the limits.

| Limit | Value | Source |
|---|---|---|
| Sessions per server | 1024 | `dispatcher.rs` `MAX_SESSIONS` |
| Sessions per access key | 32 | `dispatcher.rs` `MAX_SESSIONS_PER_KEY` |
| Replay cache entries | 50,000 | `dispatcher.rs` `REPLAY_CACHE_MAX` |
| Timestamp tolerance | 300 s | `dispatcher.rs` (`drift > 300`) |
| Open connections per access key | 4096 | `dispatcher.rs` `MAX_STREAMS_PER_KEY` |
| Idle session timeout | 600 s | `dispatcher.rs` `on_tick` |

### 5.7 Client Handshake Behaviour (Informative)

On UDP the reference client makes up to 6 attempts of 800 ms each and sends the datagram twice per attempt. On a reliable carrier it makes one attempt of 8000 ms and sends once (`ostp-client/src/bridge.rs`). After message 2 is read, the client has the transport keys and sends `Features` (Section 8.4).

---

## 6. Packet Protection

### 6.1 Data Datagram

After the handshake every datagram has this form, in both versions. Source: `ostp-core/src/protocol.rs` (`build_frame_padded`), `ostp-core/src/crypto/obfuscation.rs`.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Masked Session ID (32 bits)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                  Masked Nonce (64 bits)                       +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~       AEAD Ciphertext of the frame, then 16-octet tag         ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

A datagram has 12 octets of masked header, then the ciphertext of one frame (Section 7) and the Poly1305 tag. The overhead around a frame's payload and padding is therefore 4 + 8 + 16 = 28 octets plus the frame header: 40 octets in v5 (12-octet frame header), 44 in v6 (16-octet frame header) (`DATAGRAM_OVERHEAD`, `DATAGRAM_OVERHEAD_V6`, `ostp-core/src/framing/mod.rs`).

### 6.2 AEAD

The cipher is ChaCha20-Poly1305 [RFC8439] with a 256-bit key. Each direction has its own key (Section 4.4) and its own nonce counter, starting at 0.

- **Nonce.** The 96-bit AEAD nonce is 4 zero octets followed by the 64-bit counter in big-endian (`ostp-core/src/crypto/aead.rs`, `nonce_from_counter`).
- **Associated data.** The 4 octets of the Session ID, big-endian.
- **Plaintext.** One frame: header, payload, padding.

A sender MUST use every nonce at most once per key and MUST end the session before the counter would wrap: the reference implementation returns an error when the next nonce would overflow `u64` (`send nonce sequence exhausted`). Every frame a side builds takes the next nonce, control frames included. There is no rekeying (Section 17.6).

### 6.3 Header Masking

To keep the Session ID and the nonce statistically independent from packet to packet, the 12 octet header is XORed with a mask that depends on the packet's own ciphertext:

```
S    = ciphertext[0..32], zero-padded on the right if shorter than 32
mask = HMAC(obfuscation_key, S)
header[0..12] = header[0..12] XOR mask[0..12]
```

`obfuscation_key` is the 8-octet key of Section 4.2 or 4.3 (HMAC accepts a key of any length). Masking is applied after encryption; a receiver samples the same 32 octets of ciphertext, so it recomputes the mask before decrypting. The ciphertext is pseudorandom, so the mask differs for each packet and no counter or IV is on the wire. A datagram shorter than 28 octets (12 header octets and the 16-octet tag) cannot be valid.

Masking gives privacy only. Integrity comes from the AEAD, in which the Session ID is associated data and the nonce is the nonce: a flipped bit in either fails the tag.

### 6.4 Receiving

A receiver of a datagram of an established session proceeds as follows. Source: `ostp-core/src/protocol.rs` (`handle_data_inbound_frame`), `ostp-server/src/dispatcher.rs`.

1. **Find the session.** The server looks up the session by the sender's address, unmasks the header with that session's `obfuscation_key`, and takes the datagram for that session if the unmasked Session ID matches. Otherwise, within a token bucket (Section 15.1), it unmasks the header with each session's key until one matches. A datagram that matches no session is treated as a possible handshake (Section 5.6).
2. **Window checks.** Let `expected` be the lowest nonce not yet received. A nonce more than `max_reorder` = 16,384 above `expected` is answered with a `Nack` for `expected`; a nonce below `expected` is a duplicate and is answered with an `Ack`. Both answers are sent only after the datagram authenticates, and at most once per 10 ms (`ANSWER_MIN_INTERVAL`), so that a replayed capture cannot make the receiver answer every packet.
3. **Decrypt.** AEAD-decrypt with the receive key, the nonce read from the header and the Session ID as associated data. A datagram that does not authenticate MUST be dropped without any answer.
4. **Parse.** The plaintext is a frame (Section 7).

Only a datagram that authenticated counts as a sign of life from the peer, as input to path change decisions, as an address change (Section 15.1) and as a received frame.

---

## 7. Frames

### 7.1 Frame Header, Version 5

12 octets. Source: `ostp-core/src/framing/frame.rs`, `FrameHeader`.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Version=1   |     Kind      |        Random (16 bits)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Stream ID (16)         |   Payload Length (high 16)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Payload Length (low 16)     |     Padding Length (16)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 7.2 Frame Header, Version 6

16 octets. Source: `ostp-core/src/framing/frame.rs`, `FrameHeaderV2` (`FRAME_VERSION_V2` = 2, `FRAME_HEADER_V2_LEN` = 16).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Version=2   |     Kind      |        Random (16 bits)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Stream ID (32 bits)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Stream Sequence (32 bits)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Payload Length (16)    |     Padding Length (16)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | v5 | v6 | Meaning |
|---|---|---|---|
| Version | 1 | 2 | Frame header version. A v5 receiver does not check it. A v6 receiver treats a frame whose Version is not 2 as unreadable (Section 7.6). |
| Kind | 1 | 1 | Frame kind (Section 7.3) |
| Random | 2 | 2 | Random octets, drawn afresh for every frame. Receivers MUST ignore them. They exist so that the encrypted region contains no constant octets. |
| Stream ID | 2 | 4 | Stream of the frame; 0 for control frames |
| Stream Sequence | none | 4 | Number of the frame in its stream, from 0, for sequenced frames (`Data`); 0 for every other kind. The value `2^32 - 1` is never used. |
| Payload Length | 4 | 2 | Octets of payload. In v6 a frame never exceeds the datagram size. |
| Padding Length | 2 | 2 | Octets of padding |

A frame is the header, then `Payload Length` octets of payload, then `Padding Length` octets of padding. A frame whose lengths exceed the octets it holds is malformed. A v6 sender MUST refuse a payload that does not fit the datagram size, instead of cutting or fragmenting it. The fixed vector for the v6 header is in Appendix A.

A session is v5 or v6 as a whole, by its handshake. A v5 session MUST use header version 1 and a v6 session header version 2.

### 7.3 Frame Kinds

| Kind | Name | Versions | Tracked | Resent on timer | Payload |
|---|---|---|---|---|---|
| 1 | `Handshake` | v5, v6 | no | no | Reserved. Never sent: handshake messages travel in handshake datagrams (Section 5). A receiver ignores it. |
| 2 | `Data` | v5, v6 | yes | yes | A relay message (Section 8). In v6, ordered by Stream Sequence within its stream. |
| 3 | `Close` | v5, v6 | yes | yes, until acknowledged | v5: empty. v6: reason and text (Section 7.4.1). |
| 4 | `KeepAlive` | v5, v6 | v6 probe: in flight only | no | Empty. A receiver delivers nothing and acknowledges it. The reference implementation sends it only as a padded path MTU probe in v6 (Section 12). |
| 5 | `Nack` | v5, v6 | no | no | Section 7.4.2 |
| 6 | `Ack` | v5, v6 | no | no | Section 7.4.3 |
| 7 | `Datagram` | v6 only | in flight only | no | An unsequenced relay message (UDP data). |
| 8 | `Abandon` | v6 only | with a reason: yes | with a reason: yes | Section 7.4.4 |

"Tracked" frames are kept in the sender's history and count as in flight (Section 11). "In flight only" means counted against the congestion window, acknowledged like any frame, but never resent. `Ack`, `Nack` and `Abandon` without a reason do not count and are never kept. Every frame takes a nonce (Section 6.2). A v5 session MUST treat kinds 7 and 8 as unknown, as a 0.4.x peer does.

### 7.4 Frame Payloads

#### 7.4.1 Close

In v5 the payload is empty. In v6:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Reason     |        Text (0 to 64 octets, UTF-8) ...       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

`CLOSE_TEXT_MAX` = 64 (`ostp-core/src/protocol.rs`). An empty payload is reason 0. A sender cuts a longer text on a character boundary. Reasons are in Section 13.2. Stream ID and Stream Sequence are 0.

#### 7.4.2 Nack

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                  Missing Nonce (64 bits)                      +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The lowest nonce the sender of the `Nack` has not received. A receiver accepts a payload of 8 or more octets and reads the first 8.

#### 7.4.3 Ack

```
 0 1 2 3 4 5 6 7
+-+-+-+-+-+-+-+-+
|  Range Count  |  followed by Range Count ranges
+-+-+-+-+-+-+-+-+

 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                      Range Start (64 bits)                    +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                      Range End (64 bits)                      +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Each range is a closed interval `[Range Start, Range End]` of nonces the sender of the `Ack` has received. The first range is cumulative, `[0, expected - 1]`, and is omitted when `expected` is 0. The following ranges are the selective ranges of nonces held beyond a gap (SACK), in ascending order. At most `MAX_RANGES` = 8 ranges are sent: the cumulative one and the last 7 selective ranges (`ostp-core/src/protocol.rs`, `build_ack_payload`). A receiver of an `Ack` MUST accept up to 255 ranges, MUST ignore a range whose start is above its end, and MUST treat overlapping or adjacent ranges as their union. An empty payload is an `Ack` of nothing. A payload shorter than its count states is malformed.

#### 7.4.4 Abandon (v6)

The frame header's Stream ID field is 0. The payload is:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Stream ID (32 bits)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Reason     |  Range Count  |  followed by Range Count      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  ranges as in Section 7.4.3   +
```

The ranges are nonces the sender will never send. The receiver of an `Abandon` counts them as received, so that holes close. A non-zero Reason means that the named stream is reset (Section 9.2); reasons are in Section 20.3. A zero Reason only closes holes. A sender puts at most `ABANDON_MAX_RANGES` = 32 ranges in one frame (fewer when they do not fit the datagram, `(max_payload - 6) / 16`); a receiver takes at most `ABANDON_MAX_SPAN` = 16,384 nonces from one frame and only those within `[expected, expected + max_reorder]`. A payload shorter than 6 octets, or shorter than its count states, is unreadable (Section 7.6).

### 7.5 Padding

Padding octets are random and inside the AEAD, so an observer cannot tell padding from payload. The reference implementation's strategies (`ostp-core/src/framing/padding.rs`):

- **Adaptive** (server default; `max_padding` = 256): round the payload up to a multiple of 64 within the datagram size, then add a random jitter of up to 256 octets, not more than `max_padding` in all.
- **Profile** (client; one of three): the payload is padded to `align_up(max(payload, floor), unit)`, at most 1280: JsonRpc floor 220, unit 64; HttpsBurst floor 1200, unit 128; VideoStream floor 900, unit 188.
- **Fixed(n)**: pad up to `n` octets.

In every strategy the datagram never exceeds the datagram size. Padding strategy is a sender choice; a receiver reads Padding Length from the header.

### 7.6 Unreadable and Unknown Frames

In a v6 session a frame that authenticates but cannot be read (a kind this version does not know, a version byte other than 2, a payload length that exceeds the frame, an unreadable `Ack` or `Abandon` payload) MUST be recorded as received and acknowledged, and ignored. Refusing it would leave a hole at its nonce which the sender would resend into for minutes. A `Close` with a reason this version does not know reads as reason 0 (Section 13.2), a `Close` text longer than 64 octets is cut, and non-UTF-8 text is read lossily. In a v5 session an unreadable frame is an error and is not acknowledged (behaviour of 0.4.x). Wire changes after version 6 MUST therefore stay readable by v6 peers: a new frame kind will be skipped.

---

## 8. Relay Messages

### 8.1 Format

Everything the client and the server exchange after the handshake travels as relay messages, in the payload of `Data` frames (Section 7.3), or of `Datagram` frames in v6 for UDP data. A message is a tag octet followed by fields. Most carry a 16-bit length and then that many octets:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Tag      |          Length (16)          |               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
|                                                               |
~                    Payload (Length octets)                    ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Source: `ostp-core/src/relay.rs`. A message that cannot be decoded (an unknown tag, a payload shorter than its length states, a field of the wrong length) MUST be dropped and does not affect other messages. A sender splits stream data into `Data` messages whose encoding fits the datagram: the largest chunk is `max_payload - 3` octets (`DATA_OVERHEAD` = 3), at least 1 and at most 65,535.

### 8.2 Message Tags

| Tag | Message | Direction | Encoding after the tag |
|---|---|---|---|
| 1 | `Connect` | C to S | `Length(2)` and the target `host:port`, UTF-8 |
| 2 | `Data` | both | `Length(2)` and a chunk of the stream's data |
| 3 | `KeepAlive` | C to S | nothing |
| 4 | `Close` / `Abort` | both | v5 `Close`: nothing. v6 `Abort`: `Reason(1)`. A message of tag 4 with no octet after it reads as `Close`, one with an octet as `Abort`. |
| 5 | `ConnectOk` | S to C | nothing |
| 6 | `Error` | S to C | `Length(2)` and a UTF-8 text |
| 7 | `Ping` | C to S | `Length(2)` = 8 and a 64-bit timestamp |
| 8 | `Pong` | S to C | `Length(2)` = 8 and the `Ping` timestamp |
| 9 | `UdpAssociate` | C to S | nothing |
| 10 | `UdpData` | both | `AddrLen(2)`, address, `DataLen(2)`, data |
| 11 | `Features` | both | `Length(2)` = 4 and a 32-bit set of feature bits |
| 12 | `Window` | both | `Length(2)` = 4 and a 32-bit byte count |
| 13 | `Fin` (v6) | both | nothing |
| 14 | `InfoRequest` | C to S | nothing |
| 15 | `ServerInfo` | S to C | `More(1)`, `Length(2)`, a piece of JSON |

Tags 1 to 12 exist in v5 and v6, 13 only in v6, 14 and 15 in both (0.4.5 peers drop what they do not know). `Ping`, `Pong`, `Features`, `InfoRequest` and `ServerInfo` are sent on stream 0.

### 8.3 Message Semantics

- **Connect.** Opens a stream (Section 9.2) and asks the server to open a TCP connection to the target. The address is `host:port` as the client's program gave it.
- **ConnectOk.** The target connection is open.
- **Error.** The server refused or failed an operation (`connect failed: ...`, a refused stream ID, too many open connections for the key). In v6 an `Error` ends the stream.
- **Data.** A chunk of an open stream, in either direction.
- **UdpAssociate and UdpData.** `UdpAssociate` opens a stream that relays UDP. `UdpData` is `AddrLen(2) Addr DataLen(2) Data`: the target (or, from the server, the source) address as text and one UDP payload. In v6 `UdpData` travels in `Datagram` frames; in v5 in `Data` frames.
- **Ping and Pong.** The client sends `Ping` with the Unix time in milliseconds followed by `KeepAlive`, on stream 0, every `keepalive_interval_sec` (default 5, clamped to 1 to 3600). The server echoes the 64-bit value in `Pong`. The client reads the difference to its clock as the in-tunnel round trip and ignores a result above 60,000 ms (`MAX_PLAUSIBLE_RTT_MS`). `KeepAlive` has no answer.
- **Fin.** "I will write no more on this stream" (Section 9.2).
- **Close and Abort.** Abort of a stream (Section 9.2). Reasons are in Section 20.4.
- **Window.** Flow control (Section 9.3).

### 8.4 Features

After the handshake the client sends `Features` on stream 0 and the server answers with the bits both support. Bits (`ostp-core/src/relay.rs`):

| Bit | Value | Name | Meaning |
|---|---|---|---|
| 0 | 1 | `FEATURE_FLOW_CONTROL` | Per-stream flow control. v5 only; in v6 it is always on and the bit is not sent. |
| 1 | 2 | `FEATURE_SERVER_INFO` | The server answers `InfoRequest`. |

The server answers with the bitwise AND of the received set and 3. A receiver MUST ignore bits it does not know. A v6 client sends only bit 1, a v5 client bits 0 and 1. A server from before bit 1 answers without it (an alpha 6 server answers `Features(0)` in v6, a 0.4.5 server echoes only bit 0), and the client then never sends `InfoRequest`. A 0.4.5 server does not know tag 11 and drops the message, so both sides keep the old behaviour.

### 8.5 Server Information

A server tells a client that holds a key about itself, only inside the established session; nothing of it is reachable before a session authenticates.

- The client sends `InfoRequest` on stream 0 once after each setup of its sessions, on the first session whose server set bit 1 of `Features`, and again when the application asks. The server answers at most once per `INFO_REQUEST_INTERVAL` = 10 s per session (`ostp-server/src/dispatcher.rs`); other requests are dropped.
- The answer is a JSON object split into `ServerInfo` messages that each fit one datagram. Each is `Tag=15`, `More(1)` (bit 0 set: more pieces follow), `Length(2)`, a piece. Stream 0 keeps them in order; the last piece has bit 0 clear. The overhead is 4 octets (`SERVER_INFO_OVERHEAD`).
- A client keeps at most `SERVER_INFO_MAX` = 32 KiB and drops a document that is larger, not UTF-8 or not a JSON object.

The document has this shape (`ostp-server/src/server_info.rs`; `operator` and each key in it appear only when the operator set them; `name`, `location`, `contact` are at most 128 characters, `about` is Markdown of at most 8 KiB):

```
{
  "operator": { "name": "...", "location": "...", "contact": "...", "about": "..." },
  "server":   { "version": "0.5.0", "carriers": ["udp", "tls"], "log_privacy": "normal",
                "ipv6": true, "dns_filtering": false },
  "key":      { "used_bytes": 123, "limit_bytes": 1000, "expires_at": 1767225599, "max_devices": 3 }
}
```

`carriers` is what the server offers (`udp`, and `tls` when TLS is configured); `ipv6` whether the server reaches IPv6 destinations; `dns_filtering` whether its DNS filter is on. `key` describes the asking key: traffic of both directions in octets, traffic limit, expiry (Unix seconds, UTC) and device limit; `null` means none. A receiver MUST ignore members it does not know.

---

## 9. Sessions and Streams

### 9.1 Stream Identifiers (v6)

Source: `ostp-core/src/streams.rs`.

- Stream 0 is the control stream of the session and is never a stream a program opened.
- The client opens odd IDs, starting at 1, the server even IDs, starting at 2, each in steps of 2. An ID is never reused in a session, so a late frame of a closed stream cannot hit a newer one. Each side has 2^31 IDs.
- Streams of different IDs may start in any order; only parity, reuse and the limit are checked.
- At most `MAX_OPEN_STREAMS` = 1024 streams are open at a time, counting both sides' streams. The limit is per session.
- A receiver remembers up to `MAX_REMEMBERED_CLOSED` = 8192 closed IDs of the peer to refuse their reuse; the oldest are forgotten first.

A stream is opened by its first message (`Connect` or `UdpAssociate`). A server answers an ID it refuses (reused, wrong parity, limit) with `Error` ("stream refused: ..."). In v5, stream IDs are 16 bits (the frame header field of Section 7.1) and none of these rules apply.

A receiver tracks at most `MAX_TRACKED_STREAMS` = 2 * 1024 = 2048 streams with frames waiting or an order to keep; a frame of a further stream is dropped unacknowledged and sent again. The IDs of dead (reset or released) streams are remembered up to `MAX_DEAD_STREAMS` = 8192, lowest forgotten first, so that late frames of them are acknowledged and dropped (`ostp-core/src/protocol.rs`).

### 9.2 Stream Life (v6)

- **Open.** `Connect` or `UdpAssociate` on a new ID (Section 9.1). The server answers a `Connect` with `ConnectOk` or `Error`.
- **Data.** `Data` messages travel in sequenced `Data` frames: Stream Sequence 0, 1, 2, ... per stream per direction. A receiver delivers a frame when its Stream Sequence equals the next expected one for the stream; frames ahead of it wait in the stream's buffer, at most one stream window (`INITIAL_STREAM_WINDOW`, 8 MiB) per stream and at most `max_reorder_buffer` frames in all streams of the session; with no room the frame is dropped without being acknowledged and is sent again. A hole in one stream does not hold another stream.
- **Half close.** `Fin` says "I will write no more". It rides in sequenced `Data`, so it arrives after every octet before it. The other direction keeps flowing. The stream is over, and both sides release its state, when both sides have sent `Fin`. The end of a program's TCP stream is a `Fin`; the receiver passes it on as the end of the write side of its socket.
- **Abort.** `Abort(reason)` (tag 4 with a reason) ends the stream at once; the receiver resets the connection it feeds (TCP RST) and releases the stream. `Error` ends a stream too. Reasons are in Section 20.4.
- **Reset by loss.** A stream whose frame the sender gave up on (Section 10.5), or which the peer said so with `Abandon`, is reset like an abort: the program's connection is reset and the server closes the target. A reset of stream 0 ends the session.
- **Release.** A stream that is over is released with `ReleaseStream`: its buffers go, and later frames of it are acknowledged and dropped.

In v5, `Close` (tag 4 without reason) closes a stream; there is no `Fin`, and a stream's frames are ordered by the nonce.

### 9.3 Flow Control

Without flow control a stream's sender is held back only by the session's congestion window, so a slow destination would make the other side buffer what it cannot pass on. Flow control bounds this per stream. Source: `ostp-core/src/relay.rs`, `ostp-server/src/relay.rs`.

| Constant | Value |
|---|---|
| `INITIAL_STREAM_WINDOW` | 8 MiB = 8,388,608 |
| `WINDOW_UPDATE_STEP` | 1 MiB = 1,048,576 |

- **v6.** Flow control is part of every stream. Each direction of each stream starts with `INITIAL_STREAM_WINDOW` octets of allowance. `Window(n)` adds `n` to the sender's allowance. The sender stops reading from its source (the program on the client, the target on the server) when the allowance is used up. The receiver sends `Window(n)` each time `n` >= `WINDOW_UPDATE_STEP` octets have reached their destination (written to the target, or to the program). Receiving more than the allowance is a violation: a server aborts a stream with more than `V6_QUEUED_UPLOAD_LIMIT` = 2 * `INITIAL_STREAM_WINDOW` = 16 MiB waiting for its target with `Abort(2)`.
- **v5.** Flow control is optional and negotiated per session with `Features` bit 0 (Section 8.4). The server sends `Window(INITIAL_STREAM_WINDOW)` right after `ConnectOk` of each stream: the client's allowance for upload, and the sign that the stream uses flow control. The client never switches a stream on its own, so both ends agree even if `Features` and the first `Connect` cross. The server resets a stream that has more than `MAX_QUEUED_UPLOAD` = 32 MiB waiting for its target with `Error`, which a sender that respects the window never reaches.

The throughput of one stream is bounded by 8 MiB per round trip: about 670 Mbit/s at 100 ms.

### 9.4 Server Send Admission (Informative)

The server's tasks that read from targets claim frames from a per-session budget that the packet loop sets from the congestion window and the pacing rate, minus the frames still queued toward the loop. Reading from a target stops when the budget is empty, which is what lets flow control hold the target (`ostp-server/src/send_gate.rs`; a reader never waits more than 2 s on an unrefreshed budget).

### 9.5 Control Stream

Stream 0 carries `Features`, `InfoRequest`, `ServerInfo`, `Ping`, `Pong` and `KeepAlive` relay messages, and the frames that are not part of any stream (`Ack`, `Nack`, `Abandon`, `Close`, the path MTU probe).

### 9.6 Multiple Sessions

A client MAY run more than one complete session (`sessions` greater than 1, at most `MAX_MUX_SESSIONS` = 32) to the same server, spreading traffic and loss across several nonce sequences and congestion controllers. Each session has its own handshake, keys and stream ID space. This is unrelated to per-flow multiplexing, which happens inside a session. Source: `ostp-client/src/bridge.rs`.

---

## 10. Acknowledgements, Loss Detection and Retransmission

Loss recovery is selective repeat at the level of the nonce. Delivery order differs by version: in v5 delivery is gated on the next expected nonce; in v6 loss recovery stays at the nonce level and delivery order is per stream (Section 9.2). The formats and semantics of `Ack`, `Nack` and `Abandon` (Section 7.4) are normative. The timers and limits below are those of the reference implementation (`ostp-core/src/protocol.rs`) and are informative; a different sender policy interoperates as long as it acknowledges what the receiver sends and resends what the receiver reports missing.

Defaults (`ProtocolConfig::with_defaults`): `ack_delay` 5 ms, `rto` 100 ms, `max_retries` 8, `max_reorder` 16,384, `max_reorder_buffer` 8,192 (never above the congestion window ceiling, Section 11), `max_sent_history` 32,768 frames. The implementations tick every 10 ms.

### 10.1 Receiver State

A receiver keeps `expected`, the lowest nonce it has not received, and the set of nonces it holds above `expected` (the reorder buffer, at most `max_reorder_buffer` entries). A frame that authenticates is "received" and its nonce is recorded, whether or not its content is delivered: `expected` advances over it and over any contiguous run behind it. A frame that would need a place in a full reorder buffer is dropped without being recorded, so it is not acknowledged and the sender resends it.

### 10.2 Acknowledgement

An `Ack` (Section 7.4.3) is sent after receiving a `Data`, `Close`, `KeepAlive`, `Datagram` or `Abandon` frame (and in v6 after an unreadable one), at the earliest 5 ms (`ack_delay`) after the previous `Ack`. It is sent at once for a duplicate (at most once per 10 ms) and for a `Close`. `Ack` and `Nack` frames are not acknowledged themselves. An `Ack` acknowledges nonces, not payloads. Upon an `Ack` the sender drops the frames in its ranges from the history and from the in-flight count.

### 10.3 Loss Detection at the Receiver

A gap is not a loss at once. The receiver waits for the *reorder window*, `SRTT / 4` clamped to `[5 ms, 100 ms]` (`REORDER_WINDOW_MIN`, `REORDER_WINDOW_MAX`), multiplied by a factor that doubles up to `REORDER_MULT_MAX` = 16 each time a frame it NACKed turns out to be only late (it arrives a second time) and halves after `REORDER_MULT_DECAY` = 10 s without one (in the manner of [RFC8985]). Then it sends a `Nack` for `expected`, at most once per `max(10 ms, RTO / 2)`. A gap that is still open with no new frame to prompt a NACK is NACKed again by the timer, with a pause that grows as `base_rto * 2^n` for the n-th NACK (n from 1, at most 6), up to `RENACK_MAX` = 2 s.

### 10.4 Retransmission at the Sender

- **Timer.** A tracked, resendable frame is resent when `wait` has passed since its last send, where `wait = min(base_rto * 2^min(retries, 6), cap)`, `cap = min(max(max(4 * SRTT, 1 s), base_rto), 8 s)` (`MAX_EFFECTIVE_RTO`), and `base_rto = max(RTO, 100 ms)` with the adaptive `RTO` of Section 11. A frame is resent from its stored bytes, with its original nonce.
- **NACK.** A `Nack` for a frame in the history resends it at once. In v6 a `Nack` for a nonce that is a `Datagram` or a probe (never resent) or is no longer in the history is answered with an `Abandon` with reason 0 for that nonce, at most once per 10 ms.
- **Budget.** Each tick may resend up to `min(max(cwnd_packets / 4, 2), 512)` frames.
- **Karn.** Only frames that were never resent give round trip samples. An `Ack` of a control frame is never a sample.
- **Timer loss on UDP.** A frame resent because its timer ran out, not because the path changed, is a loss no `Nack` reported, and the congestion controller is told: one loss event per tick at most, as a timeout is a loss signal in [RFC9002].
- **History.** The sender keeps at most `max_sent_history` frames; when exceeded the oldest are dropped, acknowledged or not.

### 10.5 Giving Up

A frame is given up on only when it has been resent more than `max_retries + 2` = 10 times and 300 seconds (`FRAME_GIVE_UP`) have passed since it was first sent. The count alone gave up inside an outage the session was about to survive.

- **v5.** The frame is dropped from the history. A receiver that finds the expected nonce stuck for `max(time the sender keeps resending, 300 s)` skips to the lowest nonce it holds, delivers what is contiguous from there and forces an `Ack`. This costs one relay message, which for a TCP stream is a hole in the middle of its bytes.
- **v6.** A receiver never skips on its own. When the sender gives up on a `Data` frame it drops every frame of that stream from its history and sends `Abandon` with reason 1 (`lost`) and the nonces of all of them, resent until acknowledged. The receiver counts those nonces as received, drops the stream's buffers and marks the stream dead; later frames of it are acknowledged and dropped. Both ends tell their program that the stream was reset. Other streams are untouched. Frames of other kinds are evicted as in v5, and the receiver's `Nack` for the hole they leave is answered with an `Abandon` with reason 0.

### 10.6 Datagram Loss (v6)

A `Datagram` frame and a path MTU probe are tracked in flight but never resent. A `Datagram` frame that nothing acknowledged within `DATAGRAM_LOSS_RTOS` = 4 RTOs (at most 8 s) is lost: it leaves the window and, on a datagram carrier, counts as a loss. The sender sends an `Abandon` with reason 0 for it. On a reliable carrier a datagram is given up only after 300 s (its connection is gone) and counts as no loss.

### 10.7 Outage

An authenticated datagram arriving after `OUTAGE_SILENCE` = 3 s of silence while data is in flight on a datagram carrier is taken as a path change (Section 15.2): the estimates reset, every unacknowledged frame is resent at once. On a reliable carrier silence is a queue or a slow connection, not loss, and nothing is resent.

### 10.8 Reliable Carriers

On UoT and TLS nothing is lost on the way, and a timer that times the queue in front of the TCP socket only duplicates (TCP over TCP). So the timer resends a frame only after `RELIABLE_CARRIER_RTO` = 5 s, or after the session moved to another connection; a `Nack` still resends. The congestion controller gets no loss from timers. Resends are held to the room in the carrier's send queue, like new data.

### 10.9 Stall Detection

Data in flight and no `Ack` progress for longer than `max(4 * SRTT, 1 s)` is a stall (`ostp-core/src/stall.rs`: `MIN_STALL` = 1 s).

- **Datagram carrier.** The oldest frame that can be resent is resent at once, without waiting for its backoff timer (a tail-loss probe), and again every such period until an `Ack` moves. A frame that cannot be resent (a `Datagram` frame, a probe) is not probed; with only those in flight there is no stall. The probe does not shrink the congestion window.
- **Reliable carrier.** Nothing is resent. A stall is counted and logged only: nothing heard from the peer for more than `RELIABLE_STALL` = 5 s while data waits.
- **Log.** The first stall and then every power of two is logged at info level, without address or destination.
- **Scope.** The detector acts only inside the session. It never reconnects, moves the session or changes the carrier.

### 10.10 Close Sequence

After sending `Close` a side is `Closing` and keeps processing inbound frames. It is `Closed` when every tracked frame is acknowledged (the `Close` among them), or its retries run out. A receiver of a `Close` is `Closed` at once and acknowledges it at once. A session in `Closing` still delivers data and acknowledgements that are in transit.

---

## 11. Congestion Control and Pacing

This section is non-normative: congestion control is a sender-side policy and does not change the wire format. It describes the reference implementation (`ostp-core/src/congestion.rs`) so that other implementations can behave comparably, and because the interplay with the loss recovery of Section 10 affects behaviour on the wire. Each session has its own controller, independent of the congestion control of any carrier.

### 11.1 Window

| Constant | Value |
|---|---|
| Initial window | 32 packets (`INITIAL_CWND_PACKETS`) |
| Minimum window | 2 packets (`MIN_CWND_PACKETS`) |
| Maximum window | 8192 packets (`MAX_CWND_PACKETS`) |

A "packet" is the configured datagram size (`mtu`; 1350 under automatic discovery, Section 12). Only tracked frames count toward the window; `Ack` and `Nack` never do, so acknowledgement traffic cannot throttle the session. `MAX_CWND_PACKETS` caps the reorder buffer too.

**Slow start.** The window grows by the number of newly acknowledged bytes. It ends at the slow start threshold, at the first of: sustained loss (3 losses, `SLOW_START_LOSS_TOLERANCE`, within a rolling 500 ms, `SLOW_START_LOSS_WINDOW`), which reduces the window to 0.7; or a smoothed RTT of twice the path floor (delay signal below). One isolated loss in slow start cuts the window by 20% (to 0.8) and stays in slow start.

**Congestion avoidance.** CUBIC [RFC9438] with scaling constant `C` = 0.4 and multiplicative decrease 0.7 (`CUBIC_BETA`). The window targets `C * (t + RTT - K)^3 + W_max`, bounded to between the current window and 1.5 times it per round trip, and never below the window standard TCP would have (the "Reno-friendly" region); `W_max` follows the fast convergence rule. A loss while `SRTT` is under 1.25 times the path floor (`RANDOM_LOSS_INFLATION`: no queue behind it; radio, a lossy hop) reduces the window to 0.85 (`RANDOM_LOSS_BETA`); any other loss to 0.7. Losses within one smoothed RTT of a reduction are the same congestion event.

### 11.2 Delay Signal

The inflation is `SRTT / max(min_rtt, 20 ms)` (`DELAY_SIGNAL_FLOOR`: every sample includes the receiver's 5 ms ACK delay and the sender's 10 ms tick, so on a path with a 1 ms floor SRTT would otherwise read as a standing queue). An inflation of 4 or more (`RTT_INFLATION_BACKOFF`) is a standing queue and the window is halved (once per smoothed RTT, like a loss) to drain it. The delay signal is on for a datagram carrier. On a reliable carrier it is off in the reference server, where the connection's queue is limited separately (Section 14.3), and on in the reference client, whose upload goes into a TCP connection that would otherwise fill the path's buffer to seconds of delay (`ostp-client/src/bridge.rs`: `set_delay_on_reliable(true)`).

### 11.3 RTT and RTO

[RFC6298]: `SRTT = 7/8 SRTT + 1/8 R`, `RTTVAR = 3/4 RTTVAR + 1/4 |SRTT - R|`, `RTO = SRTT + 4 RTTVAR` clamped to `[50 ms, 16 s]` (`RTO_MIN`, `RTO_MAX`). The first sample sets `SRTT = R`, `RTTVAR = R / 2`. Before it `SRTT` is 30 ms (`INITIAL_RTT`).

### 11.4 The Path Floor and the Floor Probe

`min_rtt`, the path floor, is the lowest of the floors of the last 6 windows (`FLOOR_HISTORY`) of 10 s each (`MIN_RTT_EXPIRY`). A lower sample replaces it at once. A sample more than twice the floor while at most 32 packets are in flight cannot be a queue and means the path itself got slower: the history is replaced by that sample.

When the floor has not been lowered for 10 s and the delay signal is on, the controller probes for it, in the manner of BBR's ProbeRTT [BBR]: the window is held at 4 packets (`PROBE_RTT_PACKETS`) for `max(200 ms, SRTT)` (`PROBE_RTT_DURATION`) so that a standing queue drains, and the lowest sample of the probe becomes that window's floor. A probe that gets no `Ack` ends by itself a second after its deadline. Without the delay signal the floor follows the current sample. Acknowledgements neither grow the window nor trigger the delay signal during a probe. Replacing the floor with the current sample without draining would make a standing queue the new floor, the delay signal would then allow four times as much, and delay would grow every window.

### 11.5 Pacing

Sending is paced at `cwnd / min_rtt` bytes per second through a token bucket. The bucket accumulates at most `max(rate * 10 ms, 4 * packet)` (`PACING_BURST` = 10 ms) and starts full at 32 packets. Retransmissions are paced like new data; a packet may take the bucket below zero so that an oversized packet pays for itself.

### 11.6 Path Change

On a path change (Section 15.2) the controller starts over: the RTT estimates, the floors and the window are reset, bytes in flight stay accounted. A window grown on one path would flood a fresh one, and an RTO inflated while the old path was dying would hold back the first retransmissions on the new.

---

## 12. Path MTU Discovery

The datagram size is the size of a whole OSTP datagram (a UDP payload). The client's `mtu` setting is `"auto"` (the default) or a number of octets. A number is the size, as in 0.4.x. `auto` selects packetization-layer discovery in the spirit of [RFC8899], per session and per direction: each side probes what it sends. Source: `ostp-core/src/pmtu.rs`, `ostp-core/src/protocol.rs`.

### 12.1 Where It Runs

Discovery runs on a v6 session on a datagram carrier whose side asked for it (`mtu_auto`). It does not run:

- on a reliable carrier, where the size does not matter: the configured size is used (1350 on the server and, under `auto`, on the client; `AUTO_PACKET_UNIT`);
- on a v5 session, because a lost probe would leave a hole in the nonce space which a v5 peer cannot close (it would hold up every frame behind it until its `Nack` is answered with a frame that can no longer be re-cut): the 0.4.x size is kept (1140 under `auto`, `AUTO_TUN_MTU`, a fixed number as given).

### 12.2 Algorithm

| Constant | Value |
|---|---|
| `BASE` | 1200 octets |
| `LADDER` | 1280, 1350, 1400, 1452 |
| `MAX` | 1452 |
| `MAX_PROBE_LOSSES` | 3 |
| `RETRY_PAUSE` | 500 ms |
| `REPROBE_AFTER` | 600 s |
| `BLACK_HOLE_RETRIES` | 3 |
| Probe timeout | `clamp(3 * base_rto, 1 s, 4 s)` |

- A session starts at `BASE` and tries the ladder one rung at a time.
- **Probe.** A `KeepAlive` frame (Section 7.3) with an empty payload, padded so that the whole datagram has the size under test; counted in flight, acknowledged like any frame, never resent. A peer treats it as a keepalive: nothing is delivered and an `Ack` follows. One probe is out at a time.
- **Confirmed.** An acknowledged probe confirms its size and the next rung is tried at once.
- **Ceiling.** A rung whose probe is lost 3 times in a row (no `Ack` within the probe timeout, or a `Nack` for its nonce) is the ceiling; the size stays at the rung below. Between losses the rung is tried again after `RETRY_PAUSE`. A lost probe is not a congestion loss: it leaves the window alone. The hole it leaves in the nonce space is closed with an `Abandon` with reason 0, so a lost probe stalls no stream.
- **Black hole.** A frame that has been resent 3 times and is still lost, larger than `BASE` and not larger than the current size, is a black hole when since it was first sent no frame that large was acknowledged, but a frame at least 32 octets smaller was (so the path is up and it is the size it will not carry). The size drops to the largest rung below the lost frame (or `BASE`) and the lost size becomes the ceiling. Frames already built at the larger size keep being resent at it (a frame cannot be re-cut) until they are given up; the implementation gives up on them at once, so their streams are reset instead of hanging.
- **Again.** A ceiling is forgotten after 600 s and the rung is probed again. A path change starts over from `BASE`.
- **Chunking.** The sender cuts stream data to the size found so far: `max_payload = max(size - overhead, 64)`.

The TUN device of the client keeps its MTU of 1140 under `auto` (it is set once; 1140 plus the v6 overhead fits the 1200 octet start), so inner packets stay within it; downloads through the server and the local proxy's reads use the full size found.

---

## 13. Session Close

### 13.1 Close by the Client

A client ends a session by sending `Close`: in v6 with reason 0 and an empty text, in v5 an empty payload. The server acknowledges the `Close` and drops the session on its next tick ("closed by the client").

### 13.2 Close with a Reason (v6)

A server ends a v6 session with a reason by sending a `Close` frame with `Reason(1) Text(0..64)` (Section 7.4.1) on stream 0. It is a tracked frame: the sender resends it until it is acknowledged and the receiver acts on it when it arrives. Only a session that completed authentication ever gets one, so the reason is visible only to the holder of the session's keys. A v5 session gets nothing.

| Reason | Name | Sent by the server when |
|---|---|---|
| 0 | `Normal` | The peer stopped on purpose (also: no reason known) |
| 1 | `ServerRestarting` | The server is stopping and said it is restarting |
| 2 | `KeyRevoked` | The access key was revoked or removed |
| 3 | `TrafficLimit` | The key's traffic limit is used up |
| 4 | `TooManySessions` | The key holds too many sessions; this was the oldest |
| 5 | `ServerShutdown` | The server is stopping |
| 6 | `KeyExpired` | The key's expiry has passed |

A receiver MUST read a reason it does not know as 0. A client older than reason 6 reads it as 0. The reference server sends an empty text. The reference server resends a `Close` for at most `CLOSE_GRACE` = 5 s, for at most `MAX_CLOSING` = 256 sessions at once (the rest are sent once), and on shutdown runs for at most `CLOSE_FLUSH` = 1.5 s so that `Close` frames are flushed; a stopping server accepts no new session and reads only the acknowledgements.

### 13.3 Client Reaction (Informative)

A client that receives `Close` stops, shows the reason to the user, and does not reconnect by itself. It SHOULD NOT reconnect by itself after any reason other than 1. For reason 1 the client keeps the tunnel and makes a new session as soon as the server answers again, for up to `SERVER_RESTART_WAIT` = 120 s; the application connections of the old session are gone with the server's state. The reference server uses reason 1 when its service manager is restarting it (a marker file written right before the restart, valid for 120 s, `RESTART_MARKER_MAX_AGE`) and reason 5 for any other stop (`ostp-server/src/lib.rs`).

### 13.4 Timeouts

A server drops a session with no valid datagram from its current address for 600 s. A client keeps its session through an outage for up to `KEEP_SESSION_THROUGH_OUTAGE` = 300 s (Section 15.3). A TCP connection on which no complete record arrives for `IDLE_TIMEOUT` = 300 s is closed; sessions survive and the client may continue over a new connection (Section 14.2).

---

## 14. Carriers

An OSTP datagram is carrier-agnostic. The carrier adds no protocol-identifying header of its own beyond what is described here. Carriers are chosen by the user in the profile: the client never changes the carrier on its own (Section 15.2).

### 14.1 UDP

Each OSTP datagram is one UDP datagram. A server that listens on more than one address replies to a client from the socket on which the client's datagrams arrived, and only from a socket that can reach it (same address family, loopback only for a loopback peer) (`ostp-server/src/transport/udp.rs`).

#### 14.1.1 Marked Junk (v5)

The TTL-desync option of the reference client sends decoy datagrams whose first 4 octets are the access key's junk marker of the current window (Section 4.3), followed by random data, 100 to 1000 octets in all, sent with a lowered IP TTL so that they expire on the way to the server and only an on-path box sees them (`TTL_DECOY_LEN`, `ostp-client/src/bridge.rs`). A server that holds a candidate key and sees the marker of the current or previous window at the start of a datagram drops it silently before any other work. v6 has no marker; a v6-only server drops such a datagram as unknown; a transitional server (`accept_v5`) recognises it. The decoys exist only on UDP.

### 14.2 TCP with Length Prefix ("UoT")

On a TCP byte stream each OSTP datagram is a record:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Length (16 bits)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                                                               |
~                OSTP Datagram (Length octets)                  ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

A sender writes each record as one write. A receiver reads the length and then the whole datagram; a stream that ends in the middle of a record is incomplete and the leftover is not a datagram. A connection is "UoT" (UDP-over-TCP). The carrier is reliable (Section 10.8) and the path MTU does not matter (Section 12.1).

**Address.** The server sees the TCP connection as the client's address. A new TCP connection is a new address, and a session moves to it like to a new UDP port (Section 15.1).

**Timeouts** (`ostp-server/src/transport/uot.rs`, `ostp-client/src/transport/mod.rs`):

| Constant | Value | Meaning |
|---|---|---|
| `AUTH_TIMEOUT` | 20 s | From taking the connection for UoT to the server's first reply; frames do not extend it |
| `IDLE_TIMEOUT` | 300 s | No datagram for this long closes the connection (a frame must arrive whole within it) |
| `WRITE_STALL_TIMEOUT` | 30 s | The server closes a connection whose write makes no progress for this long |
| Client `WRITE_STALL` | 10 s | The client's equivalent |
| `UOT_CONNECT_TIMEOUT` | 4 s | The client's TCP connect, per address |

The server's per-connection send queue holds up to 16,384 frames. `TCP_NODELAY` is set on both sides.

### 14.3 Server Queue on a Reliable Carrier (Informative)

On the server, TCP and TLS connections keep little unsent data in the kernel (`TCP_NOTSENT_LOWAT` = 16 KiB, Linux) and ask for BBR congestion control when the kernel has it ([BBR]). Each connection's writer measures how fast it really drains, and the readers may fill its queue only to about `TARGET_DELAY` = 100 ms of that rate (at least `MIN_FRAMES` = 64 frames, `START_FRAMES` = 128 before the first measurement), so the in-tunnel round trip is not the length of a deep queue (`ostp-server/src/carrier_queue.rs`).

### 14.4 TLS

TCP may carry TLS. The client's TLS (`ostp-client/src/transport/tls.rs`) is rustls with the ring provider, offering TLS 1.2 and 1.3, ALPN `http/1.1`, SNI from the profile (`sni`), and verification of the server certificate against the Web PKI roots; `insecure` skips certificate verification (the handshake signature is still checked) and is meant for testing. The TLS handshake has a budget of `TLS_HANDSHAKE_TIMEOUT` = 8 s. After TLS the stream carries either UoT records directly (first octet `0x00` to `0x05`) or an HTTP Upgrade (Section 14.5). A server with a certificate terminates TLS itself; OSTP can also sit behind a web server that terminates TLS and forwards the upgrade path to it. Inside TLS, the server again classifies by the first octet and does not terminate a second TLS.

### 14.5 Server Classification of TCP Connections

The server listens on one TCP port for UoT, TLS and HTTP and tells them apart by the first octet of the connection (`ostp-server/src/transport/sniff.rs`):

| First octet | Class | Handling |
|---|---|---|
| `0x00` to `0x05` | raw UoT | The high octet of a 16-bit length of a record of at most 1535 octets |
| `0x16` | TLS ClientHello | TLS is terminated if a certificate is configured, else the decoy |
| `A` to `Z` | HTTP request | Upgrade, or a configured side route, or the decoy |
| anything else | legacy | Handed to the UoT reader as it is, so a random probe sees the same behaviour as always |

A connection has `CLASSIFY_TIMEOUT` = 10 s to show what it is (first octet, TLS handshake, HTTP head); at most `MAX_PENDING` = 2048 connections are being classified at once. Connections from one source are limited to 60 per 10 s (an IPv4 address or an IPv6 /64) and to 64 not yet authenticated UoT connections (`limiter.rs`); a loopback peer is a local web server and is limited per forwarded client address instead.

**The decoy.** Whatever is not OSTP gets the decoy: a bare `404 Not Found` page for HTTP (anything else is closed), or a splice to a real web server. A server MUST NOT answer a TCP connection that is classified as UoT before it has read a valid handshake.

### 14.6 HTTP Upgrade

The HTTP Upgrade carries UoT through a web server (nginx, Apache, Caddy) on port 443. Only the handshake is WebSocket-shaped [RFC6455]; after the answer both ends exchange the raw length-prefixed records of Section 14.2, not WebSocket frames, which a web server tunnels without inspecting. Source: `ostp-core/src/http_upgrade.rs`.

Client request (`Host` is the configured server name, `Sec-WebSocket-Key` is the base64 of 16 random octets):

```
GET <path> HTTP/1.1\r\n
Host: <host>\r\n
Upgrade: websocket\r\n
Connection: Upgrade\r\n
Sec-WebSocket-Key: <key>\r\n
Sec-WebSocket-Version: 13\r\n
\r\n
```

Server answer:

```
HTTP/1.1 101 Switching Protocols\r\n
Upgrade: websocket\r\n
Connection: Upgrade\r\n
Sec-WebSocket-Accept: <base64(SHA-1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))>\r\n
\r\n
```

The head of a request or response is at most `MAX_HEAD_BYTES` = 8192 octets. The server accepts only `GET` of the secret path (`tls.ws_path`, compared in constant time), `Upgrade: websocket`, a `Connection` header with the token `upgrade` and a non-empty `Sec-WebSocket-Key`. Anything else, including the right path with wrong headers, gets the same answer as any other unknown request, so a prober cannot tell the secret path from any other 404. A client MUST reject an answer that is not `101` or whose `Sec-WebSocket-Accept` is not the expected value, and has `TLS_HANDSHAKE_TIMEOUT` = 8 s for the answer. The octets that arrive after the answer's head are the start of the UoT stream. A local web server (loopback peer) is trusted to report the client's address in `X-Real-IP` or `X-Forwarded-For`; on a public port those headers are ignored.

### 14.7 Share Links (Informative)

A profile is exchanged as a link (`ostp-core/src/share_link.rs`):

```
ostp://KEY@HOST:PORT?type=uot&tls=1&sni=NAME&insecure=1&path=%2Fp&tun=true
                    &dns=ADDR&owndns=true&dnsall=true&name=TEXT&pk=SERVERKEY
```

`KEY` is the percent-encoded access key, `HOST` a name or address (IPv6 in brackets). `type` is `udp` (default) or `uot` (`tcp` and `http` are synonyms); `tls=1` or a `path` forces `uot`. `pk` is the server's public key (v6): 32 octets as unpadded base64url, 43 characters (`ostp-core/src/server_key.rs`). A link with `pk` is a v6 profile, one without is v5. A `pk` that is not a valid key is an error and is never read as a v5 profile. `tun`, `dns`, `owndns`, `dnsall` and `name` are settings of the client application and do not concern the wire.

---

## 15. Connection Migration and Roaming

### 15.1 The Server's Rule

The server treats the Session ID, not the source address, as the durable identity of a session. A session moves to a new address with no new handshake, but only on a datagram that (1) passed AEAD authentication and (2) carries a nonce higher than any the session has accepted: the same rule as QUIC ([RFC9000] Section 9.3). A captured datagram replayed from another address, including a frame that is still waiting in the reorder buffer, is processed but does not move the session, and replies go to the session's current address. When the session moves the server resets its path estimates (Section 11.6) and remembers the vacated address. Source: `ostp-server/src/dispatcher.rs`.

Looking a session up for an unfamiliar address (the scan of Section 6.4 step 1) costs one HMAC per session and is gated by `admission.rs`: a token bucket per source (an IPv4 address or an IPv6 /64) that refills at `ROAMING_SOURCE_RATE` = 20 tokens per second with a burst of `ROAMING_SOURCE_BURST` = 50, and a server-wide bucket of `ROAMING_RATE` = 200 per second for sources that did not authenticate within the last 24 hours (`KNOWN_FOR`). Traffic from a session's current address is not subject to the buckets.

For a reliable carrier the address is that of the TCP connection.

### 15.2 The Client Moves a Session

The client moves a session to a new connection of the same carrier:

1. **When.** On a network change, when no authenticated datagram has arrived for `max(10 s, 2 * keepalive interval)` (`STALL_AFTER`), when every UoT TCP connection was closed or reset, and after a resume from sleep (a wall clock jump above 15 s).
2. **How.** It opens a new connection of the same carrier, swaps the socket under the session, and resets the path estimates (Sections 10.7, 11.6, 12); keys, nonces, streams and the reorder buffer stay. Every unacknowledged frame is resent at once. A frame with a fresh nonce (an `Ack` or `Ping`) goes first, so that the server moves the session's address.
3. **Confirmation.** The move succeeds when an authenticated datagram arrives over the new path within `max(4 s, 4 * RTT)` (`MIGRATION_TIMEOUT_MIN`), at most 30 s (`MIGRATION_TIMEOUT_MAX`). Otherwise the client logs that the server did not answer on the new path and starts the recovery of Section 15.3. Opening all sockets of a move has a budget of `MIGRATION_CONNECT_BUDGET` = 20 s.
4. **The carrier is the user's choice.** The client never changes it on its own; every move and every reconnect uses the carrier of the profile. The server deliberately stays silent to datagrams of an unknown session (an explicit answer would let any scanner confirm an OSTP server), so "session expired" and "carrier blocked" look the same to the client; a full handshake on the same carrier tells them apart, because it gets through only when the server is reachable.

### 15.3 Keepalive and Recovery (Informative)

After `max(10 s, 2 * keepalive interval)` of silence the client moves the session to a new path (Section 15.2). If the move is not answered, or no socket can be opened, the link is down: the client keeps the session and its application connections and alternates between moving the session and a full handshake, on the same carrier, with pauses of 1, 2, 5, 10, 20 and then 30 s (`RETRY_BACKOFF_SECS`) until the connection is back or the user stops the tunnel. If the old path returns by itself and the kept session answers, the connection is restored with nothing dropped. After `KEEP_SESSION_THROUGH_OUTAGE` = 300 s of outage the old session is given up (its application connections are reset) and only full handshakes follow. Without the kill switch the system proxy is released after `PROXY_RELEASE_AFTER` = 45 s of outage, so that the machine has its own internet while the tunnel keeps trying.

The round trip shown to the user is the path's own, the congestion controller's smoothed RTT of acknowledgements of frames that were never resent; on a reliable carrier it includes the TCP connection's queue. The in-tunnel `Ping` waits behind every queued data frame, so it is shown separately as the queue delay (in-tunnel round trip minus path round trip, never negative), and only above 200 ms.

---

## 16. Versioning and Extensibility

### 16.1 Version Identification

There is no version field on the wire. A peer's version follows from its keys and from the shape of its handshake:

- A v6 handshake datagram carries a Tag keyed with `tag_key` (Section 5.3). A v5 handshake datagram is masked with `obfuscation_key` and carries no Tag.
- The derivations differ (Sections 4.2, 4.3): `PROTOCOL_VERSION` is mixed into the v5 input key material, and the v6 salt and labels are different. A peer that derives for another version cannot unmask or decrypt anything.
- Inside a session the frame header's Version octet (1 or 2) follows the session's version (Section 7.2).

A server MAY speak both: with a static key it tries v6 first for every access key, then, while `accept_v5` is on, v5. A server without a static key speaks v5 only. `accept_v5` is on in a new install (the transitional mode) and is switched with `ostp key legacy on|off`. A client speaks the version of its profile: a profile with a server key is v6 and never falls back to v5. A v6 server with `accept_v5` off drops a v5 handshake silently.

### 16.2 Unknown Values

| Item | Rule |
|---|---|
| Frame kind (v6 session) | Acknowledged and ignored (Section 7.6) |
| Frame kind (v5 session) | Error, not acknowledged |
| Frame header Version | v5 receiver: not checked. v6 receiver: a frame with a version other than 2 is unreadable and handled as an unknown kind. |
| Relay message tag | Dropped (Section 8.1) |
| `Features` bit | Ignored (Section 8.4) |
| `Close` reason | Read as 0 (Section 13.2) |
| `Abandon` reason | Any non-zero reason resets the stream; a reason this version does not know reads as `lost` (1) |
| `Abort` reason | Any value is an abort; the reference client logs it |
| `ServerInfo` JSON members | Ignored |
| Random header octets | Ignored |

### 16.3 Rules for Changes

A change of the wire format that an older v6 peer cannot read as an unknown value MUST get a new wire version. New frame kinds, relay tags, feature bits, close reasons and reset reasons MAY be added in v6 as long as an older peer that ignores them stays correct; a new frame kind MUST NOT be sent to a v5 session. Values are assigned in the registries of Section 20.

---

## 17. Security Considerations

### 17.1 Threat Model

The protocol is designed against:

- a **passive observer** on the path who records and analyses every datagram;
- an **active prober** who sends arbitrary datagrams or connections to the server's port and watches the answers;
- an **active on-path attacker** who can drop, delay, duplicate, reorder, replay and modify datagrams and inject new ones, including with spoofed addresses;
- a **holder of an access key** (another user of the same server), who can derive the keys of Section 4 and speak the protocol.

It does not protect against a compromised client or server host, against a server operator, or against global traffic correlation.

### 17.2 What an Observer Sees

- **UDP, v6.** A handshake datagram of `82 + L + P` octets (client) and `70 + P` (server), starting with 12 random octets and a 4 octet tag, and then keystream-masked octets. `P` is uniform in a range that depends on the access key; an observer without the key sees a size drawn from an unknown range. Data datagrams are 12 masked header octets and ciphertext, with lengths shaped by padding (Section 7.5). No octet is constant.
- **UDP, v5.** The first 6 octets of a handshake are masked; the rest is a Noise message, whose first 32 octets are an X25519 public key with a fixed top bit at a fixed offset (a weak distinguisher that v6 removes). Data datagrams as in v6.
- **TCP, raw UoT.** The same, but the 2-octet length prefixes are in clear, so record lengths are visible, and every record's high length octet is `0x00` to `0x05`. This is a distinguisher for raw UoT. TLS hides it.
- **TLS.** The TLS handshake of the rustls client, and the encrypted records.
- **HTTP Upgrade.** In clear (without TLS), a `GET` of the path with WebSocket headers.

### 17.3 What an Active Prober Sees

- **UDP.** Nothing: a datagram that is not a valid handshake or a valid datagram of a session gets no answer (Section 5.6). The one exception is a replay: the server answers the repeated first message of a v6 handshake with the cached reply for as long as the reply cache holds it (up to about 300 s after the handshake's timestamp), without creating a second session. A prober that recorded a handshake can therefore learn within that window that an OSTP server answers at this address; the reply is encrypted to the client's ephemeral key and gives the prober nothing else.
- **TCP.** The port accepts a connection. A connection whose first octet is `0x00` to `0x05` or not in the classes of Section 14.5 is silent until it sends a valid handshake or `AUTH_TIMEOUT` = 20 s runs out; a silent TCP port is itself a weak distinguisher from an ordinary web server. HTTP requests get a `404` or the proxied decoy. With the secret upgrade path the answer is `101`.
- **Close reasons** are sent only inside an authenticated session. An unauthenticated datagram never gets a `Close`.

### 17.4 Resource Exhaustion

- **Sessions.** At most 1024 per server and 32 per key (Table 1); a handshake beyond the server cap is dropped without state.
- **Handshake trials.** There is no cleartext key identifier, so a datagram from an unrecognized source is tried against every key. In v6 a trial is one HMAC (the tag) and one ChaCha20 pass, then at most one Noise read for a key whose tag matched; in v5 one Noise read per key. The server caches each key's derived secrets and gates the trial path behind token buckets: per source (an IPv4 address or an IPv6 /64) `TRIAL_SOURCE_RATE` = 5 per second with a burst of `TRIAL_SOURCE_BURST` = 20, and a server-wide `TRIAL_RATE` = 100 per second for sources that did not authenticate recently (`admission.rs`). The fast path of established sessions and roaming (Section 15.1, its own bucket) are not subject to it.
- **Replay cache.** Bounded to 50,000 entries and windowed to 300 s (Section 5.6). A flood by a key holder evicts the oldest entry instead of denying service.
- **Memory.** The reorder buffer is bounded by the congestion window ceiling (8192 frames); a stream's buffer by its window (8 MiB); streams a receiver tracks by 2048 (Sections 9.1, 9.2); an `Abandon` walks at most 16,384 nonces.
- **TCP.** Connection rate per source, unauthenticated connections per source, classification budget (Section 14.5).

### 17.5 Known Limits

These are limits of the design as implemented. A deployment SHOULD take them into account.

1. **64-bit obfuscation key.** The header mask of data datagrams is keyed by an 8-octet value derived from the access key. It protects only the 12 header octets (Session ID and nonce) and gives privacy, not integrity. An adversary who captures datagrams can search the 2^64 space offline for a key that makes the unmasked Session ID the same across packets, and thereby learn the Session ID and nonces of a session; it reveals no content. A low-entropy access key makes the search easier for every derived secret. The same key masks the v5 handshake header.
2. **4-octet tag.** The outer tag of the v6 handshake is a 32-bit filter keyed by `tag_key`. A prober who guesses it (probability 2^-32 per datagram per key) causes one Noise read at the server, no more, because the Noise message authenticates; the padding is not authenticated at all.
3. **Keepalive pattern.** The client sends `Ping` and `KeepAlive` every 5 s by default. Padding hides the sizes, not the periodic timing.
4. **Raw UoT** is distinguishable (Section 17.2). Use TLS or an HTTP Upgrade behind a web server where it matters.
5. **v5 authenticates no server.** Anyone with an access key can answer a v5 client. v6 requires the client to hold the server's public key from the profile, which must reach the client by a trusted route; a client that accepts a changed key on a profile refresh accepts whoever replaced it.
6. **A v5 server does not answer a repeated handshake**, so a v5 client whose reply was lost must start over.
7. **Clock.** The handshake needs the two clocks within 300 s.
8. **Timing and volume** correlation is out of scope.

### 17.6 No Rekeying

A session uses the two transport keys derived at its handshake for its whole life. There is no key update frame and no rekeying. A session ends before a 64-bit nonce counter would wrap (Section 6.2), which at any realistic rate is far beyond the idle timeouts of Section 13.4; a long-lived session accumulates ciphertext under one key. ChaCha20-Poly1305 with unique nonces allows far more data than a session carries, and a client can open a new session at any time, which derives fresh keys.

### 17.7 Replay and Forward Secrecy

- **Data.** Every datagram is authenticated and numbered. A datagram below `expected`, or already in the reorder buffer, is a duplicate and is acknowledged, not delivered again. A replay beyond the window is authenticated before it is answered, and answers are rate-limited (Section 6.4). A replay does not move a session's address (Section 15.1).
- **Handshake.** The replay cache rejects a repeated payload. The Timestamp bounds the cache.
- **Forward secrecy.** The transport keys depend on `ee`, the ephemeral-ephemeral Diffie-Hellman result (Section 4.4). Learning the access key or, in v6, the server's static key later does not by itself reveal a recorded session. The access key itself is inside Noise message 1: an adversary that holds the server's static key and the access key can read message 1 of a recorded handshake, which reveals the access key of that user but not the session keys.

### 17.8 Key Compromise

- **Access key.** Whoever has it can connect as that user (and in v5 also impersonate the server). In v6 it does not allow impersonating the server or reading other users' sessions. A key is revoked by removing it from the server; a live session of it is closed with reason 2 (Section 13.2).
- **Server static key.** Whoever has it can impersonate the server to clients that hold its public key, and learn the access key of users from handshakes it can decrypt. Replacing it means issuing new profiles.

---

## 18. Privacy Considerations

- **Identifiers on the wire.** A client leaves no static identity: the handshake uses an ephemeral key and a random 32-bit Session ID per session; the client has no static key (an anonymity design choice recorded in `docs/en/design/v6-design.md`). The access key identifies the user to the server, inside the encrypted handshake payload, and is the same across sessions, so a server correlates all sessions of a key. The source address and port are visible to the server and to the path.
- **What the server learns.** The access key, the client's address, every destination and the volume. This is inherent in a proxy. The operator's logging policy is outside the wire protocol; a server reports its log privacy mode in `ServerInfo` (`strict`, `normal` or `debug`).
- **Server information.** Whatever the server tells a client (Section 8.5) is sent only inside the authenticated tunnel, never in anything fetchable before connecting, so it is not a way for a prober to profile the server. It includes the asking key's own usage and limits and no other key's.
- **Device limit.** A server may limit devices per key by a platform identifier the client sends optionally in a subscription request; it is not part of the OSTP wire protocol and is off by default.
- **Decoys.** The TTL decoys carry random bytes, not user data.
- **Timestamps.** The handshake timestamp reveals the client's clock to the server (and to nobody else, being encrypted).

---

## 19. Implementation Status

This section is informative and is meant to be removed or updated in later revisions.

The protocol of this document is implemented by the OSTP project in Rust, OSTP 0.5.0, in the repository crates:

| Crate | Content |
|---|---|
| `ostp-core` | Key derivation, handshakes, packet protection, frames, relay messages, streams, loss recovery, congestion control, path MTU discovery, stall detection, share links, HTTP Upgrade helpers. Pure logic, no sockets. |
| `ostp-server` | Dispatcher (sessions, admission, replay cache), UDP and TCP carriers, TLS and HTTP classification, relay to targets, server information. |
| `ostp-client` | Bridge (sessions, recovery, migration), carriers, the local proxy and TUN, subscriptions. |

Noise is provided by the `snow` library, X25519 by `x25519-dalek`, ChaCha20-Poly1305 and ChaCha20 by the RustCrypto crates, TLS by `rustls` with the ring provider. Wire version 5 is the format of OSTP 0.4.x, version 6 of OSTP 0.5.0 (first alpha with it: 0.5.0-alpha.1). A server speaks both while `accept_v5` is on; the transitional mode is planned to end in 0.6. Share links are also parsed by ports in Dart (Android application) and JavaScript (desktop application) that follow the test vectors of `share_link.rs`. No independent implementation has been verified against this document.

Not implemented, only in design notes (`docs/en/design/carriers-design.md`): carriers other than UDP and the TCP-based ones of Section 14, e.g. WebSocket frames, QUIC, polling, WebRTC, ICMP.

---

## 20. Registries

The values below are assigned by the OSTP project; no external registry exists. A new value is added by a change to this document and the implementation together. Values not listed are unassigned and, unless said otherwise, a receiver treats them as in Section 16.2.

### 20.1 Frame Kinds

| Value | Name | Version | Reference |
|---|---|---|---|
| 0 | unassigned | | |
| 1 | `Handshake` (reserved, not sent) | 5, 6 | 7.3 |
| 2 | `Data` | 5, 6 | 7.3 |
| 3 | `Close` | 5, 6 | 7.4.1 |
| 4 | `KeepAlive` | 5, 6 | 7.3, 12.2 |
| 5 | `Nack` | 5, 6 | 7.4.2 |
| 6 | `Ack` | 5, 6 | 7.4.3 |
| 7 | `Datagram` | 6 | 7.3 |
| 8 | `Abandon` | 6 | 7.4.4 |
| 9 to 255 | unassigned | | |

Frame header versions: 1 (v5), 2 (v6).

### 20.2 Close Reasons

| Value | Name | Reference |
|---|---|---|
| 0 | `Normal` | 13.2 |
| 1 | `ServerRestarting` | 13.2 |
| 2 | `KeyRevoked` | 13.2 |
| 3 | `TrafficLimit` | 13.2 |
| 4 | `TooManySessions` | 13.2 |
| 5 | `ServerShutdown` | 13.2 |
| 6 | `KeyExpired` | 13.2 |
| 7 to 255 | unassigned (read as 0) | |

### 20.3 Reset Reasons (`Abandon`)

| Value | Name | Meaning |
|---|---|---|
| 0 | none | The frame only closes holes in the nonce space; no stream is reset |
| 1 | `Lost` | The sender gave up on a frame of the stream: data was lost for good |
| 2 to 255 | unassigned (read as `Lost`) | |

### 20.4 Abort Reasons (relay tag 4)

| Value | Name | Meaning |
|---|---|---|
| 0 | `ABORT_CLOSED` | The program or the target closed the connection abruptly |
| 1 | `ABORT_IO_ERROR` | An I/O error on the program's or the target's side |
| 2 | `ABORT_FLOW_CONTROL` | The peer sent more than the stream's window allowed |
| 3 to 255 | unassigned (any value is an abort) | |

### 20.5 Relay Message Tags

| Tag | Name | Versions |
|---|---|---|
| 0 | unassigned | |
| 1 | `Connect` | 5, 6 |
| 2 | `Data` | 5, 6 |
| 3 | `KeepAlive` | 5, 6 |
| 4 | `Close` / `Abort` | 5 (`Close`), 6 (`Abort`) |
| 5 | `ConnectOk` | 5, 6 |
| 6 | `Error` | 5, 6 |
| 7 | `Ping` | 5, 6 |
| 8 | `Pong` | 5, 6 |
| 9 | `UdpAssociate` | 5, 6 |
| 10 | `UdpData` | 5, 6 |
| 11 | `Features` | 5, 6 |
| 12 | `Window` | 5, 6 |
| 13 | `Fin` | 6 |
| 14 | `InfoRequest` | 5, 6 |
| 15 | `ServerInfo` | 5, 6 |
| 16 to 255 | unassigned | |

### 20.6 Feature Bits

| Bit | Value | Name |
|---|---|---|
| 0 | 1 | `FEATURE_FLOW_CONTROL` (v5) |
| 1 | 2 | `FEATURE_SERVER_INFO` |
| 2 to 31 | | unassigned |

### 20.7 Cryptographic Labels

| Label | Version | Use |
|---|---|---|
| salt `ostp v6` | 6 | HKDF salt |
| `ostp v6 obfuscation`, `ostp v6 psk`, `ostp v6 handshake padding`, `ostp v6 handshake mask`, `ostp v6 handshake tag` | 6 | HKDF `info` (Section 4.2) |
| `info_base \|\| 0x01` to `0x04` | 5 | HKDF `info` (Section 4.3): obfuscation key, PSK, padding, junk marker |
| prologue `ostp v6` | 6 | Noise prologue |
| handshake direction `0x00`, `0x01` | 6 | Client to server, server to client (Section 5.3) |

---

## 21. References

### 21.1 Normative References

- **[NOISE]** Perrin, T., "The Noise Protocol Framework", Revision 34, 2018-07-11. <https://noiseprotocol.org/noise.html>
- **[RFC2104]** Krawczyk, H., Bellare, M. and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication", RFC 2104, February 1997.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC5869]** Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May 2010.
- **[RFC6455]** Fette, I. and A. Melnikov, "The WebSocket Protocol", RFC 6455, December 2011. Used for the handshake of Section 14.6 only.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8439]** Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", RFC 8439, June 2018.
- **[RFC8899]** Fairhurst, G., Jones, T., Tuexen, M., Ruengeler, I. and T. Voelker, "Packetization Layer Path MTU Discovery for Datagram Transports", RFC 8899, September 2020. Followed in spirit (Section 12).

### 21.2 Informative References

- **[RFC6298]** Paxson, V., Allman, M., Chu, J. and M. Sargent, "Computing TCP's Retransmission Timer", RFC 6298, June 2011.
- **[RFC8985]** Cheng, Y., Cardwell, N., Dukkipati, N. and P. Jha, "The RACK-TLP Loss Detection Algorithm for TCP", RFC 8985, February 2021.
- **[RFC9000]** Iyengar, J. and M. Thomson, "QUIC: A UDP-Based Multiplexed and Secure Transport", RFC 9000, May 2021.
- **[RFC9002]** Iyengar, J. and I. Swett, "QUIC Loss Detection and Congestion Control", RFC 9002, May 2021.
- **[RFC9438]** Xu, L., Ha, S., Rhee, I., Goel, V. and L. Eggert, "CUBIC for Fast and Long-Distance Networks", RFC 9438, August 2023.
- **[BBR]** Cardwell, N., et al., "BBR Congestion Control", Internet-Draft draft-ietf-ccwg-bbr (work in progress).

---

## Appendix A. Test Vectors

The vectors below are the ones that exist as assertions in the unit tests of the implementation; each cites its test. Known-answer vectors for the whole handshake, for a data datagram and for the v6 handshake outer layer do not exist yet: their tests check properties (round trip, direction separation, no constant bit), not fixed outputs. Such vectors are to be added.

### A.1 Key Derivation

Test `pinned_derivation_vectors`, `ostp-core/src/crypto/obfuscation_tests.rs`. Access key: the ASCII text `vector-access-key` (17 octets). All values in hexadecimal.

Version 6:

```
psk             2bbaa86df1586fe9c2e8983155b3251658b6a37db100bedc8146d0f751f3f24f
obfuscation_key b80214735fc1db79
pad_min, pad_max  52, 196
mask_key        4b4550422255b216b10220a2dc43d0eb623e855f0c98951179bbad6fff20f8bb
tag_key         53dfe3259031de1f59ffa6e5c847c0d50991387c96eeef7447a642c6c1fc7c84
```

Version 5:

```
psk             0afade0ce1664b6636c52d21d8fb953710102a1bf96d7b2c9e70711326e96e41
obfuscation_key 75ef112307182bf4
pad_min, pad_max  76, 182
```

The tests state that the v6 values were also computed with an independent HMAC-SHA-256 implementation following RFC 5869.

### A.2 Frame Header, Version 6

Test `a_v2_header_has_the_documented_layout`, `ostp-core/src/framing/frame.rs`. Fields: Kind `Data` (2), Stream ID `0x01020304`, Stream Sequence `0x0A0B0C0D`, Payload Length `0x0506`, Padding Length `0x0708`, random octets `0xBEEF`. The encoding is these 16 octets:

```
02 02 be ef 01 02 03 04 0a 0b 0c 0d 05 06 07 08
```

### A.3 Relay Messages

Tests `test_simple_tags`, `fin_and_abort_are_new_tags_and_close_is_unchanged`, `server_info_is_split_to_fit_and_put_back_together`, `flow_control_messages_round_trip`, `ostp-core/src/relay.rs`:

| Message | Octets |
|---|---|
| `KeepAlive` | `03` |
| `Close` (v5) | `04` |
| `ConnectOk` | `05` |
| `Fin` | `0d` |
| `Abort(1)` | `04 01` |
| `Abort(2)` decodes from | `04 02` |
| `InfoRequest` | `0e` |

`0c 00 02 01 02` (a `Window` whose length field says 2) MUST be refused. A `ServerInfo` of `0f` alone, and `0f 00 00 05 01`, MUST be refused.

### A.4 Handshake Payload

Test `defaults_and_handshake_payload_layout`, `ostp-core/src/protocol.rs`. For the access key `key` (3 octets) and Session ID `0x01020304` the payload is 15 octets: 8 octets of timestamp (varies), then `01 02 03 04`, then `6b 65 79`.

### A.5 HTTP Upgrade

Test `rfc6455_accept_vector`, `ostp-core/src/http_upgrade.rs`: for `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==` the `Sec-WebSocket-Accept` is `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=` (the vector of RFC 6455 Section 1.3).

### A.6 Share Link

Test `full_tls_link_round_trips`, `ostp-core/src/share_link.rs`: the link

```
ostp://k1@vpn.example.com:443?type=uot&tls=1&sni=cdn.example.com&insecure=1&path=%2Fs3cr3t&tun=true&dns=1.1.1.1&owndns=true&dnsall=true&name=My%20VPN
```

parses to a UoT profile with TLS, SNI `cdn.example.com`, `insecure`, path `/s3cr3t`, and writes back to the same text. The pk form is covered by `a_link_with_pk_is_a_v6_profile_and_round_trips` (the key `[0xab; 32]` in its 43-character form).

---

## Author's Address

Ospab Foundation
https://ospab.org
