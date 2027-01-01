# Integrating a carrier

UDP, UoT, and WebSocket carry OSTP datagrams. UoT runs over TCP and can use TLS and HTTP upgrade. Existing UoT profiles keep using UoT framing after the upgrade. A WebSocket profile carries each datagram in one binary WebSocket message.

## Where the boundary goes

The OSTP core hands the carrier a complete OSTP datagram. The carrier delivers its bytes unchanged and preserves message boundaries. A stream adapter uses bounded length framing. A message adapter maps a datagram to a message. The carrier owns its external connection, writes, reads, timeouts and framing. The existing OSTP core still owns authentication, sessions, routing, rooms and protocol state.

On the client the seam is [transport/mod.rs](../../../ostp-client/src/transport/mod.rs). The bridge uses the carrier capabilities for reliability and UDP-specific handling. Connection retry timing is still in [bridge.rs](../../../ostp-client/src/bridge.rs). On the server [transport/](../../../ostp-server/src/transport/) feeds the dispatcher, and sends replies through a shared function. The function still resolves the path through `tcp_map` and an address. Typed path identities remain a separate change.

## Contract for an adapter

| Area | Requirement |
|---|---|
| Identity | Each profile chooses a carrier explicitly. Retrying or re-establishing a session uses that same carrier. |
| Datagram size | Publish the usable size after carrier overhead. Reject an oversized or malformed message before allocating memory or passing it to the core. Keep the existing UDP and UoT wire formats. |
| Delivery | Declare reliability and relevant capabilities separately. UDP-specific diagnostics belong to UDP, even when another adapter also supports unreliable messages. |
| Backpressure | Bound queued bytes and messages per connection and globally. Distinguish saturation from a closed connection. Give connects, reads during setup and stalled writes deadlines. |
| Return path | Carry a typed peer or path identifier with ingress on the server. Keep that identity separate from the observed IP and rate-limit key. Retire the reply path when its connection ends. |
| Socket ownership | Put outbound sockets, including DNS and setup requests, under the same routing and protection policy as the existing carrier. Verify this in Android TUN and Windows with Kill Switch enabled. |
| Privacy | Keep credentials, raw payloads and private profile details out of normal logs and carrier bootstrap. Any existing secret-bearing provisioning flow retains its own authorization requirements. |

## Porting a protocol

1. Decide whether the protocol provides a byte stream, complete messages, or both. Select one delivery mode for the first adapter and document the usable datagram size.
2. Describe both ends of a connection: client settings, server listener, framing, normal closure, error results and timeouts. Use a maintained library for standard protocols.
3. Build the client adapter and server ingress/reply adapter together. Reuse the common admission limits. Keep the adapter built in and selectable explicitly while the interface is still evolving.
4. Add an explicit carrier identifier to configuration and share links. Reject explicitly unknown identifiers before dialing. Keep legacy UoT aliases and links working. Gate new subscription entries by client capability or provide a separately selected compatible profile for old clients.
5. Exercise end-to-end sessions in CI using test addresses. Cover truncated and oversized messages, queue saturation, lost paths, same-carrier reconnect, socket cleanup and Android and Windows routing. Verify that existing UDP and UoT peers still interoperate.

## WebSocket

Set `type=ws` and `path=/…` to match the server's `tls.ws_path`. Set `tls=1` to use WSS. The HTTP/1.1 upgrade negotiates the `ostp` subprotocol. A reverse proxy must pass `Sec-WebSocket-Protocol` in both directions. The client fails the connection if the server does not negotiate it. The message limit is 65,535 bytes. OSTP still applies its own MTU limits. [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455)

Choose WSS explicitly in the profile editor or use carrier mode `wss`. Subscription operators can opt in with `ostp sub set --include tls,wss,udp`. WSS links use `type=ws&tls=1` for compatibility with beta.3. When a reverse proxy terminates TLS on loopback, it must overwrite `X-Forwarded-Proto` with the actual scheme for the server to label the connection WSS.

## Next carriers

- **QUIC.** Start with QUIC DATAGRAM on a dedicated UDP port. Check the negotiated datagram size at connection setup and after path changes. Account for header overhead in the OSTP MTU. Bind replies to the QUIC connection, which can survive a client IP address change. [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221)
- **WebRTC.** Use a binary DataChannel. Test the first version with unordered delivery and no DataChannel retransmission. Design HTTPS signaling, ICE, TURN deployment, and protection for every socket against routing back into the tunnel. Keep OSTP profile credentials and keys out of signaling. [RFC 8831](https://www.rfc-editor.org/rfc/rfc8831)
- **DNS and ICMP.** Keep these as prototypes. Measure usable payload, loss, reachability through NAT, and socket privilege requirements first. The profile chooses the carrier explicitly.

See the [carrier design notes](carriers-design.md) for historical context and the [specification](../specification.md) for the current wire protocol.
