# Integrating a carrier

The first adapter boundary is implemented for UDP and UoT. The contract below also describes the remaining work before a third carrier is added. UoT can run over TCP, with optional TLS and HTTP upgrade. The upgrade in existing UoT links is followed by UoT framing. A WebSocket carrier would use WebSocket framing throughout the connection.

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

## First implementation

Before adding a dependency, move server ingress and replies from address-based lookup to a typed path interface and test both existing carriers against it. WebSocket is a practical third adapter if a standard HTTP reverse proxy is the goal. It exercises message-oriented delivery over a reliable connection and lets us verify the abstraction without changing OSTP framing inside the messages.

See the [carrier design notes](carriers-design.md) for historical context and the [specification](../specification.md) for the current wire protocol.
