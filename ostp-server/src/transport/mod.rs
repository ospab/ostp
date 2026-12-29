pub mod limiter;
pub mod rewind;
pub mod sniff;
pub mod uot;
pub mod udp;

use std::net::SocketAddr;

use bytes::Bytes;

/// Reply boundary shared by handshake, timers and application data. The
/// address-keyed lookup remains for compatibility with the current dispatcher.
pub(crate) async fn send_reply(
    stream_paths: &crate::TcpMap,
    udp: &udp::UdpSockets,
    peer: SocketAddr,
    datagram: Bytes,
    urgency: crate::Urgency,
) {
    {
        let paths = stream_paths.read().await;
        if let Some(writer) = paths.get(&peer) {
            crate::queue_to_tcp(writer, datagram, urgency);
            return;
        }
    }

    // A send error must not skip the core's other replies or stream cleanup.
    if let Err(error) = udp.send_to(&datagram, peer).await {
        crate::logs::send_failed(peer, &error);
    }
}
