//! The server's packet work split over several loops ("shards"), one per core.
//!
//! One loop used to own every session: it decrypted, ran the state machines,
//! relayed and encrypted for all clients, so a server used one core whatever
//! it had. Now each shard owns a share of the sessions (`Dispatcher` per
//! shard) with their streams, send gates and 10 ms tick, and runs on its own
//! task. What every shard must see the same way lives in `dispatcher::Shared`:
//! the registry of live sessions (session limits, roaming, a reused id), the
//! replay and handshake-reply caches, the trial and roaming rate limits and the
//! per-key connection limits.
//!
//! A datagram reaches its session's shard through `Routes`: the address of
//! every live session points at the shard that owns it. A datagram from an
//! address no shard has claimed (a handshake, a client that moved, junk) goes
//! to the address's home shard (a hash of it). That shard runs the handshake
//! and places the new session on the shard with the fewest sessions
//! (`Control::Adopt`), or finds the moved session in the registry and passes
//! the datagram to its shard (`Control::Datagram`).
//!
//! Order: a shard that hands a session over sends `Adopt` first, then points
//! the address at the new shard, then answers the client. A shard drains its
//! control queue before each datagram it takes, so it always has the session
//! before the first datagram routed to it.

use bytes::Bytes;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;

/// A message from one shard (or the server loop) to another shard.
pub(crate) enum Control {
    /// A session whose handshake another shard completed; it is this shard's
    /// from now on.
    Adopt(Box<crate::dispatcher::Adopted>),
    /// A datagram for `sid`, a session of this shard, that reached another
    /// shard (it came from an address the session had not used yet).
    Datagram { peer: SocketAddr, packet: Bytes, sid: u32 },
    /// Forget the session (`reason`: tell the client why, v6), if it is still
    /// the one `token` names: its id may have been taken by a newer session.
    Drop { sid: u32, token: u64, reason: Option<ostp_core::CloseReason> },
    /// The server is stopping: every session is told, then the shard ends.
    Shutdown(ostp_core::CloseReason),
    /// Something for a stream of this shard, from the rooms (see `rooms`): a
    /// room member's datagram, its answer, or news of the room. A member and
    /// the one it talks to may be served by different shards.
    Room(crate::rooms::RoomDelivery),
}

/// The shard each client address is served by.
pub struct Routes {
    shards: usize,
    map: RwLock<HashMap<SocketAddr, usize>>,
}

impl Routes {
    pub fn new(shards: usize) -> Self {
        Self { shards: shards.max(1), map: RwLock::new(HashMap::new()) }
    }

    pub fn shards(&self) -> usize {
        self.shards
    }

    /// The shard a datagram from `peer` goes to.
    pub fn shard_for(&self, peer: SocketAddr) -> usize {
        if self.shards == 1 {
            return 0;
        }
        let routed = self.map.read().unwrap_or_else(|e| e.into_inner()).get(&peer).copied();
        routed.unwrap_or_else(|| self.home(peer))
    }

    /// The shard of an address no session has claimed.
    pub fn home(&self, peer: SocketAddr) -> usize {
        if self.shards == 1 {
            return 0;
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        peer.hash(&mut h);
        (h.finish() % self.shards as u64) as usize
    }

    /// `peer` is served by `shard` from now on. Only the addresses of live
    /// sessions (and of those being sent a `Close`) are here, so the table is
    /// bounded by the session limit; each is cleared when its shard lets go.
    pub fn set(&self, peer: SocketAddr, shard: usize) {
        if self.shards == 1 {
            return;
        }
        self.map.write().unwrap_or_else(|e| e.into_inner()).insert(peer, shard);
    }

    /// `shard` no longer serves `peer`; a newer claim by another shard stays.
    pub fn clear(&self, peer: SocketAddr, shard: usize) {
        if self.shards == 1 {
            return;
        }
        let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
        if map.get(&peer) == Some(&shard) {
            map.remove(&peer);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.read().unwrap().len()
    }
}

/// Where the carriers (UDP sockets, TCP and TLS connections) hand the
/// datagrams they receive: to the queue of the shard that serves the sender.
#[derive(Clone)]
pub struct Inbound {
    routes: Arc<Routes>,
    queues: Arc<[mpsc::Sender<(Bytes, SocketAddr)>]>,
}

impl Inbound {
    pub(crate) fn new(routes: Arc<Routes>, queues: Vec<mpsc::Sender<(Bytes, SocketAddr)>>) -> Self {
        assert_eq!(routes.shards(), queues.len());
        Self { routes, queues: queues.into() }
    }

    fn queue(&self, peer: SocketAddr) -> &mpsc::Sender<(Bytes, SocketAddr)> {
        &self.queues[self.routes.shard_for(peer)]
    }

    /// Waits for room (TCP and TLS carriers: a byte stream is not dropped
    /// from, it is read more slowly).
    pub async fn send(&self, item: (Bytes, SocketAddr)) -> Result<(), mpsc::error::SendError<(Bytes, SocketAddr)>> {
        self.queue(item.1).send(item).await
    }

    /// Never waits (UDP: a full queue drops, as the socket would).
    pub fn try_send(&self, item: (Bytes, SocketAddr)) -> Result<(), mpsc::error::TrySendError<(Bytes, SocketAddr)>> {
        self.queue(item.1).try_send(item)
    }
}

/// One queue for everything: a single shard, and the tests of the carriers.
impl From<mpsc::Sender<(Bytes, SocketAddr)>> for Inbound {
    fn from(tx: mpsc::Sender<(Bytes, SocketAddr)>) -> Self {
        Self::new(Arc::new(Routes::new(1)), vec![tx])
    }
}

/// How many shards: one per core the process may use.
pub fn shard_count() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, MAX_SHARDS)
}

const MAX_SHARDS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_address_goes_home_until_a_shard_claims_it_and_back_when_released() {
        let routes = Routes::new(4);
        let a = addr("198.51.100.1:4000");
        let home = routes.home(a);
        assert_eq!(routes.shard_for(a), home);
        let other = (home + 1) % 4;
        routes.set(a, other);
        assert_eq!(routes.shard_for(a), other);
        // An older owner letting go does not take a newer claim away.
        routes.clear(a, home);
        assert_eq!(routes.shard_for(a), other);
        routes.clear(a, other);
        assert_eq!(routes.shard_for(a), home);
        assert_eq!(routes.len(), 0);
    }

    #[test]
    fn one_shard_keeps_no_table() {
        let routes = Routes::new(1);
        let a = addr("198.51.100.1:4000");
        routes.set(a, 0);
        assert_eq!(routes.len(), 0);
        assert_eq!(routes.shard_for(a), 0);
    }

    #[tokio::test]
    async fn datagrams_reach_the_queue_of_their_shard() {
        let routes = Arc::new(Routes::new(2));
        let (tx0, mut rx0) = mpsc::channel(4);
        let (tx1, mut rx1) = mpsc::channel(4);
        let inbound = Inbound::new(routes.clone(), vec![tx0, tx1]);
        let a = addr("198.51.100.1:4000");
        let home = routes.home(a);
        routes.set(a, 1 - home);
        inbound.send((Bytes::from_static(b"x"), a)).await.unwrap();
        let (mine, theirs) = if home == 0 { (&mut rx1, &mut rx0) } else { (&mut rx0, &mut rx1) };
        assert_eq!(mine.try_recv().unwrap().1, a);
        assert!(theirs.try_recv().is_err());
    }
}
