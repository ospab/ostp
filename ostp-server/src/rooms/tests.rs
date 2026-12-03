use super::*;
use tokio::sync::mpsc;

fn user(name: &str) -> UserMeta {
    UserMeta { name: Some(name.to_string()), limit_bytes: None, max_devices: None, expires_at: None, sub_id: Some(format!("sub-{name}")) }
}

fn keys() -> HashMap<String, UserMeta> {
    ["alice", "bob", "carol", "dave", "erin"].iter().map(|n| (format!("key-{n}"), user(n))).collect()
}

fn fast() -> RoomLimits {
    RoomLimits { password_iterations: 1000, ..RoomLimits::default() }
}

fn admin_room(name: &str, members: &[&str], ports: &[&str]) -> RoomConfig {
    RoomConfig {
        name: name.into(),
        members: members.iter().map(|s| s.to_string()).collect(),
        ports: ports.iter().map(|s| s.to_string()).collect(),
        password: None,
        listed: false,
    }
}

fn config() -> RoomsConfig {
    RoomsConfig {
        list: vec![admin_room("lan", &["alice", "bob"], &[]), admin_room("other", &["carol", "alice"], &[])],
        limits: fast(),
        ..RoomsConfig::default()
    }
}

fn users_cfg() -> RoomsConfig {
    RoomsConfig { user_rooms: true, limits: fast(), ..RoomsConfig::default() }
}

/// A hub whose "shards" are channels the test reads.
fn hub_with(cfg: &RoomsConfig, shards: usize) -> (RoomHub, Vec<mpsc::UnboundedReceiver<Control>>) {
    let hub = RoomHub::new(None);
    let (txs, rxs): (Vec<_>, Vec<_>) = (0..shards).map(|_| mpsc::unbounded_channel()).unzip();
    hub.set_controls(txs);
    hub.apply(cfg, &keys()).unwrap();
    (hub, rxs)
}

fn at(shard: usize, session_id: u32, stream_id: u32) -> StreamAt {
    StreamAt { shard, session_id, stream_id }
}

/// What a shard was told: (session, stream, message, closes the stream).
fn drain(rx: &mut mpsc::UnboundedReceiver<Control>) -> Vec<(u32, u32, RelayMessage, bool)> {
    let mut out = Vec::new();
    while let Ok(c) = rx.try_recv() {
        if let Control::Room(d) = c {
            d.pending.fetch_sub(1, Ordering::Relaxed);
            out.push((d.session_id, d.stream_id, d.msg, d.end));
        }
    }
    out
}

/// The JSON documents among what a shard was told (pieces put together).
fn docs(msgs: &[(u32, u32, RelayMessage, bool)]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    for (_, _, m, _) in msgs {
        if let RelayMessage::RoomEvent { more, chunk } = m {
            buf.extend_from_slice(chunk);
            if !more {
                out.push(serde_json::from_slice(&buf).unwrap());
                buf.clear();
            }
        }
    }
    out
}

fn packets(msgs: &[(u32, u32, RelayMessage, bool)]) -> Vec<Vec<u8>> {
    msgs.iter().filter_map(|(_, _, m, _)| if let RelayMessage::RoomPacket(p) = m { Some(p.clone()) } else { None }).collect()
}

/// An IPv4 packet: `proto` 6 or 17 carry the two ports, 1 an echo request.
fn pkt(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, sport: u16, dport: u16, total: usize) -> Vec<u8> {
    let total = total.max(28);
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    if proto == 1 {
        p[20] = 8;
    } else {
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
    }
    p
}

fn addr_of(hub: &RoomHub, room: &str, name: &str) -> Ipv4Addr {
    let view = hub.snapshot();
    let r = view.iter().find(|r| r.name == room).unwrap();
    r.members.iter().find(|m| m.name == name || m.entry == name).unwrap().address.parse().unwrap()
}

fn send(hub: &RoomHub, room: &str, key: &str, token: u64, p: &[u8]) -> Verdict {
    hub.forward_at(&lname(room), &key_id(key), token, p, Instant::now())
}

/// alice and bob joined "lan", from two shards; their greetings are read away.
fn two_in_lan() -> (RoomHub, Vec<mpsc::UnboundedReceiver<Control>>, u64, u64) {
    let (hub, mut rx) = hub_with(&config(), 2);
    let a = hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 1, 1), None).unwrap();
    let b = hub.join_blocking("key-bob", "lan", None, "Bob", at(1, 2, 1), None).unwrap();
    for r in rx.iter_mut() {
        drain(r);
    }
    (hub, rx, a, b)
}

#[test]
fn the_section_is_checked() {
    assert!(RoomsConfig::default().validate().is_ok());
    assert!(config().validate().is_ok());
    let bad = |f: &dyn Fn(&mut RoomsConfig)| {
        let mut c = config();
        f(&mut c);
        c.validate().unwrap_err()
    };
    assert!(bad(&|c| c.subnet = "8.8.8.0/24".into()).contains("private"));
    assert!(bad(&|c| c.subnet = "10.0.0.0/8".into()).contains("10.1.0.1"));
    assert!(bad(&|c| c.subnet = "10.88.0.0/30".into()).contains("prefix"));
    assert!(bad(&|c| c.list[0].ports = vec!["tcp/0".into()]).contains("1 to 65535"));
    assert!(bad(&|c| c.list[0].ports = vec!["gre/1".into()]).contains("protocol"));
    assert!(bad(&|c| c.list[1].name = "LAN".into()).contains("twice"));
    assert!(bad(&|c| c.list[0].name = "a/b".into()).contains("room name"));
    assert!(bad(&|c| c.list[0].password = Some("hunter2hunter2".into())).contains("hash"));
    assert!(bad(&|c| c.list[0].members.push("alice".into())).contains("twice"));
    assert!(bad(&|c| c.limits.max_members = 1).contains("max_members"));
    assert!(bad(&|c| c.limits.password_iterations = 5).contains("password_iterations"));
    // No ports is fine now: the filter is off.
    assert!(Filter::parse(&[]).unwrap().is_off());
    assert_eq!(Filter::parse(&["udp/1".into(), "tcp/2".into(), "icmp".into()]).unwrap().names(), ["udp/1", "tcp/2", "icmp"]);
    // Absent or null: no rooms; defaults are the documented ones.
    assert!(RoomsConfig::from_value(None).unwrap().list.is_empty());
    assert!(RoomsConfig::from_value(Some(&Value::Null)).unwrap().list.is_empty());
    let c = RoomsConfig::from_value(Some(&json!({ "list": [{ "name": "x" }] }))).unwrap();
    assert_eq!((c.subnet.as_str(), c.user_rooms), (DEFAULT_SUBNET, false));
    assert_eq!(c.limits, RoomLimits::default());
    assert_eq!((c.limits.min_password, c.limits.max_rooms_per_key, c.limits.max_members, c.limits.max_rooms), (8, 3, 16, 100));
    assert_eq!((c.limits.join_attempts_per_minute, c.limits.idle_ttl_hours), (5, 24));
}

#[test]
fn editing_helpers_refuse_what_does_not_fit() {
    let mut c = RoomsConfig::default();
    c.add_room("lan", vec![], vec![], None, false).unwrap();
    assert!(c.add_room("LAN", vec![], vec![], None, false).is_err());
    c.add_member("lan", "alice").unwrap();
    assert!(c.add_member("lan", "alice").is_err());
    assert!(c.add_member("nope", "alice").is_err());
    c.set_ports("lan", vec!["udp/2".into()]).unwrap();
    c.set_listed("lan", true).unwrap();
    c.remove_member("lan", "alice").unwrap();
    assert!(c.remove_member("lan", "alice").is_err());
    c.ban("alice").unwrap();
    assert!(c.ban("alice").is_err());
    c.unban("alice").unwrap();
    assert!(c.unban("alice").is_err());
    c.remove_room("lan").unwrap();
    assert!(c.remove_room("lan").is_err());
}

#[test]
fn addresses_are_stable_distinct_and_inside_the_network() {
    let (hub, _rx) = hub_with(&config(), 1);
    let subnet = Subnet::parse(DEFAULT_SUBNET).unwrap();
    let mut seen = HashSet::new();
    for room in hub.snapshot() {
        for m in room.members {
            let a: Ipv4Addr = m.address.parse().unwrap();
            assert!(subnet.contains(a) && a != subnet.network() && a != subnet.broadcast());
            assert!(seen.insert(a), "{a} is given twice");
        }
    }
    let before = addr_of(&hub, "lan", "alice");
    let mut more = config();
    more.list.push(admin_room("zzz", &["dave"], &[]));
    hub.apply(&more, &keys()).unwrap();
    assert_eq!(addr_of(&hub, "lan", "alice"), before, "another room does not move an address");
}

#[test]
fn members_resolve_by_name_or_sub_id_and_unknown_ones_are_reported() {
    let mut cfg = config();
    cfg.list[0].members = vec!["alice".into(), "sub-bob".into(), "nobody".into(), "sub-alice".into()];
    let (hub, _rx) = hub_with(&RoomsConfig::default(), 1);
    let warnings = hub.apply(&cfg, &keys()).unwrap();
    assert_eq!(hub.snapshot().iter().find(|r| r.name == "lan").unwrap().members.len(), 2, "alice once, though named twice");
    assert!(warnings.iter().any(|w| w.contains("nobody")));
}

#[test]
fn a_server_without_rooms_says_so_and_closes_nothing() {
    let hub = RoomHub::default();
    assert!(!hub.is_enabled());
    assert_eq!(hub.closed_network(), None);
    let e = hub.list("key-alice").unwrap_err();
    assert_eq!(e.code, "no_rooms");
    assert_eq!(hub.gate("key-alice", "lan", "Alice").unwrap_err().code, "no_rooms");
    assert_eq!(hub.info_for("key-alice"), json!({ "available": false }));
    assert!(!hub.in_network(Ipv4Addr::new(10, 88, 1, 1)));
}

#[test]
fn a_packet_crosses_shards_unchanged_and_only_to_its_owner() {
    let (hub, mut rx, a, _b) = two_in_lan();
    let alice = addr_of(&hub, "lan", "alice");
    let bob = addr_of(&hub, "lan", "bob");
    let tcp = pkt(alice, bob, 6, 50000, 25565, 200);
    assert_eq!(send(&hub, "lan", "key-alice", a, &tcp), Verdict::Delivered);
    let got = drain(&mut rx[1]);
    assert_eq!(packets(&got), vec![tcp.clone()], "bob's shard gets the very packet, on bob's room stream");
    assert_eq!((got[0].0, got[0].1), (2, 1));
    assert!(drain(&mut rx[0]).is_empty(), "nothing went to the sender's shard");
    // UDP and ICMP too, and the answer the other way.
    let udp = pkt(alice, bob, 17, 4000, 34197, 100);
    let icmp = pkt(alice, bob, 1, 0, 0, 84);
    assert_eq!(send(&hub, "lan", "key-alice", a, &udp), Verdict::Delivered);
    assert_eq!(send(&hub, "lan", "key-alice", a, &icmp), Verdict::Delivered);
    assert_eq!(packets(&drain(&mut rx[1])), vec![udp, icmp]);
}

#[test]
fn what_is_not_allowed_is_dropped_and_never_goes_anywhere() {
    let (hub, mut rx, a, b) = two_in_lan();
    let (alice, bob) = (addr_of(&hub, "lan", "alice"), addr_of(&hub, "lan", "bob"));
    let carol = addr_of(&hub, "other", "carol");
    let dropped = |v: Verdict| matches!(v, Verdict::Dropped(_));

    // Anti-spoofing: the source must be exactly the sender's room address.
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(bob, bob, 17, 1, 2, 60))));
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(Ipv4Addr::new(10, 88, 9, 9), bob, 17, 1, 2, 60))));
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(Ipv4Addr::new(8, 8, 8, 8), bob, 17, 1, 2, 60))));
    // Not the sender's token (an old stream, or somebody else's).
    assert!(dropped(send(&hub, "lan", "key-alice", b, &pkt(alice, bob, 17, 1, 2, 60))));
    // A member of another room, a stranger, a key that never joined.
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, carol, 17, 1, 2, 60))), "carol is in another room");
    assert!(dropped(send(&hub, "lan", "key-dave", 77, &pkt(alice, bob, 17, 1, 2, 60))), "dave is nobody's member");
    // Broadcast and multicast, the subnet's too.
    for dst in [Ipv4Addr::BROADCAST, Ipv4Addr::new(10, 88, 255, 255), Ipv4Addr::new(224, 0, 0, 251), Ipv4Addr::new(239, 255, 255, 250)] {
        assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, dst, 17, 1, 2, 60))), "{dst}");
    }
    // Room network, nobody's address: never forwarded, and never "not ours".
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, Ipv4Addr::new(10, 88, 200, 200), 17, 1, 2, 60))));
    // Outside the room network: the internet is not reachable through a room.
    for dst in [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(10, 89, 0, 1), Ipv4Addr::new(192, 168, 1, 1)] {
        assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, dst, 6, 1, 2, 60))), "{dst} must not leave through a room");
    }
    // To itself, too big for the MTU, not IPv4, malformed.
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, alice, 17, 1, 2, 60))));
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, bob, 17, 1, 2, ROOM_MTU + 1))));
    assert_eq!(send(&hub, "lan", "key-alice", a, &pkt(alice, bob, 17, 1, 2, ROOM_MTU)), Verdict::Delivered, "exactly the MTU passes");
    drain(&mut rx[1]);
    let mut v6 = pkt(alice, bob, 17, 1, 2, 60);
    v6[0] = 0x60;
    assert!(dropped(send(&hub, "lan", "key-alice", a, &v6)));
    let mut short = pkt(alice, bob, 17, 1, 2, 60);
    short[2..4].copy_from_slice(&200u16.to_be_bytes());
    assert!(dropped(send(&hub, "lan", "key-alice", a, &short)));
    assert!(dropped(send(&hub, "lan", "key-alice", a, &[0x45, 0, 0])));
    let mut dead = pkt(alice, bob, 17, 1, 2, 60);
    dead[8] = 0;
    assert!(dropped(send(&hub, "lan", "key-alice", a, &dead)));
    // The destination has left: nothing is held for it.
    hub.leave_live("lan", &key_id("key-bob"), b);
    drain(&mut rx[0]);
    assert!(dropped(send(&hub, "lan", "key-alice", a, &pkt(alice, bob, 17, 1, 2, 60))));
    assert!(drain(&mut rx[0]).is_empty() && drain(&mut rx[1]).is_empty(), "nothing of all this reached a shard");
}

#[test]
fn the_port_filter_is_off_by_default_and_works_when_set() {
    // Off: every protocol and port, ICMP and an odd protocol included.
    let (hub, mut rx, a, _) = two_in_lan();
    let (alice, bob) = (addr_of(&hub, "lan", "alice"), addr_of(&hub, "lan", "bob"));
    let mut gre = pkt(alice, bob, 47, 0, 0, 60);
    gre[9] = 47;
    for p in [pkt(alice, bob, 6, 1, 2, 60), pkt(alice, bob, 17, 1, 2, 60), pkt(alice, bob, 1, 0, 0, 60), gre] {
        assert_eq!(send(&hub, "lan", "key-alice", a, &p), Verdict::Delivered);
    }
    drain(&mut rx[1]);

    // On: tcp/25565, udp/34197.
    let mut cfg = config();
    cfg.list[0].ports = vec!["tcp/25565".into(), "udp/34197".into()];
    hub.apply(&cfg, &keys()).unwrap();
    for r in rx.iter_mut() {
        drain(r);
    }
    let ok = |p: Vec<u8>| send(&hub, "lan", "key-alice", a, &p) == Verdict::Delivered;
    assert!(ok(pkt(alice, bob, 6, 50000, 25565, 60)), "to the listed tcp port");
    assert!(ok(pkt(alice, bob, 17, 50000, 34197, 60)), "to the listed udp port");
    assert!(ok(pkt(alice, bob, 6, 25565, 50000, 60)), "the answer of the listed service: its port is the source");
    assert!(!ok(pkt(alice, bob, 6, 50000, 25566, 60)), "another tcp port");
    assert!(!ok(pkt(alice, bob, 17, 50000, 25565, 60)), "the port is listed for tcp, not udp");
    assert!(!ok(pkt(alice, bob, 1, 0, 0, 60)), "icmp is not listed");
    let mut frag = pkt(alice, bob, 6, 1, 25565, 60);
    frag[6] = 0x20;
    assert!(!ok(frag), "a fragment cannot be checked");
    cfg.list[0].ports.push("icmp".into());
    hub.apply(&cfg, &keys()).unwrap();
    assert!(ok(pkt(alice, bob, 1, 0, 0, 60)), "icmp once listed");
}

#[test]
fn the_room_network_is_closed_while_rooms_exist() {
    let (hub, _rx) = hub_with(&config(), 1);
    assert!(hub.is_enabled());
    assert_eq!(hub.closed_network(), Some((Ipv4Addr::new(10, 88, 0, 0), 16)));
    assert!(hub.in_network(Ipv4Addr::new(10, 88, 3, 3)) && !hub.in_network(Ipv4Addr::new(10, 89, 3, 3)));
    // The policy that every connection out of the server is asked.
    let policy = crate::target_policy::TargetPolicy { local_access: true, loopback_ports: vec![], closed_networks: hub.closed_network().into_iter().collect() };
    assert!(!policy.allows("10.88.3.4:34197".parse().unwrap()));
    assert!(policy.allows("93.184.216.34:443".parse().unwrap()));
    let (off, _rx) = hub_with(&RoomsConfig::default(), 1);
    assert!(!off.is_enabled());
}

#[test]
fn only_members_join_and_they_are_told_about_the_room() {
    let (hub, mut rx) = hub_with(&config(), 2);
    // A stranger and a missing room get one and the same answer.
    let stranger = hub.join_blocking("key-carol", "lan", None, "Carol", at(0, 9, 1), None).unwrap_err();
    let missing = hub.join_blocking("key-carol", "nope", None, "Carol", at(0, 9, 1), None).unwrap_err();
    assert_eq!((stranger.code, &stranger.message), (missing.code, &missing.message));
    assert!(drain(&mut rx[0]).is_empty() && drain(&mut rx[1]).is_empty());

    hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 1, 1), Some(7)).unwrap();
    let hello = docs(&drain(&mut rx[0]));
    assert_eq!(hello.len(), 1);
    assert_eq!(hello[0]["ev"], "joined");
    assert_eq!((hello[0]["id"].as_u64(), hello[0]["room"].as_str(), hello[0]["me"].as_str()), (Some(7), Some("lan"), Some("Alice")));
    assert_eq!(hello[0]["addr"], addr_of(&hub, "lan", "alice").to_string());
    assert_eq!((hello[0]["prefix"].as_u64(), hello[0]["mtu"].as_u64()), (Some(16), Some(ROOM_MTU as u64)));
    assert_eq!(hello[0]["members"].as_array().unwrap().len(), 2);
    // Members see display names and addresses, nothing that identifies a key.
    let text = hello[0].to_string();
    assert!(!text.contains("key-") && !text.contains("sub-") && !text.contains(&key_id("key-bob")), "{text}");

    hub.join_blocking("key-bob", "lan", None, "Bob", at(1, 2, 1), None).unwrap();
    let alice = docs(&drain(&mut rx[0]));
    assert_eq!((alice[0]["ev"].as_str(), alice[0]["name"].as_str(), alice[0]["online"].as_bool()), (Some("peer"), Some("Bob"), Some(true)));
    let token = hub.lock().live[&("lan".to_string(), key_id("key-bob"))].token;
    hub.leave_live("lan", &key_id("key-bob"), token);
    let alice = docs(&drain(&mut rx[0]));
    assert_eq!(alice[0]["online"].as_bool(), Some(false));
    // A stale token (he had joined again) changes nothing.
    hub.leave_live("lan", &key_id("key-alice"), token + 100);
    assert!(hub.snapshot()[0].members.iter().any(|m| m.name == "Alice" && m.online));
}

#[test]
fn a_join_without_a_valid_display_name_is_refused_and_names_are_unique_in_a_room() {
    let (hub, mut rx) = hub_with(&config(), 1);
    let long = "x".repeat(NICK_MAX + 1);
    for nick in ["", "   ", long.as_str(), "bad/name", "a<b", "tab\there"] {
        let e = hub.join_blocking("key-alice", "lan", None, nick, at(0, 1, 1), None).unwrap_err();
        assert_eq!(e.code, "bad_nick", "{nick:?}");
    }
    assert!(drain(&mut rx[0]).is_empty());
    assert!(hub.snapshot()[0].members.iter().all(|m| !m.online));
    // The key's user name is never what is shown instead.
    hub.join_blocking("key-alice", "lan", None, "  Ally  ", at(0, 1, 1), None).unwrap();
    let names: Vec<String> = hub.snapshot()[0].members.iter().map(|m| m.name.clone()).collect();
    assert!(names.contains(&"Ally".to_string()), "trimmed: {names:?}");
    assert!(!names.contains(&"alice".to_string()));
    // Another member may not take it, in any case.
    let e = hub.join_blocking("key-bob", "lan", None, "ally", at(0, 2, 1), None).unwrap_err();
    assert_eq!(e.code, "nick_taken");
    hub.join_blocking("key-bob", "lan", None, "Bob", at(0, 2, 1), None).unwrap();
    // A name may be used in another room.
    hub.join_blocking("key-carol", "other", None, "Ally", at(0, 3, 1), None).unwrap();
    assert!(valid_nick("Игрок 1") && valid_nick("a-b_c") && !valid_nick(" a") && !valid_nick("a "));
}

#[test]
fn a_reload_removes_members_and_tells_the_rest() {
    let (hub, mut rx, _, _) = two_in_lan();
    let mut cfg = config();
    cfg.list[0].members = vec!["alice".into()];
    hub.apply(&cfg, &keys()).unwrap();
    let bob = drain(&mut rx[1]);
    assert!(matches!(&bob[..], [(2, 1, RelayMessage::RoomEvent { .. }, true)]), "{bob:?}");
    assert!(docs(&bob)[0]["message"].as_str().unwrap().contains("no longer a member"));
    let alice = docs(&drain(&mut rx[0]));
    assert!(alice.iter().any(|d| d["ev"] == "joined" && d["members"].as_array().unwrap().len() == 1));
    // A section that does not parse leaves the rooms as they were.
    let before = hub.snapshot().len();
    assert!(hub.apply_section(Some(&json!({ "subnet": "1.2.3.0/24" })), &keys()).is_err());
    assert_eq!(hub.snapshot().len(), before);
    // No section: no rooms, and the network is nobody's again.
    hub.apply_section(None, &keys()).unwrap();
    assert!(!hub.is_enabled());
    assert!(matches!(&drain(&mut rx[0])[..], [(1, 1, RelayMessage::RoomEvent { .. }, true)]));
}

#[test]
fn a_link_goes_offline_when_dropped() {
    let (hub, mut rx) = hub_with(&config(), 1);
    let hub = Arc::new(hub);
    hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 1, 1), None).unwrap();
    let token = hub.join_blocking("key-bob", "lan", None, "Bob", at(0, 2, 1), None).unwrap();
    drain(&mut rx[0]);
    let link = RoomLink::new(hub.clone(), "LAN", "key-bob", token);
    assert!(hub.snapshot()[0].members.iter().all(|m| m.online));
    drop(link);
    assert!(hub.snapshot()[0].members.iter().any(|m| m.name == "Bob" && !m.online));
    assert!(docs(&drain(&mut rx[0]))[0]["online"] == false);
}

#[test]
fn one_room_at_a_time_per_key() {
    let (hub, _rx) = hub_with(&config(), 1);
    hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 1, 1), None).unwrap();
    let e = hub.join_blocking("key-alice", "other", None, "Alice", at(0, 1, 3), None).unwrap_err();
    assert_eq!(e.code, "busy");
    // The same room again (a reconnect) takes over the stream and ends the old one.
    hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 5, 1), None).unwrap();
}

#[test]
fn rooms_of_the_owner_may_have_a_password_instead_of_members() {
    let mut cfg = config();
    cfg.list.push(RoomConfig {
        name: "Open House".into(),
        members: vec![],
        ports: vec![],
        password: Some(crate::password::hash_with("let me in please", 1000)),
        listed: true,
    });
    let (hub, _rx) = hub_with(&cfg, 1);
    let e = hub.join_blocking("key-dave", "open house", Some("wrong password"), "Dave", at(0, 1, 1), None).unwrap_err();
    assert_eq!(e.code, "wrong_password", "a listed room says so");
    hub.join_blocking("key-dave", "open house", Some("let me in please"), "Dave", at(0, 1, 1), None).unwrap();
    // He is a member now: back without the password.
    let (hub2, _rx2) = hub_with(&cfg, 1);
    assert!(hub2.join_blocking("key-dave", "Open House", None, "Dave", at(0, 1, 1), None).is_err());
    // The list shows it with the lock, and where dave is.
    let list = hub.list("key-dave").unwrap();
    let rooms = list["rooms"].as_array().unwrap();
    let r = rooms.iter().find(|r| r["name"] == "Open House").unwrap();
    assert_eq!((r["password"].as_bool(), r["mine"].as_bool(), r["members"].as_u64()), (Some(true), Some(true), Some(1)));
    // Rooms by member list only are not listed for a stranger.
    assert!(!hub.list("key-erin").unwrap()["rooms"].as_array().unwrap().iter().any(|r| r["name"] == "lan"));
}

// ── Rooms made by users ──────────────────────────────────────────────────────

fn made(hub: &RoomHub, key: &str, name: &str, listed: bool, nick: &str, stream: u32) -> Result<u64, RoomError> {
    hub.create_blocking(key, name, "correct horse battery", listed, nick, at(0, stream, 1), None)
}

#[test]
fn user_rooms_off_refuses_creation_and_says_how_to_find_out() {
    let (hub, _rx) = hub_with(&config(), 1);
    let e = made(&hub, "key-alice", "Mine", true, "Alice", 1).unwrap_err();
    assert_eq!(e.code, "user_rooms_off");
    assert_eq!(hub.info_for("key-dave"), json!({ "available": false }), "dave has nothing here");
    assert_eq!(hub.info_for("key-alice")["available"], true, "alice is in a room of the owner");
    assert_eq!(hub.info_for("key-alice")["user_rooms"], false);
    let (on, _rx) = hub_with(&users_cfg(), 1);
    let info = on.info_for("key-dave");
    assert_eq!((info["available"].as_bool(), info["user_rooms"].as_bool(), info["min_password"].as_u64()), (Some(true), Some(true), Some(8)));
}

#[test]
fn creating_listing_and_joining_a_room() {
    let (hub, mut rx) = hub_with(&users_cfg(), 2);
    made(&hub, "key-alice", "Friday Night", true, "Alice", 1).unwrap();
    let creator = docs(&drain(&mut rx[0]));
    assert_eq!((creator[0]["creator"].as_bool(), creator[0]["has_password"].as_bool(), creator[0]["listed"].as_bool()), (Some(true), Some(true), Some(true)));
    made(&hub, "key-carol", "Quiet Corner", false, "Carol", 2).unwrap();
    // A hidden room is not in a stranger's list; a listed one is, with its count.
    let list = hub.list("key-dave").unwrap();
    let names: Vec<&str> = list["rooms"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Friday Night"]);
    assert_eq!(list["rooms"][0]["members"], 1);
    assert_eq!(list["rooms"][0]["mine"], false);
    // dave joins the listed one by its password, the hidden one by exact name.
    let join = |name: &str, pw: &str, nick: &str, stream: u32, shard: usize| hub.join_blocking("key-dave", name, Some(pw), nick, at(shard, stream, 1), None);
    assert_eq!(join("Friday Night", "wrong wrong wrong", "Dave", 3, 1).unwrap_err().code, "wrong_password");
    join("friday night", "correct horse battery", "Dave", 3, 1).unwrap();
    let news = docs(&drain(&mut rx[0]));
    assert!(news.iter().any(|d| d["ev"] == "peer" && d["name"] == "Dave" && d["online"] == true), "the creator sees him come");
    let me = docs(&drain(&mut rx[1]));
    assert_eq!(me[0]["members"].as_array().unwrap().len(), 2);
    assert_eq!(me[0]["creator"], false);
    // Two rooms' members get different addresses, all in the network.
    assert_ne!(addr_of(&hub, "Friday Night", "Alice"), addr_of(&hub, "Friday Night", "Dave"));
    // Packets pass between them, across shards.
    let (a, d) = (addr_of(&hub, "Friday Night", "Alice"), addr_of(&hub, "Friday Night", "Dave"));
    let tok = hub.lock().live[&("friday night".to_string(), key_id("key-dave"))].token;
    assert_eq!(send(&hub, "Friday Night", "key-dave", tok, &pkt(d, a, 6, 40000, 22, 100)), Verdict::Delivered);
    assert_eq!(packets(&drain(&mut rx[0])).len(), 1);
    // dave is in a room now and may not make or join another at the same time.
    assert_eq!(made(&hub, "key-dave", "Another", true, "Dave", 4).unwrap_err().code, "busy");
    // The list says where he is.
    let list = hub.list("key-dave").unwrap();
    assert!(list["rooms"].as_array().unwrap().iter().any(|r| r["name"] == "Friday Night" && r["mine"] == true));
}

#[test]
fn room_names_and_passwords_are_checked() {
    let (hub, _rx) = hub_with(&users_cfg(), 1);
    let code = |name: &str, pw: &str, nick: &str| hub.create_blocking("key-alice", name, pw, true, nick, at(0, 1, 1), None).unwrap_err().code;
    assert_eq!(code("", "correct horse battery", "A"), "bad_name");
    assert_eq!(code(&"n".repeat(NAME_MAX + 1), "correct horse battery", "A"), "bad_name");
    assert_eq!(code("a/b", "correct horse battery", "A"), "bad_name");
    assert_eq!(code("a.b", "correct horse battery", "A"), "bad_name");
    assert_eq!(code("emoji \u{1F600}", "correct horse battery", "A"), "bad_name");
    assert_eq!(code("fine", "short", "A"), "weak_password");
    assert_eq!(code("fine", "1234567", "A"), "weak_password");
    assert_eq!(code("fine", "correct horse battery", ""), "bad_nick");
    assert!(valid_room_name("Игра 1") && valid_room_name("a-b_c 9") && valid_room_name(&"n".repeat(NAME_MAX)));
    // Case-insensitive unique, also against the owner's rooms.
    let (hub, _rx) = hub_with(&RoomsConfig { list: config().list, ..users_cfg() }, 1);
    hub.create_blocking("key-alice", "Fun", "correct horse battery", true, "A", at(0, 1, 1), None).unwrap();
    let fun = hub.lock().live[&("fun".to_string(), key_id("key-alice"))].token;
    hub.leave_live("fun", &key_id("key-alice"), fun);
    assert_eq!(hub.create_blocking("key-bob", "FUN", "correct horse battery", true, "B", at(0, 2, 1), None).unwrap_err().code, "name_taken");
    assert_eq!(hub.create_blocking("key-bob", "LAN", "correct horse battery", true, "B", at(0, 2, 1), None).unwrap_err().code, "name_taken");
}

#[test]
fn the_password_is_stored_as_a_salted_hash_and_never_echoed() {
    let dir = std::env::temp_dir().join(format!("ostp-rooms-hash-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(STATE_FILE);
    let hub = RoomHub::new(Some(path.clone()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    hub.set_controls(vec![tx]);
    hub.apply(&users_cfg(), &keys()).unwrap();
    let secret = "swordfish-and-onions";
    hub.create_blocking("key-alice", "Vault", secret, true, "Alice", at(0, 1, 1), None).unwrap();
    hub.create_blocking("key-bob", "Vault Two", secret, true, "Bob", at(0, 2, 1), None).unwrap();
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!on_disk.contains(secret), "the password is on disk");
    let hashes: Vec<String> = serde_json::from_str::<Value>(&on_disk).unwrap()["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["password"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(hashes.len(), 2);
    assert!(hashes.iter().all(|h| h.starts_with("pbkdf2-sha256$1000$") && crate::password::verify(secret, h)));
    assert_ne!(hashes[0], hashes[1], "a salt of its own for every room");
    assert!(!on_disk.contains("key-alice"), "no key on disk, only its id");
    // Nothing a client is sent holds the password or its hash.
    let mut everything = String::new();
    for m in drain(&mut rx) {
        if let RelayMessage::RoomEvent { chunk, .. } = m.2 {
            everything.push_str(&String::from_utf8_lossy(&chunk));
        }
    }
    everything.push_str(&hub.list("key-carol").unwrap().to_string());
    everything.push_str(&hub.info_for("key-carol").to_string());
    assert!(!everything.contains(secret) && !everything.contains("pbkdf2"), "{everything}");
    // The owner's view shows no hash either.
    assert!(!serde_json::to_string(&hub.snapshot()).unwrap().contains("pbkdf2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn limits_on_rooms_per_key_members_and_rooms_in_all() {
    let cfg = RoomsConfig { limits: RoomLimits { max_rooms_per_key: 2, max_members: 3, max_rooms: 3, ..fast() }, ..users_cfg() };
    let (hub, _rx) = hub_with(&cfg, 1);
    let mk = |key: &str, name: &str, s: u32| {
        let r = hub.create_blocking(key, name, "correct horse battery", true, "Nick", at(0, s, 1), None);
        if let Ok(t) = r {
            hub.leave_live(&lname(name), &key_id(key), t);
        }
        r
    };
    mk("key-alice", "one", 1).unwrap();
    mk("key-alice", "two", 2).unwrap();
    assert_eq!(mk("key-alice", "three", 3).unwrap_err().code, "too_many_rooms", "a key's rooms");
    mk("key-bob", "bobs", 4).unwrap();
    assert_eq!(mk("key-carol", "four", 5).unwrap_err().code, "server_full", "the server rooms");
    // Members: alice made "one"; bob and carol join; dave finds it full.
    for (k, n) in [("key-bob", "Bob"), ("key-carol", "Carol")] {
        let t = hub.join_blocking(k, "one", Some("correct horse battery"), n, at(0, 20, 1), None).unwrap();
        hub.leave_live("one", &key_id(k), t);
    }
    let e = hub.join_blocking("key-dave", "one", Some("correct horse battery"), "Dave", at(0, 21, 1), None).unwrap_err();
    assert_eq!(e.code, "room_full");
    // Deleting makes room again.
    let t = hub.join_blocking("key-alice", "one", Some("correct horse battery"), "Nick", at(0, 22, 1), None).unwrap();
    hub.delete("key-alice", "one").unwrap();
    let _ = t;
    assert!(mk("key-carol", "four", 6).is_ok());
}

#[test]
fn wrong_passwords_are_rate_limited_with_a_growing_lockout() {
    let (hub, _rx) = hub_with(&users_cfg(), 1);
    made(&hub, "key-alice", "Locked", false, "Alice", 1).unwrap();
    let try_join = |key: &str, now: u64, pw: &str| -> Result<Gate, RoomError> {
        let g = hub.gate_at(key, "Locked", "Nick", now)?;
        if let Gate::Password { hash, listed } = &g {
            if !crate::password::verify(pw, hash) {
                let _ = listed;
                let mut st = hub.lock();
                let limits = st.cfg.limits.clone();
                st.limiter.fail(&format!("k:{}", key_id(key)), now, &limits);
                st.limiter.fail("r:locked", now, &limits);
                return Err(denied());
            }
        }
        Ok(g)
    };
    // Five wrong tries within a minute, then the lockout, even for the right password.
    for i in 0..5 {
        assert_eq!(try_join("key-dave", 1000 + i, "nope nope nope").unwrap_err().code, "denied");
    }
    let e = try_join("key-dave", 1010, "correct horse battery").unwrap_err();
    assert_eq!(e.code, "rate_limited");
    assert!(e.message.contains("wait"));
    // The room is locked for everybody too (a guess spread over many keys).
    assert_eq!(try_join("key-erin", 1010, "correct horse battery").unwrap_err().code, "rate_limited");
    // After the lockout (60 s) it works again; the next lockout is twice as long.
    assert!(try_join("key-erin", 1000 + 4 + 61, "correct horse battery").is_ok());
    for i in 0..5 {
        let _ = try_join("key-dave", 2000 + i, "nope nope nope");
    }
    assert!(try_join("key-dave", 2000 + 4 + 61, "correct horse battery").is_err(), "the second lockout is longer than 60 s");
    assert!(try_join("key-dave", 2000 + 4 + 121, "correct horse battery").is_ok());
}

#[test]
fn a_wrong_password_and_a_missing_hidden_room_look_the_same() {
    let (hub, _rx) = hub_with(&users_cfg(), 1);
    made(&hub, "key-alice", "Hidden Place", false, "Alice", 1).unwrap();
    let wrong = hub.join_blocking("key-dave", "Hidden Place", Some("not the password"), "Dave", at(0, 5, 1), None).unwrap_err();
    let missing = hub.join_blocking("key-erin", "No Such Place", Some("not the password"), "Erin", at(0, 6, 1), None).unwrap_err();
    assert_eq!((wrong.code, &wrong.message), (missing.code, &missing.message));
    // No password at all is the same too.
    let none = hub.join_blocking("key-carol", "Hidden Place", None, "Carol", at(0, 7, 1), None).unwrap_err();
    assert_eq!((none.code, &none.message), (missing.code, &missing.message));
}

#[test]
fn only_the_creator_changes_the_password_removes_members_and_deletes() {
    let (hub, mut rx) = hub_with(&users_cfg(), 1);
    made(&hub, "key-alice", "Crew", true, "Alice", 1).unwrap();
    hub.join_blocking("key-bob", "Crew", Some("correct horse battery"), "Bob", at(0, 2, 1), None).unwrap();
    drain(&mut rx[0]);
    let bob = addr_of(&hub, "Crew", "Bob").to_string();
    let alice = addr_of(&hub, "Crew", "Alice").to_string();
    for (what, r) in [
        ("passwd", hub.passwd_blocking("key-bob", "Crew", "another long one")),
        ("kick", hub.kick("key-bob", "Crew", &alice)),
        ("delete", hub.delete("key-bob", "Crew")),
        ("passwd by a stranger", hub.passwd_blocking("key-dave", "Crew", "another long one")),
        ("delete by a stranger", hub.delete("key-dave", "Crew")),
    ] {
        assert_eq!(r.unwrap_err().code, "not_creator", "{what}");
    }
    assert_eq!(hub.snapshot()[0].members.len(), 2);
    // The creator may.
    assert_eq!(hub.passwd_blocking("key-alice", "Crew", "short").unwrap_err().code, "weak_password");
    hub.passwd_blocking("key-alice", "Crew", "another long one").unwrap();
    assert_eq!(hub.join_blocking("key-carol", "Crew", Some("correct horse battery"), "Carol", at(0, 3, 1), None).unwrap_err().code, "wrong_password", "the old password is gone");
    hub.join_blocking("key-carol", "Crew", Some("another long one"), "Carol", at(0, 3, 1), None).unwrap();
    drain(&mut rx[0]);
    assert_eq!(hub.kick("key-alice", "Crew", &alice).unwrap_err().code, "bad_request", "not herself");
    hub.kick("key-alice", "Crew", &bob).unwrap();
    let told = drain(&mut rx[0]);
    assert!(told.iter().any(|(s, _, m, end)| *s == 2 && *end && matches!(m, RelayMessage::RoomEvent { .. })), "bob is told and his stream closed");
    assert!(docs(&told).iter().any(|d| d["ev"] == "joined" && d["members"].as_array().unwrap().len() == 2), "the rest see the room as it is");
    assert_eq!(hub.snapshot()[0].members.len(), 2);
    // He may come back with the password.
    hub.join_blocking("key-bob", "Crew", Some("another long one"), "Bob", at(0, 8, 1), None).unwrap();
    drain(&mut rx[0]);
    hub.delete("key-alice", "Crew").unwrap();
    let told = drain(&mut rx[0]);
    assert!(told.iter().filter(|(_, _, _, end)| *end).count() >= 3, "everybody in it is told and closed: {told:?}");
    assert!(hub.snapshot().is_empty());
    assert_eq!(hub.join_blocking("key-bob", "Crew", Some("another long one"), "Bob", at(0, 9, 1), None).unwrap_err().code, "denied");
}

#[test]
fn leaving_for_good_passes_the_room_on_and_the_creator_role_moves() {
    let (hub, mut rx) = hub_with(&users_cfg(), 1);
    made(&hub, "key-alice", "Crew", true, "Alice", 1).unwrap();
    hub.join_blocking("key-bob", "Crew", Some("correct horse battery"), "Bob", at(0, 2, 1), None).unwrap();
    drain(&mut rx[0]);
    hub.leave("key-alice", "Crew").unwrap();
    assert_eq!(hub.leave("key-alice", "Crew").unwrap_err().code, "not_member");
    assert!(hub.snapshot()[0].members.iter().all(|m| m.name == "Bob"));
    // Bob is the creator now and may delete.
    hub.delete("key-bob", "Crew").unwrap();
}

#[test]
fn the_owner_lists_everything_and_deletes_any_room() {
    let (hub, mut rx) = hub_with(&RoomsConfig { list: config().list, ..users_cfg() }, 1);
    made(&hub, "key-dave", "Secret Club", false, "Dave", 1).unwrap();
    let names: Vec<String> = hub.snapshot().iter().map(|r| format!("{}:{}", r.origin, r.name)).collect();
    assert_eq!(names, ["config:lan", "config:other", "user:Secret Club"], "hidden and user rooms are in the owner's list");
    assert!(hub.admin_delete("lan").unwrap_err().contains("config"));
    drain(&mut rx[0]);
    hub.admin_delete("secret club").unwrap();
    let told = drain(&mut rx[0]);
    assert!(told.iter().any(|(_, _, _, end)| *end));
    assert!(docs(&told)[0]["message"].as_str().unwrap().contains("owner"));
    assert!(hub.admin_delete("secret club").is_err());
}

#[test]
fn turning_user_rooms_off_tells_the_members_and_removes_the_rooms() {
    let dir = std::env::temp_dir().join(format!("ostp-rooms-off-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(STATE_FILE);
    let hub = RoomHub::new(Some(path.clone()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    hub.set_controls(vec![tx]);
    hub.apply(&RoomsConfig { list: config().list, ..users_cfg() }, &keys()).unwrap();
    made(&hub, "key-dave", "Temp", true, "Dave", 1).unwrap();
    hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 2, 1), None).unwrap();
    drain(&mut rx);
    hub.apply(&config(), &keys()).unwrap();
    let told = drain(&mut rx);
    let dave: Vec<_> = told.iter().filter(|(s, ..)| *s == 1).cloned().collect();
    assert!(dave.iter().any(|(_, _, _, end)| *end) && docs(&dave)[0]["message"].as_str().unwrap().contains("turned off"));
    assert!(told.iter().filter(|t| t.0 == 2).all(|t| !t.3), "the owner room stays");
    assert!(hub.snapshot().iter().all(|r| r.origin == "config"));
    assert_eq!(made(&hub, "key-dave", "Temp", true, "Dave", 3).unwrap_err().code, "user_rooms_off");
    assert!(!std::fs::read_to_string(&path).unwrap().contains("Temp"), "gone from the state file too");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rooms_idle_for_the_ttl_are_deleted() {
    let (hub, mut rx) = hub_with(&users_cfg(), 1);
    let t = made(&hub, "key-alice", "Old", true, "Alice", 1).unwrap();
    made(&hub, "key-bob", "Busy", true, "Bob", 2).unwrap();
    hub.leave_live("old", &key_id("key-alice"), t);
    drain(&mut rx[0]);
    let now = now_secs();
    assert_eq!(hub.sweep_at(now + 23 * 3600), 0, "not yet");
    assert_eq!(hub.sweep_at(now + 24 * 3600 + 5), 1, "Old: nobody connected for 24 h; Busy has a member online");
    let names: Vec<String> = hub.snapshot().iter().map(|r| r.name.clone()).collect();
    assert_eq!(names, ["Busy"]);
    // The owner's rooms are never swept.
    let (hub, _rx) = hub_with(&config(), 1);
    assert_eq!(hub.sweep_at(now + 1000 * 3600), 0);
}

#[test]
fn rooms_of_users_survive_a_restart_with_their_members_and_addresses() {
    let dir = std::env::temp_dir().join(format!("ostp-rooms-store-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(STATE_FILE);
    let cfg = RoomsConfig {
        list: vec![RoomConfig {
            name: "Pub".into(),
            members: vec![],
            ports: vec![],
            password: Some(crate::password::hash_with("pub password!", 1000)),
            listed: true,
        }],
        ..users_cfg()
    };
    let (alice, bob, pubdave);
    {
        let hub = RoomHub::new(Some(path.clone()));
        hub.apply(&cfg, &keys()).unwrap();
        made(&hub, "key-alice", "Persist Me", true, "Alice", 1).unwrap();
        hub.join_blocking("key-bob", "Persist Me", Some("correct horse battery"), "Bob", at(0, 2, 1), None).unwrap();
        hub.join_blocking("key-dave", "Pub", Some("pub password!"), "Dave", at(0, 3, 1), None).unwrap();
        alice = addr_of(&hub, "Persist Me", "Alice");
        bob = addr_of(&hub, "Persist Me", "Bob");
        pubdave = addr_of(&hub, "Pub", "Dave");
    }
    let hub = RoomHub::new(Some(path.clone()));
    hub.apply(&cfg, &keys()).unwrap();
    let view = hub.snapshot();
    let room = view.iter().find(|r| r.name == "Persist Me").expect("the room is back");
    assert_eq!((room.origin, room.listed, room.has_password, room.members.len()), ("user", true, true, 2));
    assert_eq!(addr_of(&hub, "Persist Me", "Alice"), alice);
    assert_eq!(addr_of(&hub, "Persist Me", "Bob"), bob);
    assert_eq!(addr_of(&hub, "Pub", "Dave"), pubdave, "a member of the owner's room who joined with the password");
    assert!(room.members.iter().all(|m| !m.online), "nobody is connected after a restart");
    // A member is back without the password; a stranger still needs it.
    hub.join_blocking("key-bob", "Persist Me", None, "Bob", at(0, 4, 1), None).unwrap();
    assert_eq!(hub.join_blocking("key-erin", "Persist Me", None, "Erin", at(0, 5, 1), None).unwrap_err().code, "wrong_password");
    hub.join_blocking("key-erin", "Persist Me", Some("correct horse battery"), "Erin", at(0, 5, 1), None).unwrap();
    // The creator is still the creator.
    hub.delete("key-alice", "Persist Me").unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_banned_key_can_do_nothing_with_rooms_and_a_live_ban_removes_the_member() {
    let mut cfg = RoomsConfig { list: config().list, ..users_cfg() };
    let (hub, mut rx) = hub_with(&cfg, 2);
    made(&hub, "key-carol", "Public", true, "Carol", 1).unwrap();
    let t = hub.join_blocking("key-dave", "Public", Some("correct horse battery"), "Dave", at(1, 2, 1), None).unwrap();
    hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 3, 1), None).unwrap();
    hub.join_blocking("key-bob", "lan", None, "Bob", at(1, 4, 1), None).unwrap();
    for r in rx.iter_mut() {
        drain(r);
    }
    // The ban is applied live (a hot reload): bob (a member of the owner's room)
    // and dave (in a room of a user) are removed.
    cfg.banned = vec!["sub-bob".into(), "dave".into()];
    hub.apply(&cfg, &keys()).unwrap();
    let told_shard1 = drain(&mut rx[1]);
    let ended: Vec<u32> = told_shard1.iter().filter(|(_, _, _, end)| *end).map(|(s, ..)| *s).collect();
    assert!(ended.contains(&2) && ended.contains(&4), "both are told and closed: {told_shard1:?}");
    assert!(docs(&told_shard1).iter().any(|d| d["message"].as_str() == Some("rooms are disabled for this key")));
    // The others see them leave.
    let alice = docs(&drain(&mut rx[0]));
    assert!(alice.iter().any(|d| d["ev"] == "joined" && d["members"].as_array().unwrap().iter().any(|m| m["name"] == "Bob" && m["online"] == false)));
    let snapshot = hub.snapshot();
    assert!(snapshot.iter().find(|r| r.name == "Public").unwrap().members.iter().all(|m| m.name != "Dave"), "a member by password is removed");
    // Nothing works for them: create, join, list; the rooms do not exist for them.
    for key in ["key-bob", "key-dave"] {
        assert_eq!(hub.list(key).unwrap_err().code, "rooms_disabled");
        assert_eq!(hub.gate(key, "lan", "Nick").unwrap_err().code, "rooms_disabled");
        assert_eq!(hub.check_create(key, "Mine", "correct horse battery", "Nick").unwrap_err().code, "rooms_disabled");
        assert_eq!(hub.info_for(key), json!({ "available": false }), "the button is not shown");
    }
    assert_eq!(hub.list("key-bob").unwrap_err().message, "rooms are disabled for this key");
    // Its old stream's packets are dropped, too.
    let bob_addr = addr_of(&hub, "lan", "bob");
    assert!(matches!(send(&hub, "lan", "key-bob", 1, &pkt(bob_addr, addr_of(&hub, "lan", "alice"), 17, 1, 2, 60)), Verdict::Dropped(_)));
    let _ = t;
    // Unbanned, bob is a member of the owner's room again.
    cfg.banned.clear();
    hub.apply(&cfg, &keys()).unwrap();
    assert!(hub.list("key-bob").is_ok());
    hub.join_blocking("key-bob", "lan", None, "Bob", at(1, 5, 1), None).unwrap();
    // An entry that names nobody is reported, not fatal.
    cfg.banned = vec!["ghost".into()];
    assert!(hub.apply(&cfg, &keys()).unwrap().iter().any(|w| w.contains("ghost")));
}

#[test]
fn a_member_has_a_rate_limit_for_its_room_traffic() {
    let cfg = RoomsConfig { list: config().list, limits: RoomLimits { packets_per_second: 10, bytes_per_second: 1 << 20, ..fast() }, ..RoomsConfig::default() };
    let (hub, _rx) = hub_with(&cfg, 1);
    let a = hub.join_blocking("key-alice", "lan", None, "Alice", at(0, 1, 1), None).unwrap();
    hub.join_blocking("key-bob", "lan", None, "Bob", at(0, 2, 1), None).unwrap();
    let (alice, bob) = (addr_of(&hub, "lan", "alice"), addr_of(&hub, "lan", "bob"));
    let p = pkt(alice, bob, 17, 1, 2, 100);
    let now = Instant::now();
    let passed = (0..30).filter(|_| hub.forward_at("lan", &key_id("key-alice"), a, &p, now) == Verdict::Delivered).count();
    assert_eq!(passed, 10, "a burst of one second's worth");
    assert!(matches!(hub.forward_at("lan", &key_id("key-alice"), a, &p, now), Verdict::Dropped(why) if why.contains("rate")));
    assert_eq!(hub.forward_at("lan", &key_id("key-alice"), a, &p, now + std::time::Duration::from_secs(1)), Verdict::Delivered, "and refills");
    // Bytes count too.
    let cfg = RoomsConfig { limits: RoomLimits { packets_per_second: 1000, bytes_per_second: 2048, ..fast() }, ..cfg };
    hub.apply(&cfg, &keys()).unwrap();
    let big = pkt(alice, bob, 17, 1, 2, 1000);
    let t0 = now + std::time::Duration::from_secs(60);
    let passed = (0..10).filter(|_| hub.forward_at("lan", &key_id("key-alice"), a, &big, t0) == Verdict::Delivered).count();
    assert_eq!(passed, 2);
}

#[test]
fn a_full_shard_queue_drops_instead_of_piling_up() {
    let (hub, mut rx, a, _) = two_in_lan();
    let (alice, bob) = (addr_of(&hub, "lan", "alice"), addr_of(&hub, "lan", "bob"));
    let p = pkt(alice, bob, 17, 1, 2, 60);
    let mut delivered = 0;
    let now = Instant::now();
    for i in 0..MAX_PENDING * 2 {
        // A new second for each batch of 2000, so the member's own limit is not what stops it.
        let when = now + std::time::Duration::from_secs((i / 1000) as u64 * 2);
        if hub.forward_at("lan", &key_id("key-alice"), a, &p, when) == Verdict::Delivered {
            delivered += 1;
        }
    }
    assert_eq!(delivered, MAX_PENDING);
    drain(&mut rx[1]);
    assert_eq!(hub.forward_at("lan", &key_id("key-alice"), a, &p, now + std::time::Duration::from_secs(100)), Verdict::Delivered);
}

#[test]
fn the_cli_requests_file_deletes_rooms_of_users() {
    let (hub, _rx) = hub_with(&users_cfg(), 1);
    made(&hub, "key-alice", "Doomed", true, "Alice", 1).unwrap();
    let dir = std::env::temp_dir().join(format!("ostp-rooms-req-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(REQUESTS_FILE);
    std::fs::write(&path, "{\"op\":\"delete\",\"room\":\"doomed\"}\nnot json\n{\"op\":\"delete\",\"room\":\"nope\"}\n").unwrap();
    let done = hub.run_requests(&path);
    assert_eq!(done.len(), 3);
    assert!(hub.snapshot().is_empty());
    assert!(!path.exists(), "the file is consumed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn logs_hide_room_names_in_strict_mode() {
    let before = ostp_core::logpriv::privacy();
    ostp_core::logpriv::set_privacy(ostp_core::logpriv::Privacy::Strict);
    assert_eq!(shown("Secret Club"), "<room>");
    ostp_core::logpriv::set_privacy(ostp_core::logpriv::Privacy::Normal);
    assert_eq!(shown("Secret Club"), "\"Secret Club\"");
    ostp_core::logpriv::set_privacy(before);
}
