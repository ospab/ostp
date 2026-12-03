use super::*;

/// The active network and the current handle are one per process: tests that
/// join a room run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn client(rooms: &[&str], nick: Option<&str>, tun: bool) -> (RoomClient, RoomRx) {
    RoomClient::new(&rooms.iter().map(|s| s.to_string()).collect::<Vec<_>>(), nick, tun)
}

fn joined_doc(id: Option<u64>, creator: bool) -> String {
    json!({
        "ev": "joined", "id": id, "room": "Crew", "addr": "10.88.1.2", "prefix": 16, "me": "Ann",
        "creator": creator, "listed": true, "has_password": true, "ports": [], "mtu": 1400,
        "members": [
            { "addr": "10.88.1.2", "name": "Ann", "online": true },
            { "addr": "10.88.3.4", "name": "Bob", "online": false },
        ],
    })
    .to_string()
}

fn feed(c: &mut RoomClient, on_room_stream: bool, doc: &str) -> (Vec<Out>, Option<String>) {
    c.on_event(on_room_stream, false, doc.as_bytes())
}

/// A packet (UDP shaped) from `src` to `dst`.
fn ip(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p
}

/// A client that has joined "Crew" as 10.88.1.2.
fn joined(creator: bool) -> (RoomClient, RoomRx, std::sync::mpsc::Receiver<RoomReply>) {
    let (mut c, mut rx) = client(&[], Some("Ann"), true);
    assert!(c.on_features(true).is_empty());
    let reply = c.handle().request(RoomRequest::Join { name: "Crew".into(), password: "correct horse".into() });
    let (id, req) = rx.cmds.try_recv().unwrap();
    let outs = c.on_request(id, req);
    assert_eq!(outs.len(), 1);
    feed(&mut c, true, &joined_doc(Some(id), creator));
    (c, rx, reply)
}

#[test]
fn display_names_are_checked_like_the_servers_do() {
    assert!(valid_nick("Ann") && valid_nick("a-b_c 9") && valid_nick("Игрок 1") && valid_nick(&"n".repeat(NICK_MAX)));
    assert!(!valid_nick("") && !valid_nick(" a") && !valid_nick("a ") && !valid_nick("a/b") && !valid_nick(&"n".repeat(NICK_MAX + 1)));
}

#[test]
fn nothing_is_joined_unless_asked_and_a_request_that_cannot_work_is_refused_at_once() {
    let _s = one_at_a_time();
    // No display name: refused, and nothing reaches the server.
    let (c, mut rx) = client(&[], None, true);
    c.handle().inner().st.supported = true;
    let r = c.handle().request(RoomRequest::Join { name: "x".into(), password: "pw".into() }).try_recv().unwrap();
    assert_eq!((r.ok, r.code.as_str()), (false, "nick_required"));
    assert!(rx.cmds.try_recv().is_err());
    // The display name is validated and trimmed when it is set.
    assert!(c.handle().set_nick("  ").is_err());
    assert!(c.handle().set_nick("a/b").is_err());
    assert_eq!(c.handle().set_nick("  Ann ").unwrap(), "Ann");
    assert_eq!(c.handle().status().nick.as_deref(), Some("Ann"));
    // Proxy mode: a join is refused locally, in words.
    let (c, mut rx) = client(&[], Some("Ann"), false);
    c.handle().inner().st.supported = true;
    let r = c.handle().request(RoomRequest::Join { name: "x".into(), password: "pw".into() }).try_recv().unwrap();
    assert_eq!(r.code, "needs_tun");
    assert!(r.message.contains("TUN"));
    let r = c.handle().request(RoomRequest::Create { name: "x".into(), password: "pw".into(), listed: true }).try_recv().unwrap();
    assert_eq!(r.code, "needs_tun");
    assert!(rx.cmds.try_recv().is_err());
    // A server without rooms.
    let (c, mut rx) = client(&[], Some("Ann"), true);
    let r = c.handle().request(RoomRequest::List).try_recv().unwrap();
    assert_eq!(r.code, "no_rooms");
    assert!(rx.cmds.try_recv().is_err());
    let (mut c, _) = client(&[], Some("Ann"), true);
    assert!(c.on_features(false).is_empty());
    assert!(!c.handle().status().available);
    // Not connected: a request that got to the bridge is told so.
    let (mut c, mut rx) = client(&[], Some("Ann"), true);
    c.handle().inner().st.supported = true;
    let reply = c.handle().request(RoomRequest::List);
    let (id, req) = rx.cmds.try_recv().unwrap();
    assert!(c.on_request(id, req).is_empty());
    assert_eq!(reply.try_recv().unwrap().code, "not_connected");
    assert!(status().current.is_none(), "nothing is joined");
}

#[test]
fn joining_sends_the_name_the_password_and_the_display_name_and_shows_the_room() {
    let _s = one_at_a_time();
    let (mut c, mut rx) = client(&[], Some("Ann"), true);
    assert!(c.on_features(true).is_empty());
    let reply = c.handle().request(RoomRequest::Join { name: "  Crew ".into(), password: "correct horse".into() });
    let (id, req) = rx.cmds.try_recv().unwrap();
    let outs = c.on_request(id, req);
    let Out::OpenRoomStream(doc) = &outs[0] else { panic!("{outs:?}") };
    assert_eq!(doc["op"], "join");
    assert_eq!((doc["name"].as_str(), doc["password"].as_str(), doc["nick"].as_str()), (Some("Crew"), Some("correct horse"), Some("Ann")));
    assert_eq!(doc["id"].as_u64(), Some(id));
    assert!(c.handle().status().current.unwrap().joining);
    // A second request while one is under way: busy.
    let busy = c.handle().request(RoomRequest::Join { name: "Other".into(), password: "x".into() });
    let (id2, req2) = rx.cmds.try_recv().unwrap();
    c.on_request(id2, req2);
    assert_eq!(busy.try_recv().unwrap().code, "busy");

    let (_, line) = feed(&mut c, true, &joined_doc(Some(id), false));
    assert!(line.unwrap().contains("joined as 10.88.1.2") || ostp_core::logpriv::privacy() != ostp_core::logpriv::Privacy::Debug);
    assert!(reply.try_recv().unwrap().ok);
    let room = c.handle().status().current.unwrap();
    assert!(room.joined && !room.joining && !room.creator);
    assert_eq!((room.address.as_deref(), room.network.as_deref(), room.me.as_deref()), (Some("10.88.1.2"), Some("10.88.0.0/16"), Some("Ann")));
    assert_eq!(room.members.len(), 2);
    assert!(room.has_password && room.listed);
    // News of a member.
    feed(&mut c, true, &json!({ "ev": "peer", "addr": "10.88.3.4", "name": "Bob", "online": true }).to_string());
    feed(&mut c, true, &json!({ "ev": "peer", "addr": "10.88.5.6", "name": "Cy", "online": true }).to_string());
    let room = c.handle().status().current.unwrap();
    assert!(room.members.iter().any(|m| m.name == "Bob" && m.online));
    assert!(room.members.iter().any(|m| m.name == "Cy"));
    // The exclusions must not take the room network out of the tunnel while joined.
    assert!(in_active_network(&"10.88.9.9".parse().unwrap()));
    assert!(!in_active_network(&"10.89.0.1".parse().unwrap()) && !in_active_network(&"::1".parse().unwrap()));
}

#[test]
fn a_refused_join_is_told_in_the_servers_words_and_the_stream_is_closed() {
    let _s = one_at_a_time();
    let (mut c, mut rx) = client(&[], Some("Ann"), true);
    c.on_features(true);
    let reply = c.handle().request(RoomRequest::Join { name: "Crew".into(), password: "wrong".into() });
    let (id, req) = rx.cmds.try_recv().unwrap();
    c.on_request(id, req);
    let (outs, _) = feed(&mut c, true, &json!({ "ev": "result", "id": id, "op": "join", "ok": false, "code": "wrong_password", "message": "the password is wrong" }).to_string());
    assert_eq!(outs, vec![Out::CloseRoomStream]);
    let r = reply.try_recv().unwrap();
    assert_eq!((r.ok, r.code.as_str(), r.message.as_str()), (false, "wrong_password", "the password is wrong"));
    let st = c.handle().status();
    assert!(st.current.is_none());
    assert_eq!(st.problem.unwrap().code, "wrong_password");
    assert!(!in_active_network(&"10.88.9.9".parse().unwrap()));
}

#[test]
fn creating_sends_listed_or_hidden() {
    let _s = one_at_a_time();
    for listed in [true, false] {
        let (mut c, mut rx) = client(&[], Some("Ann"), true);
        c.on_features(true);
        let _ = c.handle().request(RoomRequest::Create { name: "New Room".into(), password: "long enough".into(), listed });
        let (id, req) = rx.cmds.try_recv().unwrap();
        let Out::OpenRoomStream(doc) = &c.on_request(id, req)[0] else { panic!() };
        assert_eq!((doc["op"].as_str(), doc["listed"].as_bool(), doc["name"].as_str()), (Some("create"), Some(listed), Some("New Room")));
    }
}

#[test]
fn leaving_tells_the_server_closes_the_stream_and_releases_the_network() {
    let _s = one_at_a_time();
    let (mut c, mut rx, _) = joined(false);
    assert!(in_active_network(&"10.88.9.9".parse().unwrap()));
    let reply = c.handle().request(RoomRequest::Leave);
    let (id, req) = rx.cmds.try_recv().unwrap();
    let outs = c.on_request(id, req);
    assert!(matches!(&outs[0], Out::RoomStream(d) if d["op"] == "leave" && d["name"] == "Crew"));
    assert_eq!(outs[1], Out::CloseRoomStream);
    assert!(reply.try_recv().unwrap().ok);
    assert!(c.handle().status().current.is_none());
    assert!(!in_active_network(&"10.88.9.9".parse().unwrap()));
    // And it is not joined again by itself after a new connection.
    c.link_lost();
    assert!(c.on_features(true).is_empty());
}

#[test]
fn room_packets_are_diverted_before_the_netstack_and_other_packets_are_not() {
    let _s = one_at_a_time();
    let (c, mut rx, _) = joined(false);
    let h = c.handle();
    // Not joined yet or another network: left to the netstack.
    let to_room = ip([10, 88, 1, 2], [10, 88, 3, 4]);
    let to_internet = ip([10, 88, 1, 2], [93, 184, 216, 34]);
    let to_lan = ip([10, 88, 1, 2], [192, 168, 1, 1]);
    let to_other_net = ip([10, 88, 1, 2], [10, 89, 3, 4]);
    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60;
    assert!(divert(&to_room), "the room's packet is taken");
    assert_eq!(rx.uplink.try_recv().unwrap(), to_room, "and goes to the bridge unchanged");
    for p in [&to_internet, &to_lan, &to_other_net, &v6, &vec![0x45u8, 0, 0]] {
        assert!(!divert(p), "not for the room: the netstack gets it");
        assert!(!h.offer(p));
    }
    assert!(rx.uplink.try_recv().is_err(), "nothing else went to the bridge");
    // Once the room is left nothing is taken.
    drop(c);
    set_active_net(None);
    assert!(!divert(&to_room));
}

#[test]
fn packets_from_the_server_are_written_into_the_tun_only_when_they_are_ours() {
    let _s = one_at_a_time();
    let (c, _rx, _) = joined(false);
    let (tx, mut tun) = mpsc::unbounded_channel();
    c.handle().attach_sink(tx);
    let ours = ip([10, 88, 3, 4], [10, 88, 1, 2]);
    c.packet_from_server(ours.clone());
    assert_eq!(tun.try_recv().unwrap(), ours, "written to the TUN as it came");
    for bad in [
        ip([10, 88, 3, 4], [10, 88, 7, 7]),   // for another address
        ip([8, 8, 8, 8], [10, 88, 1, 2]),     // from outside the room network
        vec![0x60u8; 60],                     // not IPv4
        vec![0x45u8; 5],                      // truncated
    ] {
        c.packet_from_server(bad);
    }
    assert!(tun.try_recv().is_err());
    // After the room ends nothing is written.
    let mut c = c;
    c.link_lost();
    c.packet_from_server(ours);
    assert!(tun.try_recv().is_err());
}

#[test]
fn the_creator_manages_and_others_are_refused_before_the_server_is_asked() {
    let _s = one_at_a_time();
    let (mut c, mut rx, _) = joined(false);
    for req in [RoomRequest::Passwd { password: "another long".into() }, RoomRequest::Kick { address: "10.88.3.4".into() }, RoomRequest::Delete] {
        let reply = c.handle().request(req);
        let (id, req) = rx.cmds.try_recv().unwrap();
        assert!(c.on_request(id, req).is_empty());
        assert_eq!(reply.try_recv().unwrap().code, "not_creator");
    }
    let (mut c, mut rx, _) = joined(true);
    let _ = c.handle().request(RoomRequest::Passwd { password: "another long".into() });
    let (id, req) = rx.cmds.try_recv().unwrap();
    assert!(matches!(&c.on_request(id, req)[0], Out::Control(d) if d["op"] == "passwd" && d["name"] == "Crew" && d["password"] == "another long"));
    let _ = c.handle().request(RoomRequest::Kick { address: "10.88.3.4".into() });
    let (id, req) = rx.cmds.try_recv().unwrap();
    assert!(matches!(&c.on_request(id, req)[0], Out::Control(d) if d["op"] == "kick" && d["addr"] == "10.88.3.4"));
    let _ = c.handle().request(RoomRequest::Delete);
    let (id, req) = rx.cmds.try_recv().unwrap();
    assert!(matches!(&c.on_request(id, req)[0], Out::Control(d) if d["op"] == "delete"));
}

#[test]
fn the_list_and_the_answers_arrive_on_the_control_stream_in_pieces() {
    let _s = one_at_a_time();
    let (mut c, mut rx, _) = joined(false);
    let reply = c.handle().request(RoomRequest::List);
    let (id, req) = rx.cmds.try_recv().unwrap();
    assert!(matches!(&c.on_request(id, req)[0], Out::Control(d) if d["op"] == "list"));
    let doc = json!({
        "ev": "list", "id": id, "user_rooms": true,
        "rooms": [
            { "name": "Crew", "members": 2, "online": 1, "max": 16, "password": true, "mine": true, "creator": false },
            { "name": "Open", "members": 5, "online": 0, "max": 16, "password": false, "mine": false, "creator": false },
        ],
    })
    .to_string();
    let bytes = doc.as_bytes();
    let (a, b) = bytes.split_at(bytes.len() / 2);
    assert!(c.on_event(false, true, a).0.is_empty());
    c.on_event(false, false, b);
    assert!(reply.try_recv().unwrap().ok);
    let list = c.handle().status().list;
    assert_eq!(list.len(), 2);
    assert!(list[0].mine && list[0].password && list[0].members == 2);
    assert_eq!((list[1].name.as_str(), list[1].password, list[1].max), ("Open", false, 16));
    // An answer to a management request.
    let reply = c.handle().request(RoomRequest::Delete);
    let (id, req) = rx.cmds.try_recv().unwrap();
    c.on_request(id, req);
    c.on_event(false, false, json!({ "ev": "result", "id": id, "op": "delete", "ok": false, "code": "not_creator", "message": "nope" }).to_string().as_bytes());
    assert_eq!(reply.try_recv().unwrap().code, "not_creator");
}

#[test]
fn the_server_ending_the_room_is_shown_and_not_joined_again() {
    let _s = one_at_a_time();
    for kick in [true, false] {
        let (mut c, _rx, _) = joined(false);
        let (outs, _) = if kick {
            feed(&mut c, true, &json!({ "ev": "ended", "room": "Crew", "message": "you were removed from the room by its creator" }).to_string())
        } else {
            c.on_stream_closed("the server ended the room stream")
        };
        assert_eq!(outs, vec![Out::CloseRoomStream]);
        let st = c.handle().status();
        assert!(st.current.is_none());
        assert_eq!(st.problem.unwrap().code, "ended");
        assert!(!in_active_network(&"10.88.9.9".parse().unwrap()));
        c.link_lost();
        assert!(c.on_features(true).is_empty(), "it was ended by the server: not joined again");
    }
}

#[test]
fn after_a_reconnect_the_room_is_asked_for_again_without_the_password() {
    let _s = one_at_a_time();
    let (mut c, mut rx, reply) = joined(false);
    assert!(reply.try_recv().unwrap().ok);
    c.link_lost();
    let st = c.handle().status();
    let room = st.current.unwrap();
    assert!(room.joining && !room.joined, "shown as joining");
    assert!(!in_active_network(&"10.88.9.9".parse().unwrap()), "no network while it is not joined");
    // A request that was waiting is told the connection went.
    c.handle().inner().st.supported = true;
    let pending = c.handle().request(RoomRequest::List);
    let _ = rx.cmds.try_recv();
    c.link_lost();
    assert_eq!(pending.try_recv().unwrap().code, "not_connected");
    let outs = c.on_features(true);
    let Out::OpenRoomStream(doc) = &outs[0] else { panic!("{outs:?}") };
    assert_eq!((doc["op"].as_str(), doc["name"].as_str(), doc["nick"].as_str(), doc["password"].as_str()), (Some("join"), Some("Crew"), Some("Ann"), Some("")));
}

#[test]
fn a_room_asked_for_at_start_needs_tun_and_a_display_name() {
    let _s = one_at_a_time();
    let (mut c, _) = client(&["factorio"], Some("Ann"), true);
    let outs = c.on_features(true);
    assert!(matches!(&outs[0], Out::OpenRoomStream(d) if d["name"] == "factorio" && d["nick"] == "Ann"));
    let (mut c, _) = client(&["factorio"], None, true);
    assert!(c.on_features(true).is_empty());
    assert_eq!(c.handle().status().problem.unwrap().code, "nick_required");
    let (mut c, _) = client(&["factorio"], Some("Ann"), false);
    assert!(c.on_features(true).is_empty());
    assert_eq!(c.handle().status().problem.unwrap().code, "needs_tun");
    let (mut c, _) = client(&["factorio"], Some("Ann"), true);
    assert!(c.on_features(false).is_empty());
    assert_eq!(c.handle().status().problem.unwrap().code, "no_rooms");
}
