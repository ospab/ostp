/// Rooms: a private network between members who joined it on the server the
/// app is connected to. The core (ostp-jni) does the work; this is what the
/// Rooms page asks and shows. What the server offers (rooms at all, rooms made
/// by users) is said inside the tunnel, in the server's info, never in the
/// subscription document: the Rooms button exists only while connected to a
/// server whose info says so.
library;

import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'server_info.dart';

/// Where the display name is kept.
const roomNickKey = 'room_nick';

const nickMax = 24;
const nameMax = 32;

final _chars = RegExp(r'^[\p{L}\p{N} _-]+$', unicode: true);

String? _clean(String? v, int max) {
  final s = (v ?? '').trim();
  if (s.isEmpty || s.runes.length > max || !_chars.hasMatch(s)) return null;
  return s;
}

/// A display name: 1 to 24 letters, digits, spaces, - and _, trimmed; null if it is not one.
String? cleanNick(String? v) => _clean(v, nickMax);

/// The name of a room made by a user: the same characters, up to 32.
String? cleanRoomName(String? v) => _clean(v, nameMax);

/// The Rooms button on a subscription's card: only while connected with that
/// subscription's profile, and only when the server's info says this key has rooms.
bool roomsButtonVisible({required bool connected, required String? sessionSubId, required String subId, required ServerInfo? info}) =>
    connected && sessionSubId == subId && info?.rooms?.available == true;

/// The first visit (no name saved) asks for a display name before showing anything else.
bool needsNickPrompt(SharedPreferences prefs) => cleanNick(prefs.getString(roomNickKey)) == null;

class RoomMember {
  final String name, address;
  final bool online;
  const RoomMember({required this.name, required this.address, required this.online});
  String get label => name.isEmpty ? address : name;
}

class CurrentRoom {
  final String name;
  final bool joined, joining, creator, listed, hasPassword, addressApplied;
  final String? address, network, me;
  final List<String> ports;
  final List<RoomMember> members;
  const CurrentRoom({
    required this.name,
    required this.joined,
    required this.joining,
    required this.creator,
    required this.listed,
    required this.hasPassword,
    required this.addressApplied,
    required this.address,
    required this.network,
    required this.me,
    required this.ports,
    required this.members,
  });
}

class RoomListing {
  final String name;
  final int members, online, max;
  final bool password, mine, creator;
  const RoomListing({required this.name, required this.members, required this.online, required this.max, required this.password, required this.mine, required this.creator});

  String get people => max > 0 ? '$members of $max members' : '$members ${members == 1 ? 'member' : 'members'}';
}

class RoomProblem {
  final String code, message;
  const RoomProblem(this.code, this.message);
}

class RoomsState {
  final bool supported, available, userRooms, tun;
  final int minPassword;
  final CurrentRoom? current;
  final List<RoomListing> list;
  final RoomProblem? problem;
  const RoomsState({
    this.supported = false,
    this.available = false,
    this.userRooms = false,
    this.tun = false,
    this.minPassword = 8,
    this.current,
    this.list = const [],
    this.problem,
  });

  /// What the core reports, only known fields of the right type; null when it is not JSON.
  static RoomsState? parse(Object? raw) {
    var v = raw;
    if (v is String) {
      if (v.trim().isEmpty) return null;
      try {
        v = jsonDecode(v);
      } catch (_) {
        return null;
      }
    }
    if (v is! Map) return null;
    String s(Object? x) => x is String ? x : '';
    bool b(Object? x) => x == true;
    int n(Object? x) => x is num && x.isFinite ? x.toInt() : 0;
    CurrentRoom? cur;
    final c = v['current'];
    if (c is Map) {
      cur = CurrentRoom(
        name: s(c['name']),
        joined: b(c['joined']),
        joining: b(c['joining']),
        creator: b(c['creator']),
        listed: b(c['listed']),
        hasPassword: b(c['has_password']),
        addressApplied: b(c['address_applied']),
        address: c['address'] is String ? c['address'] as String : null,
        network: c['network'] is String ? c['network'] as String : null,
        me: c['me'] is String ? c['me'] as String : null,
        ports: c['ports'] is List ? (c['ports'] as List).whereType<String>().toList() : const [],
        members: c['members'] is List
            ? (c['members'] as List)
                .whereType<Map>()
                .map((m) => RoomMember(name: s(m['name']), address: s(m['address']), online: b(m['online'])))
                .toList()
            : const [],
      );
    }
    final p = v['problem'];
    return RoomsState(
      supported: b(v['supported']),
      available: b(v['available']),
      userRooms: b(v['user_rooms']),
      tun: b(v['tun']),
      minPassword: n(v['min_password']) > 0 ? n(v['min_password']) : 8,
      current: cur,
      list: v['list'] is List
          ? (v['list'] as List)
              .whereType<Map>()
              .map((r) => RoomListing(
                    name: s(r['name']),
                    members: n(r['members']),
                    online: n(r['online']),
                    max: n(r['max']),
                    password: b(r['password']),
                    mine: b(r['mine']),
                    creator: b(r['creator']),
                  ))
              .toList()
          : const [],
      problem: p is Map ? RoomProblem(s(p['code']), s(p['message'])) : null,
    );
  }
}

/// What the page shows: 'not-connected', 'needs-tun', 'unavailable', 'room' or 'lobby'.
String roomsView({required RoomsState? state, required bool connected}) {
  if (!connected || state == null) return 'not-connected';
  if (!state.tun) return 'needs-tun';
  if (state.current != null) return 'room';
  if (!state.available) return 'unavailable';
  return 'lobby';
}

class RoomReply {
  final bool ok;
  final String code, message;
  const RoomReply({required this.ok, this.code = '', this.message = ''});

  static RoomReply parse(Object? raw) {
    try {
      final v = raw is String ? jsonDecode(raw) : raw;
      if (v is Map) {
        return RoomReply(ok: v['ok'] == true, code: v['code'] is String ? v['code'] as String : '', message: v['message'] is String ? v['message'] as String : '');
      }
    } catch (_) {}
    return const RoomReply(ok: false, code: 'error', message: 'The core gave no answer.');
  }
}

const _words = {
  'needs_tun': 'Rooms work in TUN mode only. Reconnect with the VPN interface.',
  'no_rooms': 'This server has no rooms.',
  'rooms_disabled': 'Rooms are disabled for your key on this server.',
  'nick_required': 'Choose a display name first.',
  'wrong_password': 'Wrong password.',
  'denied': 'There is no such room, or the password is wrong.',
  'rate_limited': 'Too many wrong tries. Wait a little and try again.',
  'bad_name': 'A room name is 1 to 32 letters, digits, spaces, - and _.',
  'bad_nick': 'A display name is 1 to 24 letters, digits, spaces, - and _.',
  'nick_taken': 'Someone in this room has this display name. Choose another.',
  'weak_password': 'The password is too short.',
  'name_taken': 'A room with this name exists. Choose another name.',
  'too_many_rooms': 'You cannot make more rooms. Delete one first.',
  'server_full': 'This server has as many rooms as it allows.',
  'room_full': 'The room is full.',
  'busy': 'You are in a room. Leave it first.',
  'not_creator': 'Only the creator of a room may do this.',
  'not_member': 'You are not in this room.',
  'user_rooms_off': 'This server does not allow rooms made by users.',
  'needs_v6': 'Rooms need a connection with the server key (protocol v6). Use a link that has the key.',
  'not_connected': 'Not connected to a server.',
  'timeout': 'The server did not answer.',
};

/// An error in words: the server's own sentence when it tells more, else ours.
String roomErrorText(RoomReply r) {
  if (r.ok) return '';
  if ((r.code == 'rate_limited' || r.code == 'weak_password') && r.message.isNotEmpty) return r.message;
  return _words[r.code] ?? (r.message.isNotEmpty ? r.message : 'The request failed.');
}

/// The running core's rooms, over the same channel as everything else.
class RoomsCore {
  static MethodChannel channel = const MethodChannel('com.ospab.ostp/vpn');

  /// What the core reports now, or null (no tunnel, an older core).
  static Future<RoomsState?> state() async {
    try {
      final raw = await channel.invokeMethod<String>('roomsState').timeout(const Duration(seconds: 5));
      return RoomsState.parse(raw);
    } catch (_) {
      return null;
    }
  }

  /// A request: `{op: list | join | create | leave | passwd | kick | delete, ...}`.
  static Future<RoomReply> request(Map<String, dynamic> req) async {
    try {
      final raw = await channel
          .invokeMethod<String>('roomsRequest', {'requestJson': jsonEncode(req)})
          .timeout(const Duration(seconds: 35));
      return RoomReply.parse(raw);
    } catch (_) {
      return const RoomReply(ok: false, code: 'timeout', message: 'The server did not answer.');
    }
  }

  /// Gives the core the display name; null when accepted, else why not.
  static Future<String?> setNick(String nick) async {
    try {
      final r = await channel.invokeMethod<String>('roomsSetNick', {'nick': nick}).timeout(const Duration(seconds: 5));
      return (r == null || r.isEmpty) ? null : r;
    } catch (_) {
      return null; // no tunnel yet: it is given at the next start
    }
  }
}
