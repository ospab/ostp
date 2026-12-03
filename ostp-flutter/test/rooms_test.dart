import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:ostp_client/models/rooms.dart';
import 'package:ostp_client/models/server_info.dart';
import 'package:ostp_client/ui/rooms_screen.dart';

Map<String, dynamic> _state({bool available = true, bool tun = true, bool userRooms = true, Map<String, dynamic>? current, List<Map<String, dynamic>>? list}) => {
      'supported': true,
      'available': available,
      'user_rooms': userRooms,
      'min_password': 8,
      'tun': tun,
      'current': current,
      'list': list ??
          [
            {'name': 'Friday Night', 'members': 2, 'online': 1, 'max': 16, 'password': true, 'mine': false, 'creator': false},
            {'name': 'Open House', 'members': 1, 'online': 0, 'max': 16, 'password': false, 'mine': false, 'creator': false},
          ],
    };

Map<String, dynamic> _room({bool creator = false}) => {
      'name': 'Crew', 'joined': true, 'joining': false, 'address': '10.88.1.2', 'network': '10.88.0.0/16', 'me': 'Ann',
      'creator': creator, 'listed': true, 'has_password': true, 'ports': <String>[], 'address_applied': true,
      'members': [
        {'name': 'Ann', 'address': '10.88.1.2', 'online': true},
        {'name': 'Bob', 'address': '10.88.3.4', 'online': false},
      ],
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final requests = <Map<String, dynamic>>[];
  String? stateJson;
  final nicks = <String>[];

  setUp(() {
    requests.clear();
    nicks.clear();
    stateJson = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(const MethodChannel('com.ospab.ostp/vpn'), (call) async {
      switch (call.method) {
        case 'roomsState':
          return stateJson ?? '';
        case 'roomsRequest':
          requests.add(jsonDecode((call.arguments as Map)['requestJson'] as String) as Map<String, dynamic>);
          return jsonEncode({'ok': true});
        case 'roomsSetNick':
          nicks.add((call.arguments as Map)['nick'] as String);
          return '';
      }
      return null;
    });
  });

  Future<SharedPreferences> prefs([Map<String, Object> values = const {}]) async {
    SharedPreferences.setMockInitialValues(values);
    return SharedPreferences.getInstance();
  }

  Future<void> open(WidgetTester tester, SharedPreferences p) async {
    tester.view.physicalSize = const Size(360 * 3, 1800 * 3);
    tester.view.devicePixelRatio = 3;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(theme: ThemeData.dark(useMaterial3: true), home: RoomsScreen(prefs: p)));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 50));
  }

  /// The page is left, so its timer goes (a pending timer fails the test).
  Future<void> close(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox());
  }

  test('a display name is 1 to 24 letters, digits, spaces, - and _, trimmed', () {
    expect(cleanNick('  Ann  '), 'Ann');
    expect(cleanNick('Игрок 1'), 'Игрок 1');
    for (final bad in ['', '   ', 'a/b', 'a<b', 'x' * 25, null]) {
      expect(cleanNick(bad), isNull, reason: '$bad');
    }
    expect(cleanNick('x' * 24), 'x' * 24);
    expect(cleanRoomName('Game Night'), 'Game Night');
    expect(cleanRoomName('x' * 33), isNull);
    expect(cleanRoomName('a.b'), isNull);
  });

  test('the Rooms button is shown only while connected to a server whose info says rooms are available', () {
    final yes = ServerInfo.parse({'rooms': {'available': true, 'user_rooms': true}});
    final no = ServerInfo.parse({'rooms': {'available': false}});
    final silent = ServerInfo.parse({'server': {'version': '0.5.0'}});
    bool visible({bool connected = true, String? session = 's1', String sub = 's1', ServerInfo? info}) =>
        roomsButtonVisible(connected: connected, sessionSubId: session, subId: sub, info: info);
    expect(visible(info: yes), isTrue);
    expect(visible(info: yes, connected: false), isFalse, reason: 'not connected');
    expect(visible(info: yes, session: 's2'), isFalse, reason: 'connected to another subscription');
    expect(visible(info: yes, session: null), isFalse);
    expect(visible(info: no), isFalse, reason: 'the server says no');
    expect(visible(info: silent), isFalse, reason: 'a server that says nothing about rooms');
    expect(visible(info: null), isFalse);
    // The offer survives the copy the app keeps with the subscription.
    final kept = ServerInfo.parse(jsonEncode(yes!.toJson()));
    expect(kept?.rooms?.available, isTrue);
    expect(kept?.rooms?.userRooms, isTrue);
    expect(ServerInfo.parse({'rooms': 'yes'}), isNull);
    expect(ServerInfo.parse({'rooms': {'available': 'yes'}}), isNull);
  });

  test('the core state is read with only known fields', () {
    final s = RoomsState.parse(jsonEncode(_state(current: _room(creator: true))))!;
    expect(s.available && s.userRooms && s.tun, isTrue);
    expect(s.current!.creator, isTrue);
    expect(s.current!.members.length, 2);
    expect(s.list.first.people, '2 of 16 members');
    expect(s.list.first.password, isTrue);
    expect(RoomsState.parse('not json'), isNull);
    expect(RoomsState.parse(''), isNull);
    expect(roomsView(state: s, connected: true), 'room');
    expect(roomsView(state: RoomsState.parse(jsonEncode(_state())), connected: true), 'lobby');
    expect(roomsView(state: RoomsState.parse(jsonEncode(_state(available: false))), connected: true), 'unavailable');
    expect(roomsView(state: RoomsState.parse(jsonEncode(_state(tun: false))), connected: true), 'needs-tun');
    expect(roomsView(state: null, connected: false), 'not-connected');
  });

  test('errors are shown in words', () {
    expect(roomErrorText(const RoomReply(ok: false, code: 'wrong_password')), contains('Wrong password'));
    expect(roomErrorText(const RoomReply(ok: false, code: 'rate_limited', message: 'too many wrong tries: wait 60 seconds')), contains('wait 60 seconds'));
    expect(roomErrorText(const RoomReply(ok: false, code: 'needs_tun')), contains('TUN'));
    expect(roomErrorText(const RoomReply(ok: false, code: 'no_rooms')), contains('no rooms'));
    expect(roomErrorText(const RoomReply(ok: false, code: 'new_code', message: 'said by the server')), 'said by the server');
    expect(roomErrorText(const RoomReply(ok: true)), '');
  });

  testWidgets('the first visit asks for a display name before showing anything else', (tester) async {
    stateJson = jsonEncode(_state());
    final p = await prefs();
    await open(tester, p);
    expect(find.text('Choose a display name'), findsOneWidget);
    expect(find.text('Rooms on this server'), findsNothing, reason: 'nothing else is shown before the name');
    expect(find.text('Join room'), findsNothing);
    // A name that is not one is refused where it is typed.
    await tester.enterText(find.byKey(const Key('rooms-nick-field')), 'a/b');
    await tester.tap(find.byKey(const Key('rooms-nick-save')));
    await tester.pump();
    expect(find.text('Choose a display name'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('rooms-nick-field')), '  Ann ');
    await tester.tap(find.byKey(const Key('rooms-nick-save')));
    await tester.pumpAndSettle();
    expect(p.getString(roomNickKey), 'Ann', reason: 'saved trimmed, in the settings');
    expect(nicks, ['Ann'], reason: 'given to the core');
    expect(find.text('Choose a display name'), findsNothing);
    expect(find.text('Rooms on this server'), findsOneWidget);
    await close(tester);
  });

  testWidgets('with a name saved the prompt is not shown, and the list has the rooms with their locks', (tester) async {
    stateJson = jsonEncode(_state());
    await open(tester, await prefs({roomNickKey: 'Ann'}));
    await tester.pumpAndSettle();
    expect(find.text('Choose a display name'), findsNothing);
    expect(find.text('Rooms on this server'), findsOneWidget);
    expect(find.text('Friday Night'), findsOneWidget);
    expect(find.text('2 of 16 members'), findsOneWidget);
    expect(find.byIcon(Icons.lock_outline_rounded), findsOneWidget, reason: 'only the room with a password has a lock');
    expect(find.text('Make a room'), findsOneWidget, reason: 'the server allows rooms made by users');
    expect(requests.any((r) => r['op'] == 'list'), isTrue, reason: 'the list is asked for');
    await close(tester);
  });

  testWidgets('a server that does not allow rooms made by users has no form to make one', (tester) async {
    stateJson = jsonEncode(_state(userRooms: false));
    await open(tester, await prefs({roomNickKey: 'Ann'}));
    await tester.pumpAndSettle();
    expect(find.text('Make a room'), findsNothing);
    expect(find.text('Join by name'), findsOneWidget);
    await close(tester);
  });

  testWidgets('what is true is said: not connected, no TUN, no rooms', (tester) async {
    for (final c in [
      ('', 'Connect to a server to use its rooms.'),
      (jsonEncode(_state(tun: false)), 'TUN mode only'),
      (jsonEncode(_state(available: false)), 'no rooms for you'),
    ]) {
      stateJson = c.$1;
      await open(tester, await prefs({roomNickKey: 'Ann'}));
      await tester.pumpAndSettle();
      expect(find.textContaining(c.$2), findsOneWidget, reason: c.$2);
      expect(find.text('Join room'), findsNothing);
      await close(tester);
    }
  });

  testWidgets('inside a room: the address, the members, and the creator may manage', (tester) async {
    stateJson = jsonEncode(_state(current: _room(creator: false)));
    await open(tester, await prefs({roomNickKey: 'Ann'}));
    await tester.pumpAndSettle();
    expect(find.text('Crew'), findsOneWidget);
    expect(find.text('10.88.1.2'), findsWidgets);
    expect(find.text('Bob'), findsOneWidget);
    expect(find.text('Ann (you)'), findsOneWidget);
    expect(find.text('offline'), findsOneWidget);
    expect(find.byIcon(Icons.copy_rounded), findsOneWidget);
    expect(find.text('Leave room'), findsOneWidget);
    expect(find.text('Delete room'), findsNothing, reason: 'only the creator');
    expect(find.text('Change password'), findsNothing);
    expect(find.text('Remove'), findsNothing);
    await close(tester);

    stateJson = jsonEncode(_state(current: _room(creator: true)));
    await open(tester, await prefs({roomNickKey: 'Ann'}));
    await tester.pumpAndSettle();
    expect(find.text('Delete room'), findsOneWidget);
    expect(find.text('Change password'), findsOneWidget);
    expect(find.text('Remove'), findsOneWidget, reason: 'bob may be removed, not ann herself');
    await close(tester);
  });

  testWidgets('joining by name sends the name and the password to the core', (tester) async {
    stateJson = jsonEncode(_state());
    await open(tester, await prefs({roomNickKey: 'Ann'}));
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    await tester.enterText(fields.at(0), 'Secret Club');
    await tester.enterText(fields.at(1), 'open sesame!');
    await tester.ensureVisible(find.byKey(const Key('rooms-join')));
    await tester.tap(find.byKey(const Key('rooms-join')));
    await tester.pumpAndSettle();
    final join = requests.lastWhere((r) => r['op'] == 'join');
    expect(join['name'], 'Secret Club');
    expect(join['password'], 'open sesame!');
    await close(tester);
  });
}
