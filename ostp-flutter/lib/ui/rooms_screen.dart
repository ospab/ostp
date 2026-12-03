import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../models/rooms.dart';

/// Opens the Rooms page. The first visit asks for a display name before it
/// shows anything else.
Future<void> showRooms(BuildContext context, SharedPreferences prefs) {
  return Navigator.of(context).push(MaterialPageRoute(builder: (_) => RoomsScreen(prefs: prefs)));
}

class RoomsScreen extends StatefulWidget {
  final SharedPreferences prefs;
  const RoomsScreen({super.key, required this.prefs});

  @override
  State<RoomsScreen> createState() => _RoomsScreenState();
}

class _RoomsScreenState extends State<RoomsScreen> {
  RoomsState? _state;
  String _drawn = '';
  String? _error;
  bool _busy = false;
  bool _ready = false; // a display name is saved: the page may show
  Timer? _timer;
  DateTime _listAt = DateTime.fromMillisecondsSinceEpoch(0);

  final _joinName = TextEditingController();
  final _joinPass = TextEditingController();
  final _newName = TextEditingController();
  final _newPass = TextEditingController();
  bool _listed = true;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _boot());
  }

  @override
  void dispose() {
    _timer?.cancel();
    for (final c in [_joinName, _joinPass, _newName, _newPass]) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _boot() async {
    if (needsNickPrompt(widget.prefs)) {
      final nick = await _askNick(first: true);
      if (!mounted) return;
      if (nick == null) {
        Navigator.of(context).pop();
        return;
      }
    }
    setState(() => _ready = true);
    await _pull(force: true);
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _pull());
  }

  Future<void> _pull({bool force = false}) async {
    final st = await RoomsCore.state();
    if (!mounted) return;
    if (st != null && st.available && st.current == null && (force || DateTime.now().difference(_listAt) > const Duration(seconds: 10))) {
      _listAt = DateTime.now();
      await RoomsCore.request({'op': 'list'});
      final again = await RoomsCore.state();
      if (!mounted) return;
      _draw(again ?? st);
      return;
    }
    _draw(st);
  }

  /// Redraws only when what the core says changed.
  void _draw(RoomsState? st) {
    final key = jsonEncode([st == null ? null : _fingerprint(st), _error]);
    _state = st;
    if (key == _drawn) return;
    _drawn = key;
    setState(() {});
  }

  Object _fingerprint(RoomsState s) => [
        s.supported, s.available, s.userRooms, s.tun, s.minPassword,
        s.problem?.message,
        s.current == null
            ? null
            : [
                s.current!.name, s.current!.joined, s.current!.joining, s.current!.creator, s.current!.address, s.current!.me,
                s.current!.members.map((m) => [m.name, m.address, m.online]).toList(),
              ],
        s.list.map((r) => [r.name, r.members, r.online, r.password, r.mine]).toList(),
      ];

  Future<String?> _askNick({required bool first}) async {
    final ctrl = TextEditingController(text: cleanNick(widget.prefs.getString(roomNickKey)) ?? '');
    String? error;
    final nick = await showDialog<String>(
      context: context,
      barrierDismissible: !first,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) => AlertDialog(
          title: Text(first ? 'Choose a display name' : 'Your display name'),
          content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
            const Text('The other members of a room see this name. It is not your key or your account name. 1 to 24 letters, digits, spaces, - and _.'),
            const SizedBox(height: 12),
            TextField(
              key: const Key('rooms-nick-field'),
              controller: ctrl,
              autofocus: true,
              maxLength: nickMax,
              decoration: InputDecoration(border: const OutlineInputBorder(), counterText: '', errorText: error),
              onSubmitted: (_) {
                final n = cleanNick(ctrl.text);
                if (n == null) {
                  setLocal(() => error = 'Use 1 to 24 letters, digits, spaces, - and _.');
                } else {
                  Navigator.of(ctx).pop(n);
                }
              },
            ),
          ]),
          actions: [
            TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
            FilledButton(
              key: const Key('rooms-nick-save'),
              onPressed: () {
                final n = cleanNick(ctrl.text);
                if (n == null) {
                  setLocal(() => error = 'Use 1 to 24 letters, digits, spaces, - and _.');
                } else {
                  Navigator.of(ctx).pop(n);
                }
              },
              child: const Text('Save name'),
            ),
          ],
        ),
      ),
    );
    ctrl.dispose();
    if (nick == null) return null;
    await widget.prefs.setString(roomNickKey, nick);
    await RoomsCore.setNick(nick);
    if (!first && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Saved. It applies the next time you join a room.')));
    }
    return nick;
  }

  Future<String?> _askPassword(String title, String text, String ok) async {
    final ctrl = TextEditingController();
    final value = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          if (text.isNotEmpty) Text(text),
          const SizedBox(height: 12),
          TextField(controller: ctrl, obscureText: true, autofocus: true, decoration: const InputDecoration(border: OutlineInputBorder(), labelText: 'Password')),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.of(ctx).pop(ctrl.text.isEmpty ? null : ctrl.text), child: Text(ok)),
        ],
      ),
    );
    ctrl.dispose();
    return value;
  }

  Future<bool> _confirm(String title, String text, String ok) async {
    final v = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: Text(text),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.of(ctx).pop(true), child: Text(ok)),
        ],
      ),
    );
    return v == true;
  }

  Future<void> _act(Map<String, dynamic> req, {void Function()? onOk}) async {
    if (_busy) return;
    _busy = true;
    try {
      final reply = await RoomsCore.request(req);
      if (!mounted) return;
      _error = reply.ok ? null : roomErrorText(reply);
      if (reply.ok) onOk?.call();
      _drawn = '';
      await _pull(force: true);
    } finally {
      _busy = false;
    }
  }

  Future<void> _join(String name, bool needsPassword, {String? typed}) async {
    var password = typed ?? '';
    if (needsPassword && typed == null) {
      final p = await _askPassword('Join "$name"', 'This room has a password.', 'Join room');
      if (p == null) return;
      password = p;
    }
    await _act({'op': 'join', 'name': name, 'password': password}, onOk: () => _joinPass.clear());
  }

  @override
  Widget build(BuildContext context) {
    final st = _state;
    final view = roomsView(state: st, connected: st != null);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Rooms'),
        actions: [
          IconButton(
            icon: const Icon(Icons.person_outline_rounded),
            tooltip: 'Your display name',
            onPressed: _ready ? () => _askNick(first: false) : null,
          ),
        ],
      ),
      body: !_ready
          ? const SizedBox.shrink()
          : ListView(padding: const EdgeInsets.all(16), children: [
              if (_error != null || st?.problem != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Text(_error ?? st!.problem!.message, style: const TextStyle(color: Colors.redAccent)),
                ),
              ..._body(view, st),
            ]),
    );
  }

  List<Widget> _body(String view, RoomsState? st) {
    switch (view) {
      case 'not-connected':
        return [_note('Connect to a server to use its rooms.')];
      case 'needs-tun':
        return [_note('Rooms work in TUN mode only. Reconnect with the VPN interface.')];
      case 'unavailable':
        return [_note('This server has no rooms for you.')];
      case 'room':
        return _room(st!.current!);
      default:
        return _lobby(st!);
    }
  }

  Widget _note(String text) => Padding(padding: const EdgeInsets.symmetric(vertical: 8), child: Text(text, style: const TextStyle(color: Colors.white70)));

  Widget _heading(String text) => Padding(
        padding: const EdgeInsets.only(top: 16, bottom: 6),
        child: Text(text, style: const TextStyle(fontSize: 13, color: Colors.white54, fontWeight: FontWeight.w600)),
      );

  Widget _row(String k, String v, {bool mono = false, Widget? trailing}) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: Row(children: [
          Text(k, style: const TextStyle(color: Colors.white54)),
          const SizedBox(width: 12),
          Expanded(child: Text(v, textAlign: TextAlign.right, style: TextStyle(fontFamily: mono ? 'monospace' : null), overflow: TextOverflow.ellipsis)),
          if (trailing != null) trailing,
        ]),
      );

  List<Widget> _lobby(RoomsState st) {
    return [
      _heading('Rooms on this server'),
      if (st.list.isEmpty) _note('No room is listed. Join one by its name below.'),
      for (final r in st.list)
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(r.name),
          subtitle: Row(children: [
            if (r.password) const Padding(padding: EdgeInsets.only(right: 6), child: Icon(Icons.lock_outline_rounded, size: 14, semanticLabel: 'Has a password')),
            Flexible(child: Text(r.mine ? '${r.people}, you are in it' : r.people)),
          ]),
          trailing: OutlinedButton(onPressed: () => _join(r.name, r.password && !r.mine), child: const Text('Join')),
        ),
      _heading('Join by name'),
      TextField(controller: _joinName, maxLength: nameMax, decoration: const InputDecoration(border: OutlineInputBorder(), labelText: 'Room name', counterText: '')),
      const SizedBox(height: 8),
      TextField(controller: _joinPass, obscureText: true, decoration: const InputDecoration(border: OutlineInputBorder(), labelText: 'Password')),
      const SizedBox(height: 8),
      FilledButton(
        key: const Key('rooms-join'),
        onPressed: () {
          final name = _joinName.text.trim();
          if (name.isEmpty) {
            setState(() => _error = 'Type the name of the room.');
            return;
          }
          _join(name, false, typed: _joinPass.text);
        },
        child: const Text('Join room'),
      ),
      if (st.userRooms) ...[
        _heading('Make a room'),
        TextField(controller: _newName, maxLength: nameMax, decoration: const InputDecoration(border: OutlineInputBorder(), labelText: 'Room name', counterText: '')),
        const SizedBox(height: 8),
        TextField(
          controller: _newPass,
          obscureText: true,
          decoration: InputDecoration(
            border: const OutlineInputBorder(),
            labelText: 'Password',
            helperText: 'At least ${st.minPassword} characters. The server stores only a hash.',
          ),
        ),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: const Text('Listed'),
          subtitle: const Text('Everyone on this server sees the room in the list. Off: only those who know its name can join.'),
          value: _listed,
          onChanged: (v) => setState(() => _listed = v),
        ),
        FilledButton(
          key: const Key('rooms-create'),
          onPressed: () {
            final name = cleanRoomName(_newName.text);
            if (name == null) {
              setState(() => _error = roomErrorText(const RoomReply(ok: false, code: 'bad_name')));
              return;
            }
            if (_newPass.text.runes.length < st.minPassword) {
              setState(() => _error = 'The password must be at least ${st.minPassword} characters.');
              return;
            }
            _act({'op': 'create', 'name': name, 'password': _newPass.text, 'listed': _listed}, onOk: () {
              _newPass.clear();
              _newName.clear();
            });
          },
          child: const Text('Make room'),
        ),
      ],
    ];
  }

  List<Widget> _room(CurrentRoom c) {
    return [
      Text(c.name, style: Theme.of(context).textTheme.titleLarge),
      if (c.joining) _note('Joining…'),
      const SizedBox(height: 8),
      _row('Your address', c.address ?? '-',
          mono: true,
          trailing: c.address == null
              ? null
              : IconButton(
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  tooltip: 'Copy',
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: c.address!));
                    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Address copied')));
                  },
                )),
      _row('Network', c.network ?? '-', mono: true),
      _row('Your name', c.me ?? '-'),
      _row('Passes', c.ports.isEmpty ? 'everything' : c.ports.join(', ')),
      if (c.joined && !c.addressApplied) _note('Setting up the VPN interface for the room. Connections open now may be dropped for a moment.'),
      _heading('Members'),
      for (final m in c.members)
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(m.label + (m.address == c.address ? ' (you)' : '')),
          subtitle: Text(m.address, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
          trailing: Row(mainAxisSize: MainAxisSize.min, children: [
            Text(m.online ? 'online' : 'offline', style: TextStyle(color: m.online ? Colors.greenAccent : Colors.white54, fontSize: 12)),
            if (c.creator && c.joined && m.address != c.address)
              TextButton(
                onPressed: () async {
                  if (await _confirm('Remove ${m.label}?', 'They are taken out of "${c.name}". They can join again with the password.', 'Remove member')) {
                    await _act({'op': 'kick', 'address': m.address});
                  }
                },
                child: const Text('Remove'),
              ),
          ]),
        ),
      const SizedBox(height: 12),
      OutlinedButton(
        key: const Key('rooms-leave'),
        onPressed: () async {
          final text = c.creator ? 'You made this room. Someone else in it becomes its creator.' : 'You can join again later.';
          if (await _confirm('Leave "${c.name}"?', text, 'Leave room')) await _act({'op': 'leave'});
        },
        child: const Text('Leave room'),
      ),
      if (c.joined && c.creator) ...[
        const SizedBox(height: 8),
        OutlinedButton(
          onPressed: () async {
            final p = await _askPassword('New password', 'At least ${_state?.minPassword ?? 8} characters. The old one stops working; members stay in.', 'Change password');
            if (p != null) await _act({'op': 'passwd', 'password': p});
          },
          child: const Text('Change password'),
        ),
        const SizedBox(height: 8),
        OutlinedButton(
          style: OutlinedButton.styleFrom(foregroundColor: Colors.redAccent),
          onPressed: () async {
            if (await _confirm('Delete "${c.name}"?', 'Everyone in it is taken out, and the room is gone.', 'Delete room')) {
              await _act({'op': 'delete'});
            }
          },
          child: const Text('Delete room'),
        ),
      ],
    ];
  }
}
