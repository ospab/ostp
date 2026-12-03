// Run with plain node, no framework: node ostp-gui/test/rooms.test.mjs
import assert from 'node:assert/strict';
import { cleanNick, cleanRoomName, roomsButtonVisible, needsNickPrompt, normalizeRoomsState, roomErrorText, listRow, memberLabel, roomsView } from '../src/rooms.js';
import { normalizeServerInfo } from '../src/server_info.js';

let count = 0;
const test = (name, fn) => { fn(); count += 1; console.log('ok  ' + name); };

test('a display name is 1 to 24 letters, digits, spaces, - and _, trimmed', () => {
  assert.equal(cleanNick('  Ann  '), 'Ann');
  assert.equal(cleanNick('Игрок 1'), 'Игрок 1');
  assert.equal(cleanNick('a-b_c'), 'a-b_c');
  for (const bad of ['', '   ', 'a/b', 'a<b', 'x'.repeat(25), null, undefined, 'tab\there']) assert.equal(cleanNick(bad), null, String(bad));
  assert.equal(cleanNick('x'.repeat(24)), 'x'.repeat(24));
  assert.equal(cleanRoomName('Game Night'), 'Game Night');
  assert.equal(cleanRoomName('x'.repeat(33)), null);
  assert.equal(cleanRoomName('a.b'), null);
});

test('the Rooms button is shown only while connected to a server whose info says rooms are available', () => {
  const info = { rooms: { available: true, user_rooms: true } };
  const base = { connected: true, sessionSubId: 'sub1', subId: 'sub1', info };
  assert.equal(roomsButtonVisible(base), true);
  assert.equal(roomsButtonVisible({ ...base, connected: false }), false, 'not connected');
  assert.equal(roomsButtonVisible({ ...base, sessionSubId: 'sub2' }), false, 'connected to another subscription');
  assert.equal(roomsButtonVisible({ ...base, info: { rooms: { available: false } } }), false, 'the server says no');
  assert.equal(roomsButtonVisible({ ...base, info: {} }), false, 'a server that says nothing of rooms');
  assert.equal(roomsButtonVisible({ ...base, info: null }), false);
  assert.equal(roomsButtonVisible({ ...base, subId: null, sessionSubId: null }), false);
});

test('the rooms part of the server info is kept only in its known shape', () => {
  const full = normalizeServerInfo({ server: { version: '0.5.0' }, rooms: { available: true, user_rooms: false, extra: 1 } });
  assert.deepEqual(full.rooms, { available: true, user_rooms: false });
  assert.deepEqual(normalizeServerInfo({ rooms: { available: false } }).rooms, { available: false, user_rooms: false });
  assert.equal(normalizeServerInfo({ server: { version: '1' }, rooms: 'yes' }).rooms, undefined);
  assert.equal(normalizeServerInfo({ server: { version: '1' }, rooms: { available: 'yes' } }).rooms, undefined);
});

test('the first time (no name saved) the page asks for a display name; with one saved it does not', () => {
  assert.equal(needsNickPrompt({}), true);
  assert.equal(needsNickPrompt(undefined), true);
  assert.equal(needsNickPrompt({ roomNick: '' }), true);
  assert.equal(needsNickPrompt({ roomNick: 'a/b' }), true, 'a saved name that is not valid is asked again');
  assert.equal(needsNickPrompt({ roomNick: 'Ann' }), false);
  const state = normalizeRoomsState({ supported: true, available: true, tun: true });
  assert.equal(roomsView({ settings: {}, state, connected: true }), 'nick', 'nothing else is shown before the name');
  assert.equal(roomsView({ settings: { roomNick: 'Ann' }, state, connected: true }), 'lobby');
});

test('the page shows what is true: not connected, no TUN, no rooms, the lobby, the room', () => {
  const settings = { roomNick: 'Ann' };
  const st = over => normalizeRoomsState({ supported: true, available: true, tun: true, ...over });
  assert.equal(roomsView({ settings, state: null, connected: true }), 'not-connected');
  assert.equal(roomsView({ settings, state: st(), connected: false }), 'not-connected');
  assert.equal(roomsView({ settings, state: st({ tun: false }), connected: true }), 'needs-tun');
  assert.equal(roomsView({ settings, state: st({ available: false }), connected: true }), 'unavailable');
  assert.equal(roomsView({ settings, state: st(), connected: true }), 'lobby');
  assert.equal(roomsView({ settings, state: st({ current: { name: 'Crew', joined: true } }), connected: true }), 'room');
});

test('the core state is read with only known fields', () => {
  const s = normalizeRoomsState(JSON.stringify({
    supported: true, available: true, user_rooms: true, min_password: 10, tun: true, nick: 'Ann',
    current: {
      name: 'Crew', joined: true, joining: false, address: '10.88.1.2', network: '10.88.0.0/16', me: 'Ann', creator: true,
      listed: true, has_password: true, ports: ['udp/1'], address_applied: false,
      members: [{ name: 'Ann', address: '10.88.1.2', online: true }, { name: '', address: '10.88.3.4', online: false }, { name: 7 }],
    },
    list: [{ name: 'Crew', members: 2, online: 1, max: 16, password: true, mine: true, creator: true }, { name: 'Open', members: 1, max: 16 }],
    problem: { code: 'ended', message: 'you were removed' },
  }));
  assert.equal(s.userRooms, true);
  assert.equal(s.minPassword, 10);
  assert.equal(s.current.address, '10.88.1.2');
  assert.equal(s.current.addressApplied, false);
  assert.equal(s.current.members.length, 3);
  assert.equal(memberLabel(s.current.members[1]), '10.88.3.4', 'a member that has no name yet is shown by its address');
  assert.equal(s.problem.code, 'ended');
  assert.deepEqual(listRow(s.list[0]), { name: 'Crew', lock: true, mine: true, people: '2 of 16 members', online: 1 });
  assert.equal(listRow(s.list[1]).lock, false);
  assert.equal(listRow(s.list[1]).people, '1 of 16 members');
  assert.equal(normalizeRoomsState('not json'), null);
  assert.equal(normalizeRoomsState([]), null);
  const empty = normalizeRoomsState({});
  assert.equal(empty.available, false);
  assert.equal(empty.current, null);
  assert.deepEqual(empty.list, []);
});

test('errors are shown in words', () => {
  assert.match(roomErrorText({ ok: false, code: 'wrong_password' }), /Wrong password/);
  assert.match(roomErrorText({ ok: false, code: 'rate_limited', message: 'too many wrong tries: wait 60 seconds' }), /wait 60 seconds/);
  assert.match(roomErrorText({ ok: false, code: 'needs_tun' }), /TUN mode/);
  assert.match(roomErrorText({ ok: false, code: 'no_rooms' }), /no rooms/);
  assert.match(roomErrorText({ ok: false, code: 'nick_taken' }), /display name/);
  assert.match(roomErrorText({ ok: false, code: 'rooms_disabled', message: 'rooms are disabled for this key' }), /disabled/);
  assert.equal(roomErrorText({ ok: false, code: 'something_new', message: 'the server says so' }), 'the server says so');
  assert.equal(roomErrorText({ ok: true }), '');
});

console.log(`${count} tests passed`);
