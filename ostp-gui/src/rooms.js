// ── Rooms: what the Rooms page decides without the DOM ───────────────────
// A room is a private network between members who joined it on one server. What
// the server offers (rooms at all, rooms made by users) is said inside the tunnel
// (the server's info), never in the subscription document, so the button
// that opens the page exists only while connected to a server whose info says so.

export const NICK_MAX = 24;
export const NAME_MAX = 32;

const CHARS = /^[\p{L}\p{N} _-]+$/u;
const clean = (v, max) => {
  const s = String(v ?? '').trim();
  return s.length >= 1 && [...s].length <= max && CHARS.test(s) ? s : null;
};

// A display name: 1 to 24 letters, digits, spaces, - and _, trimmed.
export const cleanNick = v => clean(v, NICK_MAX);
// A room name made by a user: the same characters, up to 32.
export const cleanRoomName = v => clean(v, NAME_MAX);

// The Rooms button on a subscription's card: only while connected with that
// subscription's profile, and only when the server's info (received in the
// tunnel) says this key has rooms.
export function roomsButtonVisible({ connected, sessionSubId, subId, info }) {
  return connected === true && !!subId && sessionSubId === subId && info?.rooms?.available === true;
}

// The first time the page is opened (no name saved) the app asks for a name
// before it shows anything else.
export const needsNickPrompt = settings => cleanNick(settings?.roomNick) == null;

// What the core reports (`ostp_client::rooms::RoomsState`), only known fields of the right type.
export function normalizeRoomsState(raw) {
  let v = raw;
  if (typeof v === 'string') {
    try { v = JSON.parse(v); } catch { return null; }
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const s = x => (typeof x === 'string' ? x : '');
  const n = x => (Number.isFinite(x) ? x : 0);
  const cur = v.current && typeof v.current === 'object' ? v.current : null;
  return {
    supported: v.supported === true,
    available: v.available === true,
    userRooms: v.user_rooms === true,
    minPassword: n(v.min_password) || 8,
    tun: v.tun === true,
    nick: typeof v.nick === 'string' ? v.nick : null,
    current: cur && {
      name: s(cur.name), joined: cur.joined === true, joining: cur.joining === true,
      address: typeof cur.address === 'string' ? cur.address : null,
      network: typeof cur.network === 'string' ? cur.network : null,
      me: typeof cur.me === 'string' ? cur.me : null,
      creator: cur.creator === true, listed: cur.listed === true, hasPassword: cur.has_password === true,
      ports: Array.isArray(cur.ports) ? cur.ports.filter(p => typeof p === 'string') : [],
      addressApplied: cur.address_applied === true,
      members: (Array.isArray(cur.members) ? cur.members : []).map(m => ({ name: s(m.name), address: s(m.address), online: m.online === true })),
    },
    list: (Array.isArray(v.list) ? v.list : []).map(r => ({
      name: s(r.name), members: n(r.members), online: n(r.online), max: n(r.max),
      password: r.password === true, mine: r.mine === true, creator: r.creator === true,
    })),
    problem: v.problem && typeof v.problem === 'object' ? { code: s(v.problem.code), message: s(v.problem.message) } : null,
  };
}

// An error in words: the server's own sentence when it is a good one, else ours.
const WORDS = {
  needs_tun: 'Rooms work in TUN mode only. Turn on TUN mode in the settings and connect again.',
  no_rooms: 'This server has no rooms.',
  rooms_disabled: 'Rooms are disabled for your key on this server.',
  nick_required: 'Choose a display name first.',
  wrong_password: 'Wrong password.',
  denied: 'There is no such room, or the password is wrong.',
  rate_limited: 'Too many wrong tries. Wait a little and try again.',
  bad_name: 'A room name is 1 to 32 letters, digits, spaces, - and _.',
  bad_nick: 'A display name is 1 to 24 letters, digits, spaces, - and _.',
  nick_taken: 'Someone in this room has this display name. Choose another.',
  weak_password: 'The password is too short.',
  name_taken: 'A room with this name exists. Choose another name.',
  too_many_rooms: 'You cannot make more rooms. Delete one first.',
  server_full: 'This server has as many rooms as it allows.',
  room_full: 'The room is full.',
  busy: 'You are in a room. Leave it first.',
  not_creator: 'Only the creator of a room may do this.',
  not_member: 'You are not in this room.',
  user_rooms_off: 'This server does not allow rooms made by users.',
  needs_v6: 'Rooms need a connection with the server key (protocol v6). Use a link that has the key.',
  not_connected: 'Not connected to a server.',
  timeout: 'The server did not answer.',
};

export function roomErrorText(reply) {
  if (!reply || reply.ok) return '';
  const code = reply.code || '';
  // The server's sentence tells more for these (how long to wait, the minimum length).
  if ((code === 'rate_limited' || code === 'weak_password') && reply.message) return reply.message;
  return WORDS[code] || reply.message || 'The request failed.';
}

// A member's line: the display name (or the address while it is unknown), and whether it is here.
export function memberLabel(m) {
  return m.name || m.address;
}

// The room's rows for the list: a lock for a room with a password, the count of members.
export function listRow(r) {
  const people = r.max ? `${r.members} of ${r.max} members` : `${r.members} ${r.members === 1 ? 'member' : 'members'}`;
  return { name: r.name, lock: r.password, mine: r.mine, people, online: r.online };
}

// What the page shows: one of 'nick' (asks for a display name before anything),
// 'not-connected', 'needs-tun', 'unavailable', 'room' (inside a room) or 'lobby'.
export function roomsView({ settings, state, connected }) {
  if (needsNickPrompt(settings)) return 'nick';
  if (!connected || !state) return 'not-connected';
  if (!state.tun) return 'needs-tun';
  if (state.current) return 'room';
  if (!state.available) return 'unavailable';
  return 'lobby';
}
