import { stateFromCore, trafficScale, trafficPaths, routingSnapshot } from './connection.js';
import { shouldAskDnsNotice, effectiveDns, filtersDns } from './dns_notice.js';
import { trafficArgs, viaTunnelOn } from './app_traffic.js';
import { classifyFetchError, cardMessage, shouldAskToSend, SEND_DIALOG } from './device_limit.js';
import { linkPk, protocolLabel } from './server_pk.js';
import { pinKey, pinAction } from './key_pin.js';
import { initServers, renderServers, mountSshForm, confirmBox, fmtBytes } from './servers.js';
import { renderMarkdown } from './markdown.js';
import { normalizeServerInfo, subscriptionExpiry, expiryLabel, isKeyExpiredReason, LOG_PRIVACY_TEXT } from './server_info.js';
import { cleanNick, cleanRoomName, roomsButtonVisible, normalizeRoomsState, roomErrorText, listRow, memberLabel, roomsView } from './rooms.js';

// ── Tauri invoke shim ─────────────────────────────────────────────────
let rawInvoke = () => Promise.resolve(null);
if (window.__TAURI__?.core) {
  rawInvoke = window.__TAURI__.core.invoke;
}

// A backend call that never returns would freeze whatever waits on it. Every
// call gets a limit; the work itself may still finish on the Rust side.
const TIMEOUT_MS = {
  get_tunnel_status: 5000, get_metrics: 5000, save_config: 10000, reload_tunnel: 10000,
  stop_tunnel: 15000, start_tunnel: 150000, generate_qr: 10000, decode_qr: 30000,
  fetch_subscription: 45000, check_updates: 45000, install_update: 16 * 60000, set_autostart: 15000, get_wintun_install_path: 5000,
  app_build_tag: 5000, run_prober_matrix: 75000, run_prober_ttl: 75000, run_dpi_battery: 135000,
  servers_list: 15000, server_rename: 15000, server_remove: 15000, server_add: 120000, server_probe: 120000,
  server_open_panel: 60000, server_install: 20 * 60000, server_action: 20 * 60000,
};
const DEFAULT_TIMEOUT_MS = 60000;
const TIMEOUT_MSG = 'The app core did not answer in time';

function invoke(cmd, args) {
  let ms = TIMEOUT_MS[cmd] ?? DEFAULT_TIMEOUT_MS;
  // Reading a server's state is quick; changing it can take minutes.
  if (cmd === 'server_manage') ms = ['status', 'users', 'logs'].includes(args?.args?.[0]) ? 90000 : 5 * 60000;
  let timer;
  const limit = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(TIMEOUT_MSG)), ms);
  });
  return Promise.race([rawInvoke(cmd, args), limit]).finally(() => clearTimeout(timer));
}

// ── PROFILE STORE ─────────────────────────────────────────────────────
// Profiles are stored in localStorage only — the core never knows about them.
// Only the active profile is compiled into a config and passed to Tauri.
//
// Profile shape:
// { id: string, name: string, server: string, key: string, transport: 'udp'|'uot',
//   tls?: bool, tls_sni?: string, tls_insecure?: bool, ws_path?: string,
//   server_pk?: string,   // the server's key (the link's pk): present = protocol v6, absent or '' = v5
//   tun?: bool, dns?: string, owndns?: bool, dnsall?: bool,   // carried by share links, kept for export
//   dns_choice?: 'operator'|'public'|'mine',   // the user's choice for a server that filters DNS (absent: ask)
//   sub_id?: string }   // set on profiles owned by a subscription

const PROFILES_KEY  = 'ostp_profiles_v1';
const ACTIVE_KEY    = 'ostp_active_profile';
const SETTINGS_KEY  = 'ostp_client_settings';

// localStorage can hold anything: another version, a hand edit, a half-written
// value. Each loader returns only what the rest of the code can use.
const MAX_PROFILES = 200;
const MAX_SUBS = 20;
const LIMITS = { name: 100, server: 255, key: 512, sni: 255, path: 255, link: 4096, url: 2048 };

function readJson(key, fallback) {
  try {
    const v = JSON.parse(localStorage.getItem(key) || 'null');
    return v == null ? fallback : v;
  } catch { return fallback; }
}

let storageWarned = false;
function writeJson(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); }
  catch {
    if (!storageWarned) {
      storageWarned = true;
      showToast('Could not save to the app storage. Changes will be lost when the app closes.', 'error');
    }
  }
}

const isObj = v => v && typeof v === 'object' && !Array.isArray(v);

function loadProfiles() {
  const raw = readJson(PROFILES_KEY, []);
  if (!Array.isArray(raw)) return [];
  const seen = new Set();
  return raw.filter(p => isObj(p) && typeof p.id === 'string' && typeof p.server === 'string'
    && typeof p.key === 'string' && !seen.has(p.id) && seen.add(p.id)).slice(0, MAX_PROFILES);
}

function saveProfiles(profiles) {
  writeJson(PROFILES_KEY, profiles);
}

function loadActiveId() {
  try { return localStorage.getItem(ACTIVE_KEY) || null; } catch { return null; }
}

function saveActiveId(id) {
  try { localStorage.setItem(ACTIVE_KEY, id || ''); } catch { /* reported by writeJson */ }
}

function loadClientSettings() {
  const v = readJson(SETTINGS_KEY, {});
  return isObj(v) ? v : {};
}

function saveClientSettings(s) {
  writeJson(SETTINGS_KEY, s);
}

function genId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

// ── APP STATE ─────────────────────────────────────────────────────────
let appState   = 'disconnected'; // 'disconnected'|'connecting'|'connected'
let pollTimer  = null;
let uptimeSecs = 0;
let uptimeTimer = null;

// for throughput calc
let prevBytesRecv = 0, prevBytesSent = 0;

// profiles
let profiles  = loadProfiles();
let activeId  = loadActiveId();

// editor state
let editingProfileId = null; // null = new profile
let pendingLinkExtras = null; // tun/dns/owndns/dnsall of a link opened in the editor, kept until Save

// ── DOM ───────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);

const homeScreen     = $('home-screen');
const settingsScreen = $('settings-screen');
const brandDot       = $('brand-dot');
const btnConnect     = $('btn-connect');
const statusText     = $('status-text');
const uptimeText     = $('uptime-text');
const errorBanner    = $('error-banner');
const connInfo       = $('connection-info');
const serverBadge    = $('server-badge-text');
const liveRtt        = $('live-rtt');
let queueDelay = 0;
let tunnelWasConnected = false;
// The queue delay is shown next to the RTT above this many ms.
const QUEUE_SHOWN_ABOVE_MS = 200;
function fmtQueue(ms) {
  return ms < 1000 ? Math.round(ms) + ' ms' : (ms / 1000).toFixed(1) + ' s';
}
const liveDown       = $('live-down-speed');
const liveUp         = $('live-up-speed');
const metricDown     = $('metric-down');
const metricUp       = $('metric-up');
const toast          = $('toast');

const btnGoSettings  = $('btn-go-settings');
const btnBack        = $('btn-back');

const btnAddProfile  = $('btn-add-profile');
const addMenu        = $('add-menu');
const profileList    = $('profile-list');
const profileEmpty   = $('profile-empty');

// add menu
const addFromLink      = $('add-from-link');
const addFromClipboard = $('add-from-clipboard');
const addManually      = $('add-manually');

// link modal
const linkModal    = $('link-modal');
const linkInput    = $('link-input');
const btnLinkCancel = $('btn-link-cancel');
const btnLinkImport = $('btn-link-import');

// profile editor modal
const profileModal    = $('profile-modal');
const profileModalTitle = $('profile-modal-title');
const pmName    = $('pm-name');
const pmServer  = $('pm-server');
const pmKey     = $('pm-key');
const pmTransport = $('pm-transport');
const pmTlsGroup  = $('pm-tls-group');
const pmTlsFields = $('pm-tls-fields');
const pmTls       = $('pm-tls');
const pmSni       = $('pm-sni');
const pmWsPath    = $('pm-ws-path');
const pmTlsInsecure = $('pm-tls-insecure');

// With SNI empty the client uses the host from the Server field: show it.
function updateSniHint() {
  const s = pmServer.value.trim();
  const host = s.startsWith('[') ? s.slice(1, s.indexOf(']')) : (s.lastIndexOf(':') > 0 ? s.slice(0, s.lastIndexOf(':')) : s);
  pmSni.placeholder = host ? `${host} (from Server)` : 'the host from Server';
}
pmServer.addEventListener('input', updateSniHint);

// TLS only exists on UoT; its details only while it is on.
function updateTlsVisibility() {
  pmTlsGroup.classList.toggle('hidden', pmTransport.value !== 'uot');
  pmTlsFields.style.display = pmTls.checked ? '' : 'none';
}
pmTransport.addEventListener('change', updateTlsVisibility);
pmTls.addEventListener('change', updateTlsVisibility);

// The protocol of the profile shown in the editor: v6 when it has the server's key.
const UNVERIFIED_TEXT = 'The server is not verified (protocol v5): anyone who has this key can pose as this server. Ask the operator for a new link.';
function setProtocolLine(p) {
  $('pm-protocol').textContent = `Protocol: ${protocolLabel(p)}`;
  // A profile without the server's key cannot check the server; say so (connecting is not blocked).
  const warn = $('pm-unverified');
  warn.textContent = UNVERIFIED_TEXT;
  warn.classList.toggle('hidden', !(p && p.server && !p.server_pk));
}

function setTlsFields(p) {
  pmTls.checked = !!p.tls;
  pmSni.value = p.tls_sni || '';
  pmWsPath.value = p.ws_path || '';
  pmTlsInsecure.checked = !!p.tls_insecure;
  updateTlsVisibility();
  updateSniHint();
}

function tlsFieldsFromEditor() {
  const uot = pmTransport.value === 'uot';
  return {
    tls: uot && pmTls.checked,
    tls_sni: pmSni.value.trim(),
    tls_insecure: pmTlsInsecure.checked,
    ws_path: pmWsPath.value.trim(),
  };
}
const pmDnsGroup  = $('pm-dns-group');
const pmDnsChoice = $('pm-dns-choice');

// "DNS of this server" is offered only for a profile whose link says the
// server filters DNS; the editor cannot change that, so others do not see it.
function setDnsChoiceField(p) {
  pmDnsGroup.style.display = filtersDns(p) ? '' : 'none';
  pmDnsChoice.value = ['operator', 'public', 'mine'].includes(p.dns_choice) ? p.dns_choice : '';
}

// Writes the select into the profile: empty means ask on the next connection.
function applyDnsChoiceField(p) {
  if (!filtersDns(p)) return;
  if (pmDnsChoice.value) p.dns_choice = pmDnsChoice.value;
  else delete p.dns_choice;
}

const btnProfileCancel = $('btn-profile-cancel');
const btnProfileSave   = $('btn-profile-save');
const btnProfileDelete = $('btn-profile-delete');
const btnPeekPm = $('btn-peek-pm');

// share modal
const shareModal   = $('share-modal');
const shareQr      = $('share-qr');
const shareLink    = $('share-link');
const btnShareClose = $('btn-share-close');
const btnShareCopy  = $('btn-share-copy');

// wintun modal
const wintunModal   = $('wintun-modal');
const wintunPath    = $('wintun-install-path');
const btnWintunCancel = $('btn-wintun-cancel');
const btnWintunOpen   = $('btn-wintun-open');

// client settings
const inTun         = $('in-tun-mode');
const inKillSwitch  = $('in-kill-switch');
const inMtu         = $('in-mtu');
const inDns         = $('in-dns');
const inSocks       = $('in-socks');
const inExDomains   = $('in-ex-domains');
const inExIps       = $('in-ex-ips');
const inExProcs     = $('in-ex-procs');
const inAutoconnect = $('in-autoconnect');
const inLaunchStartup = $('in-launch-startup');
const inLogPrivacy  = $('in-log-privacy');
const logPrivacyHint = $('log-privacy-hint');
const LOG_PRIVACY_HINTS = {
  normal: 'ostp.log has no sites or DNS names.',
  debug:  'ostp.log has the sites you open and full addresses. Turn it off when you are done.',
};
// The old on/off "debug" setting means debug; anything else is normal.
const logPrivacyOf = s => (s.logPrivacy === 'debug' || (!s.logPrivacy && s.debug)) ? 'debug' : 'normal';
const showLogPrivacyHint = () => { logPrivacyHint.textContent = LOG_PRIVACY_HINTS[inLogPrivacy.value] || ''; };
const inShowRtt     = $('in-show-rtt');
const inShowSpeed   = $('in-show-speed');
const inSendHwid    = $('in-send-hwid');
const inViaTunnel  = $('in-via-tunnel');
const groupKillSwitch  = $('group-kill-switch');
if (/Windows/i.test(navigator.userAgent)) {
  groupKillSwitch.querySelector('.toggle-hint').textContent =
    'Block traffic during reconnects and after a helper crash. Only IPv4 exclusions apply while running. Disconnect to stop protection.';
  const release = $('release-block');
  release.classList.remove('hidden');
  release.addEventListener('click', async () => {
    if (appState !== 'disconnected') return showToast('Disconnect first.', 'error');
    if (!await confirmBox('Release emergency block?',
      'Use this after a crash. Apps will be able to access the internet without the VPN. Windows will ask for administrator approval.',
      'Release block')) return;
    release.disabled = true;
    try {
      await invoke('release_emergency_block');
      showToast('Emergency block removed');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      release.disabled = false;
    }
  });
}

const inTtlDesync     = $('cs-ttl-desync');

// ── UTILITIES ─────────────────────────────────────────────────────────
function fmtTime(s) {
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  const p = n => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${p(m)}:${p(sec)}` : `${p(m)}:${p(sec)}`;
}

let toastTimer = null;
function showToast(msg, variant = '') {
  toast.textContent = msg;
  toast.className = 'toast show' + (variant ? ' is-' + variant : '');
  clearTimeout(toastTimer);
  // An error needs time to be read; a confirmation does not.
  toastTimer = setTimeout(() => toast.classList.remove('show'), variant === 'error' ? 7000 : 2600);
}

// The banner stays until the next connection attempt: a failure that
// disappears after a few seconds is easy to miss and impossible to copy.
function showError(msg) {
  appendLog('error', msg);
  errorBanner.textContent = msg;
  errorBanner.classList.remove('hidden');
  btnConnect.classList.add('error');
}

function clearError() {
  errorBanner.classList.add('hidden');
  btnConnect.classList.remove('error');
}

// The core reads its settings from the config file, so every change to the
// active profile or the settings is written there. Resolves to false when the
// write failed (the user has been told).
// Writes go one after another so the last change is the one left in the file,
// whatever order the backend finishes them in.
let persistChain = Promise.resolve();
function persistConfig() {
  const run = () => {
    const cfg = buildConfig();
    if (!cfg) return Promise.resolve(false);
    return invoke('save_config', { jsonContent: JSON.stringify(cfg, null, 2) })
      .then(() => true)
      .catch(err => { showToast('Could not save the configuration: ' + (err?.message || err), 'error'); return false; });
  };
  const result = persistChain.then(run);
  persistChain = result.catch(() => {});
  return result;
}

// The tunnel stopped on its own: say so, with the reason.
function onTunnelError(msg) {
  // The server closed the session because the key is past its date: the
  // subscription it came from shows "expired" until the server says otherwise.
  if (/Windows/i.test(navigator.userAgent) && sessionSettings?.tun && sessionSettings.killSwitch) {
    msg += ' If traffic stays blocked, open Settings → Connection → Release emergency block.';
  }
  if (isKeyExpiredReason(msg)) { const sid = sessionSubId(); if (sid) markKeyExpired(sid); }
  setState('disconnected');
  // The server closed the session on purpose: its message is already a full
  // sentence with what to do about it, and the cause is not a failure.
  showError(msg.startsWith('The server closed the connection') ? msg : 'The connection stopped: ' + msg);
}

// ── STATE MACHINE ─────────────────────────────────────────────────────
function setState(next) {
  if (appState === next) return;
  appState = next;
  appendLog('info', statusTextFor(next));

  btnConnect.className = 'power-btn';
  brandDot.className   = 'brand-dot';
  statusText.className = 'status-label';
  $('blocked-notice').classList.toggle('hidden', next !== 'blocked');
  btnConnect.textContent = next === 'disconnected' ? 'Connect' : next === 'connecting' ? 'Cancel' : 'Disconnect';

  if (next === 'disconnected') {
    tunnelWasConnected = false;
    sessionProfile = null;
    sessionSettings = null;
    clearTimeout(hotReloadTimer);
    samples.length = 0;
    $('scale-top').textContent = $('scale-mid').textContent = '—';
    $('history-down').removeAttribute('d');
    $('history-up').removeAttribute('d');
    infoRequested = false;
    statusText.textContent = 'Disconnected';
    uptimeText.textContent  = '';
    connInfo.classList.add('hidden');
    metricDown.textContent = liveDown.textContent = '0 B';
    metricUp.textContent   = liveUp.textContent   = '0 B';
    liveRtt.textContent    = '--';
    liveRtt.className      = 'live-stat-value';
    liveRtt.title          = '';
    prevBytesRecv = prevBytesSent = 0;
    clearInterval(pollTimer);  pollTimer  = null;
    clearInterval(uptimeTimer); uptimeTimer = null;
    uptimeSecs = 0;

  } else if (next === 'connecting' || next === 'blocked') {
    clearError();
    btnConnect.classList.add('connecting');
    brandDot.classList.add('connecting');
    statusText.classList.add(next === 'blocked' ? 'is-blocked' : 'is-connecting');
    if (next === 'blocked') btnConnect.textContent = 'Disconnect & unblock';
    statusText.textContent = statusTextFor(next);
    uptimeText.textContent = '';
    connInfo.classList.add('hidden');
    clearInterval(uptimeTimer); uptimeTimer = null;
    uptimeSecs = 0;

  } else if (next === 'connected') {
    tunnelWasConnected = true;
    clearError();
    btnConnect.classList.add('connected');
    brandDot.classList.add('connected');
    statusText.classList.add('is-connected');
    statusText.textContent = 'Connected';

    const active = (sessionProfile && JSON.parse(sessionProfile)) || profiles.find(p => p.id === activeId);
    if (active) {
      serverBadge.textContent = active.server;
      connInfo.classList.remove('hidden');
    }

    // Counted from the clock, not by ticks: timers stall while the computer
    // sleeps. A clock set backwards shows 0 rather than a negative time.
    const since = Date.now();
    uptimeSecs = 0;
    uptimeText.textContent = 'Connected for ' + fmtTime(0);
    clearInterval(uptimeTimer);
    uptimeTimer = setInterval(() => {
      uptimeSecs = Math.max(0, Math.floor((Date.now() - since) / 1000));
      uptimeText.textContent = 'Connected for ' + fmtTime(uptimeSecs);
    }, 1000);
  }
  if (next !== 'connected') {
    queueDelay = 0;
    renderQueueDelay();
  }
  syncActivityDisclosure();
  updateReconnectNotice();
  // The Rooms button of a subscription exists only while connected.
  if (settingsScreen.classList.contains('active')) renderSubs();
  updateRoomsNavigation();
}

function statusTextFor(state) {
  if (state === 'blocked') return 'Traffic blocked';
  if (state === 'connecting') return tunnelWasConnected ? 'Reconnecting…' : 'Connecting…';
  return state === 'connected' ? 'Connected' : 'Disconnected';
}

// ── POLLING ───────────────────────────────────────────────────────────
// A tick is skipped while the previous one is still waiting, so a core that
// answers slowly never piles up requests.
let pollBusy = false;
let lastPollAt = 0;
let pollStalls = 0;

async function poll() {
  if (!pollTimer || pollBusy) return;
  pollBusy = true;
  try {
    await pollOnce();
  } finally {
    pollBusy = false;
  }
}

async function pollOnce() {
  try {
    const code = await invoke('get_tunnel_status');
    if (!pollTimer) return;
    pollStalls = 0;

    setState(stateFromCore(code));
    if (code !== 2) return;
    serverInfoTick();

    const metrics = await invoke('get_metrics');
    if (metrics && pollTimer) {
      const recv = metrics.bytes_recv || 0;
      const sent = metrics.bytes_sent || 0;
      const rtt  = metrics.rtt_ms    || 0;

      // Total bytes
      metricDown.textContent = fmtBytes(recv);
      metricUp.textContent   = fmtBytes(sent);

      // Throughput: bytes since the last answer over the time that really
      // passed (ticks stretch after sleep or a slow core).
      const now = Date.now();
      const secs = Math.max(1, (now - lastPollAt) / 1000);
      lastPollAt = now;
      const dRecv = Math.max(0, recv - prevBytesRecv) / secs;
      const dSent = Math.max(0, sent - prevBytesSent) / secs;
      prevBytesRecv = recv; prevBytesSent = sent;
      if (inShowSpeed.checked) plotTraffic(now, dRecv, dSent);
      liveDown.textContent = fmtBytes(dRecv) + '/s';
      liveUp.textContent   = fmtBytes(dSent) + '/s';

      // RTT is the network path's own round trip. Queue is how much longer a
      // message takes than that (the data queued ahead of it); it is shown
      // only when it matters.
      if (rtt > 0) {
        liveRtt.textContent = rtt + ' ms';
        liveRtt.title = 'Path round trip';
        liveRtt.className = 'live-stat-value ' + (rtt < 100 ? 'rtt-good' : rtt < 250 ? 'rtt-warn' : 'rtt-bad');
      }
      queueDelay = metrics.queue_ms || 0;
      renderQueueDelay();
    }
  } catch (err) {
    if (!pollTimer) return;
    // No answer is not the same as a stopped tunnel: say so, change nothing.
    if (err instanceof Error && err.message === TIMEOUT_MSG) {
      if (++pollStalls === 3) showToast('The app core is not answering. The state shown may be out of date.', 'error');
      return;
    }
    // get_tunnel_status reports the reason the tunnel ended as an error.
    onTunnelError(String(err?.message || err));
  }
}

function startPolling() {
  clearInterval(pollTimer);
  lastPollAt = Date.now();
  pollStalls = 0;
  pollTimer = setInterval(poll, 1000);
  poll();
}

// ── BUILD CONFIG from active profile + client settings ────────────────
// Numbers go to the core as typed unless kept in range here: an inverted or
// absurd range would fail (or stall) deep inside the core.
function clampInt(v, lo, hi, dflt) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : dflt;
}

const MAX_LIST_ITEMS = 500;
function listOf(text) {
  return String(text || '').split(/[\n,]+/).map(x => x.trim().slice(0, 253)).filter(Boolean).slice(0, MAX_LIST_ITEMS);
}

function buildConfig() {
  const active = profiles.find(p => p.id === activeId);
  if (!active) return null;

  const s = loadClientSettings();
  const cfg = {
    mode: 'client',
    config_version: 5,
    server: active.server,
    access_key: active.key,
    socks5_bind: s.socks || null,
    log: { privacy: logPrivacyOf(s) },
    // The carrier is what lies under OSTP: UDP, or TCP (UoT) with optional TLS.
    carrier: {
      mode: active.transport || 'udp',
      ttl_desync: !!s.ttlDesync,
      ttl_desync_auto: true,
      tls: (active.transport === 'uot') && !!active.tls,
      tls_sni: active.tls_sni || null,
      tls_insecure: !!active.tls_insecure,
      ws_path: active.ws_path || null
    },
    tun: {
      enable: !!s.tun,
      wintun_path: './wintun.dll',
      ipv4_address: '10.1.0.2/24',
      stack: 'ostp',
      dns: effectiveDns(active, s.dns),
      kill_switch: !!s.killSwitch,
    },
    exclude: {
      domains: listOf(s.exDomains),
      ips: listOf(s.exIps),
      processes: listOf(s.exProcs),
    },
    gui: {
      autoconnect: !!s.autoconnect,
      launch_startup: !!s.launchStartup,
    },
  };
  if (s.mtu) cfg.mtu = clampInt(s.mtu, 576, 1500, 1350);
  // The display name in rooms, chosen by the user on the Rooms page.
  if (cleanNick(s.roomNick)) cfg.room_nick = cleanNick(s.roomNick);
  // The server's key: with it the profile speaks protocol v6, without it v5.
  if (active.server_pk) cfg.server_pk = active.server_pk;
  return cfg;
}

// ── DNS NOTICE ────────────────────────────────────────────────────────
// Resolves to 'operator' | 'public' | 'mine' once the user has chosen. There
// is no other way out: Escape and a click outside do nothing, and the buttons
// stay disabled for the first seconds so the text is not skipped by accident.
const DNS_NOTICE_SECONDS = 5;
const DNS_NOTICE_BUTTONS = [
  ['operator', "Use the operator's DNS"],
  ['public', 'Use a public DNS'],
  ['mine', 'Keep my settings'],
];

function askDnsNotice(profile) {
  return new Promise(resolve => {
    const modal = $('dns-notice-modal');
    $('dns-notice-all').style.display = profile.dnsall ? '' : 'none';
    const buttons = DNS_NOTICE_BUTTONS.map(([value, text]) => {
      const b = document.querySelector(`#dns-notice-modal [data-dns-choice="${value}"]`);
      b.onclick = () => finish(value);
      return [b, text];
    });
    let left = DNS_NOTICE_SECONDS;
    const paint = () => buttons.forEach(([b, text]) => {
      b.disabled = left > 0;
      b.textContent = left > 0 ? `${text} (${left})` : text;
    });
    const timer = setInterval(() => {
      left -= 1;
      paint();
      if (left <= 0) { clearInterval(timer); buttons[0][0].focus(); }
    }, 1000);
    function finish(value) {
      clearInterval(timer);
      buttons.forEach(([b]) => { b.onclick = null; });
      modal.classList.add('hidden');
      resolve(value);
    }
    paint();
    modal.classList.remove('hidden');
  });
}

// ── CONNECT / DISCONNECT ──────────────────────────────────────────────
// The button is disabled while start_tunnel / stop_tunnel are running (a TUN
// start can wait for the administrator prompt), so a click is never ignored
// without a sign that it is.
let toggleBusy = false;

// The profile the running connection was started with, to tell when the
// selection or the profile itself changed since (it applies on reconnect).
let sessionProfile = null;
let sessionSettings = null;
const samples = [];

function plotTraffic(time, down, up) {
  while (samples.length && (samples[0].time < time - 60000 || samples.at(-1).time > time)) samples.shift();
  samples.push({ time, down, up });
  const scale = trafficScale(samples);
  $('scale-top').textContent = fmtBytes(scale) + '/s';
  $('scale-mid').textContent = fmtBytes(scale / 2) + '/s';
  const paths = trafficPaths(samples, time, scale);
  $('history-down').setAttribute('d', paths[0]);
  $('history-up').setAttribute('d', paths[1]);
}

function routeSummary() {
  const prefs = sessionSettings || loadClientSettings();
  $('route-mode').textContent = prefs.tun ? 'TUN' : 'Local proxy';
  const requested = prefs.tun && prefs.killSwitch;
  $('route-detail').textContent = appState === 'blocked' ? 'Kill switch active'
    : requested ? 'Kill switch enabled in settings' : 'Routing settings';
}

const profileSignature = id => JSON.stringify(profiles.find(p => p.id === id) || null);

function updateReconnectNotice() {
  routeSummary();
  const use = $('profile-use');
  use.disabled = !profiles.some(p => p.id === activeId) || toggleBusy;
  use.textContent = appState === 'disconnected' ? 'Connect' :
    (appState === 'connected' && sessionProfile && sessionProfile !== profileSignature(activeId) ? 'Switch profile' : 'View connection');
  const profileChanged = sessionProfile !== null && sessionProfile !== profileSignature(activeId);
  const pending = sessionSettings && routingSnapshot(sessionSettings) !== routingSnapshot(loadClientSettings());
  const changed = appState !== 'disconnected' && (profileChanged || pending);
  $('reconnect-notice').querySelector('.reconnect-title').textContent = profileChanged
    ? 'Reconnect to switch profiles' : 'Reconnect to apply network settings';
  $('reconnect-notice').classList.toggle('hidden', !changed);
  $('btn-reconnect-idle').classList.toggle('hidden', changed || appState !== 'connected');
  const active = appState !== 'disconnected' && sessionProfile ? JSON.parse(sessionProfile) : null;
  const name = $('current-profile');
  name.textContent = active?.name || active?.server || '';
  name.classList.toggle('hidden', !name.textContent || !profileChanged);
}

// Stop and start again with the selected profile. One tunnel cannot hold
// both servers at once, so apps' connections are reset as with a manual
// Disconnect and Connect; this only saves the two clicks.
async function reconnect() {
  if (toggleBusy || appState === 'disconnected') return;
  const running = sessionSettings || loadClientSettings();
  if (running.tun && running.killSwitch && !await confirmBox(
    'Reconnect without continuous protection?',
    'Manual reconnect stops the current tunnel. Traffic can go direct until the next kill switch starts.',
    'Reconnect')) return;
  const btn = $('btn-reconnect');
  const label = $('btn-reconnect-label');
  const idle = $('btn-reconnect-idle');
  btn.disabled = true;
  idle.disabled = true;
  btn.classList.add('busy');
  label.textContent = 'Reconnecting';
  try {
    await handleToggle();
    if (appState === 'disconnected') await handleToggle();
  } finally {
    btn.disabled = false;
    idle.disabled = false;
    btn.classList.remove('busy');
    label.textContent = 'Reconnect';
  }
}

async function handleToggle() {
  if (toggleBusy) return;
  toggleBusy = true;
  btnConnect.disabled = true;
  try {
    if (appState !== 'disconnected') {
      // Show "disconnected" only once the core has really stopped.
      try {
        await invoke('stop_tunnel');
        setState('disconnected');
        showToast('Disconnected');
      } catch (err) {
        setState('disconnected');
        showError('Could not stop the connection: ' + (err?.message || err));
      }
      return;
    }

    clearError();
    if (!profiles.some(p => p.id === activeId)) {
      showError('No profile selected. Add or choose a profile in Profiles.');
      return;
    }
    // A server that filters DNS is explained once, before the tunnel starts.
    const asked = profiles.find(p => p.id === activeId);
    if (shouldAskDnsNotice(asked)) {
      const choice = await askDnsNotice(asked);
      const cur = profiles.find(p => p.id === asked.id);
      if (cur) { cur.dns_choice = choice; saveProfiles(profiles); }
    }
    const startingProfile = profileSignature(activeId);
    const cfg = buildConfig();
    if (!cfg) { showError('The selected profile is invalid. Check it in Profiles.'); return; }
    const socksBad = socksProblem(cfg.socks5_bind || '');
    if (socksBad) { showError(socksBad + '. Change it under Settings → Connection.'); return; }

    sessionProfile = startingProfile;
    sessionSettings = loadClientSettings();
    lastAppliedTunnelConfig = routingSnapshot(sessionSettings);
    setState('connecting');
    try {
      await invoke('save_config', { jsonContent: JSON.stringify(cfg, null, 2) });
      const ok = await invoke('start_tunnel');
      if (ok) {
        startPolling();
      } else {
        setState('disconnected');
        showError('The connection did not start. Open Logs for details.');
      }
    } catch (err) {
      const msg = String(err?.message || err);
      if (msg === TIMEOUT_MSG) {
        // The core may still be finishing the start: keep polling the real
        // state instead of claiming "disconnected" while a tunnel comes up.
        startPolling();
        showError('The core is slow to answer; the status shows the real state.');
        return;
      }
      setState('disconnected');
      if (msg.includes('WINTUN_MISSING')) wintunModal.classList.remove('hidden');
      else showError('Could not connect: ' + msg);
    }
  } finally {
    toggleBusy = false;
    btnConnect.disabled = false;
    updateReconnectNotice();
  }
}

// ── SCREEN NAVIGATION ─────────────────────────────────────────────────
function showScreen(name) {
  const screens = {
    home: homeScreen, settings: settingsScreen, more: $('more-screen'), prober: $('prober-screen'),
    welcome: $('welcome-screen'), servers: $('servers-screen'), server: $('server-screen'), rooms: $('rooms-screen'),
    logs: $('logs-screen'),
  };
  if (name !== 'rooms') stopRoomsPoll();
  Object.values(screens).forEach(s => s.classList.remove('active'));
  if (name === 'settings') {
    loadSettingsIntoForm();
    renderSubs();
  } else if (name === 'more') {
    loadSettingsIntoForm();
  } else if (name === 'prober') {
    fillProberProfiles();
  } else if (name === 'servers') {
    renderServers();
  } else if (name === 'rooms') {
    enterRooms();
  }
  const target = screens[name] || homeScreen;
  target.classList.add('active');
  document.querySelectorAll('.nav-button').forEach(button => {
    if (button.dataset.screen === (name === 'server' ? 'servers' : name)) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  if (name === 'logs') renderLogs(true);
  // The screen the focus was on is gone; start from this one.
  const first = [...target.querySelectorAll('button, input, select, [tabindex="0"]')]
    .find(el => !el.disabled && el.getClientRects().length);
  (target === homeScreen ? btnConnect : first)?.focus({ preventScroll: true });
  document.querySelector('.nav-button[aria-current=page]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

// ── FIRST RUN ─────────────────────────────────────────────────────────
// Shown until the app has a profile or a subscription, or is skipped.
const WELCOMED_KEY = 'ostp_welcomed';

function finishWelcome() {
  localStorage.setItem(WELCOMED_KEY, '1');
  showScreen('home');
}

// Step 1 picks how the user gets a connection; step 2 is that page alone.
function welcomeStep(step) {
  document.querySelectorAll('#welcome-screen [data-welcome]').forEach(el => {
    el.style.display = el.dataset.welcome === step ? '' : 'none';
  });
  $('btn-welcome-back').style.visibility = step === 'choose' ? 'hidden' : 'visible';
  if (step === 'link') $('welcome-link').focus();
  if (step === 'qr') $('welcome-qr-status').textContent = 'Drop a picture here';
}

const REPO_URL = 'https://github.com/ospab/ostp';

// A link or a subscription URL, typed, pasted or read from a QR code.
async function welcomeAdd(raw) {
  raw = String(raw || '').trim();
  if (!raw) return false;
  if (raw.length > LIMITS.link) { showToast('The text is too long to be a link', 'error'); return false; }
  if (isSubscriptionUrl(raw)) {
    await addSubscription(raw);
    if (loadSubs().some(s => s.url === raw)) { finishWelcome(); return true; }
    return false;
  }
  try {
    parseOstpLink(raw);
    if (!importLinks([raw], {})) { showToast('This profile is already in the app', 'error'); return false; }
    showToast('Profile added', 'ok');
    finishWelcome();
    return true;
  } catch (e) {
    showToast(e.message, 'error');
    return false;
  }
}

const MAX_QR_BYTES = 10 * 1024 * 1024;
let qrBusy = false;

// Reads the QR code in a picture (a File or Blob) on the Rust side.
async function welcomeQrFrom(blob) {
  const status = $('welcome-qr-status');
  if (!blob || !/^image\//.test(blob.type || '')) { status.textContent = 'That file is not a picture'; return; }
  if (blob.size > MAX_QR_BYTES) { status.textContent = 'The picture is too large (the limit is 10 MB)'; return; }
  if (qrBusy) return;
  qrBusy = true;
  status.textContent = 'Reading the code…';
  try {
    const b64 = await new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result).split(',')[1] || '');
      r.onerror = () => reject(r.error);
      r.readAsDataURL(blob);
    });
    const text = await invoke('decode_qr', { imageBase64: b64 });
    if (!text) throw new Error('QR codes can be read only in the desktop app');
    status.textContent = 'Found a code';
    if (!await welcomeAdd(text)) status.textContent = 'The code was read, but it is not an ostp:// link or a subscription URL';
  } catch (e) {
    status.textContent = String(e?.message || e);
  } finally {
    qrBusy = false;
  }
}

function setupWelcome() {
  $('btn-welcome-skip').addEventListener('click', finishWelcome);
  $('btn-welcome-back').addEventListener('click', () => welcomeStep('choose'));
  document.querySelectorAll('#welcome-screen [data-go]').forEach(b =>
    b.addEventListener('click', () => welcomeStep(b.dataset.go)));
  $('btn-welcome-paste').addEventListener('click', async () => {
    try { $('welcome-link').value = (await navigator.clipboard.readText()).trim(); }
    catch { showToast('The clipboard cannot be read here. Click the field and press Ctrl+V.', 'error'); }
  });
  $('btn-welcome-link').addEventListener('click', async () => {
    if (!$('welcome-link').value.trim()) { $('welcome-link').focus(); return; }
    // A subscription is downloaded here: one request at a time.
    const btn = $('btn-welcome-link');
    if (btn.disabled) return;
    btn.disabled = true;
    try { await welcomeAdd($('welcome-link').value); }
    finally { btn.disabled = false; }
  });
  $('btn-welcome-repo').addEventListener('click', () => openUrl(REPO_URL));

  // QR code: a chosen file, a dropped file, or a screenshot pasted with Ctrl+V.
  const qrOpen = () => $('welcome-screen').classList.contains('active')
    && document.querySelector('#welcome-screen [data-welcome="qr"]').style.display !== 'none';
  $('btn-welcome-qr-file').addEventListener('click', () => $('welcome-qr-file').click());
  $('welcome-qr-file').addEventListener('change', () => {
    const f = $('welcome-qr-file').files[0];
    $('welcome-qr-file').value = '';
    if (f) welcomeQrFrom(f);
  });
  const drop = $('welcome-qr-drop');
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', e => {
    e.preventDefault();
    drop.classList.remove('over');
    welcomeQrFrom(e.dataTransfer?.files?.[0]);
  });
  document.addEventListener('paste', e => {
    if (!qrOpen()) return;
    const item = [...(e.clipboardData?.items || [])].find(i => i.type.startsWith('image/'));
    if (item) { e.preventDefault(); welcomeQrFrom(item.getAsFile()); }
  });
  mountSshForm($('welcome-ssh-form'), { onInstalled: finishWelcome });
  const firstRun = !localStorage.getItem(WELCOMED_KEY) && !profiles.length && !loadSubs().length;
  if (firstRun) showScreen('welcome');
}

// Adds profiles from ostp:// links, skipping ones already in the app.
// Returns how many were added. The first one becomes active when nothing is.
function importLinks(links, { baseName = '', serverId = null } = {}) {
  let added = 0;
  for (const raw of links) {
    let l;
    try { l = parseOstpLink(raw); } catch { continue; }
    const dup = profiles.some(p => p.key === l.key && p.server === l.server && carrierOf(p) === carrierOf(l));
    if (dup) continue;
    if (profiles.length >= MAX_PROFILES) { showToast(`The app keeps up to ${MAX_PROFILES} profiles. Delete some first.`, 'error'); break; }
    const name = baseName ? cleanName(`${baseName} · ${carrierOf(l).toUpperCase()}`) : (l.name || l.server);
    const p = { ...l, id: genId(), name };
    if (serverId) p.server_id = serverId;
    profiles.push(p);
    if (!activeId || !profiles.some(x => x.id === activeId)) activeId = p.id;
    added++;
  }
  if (added) {
    saveProfiles(profiles);
    saveActiveId(activeId);
    renderProfiles();
    persistConfig();
  }
  return added;
}

// Whether the tunnel is up through this host (a server being managed).
function connectedThrough(host) {
  if (appState === 'disconnected') return false;
  const p = sessionProfile ? JSON.parse(sessionProfile) : profiles.find(x => x.id === activeId);
  if (!p) return false;
  const h = String(p.server).replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  return h === host;
}

// ── PROFILE RENDERING ─────────────────────────────────────────────────
// Without subscriptions the profiles are one flat list. With them, each
// subscription is a group of its profiles (a refresh rewrites them), and the
// profiles added by hand are one more group. Groups fold; a search field
// appears when the list is long.
const GROUPS_KEY = 'ostp_groups_open_v1';
const MANUAL_GROUP = 'manual';
let profileQuery = '';

function loadOpenGroups() {
  const v = readJson(GROUPS_KEY, {});
  return isObj(v) ? v : {};
}
function setGroupOpen(id, open) {
  const v = loadOpenGroups();
  v[id] = open;
  // Forget groups that are gone, so the stored map does not grow.
  const known = new Set([MANUAL_GROUP, ...loadSubs().map(s => s.id)]);
  for (const k of Object.keys(v)) if (!known.has(k)) delete v[k];
  writeJson(GROUPS_KEY, v);
}
// Folded unless the user opened it, or it holds the selected profile.
function groupOpen(id, members) {
  const stored = loadOpenGroups()[id];
  if (typeof stored === 'boolean') return stored;
  return members.some(p => p.id === activeId);
}

const profileMatches = (p, q) => (p.name || '').toLowerCase().includes(q) || String(p.server || '').toLowerCase().includes(q);

function renderProfiles() {
  // Remove all cards but keep empty-state node
  Array.from(profileList.querySelectorAll('.profile-card')).forEach(n => n.remove());
  const subs = loadSubs();
  const manual = profiles.filter(p => !p.sub_id);
  profileEmpty.style.display = manual.length || subs.length ? 'none' : '';
  const searchable = profiles.length > 0 || subs.length > 0;
  $('profile-search-row').classList.toggle('hidden', !searchable);
  if (!searchable && profileQuery) { profileQuery = ''; $('profile-search').value = ''; }
  if (!subs.length) {
    const q = profileQuery;
    const matches = manual.filter(p => !q || profileMatches(p, q));
    matches.forEach(p => profileList.appendChild(profileCard(p)));
    if (q && !matches.length) {
      const empty = document.createElement('p');
      empty.className = 'profile-card empty-note';
      empty.textContent = 'No matching profiles';
      profileList.append(empty);
    }
  }
  renderSubs();
  renderDesktopProfiles();
  updateReconnectNotice();
}

function selectProfile(profile) {
  if (profile.id === activeId) return;
  activeId = profile.id;
  saveActiveId(activeId);
  renderProfiles();
  persistConfig();
  if (appState !== 'disconnected') showToast('Reconnect to switch profiles');
}

function renderDesktopProfiles() {
  const active = profiles.find(profile => profile.id === activeId);
  $('profile-inspector-name').textContent = active?.name || active?.server || 'No profile selected';
  $('profile-inspector-endpoint').textContent = active?.server || '';
  $('profile-inspector-transport').textContent = active ? transportLabel(active) : '';
  $('profile-inspector-edit').disabled = $('profile-inspector-share').disabled = !active;
  const picker = $('quick-profile');
  const subs = new Map(loadSubs().map(sub => [sub.id, sub.name || 'Subscription']));
  const groups = new Map();
  for (const profile of profiles) {
    const id = profile.sub_id || '';
    if (!groups.has(id)) {
      const group = document.createElement('optgroup');
      group.label = id ? (subs.get(id) || 'Subscription') : 'Added by hand';
      groups.set(id, group);
    }
    groups.get(id).append(new Option(profile.name || profile.server, profile.id));
  }
  const placeholder = new Option('Choose a profile', '');
  placeholder.disabled = true;
  picker.replaceChildren(placeholder, ...groups.values());
  picker.value = active?.id || '';
  $('find-profile').classList.toggle('hidden', !profiles.length);
  $('manage-profiles').classList.toggle('hidden', profiles.length > 0);
  picker.classList.toggle('hidden', profiles.length === 0);
  picker.labels[0]?.classList.toggle('hidden', profiles.length === 0);
}

function transportLabel(profile) {
  return profile.transport === 'uot' ? (profile.tls ? 'UoT · TLS' : 'UoT') : 'UDP';
}

// `unavailable`: why the profile cannot connect now (its key expired), or ''.
function profileCard(p, { compact = false, unavailable = '' } = {}) {
    const card = document.createElement('div');
    card.className = 'profile-card' + (p.id === activeId ? ' active' : '') + (compact ? ' compact' : '') + (unavailable ? ' unavailable' : '');
    card.dataset.id = p.id;
    card.tabIndex = 0;
    card.setAttribute('role', 'radio');
    card.setAttribute('aria-checked', String(p.id === activeId));
    card.innerHTML = `
      <div class="profile-radio">
        <div class="profile-radio-dot"></div>
      </div>
      <div class="profile-info">
        <div class="profile-name">${escHtml(p.name || p.server)}</div>
        <div class="profile-server">${escHtml(unavailable || p.server)}</div>
      </div>
      ${p.server_pk ? '' : `<span class="profile-warn" title="${escHtml(UNVERIFIED_TEXT)}" aria-label="${escHtml(UNVERIFIED_TEXT)}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg></span>`}
      <span class="profile-transport-badge">${escHtml(p.transport === 'uot' && p.tls ? 'tls' : (p.transport || 'udp'))}</span>
      <div class="profile-actions">
        <button class="profile-action-btn btn-share-profile" title="Share profile" data-id="${escHtml(p.id)}">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
        </button>
        <button class="profile-action-btn btn-edit-profile" title="Edit profile" data-id="${escHtml(p.id)}">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
        </button>
      </div>
    `;

    // Select the profile on a click or Enter/Space (not on the action buttons)
    const select = () => selectProfile(p);
    card.addEventListener('click', e => {
      if (e.target.closest('.profile-action-btn')) return;
      select();
    });
    card.addEventListener('keydown', e => {
      if (e.target !== card || (e.key !== 'Enter' && e.key !== ' ')) return;
      e.preventDefault();
      select();
      document.querySelector(`.profile-card[data-id="${CSS.escape(String(p.id))}"]`)?.focus();
    });

    card.querySelector('.btn-edit-profile').addEventListener('click', e => {
      e.stopPropagation();
      openProfileEditor(p.id);
    });
    card.querySelector('.btn-share-profile').addEventListener('click', e => {
      e.stopPropagation();
      openShare(p.id);
    });

    return card;
}

function escHtml(str) {
  return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── PROFILE EDITOR ────────────────────────────────────────────────────
function openProfileEditor(id) {
  editingProfileId = id || null;
  pendingLinkExtras = null;
  if (id) {
    const p = profiles.find(p => p.id === id);
    if (!p) return;
    profileModalTitle.textContent = 'Edit profile';
    pmName.value = p.name || '';
    pmServer.value = p.server || '';
    pmKey.value = p.key || '';
    pmTransport.value = p.transport || 'udp';
    setTlsFields(p);
    setDnsChoiceField(p);
    setProtocolLine(p);
    btnProfileDelete.style.display = '';
  } else {
    profileModalTitle.textContent = 'New profile';
    pmName.value = pmServer.value = pmKey.value = '';
    pmTransport.value = 'udp';
    setTlsFields({});
    setDnsChoiceField({});
    setProtocolLine({});
    btnProfileDelete.style.display = 'none';
  }
  pmKey.type = 'password';
  profileModal.classList.remove('hidden');
  profileModal.querySelector('.profile-fields').scrollTop = 0;
}

function saveProfileFromEditor() {
  const server = pmServer.value.trim();
  const key    = pmKey.value.trim();
  if (!server) { showToast('Enter the server address', 'error'); pmServer.focus(); return; }
  try { splitHostPort(server); }
  catch { showToast('The server must be written as host:port, for example 203.0.113.10:50000', 'error'); pmServer.focus(); return; }
  if (!key)    { showToast('Enter the access key', 'error'); pmKey.focus(); return; }
  if (server.length > LIMITS.server) { showToast('The server address is too long', 'error'); pmServer.focus(); return; }
  if (key.length > LIMITS.key) { showToast('The access key is too long', 'error'); pmKey.focus(); return; }
  if (/\s/.test(server)) { showToast('The server address cannot contain spaces', 'error'); pmServer.focus(); return; }
  if (pmName.value.trim().length > LIMITS.name) { showToast(`The name is longer than ${LIMITS.name} characters`, 'error'); pmName.focus(); return; }
  if (pmSni.value.trim().length > LIMITS.sni || pmWsPath.value.trim().length > LIMITS.path) {
    showToast('The TLS name or the path is too long', 'error'); return;
  }
  const candidate = { server, key, transport: pmTransport.value, ...tlsFieldsFromEditor() };
  const twin = profiles.find(p => p.id !== editingProfileId && p.key === key && p.server === server && carrierOf(p) === carrierOf(candidate));
  if (twin) { showToast(`This profile already exists as "${twin.name || twin.server}"`, 'error'); return; }
  if (!editingProfileId && profiles.length >= MAX_PROFILES) {
    showToast(`The app keeps up to ${MAX_PROFILES} profiles. Delete some first.`, 'error'); return;
  }

  if (editingProfileId) {
    const idx = profiles.findIndex(p => p.id === editingProfileId);
    if (idx >= 0) {
      profiles[idx] = { ...profiles[idx],
        name: pmName.value.trim() || server,
        server,
        key,
        transport: pmTransport.value,
        ...tlsFieldsFromEditor(),
      };
      applyDnsChoiceField(profiles[idx]);
    }
  } else {
    const p = {
      id: genId(),
      name: pmName.value.trim() || server,
      server,
      key,
      transport: pmTransport.value,
      ...tlsFieldsFromEditor(),
      ...pendingLinkExtras,
    };
    pendingLinkExtras = null;
    applyDnsChoiceField(p);
    profiles.push(p);
    if (!activeId) { activeId = p.id; saveActiveId(activeId); }
  }

  saveProfiles(profiles);
  profileModal.classList.add('hidden');
  renderProfiles();
  showToast('Profile saved', 'ok');

  persistConfig();
}

async function deleteEditingProfile() {
  const doomed = profiles.find(p => p.id === editingProfileId);
  if (!doomed) return;
  const inUse = doomed.id === activeId && appState !== 'disconnected';
  if (!await confirmBox(`Delete "${doomed.name || doomed.server}"?`,
    'The profile and its access key are removed from this app.'
      + (doomed.sub_id ? ' Its subscription brings it back on the next update.' : '')
      + (inUse ? ' The connection stays up until you disconnect.' : ''), 'Delete profile')) return;
  profiles = profiles.filter(p => p.id !== editingProfileId);
  if (activeId === editingProfileId) {
    activeId = profiles[0]?.id || null;
    saveActiveId(activeId);
  }
  saveProfiles(profiles);
  profileModal.classList.add('hidden');
  renderProfiles();
  persistConfig();
  showToast('Profile deleted');
}

// ── PARSE ostp:// link ─────────────────────────────────────────────────
// Port of ostp-core/src/share_link.rs (and the Flutter copy): keep in step.
const truthy = v => ['1', 'true', 'yes'].includes(String(v).toLowerCase());
const linkDecode = s => {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); }
  catch { throw new Error('The link has broken % escapes'); }
};
// RFC 3986 unreserved stay; encodeURIComponent also leaves !'()* alone.
const linkEncode = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());

function splitHostPort(hostPort) {
  let host, port;
  if (hostPort.startsWith('[')) {
    const end = hostPort.indexOf(']');
    if (end < 0) throw new Error('Unterminated IPv6 address');
    host = hostPort.slice(1, end);
    if (hostPort[end + 1] !== ':') throw new Error('Link has no port');
    port = hostPort.slice(end + 2);
  } else {
    const c = hostPort.lastIndexOf(':');
    if (c < 0) throw new Error('Link has no port');
    host = hostPort.slice(0, c);
    port = hostPort.slice(c + 1);
  }
  const n = Number(port);
  if (!host || !/^\d+$/.test(port) || n < 1 || n > 65535 || /\s/.test(host)) throw new Error('Invalid host or port');
  return { host, port: n };
}

// Printable text only, one line, of a sane length: names come from outside.
const cleanName = s => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim().slice(0, LIMITS.name);

function parseOstpLink(raw) {
  raw = String(raw).trim();
  if (raw.length > LIMITS.link) throw new Error('The link is too long');
  if (!raw.toLowerCase().startsWith('ostp://')) throw new Error('Must start with ostp://');
  let rest = raw.slice(7).split('#')[0];
  const q = rest.indexOf('?');
  const authority = (q >= 0 ? rest.slice(0, q) : rest).replace(/\/+$/, '');
  const query = q >= 0 ? rest.slice(q + 1) : '';
  const at = authority.lastIndexOf('@');
  if (at < 0) throw new Error('Link has no access key');
  const key = linkDecode(authority.slice(0, at));
  if (!key) throw new Error('Link has an empty access key');
  if (key.length > LIMITS.key) throw new Error('The access key in the link is too long');
  const { host, port } = splitHostPort(authority.slice(at + 1));
  const server = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
  if (server.length > LIMITS.server) throw new Error('The server address in the link is too long');

  // server_pk is '' for a v5 link; a link that has `pk` is protocol v6.
  const out = { name: host, server, key, transport: 'udp', tls: false, tls_sni: '', tls_insecure: false, ws_path: '', server_pk: '' };
  for (const pair of query.split('&').filter(Boolean)) {
    const eq = pair.indexOf('=');
    const k = eq >= 0 ? pair.slice(0, eq) : pair;
    const v = linkDecode(eq >= 0 ? pair.slice(eq + 1) : '');
    if (k === 'type') out.transport = ['uot', 'tcp', 'http'].includes(v.toLowerCase()) ? 'uot' : 'udp';
    else if (k === 'tls') out.tls = truthy(v);
    else if (k === 'sni') out.tls_sni = v;
    else if (k === 'insecure') out.tls_insecure = truthy(v);
    else if (k === 'path') out.ws_path = v;
    else if (k === 'pk') out.server_pk = linkPk(v);
    else if (k === 'tun') { if (truthy(v)) out.tun = true; }
    else if (k === 'dns') { if (v.trim()) out.dns = v.trim().slice(0, LIMITS.server); }
    else if (k === 'owndns') { if (truthy(v)) out.owndns = true; }
    else if (k === 'dnsall') { if (truthy(v)) out.dnsall = true; }
    else if (k === 'name' && cleanName(v)) out.name = cleanName(v);
  }
  out.tls_sni = out.tls_sni.trim().slice(0, LIMITS.sni);
  out.ws_path = out.ws_path.trim().slice(0, LIMITS.path);
  out.name = cleanName(out.name) || host;
  if (out.tls || out.ws_path) out.transport = 'uot';
  return out;
}

// Returns false when the text is not a usable link (the user has been told).
function importFromLink(raw) {
  if (raw.length > LIMITS.link) { showToast('The text is too long to be a link', 'error'); return false; }
  if (isSubscriptionUrl(raw)) { addSubscription(raw.trim()); return true; }
  try {
    const parsed = parseOstpLink(raw);
    // Pre-fill editor
    editingProfileId = null;
    pendingLinkExtras = {};
    for (const k of ['tun', 'dns', 'owndns', 'dnsall', 'server_pk']) if (parsed[k]) pendingLinkExtras[k] = parsed[k];
    profileModalTitle.textContent = 'New profile';
    pmName.value = parsed.name;
    pmServer.value = parsed.server;
    pmKey.value = parsed.key;
    pmTransport.value = parsed.transport;
    setTlsFields(parsed);
    setDnsChoiceField(parsed);
    setProtocolLine(parsed);
    btnProfileDelete.style.display = 'none';
    profileModal.classList.remove('hidden');
    showToast('Check the details, then press Save', 'ok');
    return true;
  } catch (err) {
    showToast(err.message, 'error');
    return false;
  }
}

// ── SHARE ─────────────────────────────────────────────────────────────
function buildShareLink(p) {
  const uot = p.transport === 'uot';
  const tls = uot && !!p.tls;
  const params = [`type=${uot ? 'uot' : 'udp'}`];
  if (tls) params.push('tls=1');
  if (tls && p.tls_sni) params.push(`sni=${linkEncode(p.tls_sni)}`);
  if (tls && p.tls_insecure) params.push('insecure=1');
  if (uot && p.ws_path) params.push(`path=${linkEncode(p.ws_path)}`);
  if (p.tun) params.push('tun=true');
  if (p.dns) params.push(`dns=${linkEncode(p.dns)}`);
  if (p.owndns) params.push('owndns=true');
  if (p.dnsall) params.push('dnsall=true');
  if (p.name) params.push(`name=${linkEncode(p.name)}`);
  if (p.server_pk) params.push(`pk=${p.server_pk}`);
  return `ostp://${linkEncode(p.key)}@${p.server}?${params.join('&')}`;
}

async function openShare(id) {
  const p = profiles.find(p => p.id === id);
  if (!p) return;
  showShare('Share profile', buildShareLink(p));
}

let shareSeq = 0;
async function showShare(title, text) {
  $('share-title').textContent = title;
  shareLink.value = text;
  shareQr.innerHTML = '';
  const err = $('share-qr-error');
  err.style.display = 'none';
  shareModal.classList.remove('hidden');
  const mine = ++shareSeq;
  try {
    const svg = await invoke('generate_qr', { text });
    if (mine !== shareSeq) return; // another link was opened meanwhile
    if (svg) shareQr.innerHTML = svg;
    else throw new Error('QR codes need the desktop app');
  } catch (e) {
    if (mine !== shareSeq) return;
    err.textContent = 'The QR code could not be made: ' + (e?.message || e) + '. The link below still works.';
    err.style.display = '';
  }
}

// ── SUBSCRIPTIONS ─────────────────────────────────────────────────────
// A subscription URL (https://<domain>/<path>/<token>) returns the user's
// current links. Its profiles carry sub_id and are rewritten on every
// refresh, so server-side changes reach the app without a new link.
const SUBS_KEY = 'ostp_subscriptions_v1';

function loadSubs() {
  const raw = readJson(SUBS_KEY, []);
  if (!Array.isArray(raw)) return [];
  return raw.filter(s => isObj(s) && typeof s.id === 'string' && typeof s.url === 'string').slice(0, MAX_SUBS)
    .map(s => ({ ...s, serverInfo: normalizeServerInfo(s.serverInfo), keyExpired: s.keyExpired === true,
      pendingKeys: isObj(s.pendingKeys) ? s.pendingKeys : {}, keptKeys: isObj(s.keptKeys) ? s.keptKeys : {} }));
}
function saveSubs(subs) { writeJson(SUBS_KEY, subs); }

// Why a subscription URL cannot be used, or '' when it can.
function subscriptionUrlProblem(url) {
  if (url.length > LIMITS.url) return 'The subscription URL is too long';
  let u;
  try { u = new URL(url); } catch { return 'This is not a valid URL'; }
  if (u.protocol !== 'https:' || !u.hostname) return 'A subscription URL must start with https://';
  return '';
}

const isSubscriptionUrl = s => /^https:\/\//i.test(String(s).trim());
const subIsDue = s => Date.now() - (s.updatedAt || 0) >= (s.intervalHours || 12) * 3600 * 1000;
const refreshing = new Set();

function timeAgo(ms) {
  if (!ms) return 'never';
  const m = Math.floor((Date.now() - ms) / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${m} min ago`;
  if (m < 1440) return `${Math.floor(m / 60)} h ago`;
  return `${Math.floor(m / 1440)} d ago`;
}

function carrierOf(p) { return p.transport === 'uot' && p.tls ? 'tls' : (p.transport || 'udp'); }

// Rewrites the subscription's profiles from a fetched document, keeping the
// active carrier and per-profile tweaks.
const MAX_SUB_LINKS = 50;
const finiteOrNull = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);

function applySubscription(sub, doc) {
  if (!isObj(doc)) throw new Error('the answer is not a subscription');
  const links = [];
  let badKey = '';
  const rawLinks = Array.isArray(doc.links) ? doc.links.slice(0, MAX_SUB_LINKS) : [];
  for (const l of rawLinks) {
    if (typeof l !== 'string') continue;
    try { links.push(parseOstpLink(l)); }
    catch (e) { if (!badKey && /server key \(pk\)/.test(e.message)) badKey = e.message; /* other malformed links are skipped */ }
  }
  // A link whose server key is damaged is not turned into a v5 profile; if nothing else is usable, say why.
  if (!links.length) throw new Error(badKey || 'the subscription has no usable links');
  const others = profiles.filter(p => p.sub_id !== sub.id).length;
  if (others + links.length > MAX_PROFILES) throw new Error(`the app keeps up to ${MAX_PROFILES} profiles`);

  sub.name = cleanName(doc.name || '') || (() => { try { return new URL(sub.url).host; } catch { return sub.url.slice(0, LIMITS.name); } })();
  sub.intervalHours = clampInt(doc.update_interval_hours, 1, 720, 12);
  sub.usedBytes = isObj(doc.usage) ? finiteOrNull(doc.usage.used_bytes) : null;
  sub.limitBytes = isObj(doc.usage) ? finiteOrNull(doc.usage.limit_bytes) : null;
  sub.updatedAt = Date.now();
  sub.lastError = null;

  const old = profiles.filter(p => p.sub_id === sub.id);
  const activeOld = old.find(p => p.id === activeId);
  // The same server and carrier with another key (or none) keeps its old
  // profile; the person is asked on the subscription card.
  const pending = {}, kept = {};
  const fresh = links.map((l, i) => {
    const k = pinKey(l.server, carrierOf(l));
    const same = old.find(p => pinKey(p.server, carrierOf(p)) === k);
    if (same) {
      const act = pinAction(same.server_pk, l.server_pk, sub.keptKeys?.[k]);
      if (act === 'ask') { pending[k] = l.server_pk || ''; return same; }
      if (act === 'keep-old-silent') { kept[k] = l.server_pk || ''; return same; }
    }
    const prev = old.find(p => carrierOf(p) === carrierOf(l));
    const merged = { ...(prev || {}), ...l, id: prev ? prev.id : genId(), sub_id: sub.id,
             name: l.name || `${sub.name} · ${carrierOf(l).toUpperCase()}` };
    // What the server says now wins; the user's dns_choice stays with the profile.
    if (!l.owndns) delete merged.owndns;
    if (!l.dnsall) delete merged.dnsall;
    return merged;
  });
  sub.pendingKeys = pending;
  sub.keptKeys = kept;
  // Profiles added by hand for the same key and carrier are what this
  // subscription now provides: keep one copy, the subscription's.
  const covered = p => !p.sub_id && fresh.some(f => f.key === p.key && f.server === p.server && carrierOf(f) === carrierOf(p));
  const replaced = profiles.find(p => p.id === activeId && covered(p));
  profiles = profiles.filter(p => !covered(p));
  const at = profiles.findIndex(p => p.sub_id === sub.id);
  profiles = profiles.filter(p => p.sub_id !== sub.id);
  profiles.splice(at >= 0 ? at : profiles.length, 0, ...fresh);

  if (activeOld || replaced) {
    const was = activeOld || replaced;
    const same = fresh.find(p => carrierOf(p) === carrierOf(was)) || fresh[0];
    activeId = same.id;
  } else if (!activeId || !profiles.some(p => p.id === activeId)) {
    activeId = fresh[0].id;
  }
  saveActiveId(activeId);
  saveProfiles(profiles);
  return fresh.length;
}

const sendHwidOn = () => !!loadClientSettings().sendHwid;

async function downloadSubscription(url, sendHwid) {
  const doc = await invoke('fetch_subscription', { url, sendHwid, ...trafficArgs(loadClientSettings()) });
  if (!doc) throw new Error('subscriptions need the desktop app');
  return doc;
}

async function refreshSubscription(id, { quiet = false } = {}) {
  const url = loadSubs().find(s => s.id === id)?.url;
  if (!url || refreshing.has(id)) return;
  refreshing.add(id);
  renderSubs();
  let outcome = null;
  try {
    let doc;
    try {
      doc = await downloadSubscription(url, sendHwidOn());
    } catch (e) {
      // A server that limits devices asked for an ID while sending is off. Only a
      // fetch the person started may ask about it; a background refresh never does.
      const err = classifyFetchError(e?.message || e);
      if (!shouldAskToSend({ ...err, manual: !quiet, sendOn: sendHwidOn(), retried: false })) throw e;
      if (!await confirmBox(SEND_DIALOG.title, SEND_DIALOG.text, SEND_DIALOG.ok, false)) throw e;
      inSendHwid.checked = true;
      collectAndSaveSettings();
      doc = await downloadSubscription(url, true);
    }
    outcome = { doc };
  } catch (e) {
    outcome = { error: String(e?.message || e) };
  }
  refreshing.delete(id);
  // The list is read again: the subscription may have been removed, or the
  // list changed, while the download ran.
  const subs = loadSubs();
  const sub = subs.find(s => s.id === id);
  if (sub) {
    try {
      if (outcome.error) throw new Error(outcome.error);
      const n = applySubscription(sub, outcome.doc);
      if (!quiet) showToast(`Subscription updated: ${n} ${n === 1 ? 'profile' : 'profiles'}`, 'ok');
    } catch (e) {
      sub.lastError = cardMessage(classifyFetchError(e?.message || e)).slice(0, 300);
      if (!quiet) showToast('Could not update the subscription: ' + sub.lastError, 'error');
    }
    saveSubs(subs);
  }
  renderSubs();
  renderProfiles();
  persistConfig();
}

// "Accept the new key": the pinned profiles take the waiting keys, then a
// refresh brings the rest of the new links.
async function acceptNewKeys(id) {
  const subs = loadSubs();
  const sub = subs.find(s => s.id === id);
  if (!sub) return;
  for (const p of profiles) {
    if (p.sub_id !== id) continue;
    const pk = sub.pendingKeys[pinKey(p.server, carrierOf(p))];
    if (typeof pk === 'string') p.server_pk = pk;
  }
  sub.pendingKeys = {};
  sub.keptKeys = {};
  saveSubs(subs);
  saveProfiles(profiles);
  renderSubs();
  renderProfiles();
  await refreshSubscription(id);
}

// "Keep the old one": the waiting keys are refused and not asked about again.
function keepOldKeys(id) {
  const subs = loadSubs();
  const sub = subs.find(s => s.id === id);
  if (!sub) return;
  sub.keptKeys = { ...sub.keptKeys, ...sub.pendingKeys };
  sub.pendingKeys = {};
  saveSubs(subs);
  renderSubs();
}

async function addSubscription(url) {
  url = String(url).trim();
  const problem = subscriptionUrlProblem(url);
  if (problem) { showToast(problem, 'error'); return; }
  const subs = loadSubs();
  let sub = subs.find(s => s.url === url);
  if (sub && refreshing.has(sub.id)) { showToast('This subscription is already being fetched'); return; }
  if (!sub && subs.length >= MAX_SUBS) {
    showToast(`The app keeps up to ${MAX_SUBS} subscriptions. Remove one first.`, 'error'); return;
  }
  if (!sub) {
    sub = { id: 'sub' + genId(), url, name: '', updatedAt: 0, intervalHours: 12 };
    subs.push(sub);
    saveSubs(subs);
  }
  showToast('Fetching the subscription…');
  await refreshSubscription(sub.id);
  const saved = loadSubs().find(s => s.id === sub.id);
  // A URL that never worked is not worth keeping.
  if (saved && !saved.updatedAt) {
    saveSubs(loadSubs().filter(s => s.id !== sub.id));
    renderSubs();
  }
}

async function removeSubscription(id) {
  const sub = loadSubs().find(s => s.id === id);
  if (!sub || !await confirmBox(`Remove "${sub.name || sub.url}"?`, 'The subscription and its profiles are removed from this app.', 'Remove subscription')) return;
  saveSubs(loadSubs().filter(s => s.id !== id));
  profiles = profiles.filter(p => p.sub_id !== id);
  if (!profiles.some(p => p.id === activeId)) { activeId = profiles[0]?.id || null; saveActiveId(activeId); }
  saveProfiles(profiles);
  renderSubs();
  renderProfiles();
}

async function refreshDueSubscriptions() {
  for (const s of loadSubs().filter(subIsDue)) await refreshSubscription(s.id, { quiet: true });
}

const ICON_CHEVRON = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 6 15 12 9 18"/></svg>';
const ICON_INFO = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="11"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';

// One foldable group: a header row and its profiles. `actions` are extra
// buttons in the header; `unavailable` marks every profile of the group.
function profileGroup({ id, name, count, summary, error, bar, actions = '', members, open, unavailable = '', notice = null }) {
  const card = document.createElement('div');
  card.className = 'sub-card group' + (open ? ' open' : '');
  card.innerHTML = `
    <div class="sub-head">
      <button class="group-toggle" aria-expanded="${open}" title="${open ? 'Fold' : 'Unfold'}">
        <span class="group-chevron">${ICON_CHEVRON}</span>
        <span class="sub-name"></span>
        <span class="group-count">${count}</span>
      </button>
      ${actions}
    </div>
    ${bar}
    <div class="sub-meta"></div>
    <div class="sub-error"></div>
    <div class="sub-profiles"></div>`;
  card.querySelector('.sub-name').textContent = name;
  const meta = card.querySelector('.sub-meta');
  meta.textContent = summary;
  if (!summary) meta.remove();
  const err = card.querySelector('.sub-error');
  err.textContent = error || '';
  if (!error) err.remove();
  if (notice) card.querySelector('.sub-profiles').before(notice);
  const own = card.querySelector('.sub-profiles');
  if (open) members.forEach(p => own.appendChild(profileCard(p, { compact: true, unavailable })));
  card.querySelector('.group-toggle').addEventListener('click', () => {
    if (profileQuery) return; // a search shows every match unfolded
    setGroupOpen(id, !open);
    renderSubs();
    document.querySelector(`.sub-card[data-group="${CSS.escape(id)}"] .group-toggle`)?.focus();
  });
  card.dataset.group = id;
  return card;
}

function subSummary(s) {
  const used = s.usedBytes, limit = s.limitBytes;
  const usage = used == null ? '' : (limit ? `${fmtBytes(used)} of ${fmtBytes(limit)}` : `${fmtBytes(used)} used`);
  return [usage, expiryLabel(subscriptionExpiry(s)), `updated ${timeAgo(s.updatedAt)}`].filter(Boolean).join(' · ');
}

function keyChangeNotice(id) {
  const box = document.createElement('div');
  box.className = 'key-change';
  const text = document.createElement('p');
  text.textContent = "The server's key changed in this subscription. If the operator did not tell you about a new key, someone may be intercepting the subscription.";
  const row = document.createElement('div');
  row.className = 'key-change-actions';
  const accept = document.createElement('button');
  accept.className = 'btn primary compact-btn';
  accept.type = 'button';
  accept.textContent = 'Accept the new key';
  accept.addEventListener('click', () => acceptNewKeys(id));
  const keep = document.createElement('button');
  keep.className = 'btn secondary compact-btn';
  keep.type = 'button';
  keep.textContent = 'Keep the old one';
  keep.addEventListener('click', () => keepOldKeys(id));
  row.append(accept, keep);
  box.append(text, row);
  return box;
}

function renderSubs() {
  const subs = loadSubs();
  updateRoomsNavigation(subs);
  $('sub-section').style.display = subs.length ? '' : 'none';
  const list = $('sub-list');
  list.innerHTML = '';
  if (!subs.length) return;
  const q = profileQuery;
  let shown = 0;
  for (const s of subs) {
    const all = profiles.filter(p => p.sub_id === s.id);
    const nameHit = !q || (s.name || s.url).toLowerCase().includes(q);
    const members = nameHit ? all : all.filter(p => profileMatches(p, q));
    if (q && !members.length && !nameHit) continue;
    shown++;
    const used = s.usedBytes, limit = s.limitBytes;
    const ratio = used != null && limit ? Math.min(1, used / limit) : null;
    const expired = subscriptionExpiry(s)?.expired;
    const card = profileGroup({
      id: s.id,
      name: s.name || s.url,
      count: all.length,
      summary: subSummary(s),
      error: s.lastError,
      notice: Object.keys(s.pendingKeys).length ? keyChangeNotice(s.id) : null,
      bar: ratio != null ? `<div class="sub-bar${ratio >= 1 ? ' full' : ratio >= 0.8 ? ' warn' : ''}"><div style="width:${(ratio * 100).toFixed(1)}%"></div></div>` : '',
      members,
      open: !!q || groupOpen(s.id, all),
      unavailable: expired ? 'Unavailable: the key of this subscription expired' : '',
      actions: `
        ${roomsButtonVisible({ connected: appState === 'connected', sessionSubId: sessionSubId(), subId: s.id, info: s.serverInfo })
          ? `<button class="profile-action-btn sub-rooms" title="Rooms" aria-label="Rooms">${ICON_PEOPLE}</button>` : ''}
        <button class="profile-action-btn sub-refresh${refreshing.has(s.id) ? ' spinning' : ''}" title="Update subscription now">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
        </button>
        <details class="subscription-actions">
          <summary class="profile-action-btn" aria-label="Subscription actions" title="Subscription actions">···</summary>
          <div class="subscription-menu">
        <button class="profile-action-btn sub-info" title="Server information">${ICON_INFO}</button>
        <button class="profile-action-btn sub-share" title="Share subscription (QR)">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM18 18h3v3h-3z"/></svg>
        </button>
        <button class="profile-action-btn sub-remove" title="Remove subscription">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
        </button>
          </div>
        </details>`,
    });
    if (expired) card.classList.add('expired');
    card.querySelector('.sub-rooms')?.addEventListener('click', () => showScreen('rooms'));
    card.querySelector('.sub-info').addEventListener('click', () => openServerInfo(s.id));
    card.querySelector('.sub-refresh').addEventListener('click', () => refreshSubscription(s.id));
    card.querySelector('.sub-share').addEventListener('click', () => showShare('Share subscription', s.url));
    card.querySelector('.sub-remove').addEventListener('click', () => removeSubscription(s.id));
    list.appendChild(card);
  }
  const manual = profiles.filter(p => !p.sub_id);
  const manualShown = q ? manual.filter(p => profileMatches(p, q)) : manual;
  if (manualShown.length) {
    shown++;
    list.appendChild(profileGroup({
      id: MANUAL_GROUP, name: 'Added by hand', count: manual.length, summary: '', error: '', bar: '',
      members: manualShown, open: !!q || groupOpen(MANUAL_GROUP, manual),
    }));
  }
  if (q && !shown) {
    const none = document.createElement('p');
    none.className = 'empty-note';
    none.textContent = `Nothing named like "${$('profile-search').value.trim()}".`;
    list.appendChild(none);
  }
}

function updateRoomsNavigation(subs = loadSubs()) {
  const id = sessionSubId();
  const sub = subs.find(item => item.id === id);
  const visible = !!sub && roomsButtonVisible({
    connected: appState === 'connected', sessionSubId: id, subId: sub.id, info: sub.serverInfo,
  });
  document.querySelector('[data-screen="rooms"]').classList.toggle('hidden', !visible);
}

// ── ROOMS ─────────────────────────────────────────────────────────────
// A room is a private network between members who joined it on the server the
// app is connected to. The button on a subscription's card exists only while
// connected to a server whose info (said inside the tunnel) offers rooms.
// Everything here asks the core (`rooms_state`, `rooms_request`); the page
// shows what the core reports, not what was asked.
const ICON_PEOPLE = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>';
const ICON_LOCK = '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-label="Has a password"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>';
const ROOMS_POLL_MS = 1000;
const ROOMS_LIST_MS = 10000;
let roomsState = null;
let roomsTimer = null;
let roomsDrawn = '';
let roomsListAt = 0;
let roomsBusy = false;

const roomsActive = () => $('rooms-screen').classList.contains('active');

async function roomsRequest(req) {
  try {
    return await invoke('rooms_request', { req });
  } catch (e) {
    return { ok: false, code: 'error', message: String(e?.message || e) };
  }
}

async function pullRooms() {
  try {
    roomsState = normalizeRoomsState(await invoke('rooms_state'));
  } catch {
    roomsState = null;
  }
}

function showRoomsProblem(text) {
  const box = $('rooms-problem');
  box.textContent = text || '';
  box.classList.toggle('hidden', !text);
}

// What the core says went wrong with the room (it ended, a join was refused)
// stays on the page until the next action.
async function roomsTick() {
  if (!roomsActive()) { stopRoomsPoll(); return; }
  await pullRooms();
  if (roomsActive() && roomsState?.available && !roomsState.current && Date.now() - roomsListAt > ROOMS_LIST_MS) {
    roomsListAt = Date.now();
    await roomsRequest({ op: 'list' });
    await pullRooms();
  }
  renderRooms();
}

function startRoomsPoll() {
  stopRoomsPoll();
  roomsTimer = setInterval(roomsTick, ROOMS_POLL_MS);
}

function stopRoomsPoll() {
  clearInterval(roomsTimer);
  roomsTimer = null;
}

// The first visit asks for a display name before anything else is shown.
async function enterRooms() {
  showRoomsProblem('');
  roomsDrawn = '';
  roomsListAt = 0;
  roomsState = null;
  renderRooms();
  if (!cleanNick(loadClientSettings().roomNick)) {
    if (!await askNick({ first: true })) { showScreen('settings'); return; }
  }
  await pullRooms();
  if (appState === 'connected' && roomsState?.available) {
    roomsListAt = Date.now();
    await roomsRequest({ op: 'list' });
    await pullRooms();
  }
  renderRooms();
  startRoomsPoll();
}

// Asks for the display name; resolves to the saved name, or null when the
// user cancelled. The name is kept in the settings, given to the core, and
// written to the config for the next start.
function askNick({ first }) {
  return new Promise(resolve => {
    const modal = $('nick-modal');
    const input = $('nick-input');
    $('nick-title').textContent = first ? 'Choose a display name' : 'Your display name';
    $('nick-error').textContent = '';
    input.value = cleanNick(loadClientSettings().roomNick) || '';
    $('btn-nick-save').textContent = 'Save name';
    const done = v => {
      modal.classList.add('hidden');
      $('btn-nick-save').onclick = null;
      $('btn-nick-cancel').onclick = null;
      input.onkeydown = null;
      resolve(v);
    };
    const save = async () => {
      const nick = cleanNick(input.value);
      if (!nick) { $('nick-error').textContent = 'A display name is 1 to 24 letters, digits, spaces, - and _.'; return; }
      saveClientSettings({ ...loadClientSettings(), roomNick: nick });
      try { await invoke('rooms_set_nick', { nick }); } catch { /* no tunnel yet: it is given at the next start */ }
      persistConfig();
      if (!first) showToast('Saved. It applies the next time you join a room.', 'ok');
      done(nick);
    };
    $('btn-nick-save').onclick = save;
    $('btn-nick-cancel').onclick = () => done(null);
    input.onkeydown = e => { if (e.key === 'Enter') save(); else if (e.key === 'Escape') done(null); };
    modal.classList.remove('hidden');
    input.focus();
  });
}

// A password for one room; resolves to it, or null on cancel.
function askRoomPassword({ title, text, ok }) {
  return new Promise(resolve => {
    const modal = $('room-pass-modal');
    const input = $('room-pass-input');
    $('room-pass-title').textContent = title;
    $('room-pass-text').textContent = text || '';
    $('room-pass-error').textContent = '';
    $('btn-room-pass-ok').textContent = ok;
    input.value = '';
    const done = v => {
      modal.classList.add('hidden');
      $('btn-room-pass-ok').onclick = null;
      $('btn-room-pass-cancel').onclick = null;
      input.onkeydown = null;
      resolve(v);
    };
    const accept = () => {
      if (!input.value) { $('room-pass-error').textContent = 'Type the password.'; return; }
      done(input.value);
    };
    $('btn-room-pass-ok').onclick = accept;
    $('btn-room-pass-cancel').onclick = () => done(null);
    input.onkeydown = e => { if (e.key === 'Enter') accept(); else if (e.key === 'Escape') done(null); };
    modal.classList.remove('hidden');
    input.focus();
  });
}

function setHidden(id, hidden) { $(id).classList.toggle('hidden', !!hidden); }

function renderRooms() {
  const settings = loadClientSettings();
  const view = roomsView({ settings, state: roomsState, connected: appState === 'connected' });
  const key = JSON.stringify([view, roomsState, appState]);
  if (key === roomsDrawn) return;
  roomsDrawn = key;
  setHidden('rooms-current', view !== 'room');
  setHidden('rooms-lobby', view !== 'lobby');
  const notes = {
    'nick': '',
    'not-connected': 'Connect to a server to use its rooms.',
    'needs-tun': 'Rooms work in TUN mode only. Turn on TUN mode in the settings and connect again.',
    'unavailable': 'This server has no rooms for you.',
  };
  $('rooms-note').textContent = notes[view] || '';
  setHidden('rooms-note', !notes[view]);
  // What the core says ended the room or refused it.
  if (roomsState?.problem?.message) showRoomsProblem(roomsState.problem.message);
  if (view === 'room') renderCurrentRoom(roomsState.current);
  if (view === 'lobby') renderLobby(roomsState);
}

function renderCurrentRoom(c) {
  $('room-cur-name').textContent = c.name;
  const state = $('room-cur-state');
  state.textContent = c.joining ? 'Joining…' : '';
  setHidden('room-cur-state', !c.joining);
  $('room-cur-addr').textContent = c.address || '-';
  $('room-cur-net').textContent = c.network || '-';
  $('room-cur-me').textContent = c.me || '-';
  $('room-cur-ports').textContent = c.ports.length ? c.ports.join(', ') : 'everything';
  $('btn-room-copy').disabled = !c.address;
  setHidden('btn-room-passwd', !(c.joined && c.creator));
  setHidden('btn-room-delete', !(c.joined && c.creator));
  const box = $('room-members');
  box.replaceChildren();
  for (const m of c.members) {
    const row = document.createElement('div');
    row.className = 'kv-row';
    const main = document.createElement('span');
    main.className = 'member-main';
    const name = document.createElement('span');
    name.textContent = memberLabel(m) + (m.address === c.address ? ' (you)' : '');
    const addr = document.createElement('span');
    addr.className = 'member-addr';
    addr.textContent = m.address;
    main.append(name, addr);
    if (m.address && m.address !== c.address) {
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'member-copy';
      copy.textContent = m.address;
      copy.title = 'Copy address';
      copy.setAttribute('aria-label', 'Copy address ' + m.address);
      copy.onclick = async () => {
        try { await navigator.clipboard.writeText(m.address); showToast('Address copied', 'ok'); }
        catch { showToast('Could not copy address', 'error'); }
      };
      addr.replaceWith(copy);
    }
    const side = document.createElement('span');
    side.className = 'v-wrap';
    const st = document.createElement('span');
    st.className = 'member-state' + (m.online ? ' is-on' : '');
    st.textContent = m.online ? 'online' : 'offline';
    side.appendChild(st);
    if (c.creator && c.joined && m.address !== c.address) {
      const kick = document.createElement('button');
      kick.type = 'button';
      kick.className = 'btn secondary compact-btn';
      kick.textContent = 'Remove';
      kick.addEventListener('click', () => kickMember(m, c.name));
      side.appendChild(kick);
    }
    row.append(main, side);
    box.appendChild(row);
  }
}

function filterRooms() {
  const field = $('room-filter');
  const rooms = [...$('rooms-list').children];
  const query = field.value.trim().toLowerCase();
  field.classList.toggle('hidden', rooms.length < 5 && !query);
  for (const row of rooms) {
    row.classList.toggle('hidden', !row.querySelector('.room-name').textContent.toLowerCase().includes(query));
  }
  setHidden('room-no-match', !rooms.length || rooms.some(row => !row.classList.contains('hidden')));
}

function renderLobby(st) {
  const box = $('rooms-list');
  box.replaceChildren();
  setHidden('rooms-empty', st.list.length > 0);
  setHidden('rooms-list', st.list.length === 0);
  for (const r of st.list) {
    const row = listRow(r);
    const el = document.createElement('div');
    el.className = 'room-row';
    const main = document.createElement('span');
    main.className = 'room-main';
    const name = document.createElement('span');
    name.className = 'room-name';
    name.textContent = row.name;
    const meta = document.createElement('span');
    meta.className = 'room-meta';
    if (row.lock) meta.insertAdjacentHTML('beforeend', ICON_LOCK);
    meta.append(document.createTextNode(row.mine ? `${row.people}, you are in it` : row.people));
    main.append(name, meta);
    const join = document.createElement('button');
    join.type = 'button';
    join.className = 'btn secondary compact-btn';
    join.textContent = 'Join';
    join.addEventListener('click', () => joinRoom(r.name, r.password && !r.mine));
    el.append(main, join);
    box.appendChild(el);
  }
  filterRooms();
  setHidden('rooms-create-block', !st.userRooms);
  $('room-new-hint').textContent = `At least ${st.minPassword} characters`;
}

async function afterRoomsAction(reply) {
  roomsDrawn = '';
  showRoomsProblem(reply && !reply.ok ? roomErrorText(reply) : '');
  await pullRooms();
  renderRooms();
}

async function joinRoom(name, needsPassword, typed = null) {
  if (roomsBusy) return;
  let password = typed ?? '';
  if (needsPassword && typed == null) {
    password = await askRoomPassword({ title: `Join "${name}"`, text: 'Enter the room password.', ok: 'Join room' });
    if (password == null) return;
  }
  roomsBusy = true;
  try {
    const reply = await roomsRequest({ op: 'join', name, password });
    await afterRoomsAction(reply);
    if (reply.ok) { $('room-join-pass').value = ''; }
  } finally {
    roomsBusy = false;
  }
}

async function kickMember(m, room) {
  if (!await confirmBox(`Remove ${memberLabel(m)}?`, `They are taken out of "${room}". They can join again with the password.`, 'Remove member')) return;
  await afterRoomsAction(await roomsRequest({ op: 'kick', address: m.address }));
}

function setupRooms() {
  $('btn-rooms-back').addEventListener('click', () => { stopRoomsPoll(); showScreen('settings'); });
  $('btn-rooms-nick').addEventListener('click', () => askNick({ first: false }));
  $('btn-room-copy').addEventListener('click', async () => {
    const addr = roomsState?.current?.address;
    if (!addr) return;
    try { await navigator.clipboard.writeText(addr); showToast('Address copied', 'ok'); }
    catch { showToast('Could not copy: ' + addr, 'error'); }
  });
  $('btn-room-join').addEventListener('click', () => {
    const name = $('room-join-name').value.trim();
    if (!name) { showRoomsProblem('Type the name of the room.'); return; }
    joinRoom(name, false, $('room-join-pass').value);
  });
  $('btn-room-create').addEventListener('click', async () => {
    if (roomsBusy) return;
    const name = cleanRoomName($('room-new-name').value);
    if (!name) { showRoomsProblem(roomErrorText({ ok: false, code: 'bad_name' })); return; }
    const password = $('room-new-pass').value;
    const min = roomsState?.minPassword || 8;
    if ([...password].length < min) { showRoomsProblem(`The password must be at least ${min} characters.`); return; }
    roomsBusy = true;
    try {
      const reply = await roomsRequest({ op: 'create', name, password, listed: $('room-new-listed').checked });
      await afterRoomsAction(reply);
      if (reply.ok) { $('room-new-pass').value = ''; $('room-new-name').value = ''; }
    } finally {
      roomsBusy = false;
    }
  });
  $('btn-room-leave').addEventListener('click', async () => {
    const c = roomsState?.current;
    if (!c) return;
    const text = c.creator ? 'You made this room. Someone else in it becomes its creator.' : 'You can join again later.';
    if (!await confirmBox(`Leave "${c.name}"?`, text, 'Leave room', false)) return;
    await afterRoomsAction(await roomsRequest({ op: 'leave' }));
  });
  $('btn-room-passwd').addEventListener('click', async () => {
    const password = await askRoomPassword({ title: 'New password', text: `At least ${roomsState?.minPassword || 8} characters. The old one stops working; members stay in.`, ok: 'Change password' });
    if (password == null) return;
    const reply = await roomsRequest({ op: 'passwd', password });
    await afterRoomsAction(reply);
    if (reply.ok) showToast('Password changed', 'ok');
  });
  $('btn-room-delete').addEventListener('click', async () => {
    const c = roomsState?.current;
    if (!c || !await confirmBox(`Delete "${c.name}"?`, 'Everyone in it is taken out, and the room is gone.', 'Delete room')) return;
    await afterRoomsAction(await roomsRequest({ op: 'delete' }));
  });
}


// ── SERVER INFORMATION ────────────────────────────────────────────────
// The core reports it inside the tunnel, never in the subscription document
// (anyone with the URL can fetch that). It is kept with the subscription the
// connection was started from, so the window shows the last copy offline.
const INFO_PULL_MS = 60000;
let infoPulledAt = 0;
let infoRequested = false;
// What the core answered to the last request for a fresh copy: false = the
// server does not provide information (an older server); null = not asked.
let infoRequestSent = null;

// The subscription of the profile the running connection was started with.
function sessionSubId() {
  try {
    const p = sessionProfile ? JSON.parse(sessionProfile) : null;
    if (p) return p.sub_id || null;
  } catch { /* fall back to the selection */ }
  return profiles.find(p => p.id === activeId)?.sub_id || null;
}

function storeServerInfo(subId, info) {
  if (!subId || !info) return;
  const subs = loadSubs();
  const sub = subs.find(s => s.id === subId);
  if (!sub) return;
  const changed = JSON.stringify(sub.serverInfo) !== JSON.stringify(info);
  const at = info.key?.expires_at;
  const wasExpired = sub.keyExpired;
  sub.serverInfo = info;
  sub.infoAt = Date.now();
  if (at == null || at * 1000 > Date.now()) sub.keyExpired = false;
  saveSubs(subs);
  if (changed || wasExpired !== sub.keyExpired) renderSubs();
}

// Reads what the core has; `ask` first asks the server for a fresh copy.
async function pullServerInfo({ ask = false } = {}) {
  const subId = sessionSubId();
  if (!subId || appState !== 'connected') return null;
  try {
    if (ask) infoRequestSent = (await invoke('request_server_info')) === false ? false : true;
    const info = normalizeServerInfo(await invoke('get_server_info'));
    if (info) storeServerInfo(subId, info);
    return info;
  } catch {
    return null; // a core without these commands: nothing to show
  }
}

// From the poll while connected: ask once, then read every minute.
function serverInfoTick() {
  const now = Date.now();
  if (!infoRequested) { infoRequested = true; infoPulledAt = now; pullServerInfo({ ask: true }); return; }
  if (now - infoPulledAt >= INFO_PULL_MS) { infoPulledAt = now; pullServerInfo(); }
}

function markKeyExpired(subId) {
  const subs = loadSubs();
  const sub = subs.find(s => s.id === subId);
  if (!sub) return;
  sub.keyExpired = true;
  saveSubs(subs);
  renderSubs();
}

function infoSection(parent, title, note) {
  const h = document.createElement('div');
  h.className = 'user-modal-section';
  h.textContent = title;
  parent.appendChild(h);
  if (note) {
    const p = document.createElement('p');
    p.className = 'card-note info-note';
    p.textContent = note;
    parent.appendChild(p);
  }
  const box = document.createElement('div');
  box.className = 'kv-card';
  parent.appendChild(box);
  return box;
}
function infoRow(box, k, v, cls = '') {
  if (v == null || v === '') return;
  const row = document.createElement('div');
  row.className = 'kv-row';
  const a = document.createElement('span');
  a.className = 'k';
  a.textContent = k;
  const b = document.createElement('span');
  b.className = ('v ' + cls).trim();
  b.textContent = v;
  b.title = v;
  row.append(a, b);
  box.appendChild(row);
}
const yesNo = v => (v == null ? null : v ? 'yes' : 'no');

// A link in the operator's text opens only after the user sees where it goes.
async function openLink(url) {
  if (!await confirmBox('Open this link?', url, 'Open link', false)) return;
  try { openUrl(url); } catch (e) { showToast(String(e?.message || e), 'error'); }
}

function fillServerInfo(sub, status, { unsupported = false } = {}) {
  const body = $('info-body');
  body.replaceChildren();
  const info = sub.serverInfo;
  const o = info?.operator, srv = info?.server, key = info?.key;
  if (status) {
    const p = document.createElement('p');
    p.className = 'modal-text';
    p.textContent = status;
    body.appendChild(p);
  }
  {
    const box = infoSection(body, 'Operator', 'Written by the operator of this server, in their own words. The app does not check it.');
    const given = (k, v) => (v ? infoRow(box, k, v) : infoRow(box, k, 'Not given by the operator', 'is-muted'));
    given('Name', o?.name);
    given('Location', o?.location);
    given('Contact', o?.contact);
    if (o?.about) {
      const md = document.createElement('div');
      md.className = 'md';
      renderMarkdown(md, o.about, openLink);
      body.appendChild(md);
    } else {
      given('About', null);
    }
  }
  if (srv) {
    const box = infoSection(body, 'Reported by the server');
    infoRow(box, 'Version', srv.version, 'mono');
    infoRow(box, 'Carriers', srv.carriers.length ? srv.carriers.map(c => c.toUpperCase()).join(', ') : null);
    infoRow(box, 'Log privacy', srv.log_privacy, srv.log_privacy === 'debug' ? 'is-warn' : '');
    infoRow(box, 'IPv6', yesNo(srv.ipv6));
    infoRow(box, 'DNS filtering', yesNo(srv.dns_filtering));
    if (srv.log_privacy) {
      const p = document.createElement('p');
      p.className = 'card-note';
      p.textContent = LOG_PRIVACY_TEXT[srv.log_privacy];
      body.appendChild(p);
    }
  }
  const used = key ? key.used_bytes : (sub.usedBytes ?? null);
  const limit = key ? key.limit_bytes : (sub.limitBytes ?? null);
  const exp = subscriptionExpiry(sub);
  if (used != null || limit != null || exp || key) {
    const box = infoSection(body, 'Your key');
    infoRow(box, 'Traffic', used == null ? null : limit ? `${fmtBytes(used)} of ${fmtBytes(limit)}` : `${fmtBytes(used)}, no limit`);
    if (exp) {
      infoRow(box, 'Valid', exp.expired ? (exp.date ? `expired on ${exp.date}` : 'expired') : expiryLabel(exp),
        exp.expired ? 'is-bad' : exp.daysLeft < 7 ? 'is-warn' : '');
    } else if (key) {
      infoRow(box, 'Valid', 'no end date');
    }
    if (key) infoRow(box, 'Devices', key.max_devices != null ? `up to ${key.max_devices}` : 'no limit');
  }
  const foot = document.createElement('p');
  foot.className = 'card-note';
  foot.textContent = !info ? (unsupported
      ? 'This server does not send information about itself. It needs OSTP 0.5.0-beta.1 or newer.'
      : "Connect once to see the server's information.")
    : sub.infoAt ? `As of ${new Date(sub.infoAt).toLocaleString()}.` : '';
  if (foot.textContent) body.appendChild(foot);
}

let infoSeq = 0;
async function openServerInfo(subId) {
  const sub = loadSubs().find(s => s.id === subId);
  if (!sub) return;
  const seq = ++infoSeq;
  $('info-title').textContent = sub.name || sub.url;
  const live = appState === 'connected' && sessionSubId() === subId;
  fillServerInfo(sub, live ? 'Asking the server for fresh information…' : '');
  $('info-modal').classList.remove('hidden');
  if (!live) return;
  // The answer comes over the tunnel; the core may need a moment.
  let fresh = null;
  for (let i = 0; i < 6 && !fresh; i++) {
    fresh = await pullServerInfo({ ask: i === 0 });
    if (seq !== infoSeq || $('info-modal').classList.contains('hidden')) return;
    if (!fresh && infoRequestSent === false) break; // the server does not provide it: no point waiting
    if (!fresh) await new Promise(r => setTimeout(r, 1000));
  }
  const now = loadSubs().find(s => s.id === subId);
  const unsupported = !fresh && infoRequestSent === false;
  if (now) fillServerInfo(now, fresh || unsupported ? '' : 'The server did not answer; this is the last copy.', { unsupported });
}

// ── PROBER ────────────────────────────────────────────────────────────
let lastMatrix = null;
const CARRIER_NAMES = { udp: 'UDP', uot: 'TCP', uot_tls: 'TLS' };
const carrierName = t => CARRIER_NAMES[t] || String(t).toUpperCase();

function proberTls(p) {
  if (p.transport !== 'uot' || !p.tls) return null;
  return { sni: p.tls_sni || '', insecure: !!p.tls_insecure, ws_path: p.ws_path || null };
}

function fillProberProfiles() {
  const sel = $('pr-profile');
  sel.innerHTML = profiles.map(p =>
    `<option value="${escHtml(p.id)}"${p.id === activeId ? ' selected' : ''}>${escHtml(p.name || p.server)}${
      (p.name || '').toUpperCase().includes(carrierOf(p).toUpperCase()) ? '' : ' — ' + escHtml(carrierOf(p).toUpperCase())}</option>`).join('');
}

function prStatus(msg, state = '') {
  const el = $('pr-status');
  el.textContent = msg;
  el.className = 'prober-status' + (state ? ' ' + state : '');
}

function prCard(title, html) {
  const card = document.createElement('div');
  card.className = 'pr-card';
  card.innerHTML = `<h4>${escHtml(title)}</h4>${html}`;
  const box = $('pr-results');
  box.prepend(card);
  // Old results scroll away; the page does not grow without end.
  while (box.children.length > 8) box.lastElementChild.remove();
}

function setProberBusy(busy) {
  ['btn-pr-matrix', 'btn-pr-dpi'].forEach(id => { $(id).disabled = busy; });
  $('btn-pr-ttl').disabled = busy || !lastMatrix;
  $('btn-pr-ttl').title = lastMatrix ? '' : 'Run “Check server” first';
}

async function runMatrix() {
  const p = profiles.find(x => x.id === $('pr-profile').value);
  if (!p) { showToast('Add a profile first', 'error'); return; }
  setProberBusy(true);
  prStatus(`Trying a handshake with ${p.server} on every address and carrier…`, 'busy');
  try {
    const rows = await invoke('run_prober_matrix', { request: { server: p.server, key: p.key, server_pk: p.server_pk || null, tls: proberTls(p) } });
    if (!rows) throw new Error('the prober needs the desktop app');
    lastMatrix = { profile: p, rows };
    const ok = rows.filter(r => r.outcome.success);
    const foreign = rows.filter(r => r.outcome.foreign_bytes);
    const verdict = ok.length === rows.length
      ? `<div class="pr-verdict ok">All ${rows.length} combinations work.</div>`
      : ok.length
        ? `<div class="pr-verdict warn">${ok.length} of ${rows.length} work. Use: ${escHtml(ok.map(r => carrierName(r.transport) + ' over ' + r.address_kind).join(', '))}.</div>`
        : `<div class="pr-verdict bad">Nothing got through.${foreign.length ? ' Something other than the server answered — likely DPI; try the path scan.' : ''}</div>`;
    const table = `<table class="pr-table"><tr><th>Address</th><th>Carrier</th><th>Result</th></tr>${rows.map(r => `
      <tr><td class="mono">${escHtml(r.address)}<span class="pr-dim"> ${escHtml(r.address_kind)}</span></td>
      <td>${escHtml(carrierName(r.transport))}</td>
      <td>${r.outcome.success
        ? `<span class="pr-ok">✓ ${r.outcome.rtt_ms != null ? Math.round(r.outcome.rtt_ms) + ' ms' : 'ok'}</span>`
        : `<span class="${r.outcome.foreign_bytes ? 'pr-warn' : 'pr-bad'}">✕ ${escHtml(r.outcome.error || 'failed')}</span>`}</td></tr>`).join('')}</table>`;
    prCard(`Server check: ${p.name || p.server}`, verdict + table);
    prStatus('Done.');
  } catch (e) {
    prStatus('Could not run the check: ' + (e?.message || e), 'is-error');
  } finally {
    setProberBusy(false);
  }
}

async function runTtl() {
  if (!lastMatrix) return;
  const { profile: p, rows } = lastMatrix;
  // Scan the combination that failed with a foreign answer, else the first that worked.
  const target = rows.find(r => r.outcome.foreign_bytes) || rows.find(r => r.outcome.success) || rows[0];
  setProberBusy(true);
  prStatus(`Scanning the path to ${target.address} (${carrierName(target.transport)}), up to 20 hops…`, 'busy');
  try {
    const rep = await invoke('run_prober_ttl', { request: {
      address: target.address, port: target.port, transport: target.transport, key: p.key, server_pk: p.server_pk || null, tls: proberTls(p), max_ttl: 20 } });
    if (!rep) throw new Error('the prober needs the desktop app');
    const cells = rep.steps.map(s => `<span class="pr-ttl ${s.outcome}" title="${escHtml(s.preview || s.outcome)}">${s.ttl}</span>`).join('');
    let verdict;
    if (rep.first_foreign_ttl != null && (rep.first_genuine_ttl == null || rep.first_foreign_ttl < rep.first_genuine_ttl)) {
      verdict = `<div class="pr-verdict bad">Something answers at hop ${rep.first_foreign_ttl}${rep.first_genuine_ttl != null ? `, before the server at hop ${rep.first_genuine_ttl}` : ''}: an in-path filter (estimate).</div>`;
    } else if (rep.first_genuine_ttl != null) {
      verdict = `<div class="pr-verdict ok">The server answers at hop ${rep.first_genuine_ttl}; nothing answered in its place.</div>`;
    } else {
      verdict = '<div class="pr-verdict warn">No answer at any hop count.</div>';
    }
    prCard(`Path scan: ${target.address}`, verdict + `<div class="pr-ttl-row">${cells}</div>
      <p class="field-hint">Green: the server. Red: someone else answered. Grey: no answer. Routing noise can blur this; read it as an estimate.</p>`);
    prStatus('Done.');
  } catch (e) {
    prStatus('Could not run the path scan: ' + (e?.message || e), 'is-error');
  } finally {
    setProberBusy(false);
  }
}

async function runDpi() {
  setProberBusy(true);
  prStatus('Testing what this network filters, outside the VPN tunnel. This takes 10 to 30 seconds…', 'busy');
  try {
    const r = await invoke('run_dpi_battery');
    if (!r) throw new Error('the prober needs the desktop app');
    const unmeasured = r.unmeasured || [];
    const line = (bad, text, okText, id) => unmeasured.includes(id)
      ? `<tr><td><span class="pr-dim">–</span></td><td>${escHtml(okText)} <span class="pr-dim">(not measured: nothing to compare against)</span></td></tr>`
      : `<tr><td>${bad ? '<span class="pr-bad">✕</span>' : '<span class="pr-ok">✓</span>'}</td><td>${escHtml(bad ? text : okText)}</td></tr>`;
    // The verdict and advice come from the prober: the level of the worst
    // finding, and what to do about it with OSTP.
    const score = r.dpi_score || 0;
    const level = score >= 0.6 ? 'bad' : score > 0 ? 'warn' : 'ok';
    const advice = (r.advice || []).map(a => `<li>${escHtml(a)}</li>`).join('');
    const verdict = `<div class="pr-verdict ${level}">${escHtml(r.verdict || 'No filtering found')}.</div>`
      + (advice ? `<ul class="field-hint" style="margin:6px 0 10px 18px">${advice}</ul>` : '');
    const rows = [
      line(r.sni_blocked, 'TLS by server name (SNI) is blocked', 'TLS server names are not filtered', 'sni'),
      line(r.http_host_blocked, 'HTTP by Host header is blocked', 'HTTP Host headers are not filtered', 'http_host'),
      line(r.rst_injection_detected, 'Forged TCP resets are injected', 'No forged TCP resets seen', 'rst'),
      line(r.dns_hijacked, `DNS is hijacked${r.dns_hijacker_ip ? ' by ' + r.dns_hijacker_ip : ''}`, 'DNS answers come from the server asked', 'dns_hijack'),
      line(r.dns_injected, `DNS answers are injected${r.dns_injection_msg ? ': ' + r.dns_injection_msg : ''}`, 'No injected DNS answers'),
      line(r.transparent_proxy_detected, 'A transparent proxy sits on the path', 'No transparent proxy', 'proxy'),
      line(r.connect_hijacked, 'Block pages are injected', 'No injected block pages', 'connect'),
    ].join('');
    // Checks with a verdict and, when the censor answers, its hop.
    const checks = (r.checks || []).map(c => {
      const mark = c.ok === true ? '<span class="pr-ok">✓</span>' : c.ok === false ? '<span class="pr-bad">✕</span>' : '<span class="pr-dim">–</span>';
      const hop = c.locate && c.locate.verdict === 'on_path'
        ? `<div class="pr-where">Censor at hop ${c.locate.reaction_hop}${c.locate.reaction_hop_address ? ' (' + escHtml(c.locate.reaction_hop_address) + ')' : ''}, server at hop ${c.locate.server_hop ?? '?'}</div>` : '';
      return `<tr><td>${mark}</td><td><b>${escHtml(c.title)}</b><div class="pr-dim">${escHtml(c.detail)}</div>${hop}</td></tr>`;
    }).join('');
    // The path toward a foreign host: where a silent drop can be.
    const path = (r.path || []).map(h => `<tr><td class="mono">${h.ttl}</td><td class="mono">${escHtml(h.address || '*')}</td><td>${escHtml(h.asn ? 'AS' + h.asn + ' ' + (h.as_name || '') : (h.address ? 'local network' : 'no answer'))}${h.is_target ? ' <span class="pr-ok">destination</span>' : ''}</td></tr>`).join('');
    const pathBlock = path
      ? `<h4 style="margin-top:14px">Path to ${escHtml(r.path_target || '')}</h4>
         ${r.path_summary ? `<p class="field-hint">${escHtml(r.path_summary.charAt(0).toUpperCase() + r.path_summary.slice(1))}.</p>` : ''}
         <table class="pr-table"><tr><th>Hop</th><th>Router</th><th>Network</th></tr>${path}</table>
         <p class="field-hint">A censor that resets or answers is placed by TTL; one that drops silently can only be narrowed to the hops before the destination network.</p>` : '';
    prCard('Network test', verdict + `<table class="pr-table">${checks}${rows}</table>` + pathBlock);
    prStatus('Done.');
  } catch (e) {
    prStatus('Could not run the network test: ' + (e?.message || e), 'is-error');
  } finally {
    setProberBusy(false);
  }
}

// ── UPDATES ───────────────────────────────────────────────────────────
// Checked once when the app opens (not when the window is shown again from
// the tray), and on demand. Stable and beta releases; a beta comes with a
// warning. "Skip this version" silences that one tag.
const SKIP_UPDATE_KEY = 'ostp_skip_update_tag';
let pendingUpdate = null;

function openUrl(url) {
  const opener = window.__TAURI__?.opener || window.__TAURI__?.shell;
  if (opener?.openUrl) opener.openUrl(url);
  else if (opener?.open) opener.open(url);
  else window.open(url, '_blank');
}

async function checkUpdates({ manual }) {
  const btn = $('btn-check-updates');
  if (manual) { btn.disabled = true; btn.textContent = 'Checking…'; }
  try {
    const r = await invoke('check_updates', trafficArgs(loadClientSettings()));
    if (!r) throw new Error('update checks need the desktop app');
    // Offer the beta only when it is newer than the newest stable.
    const offer = r.beta || r.stable;
    let skipped = null;
    try { skipped = localStorage.getItem(SKIP_UPDATE_KEY); } catch {}
    if (!offer) {
      if (manual) showToast(`You have the latest version (${r.current})`, 'ok');
      return;
    }
    if (!manual && skipped === offer.tag) return;
    pendingUpdate = offer;
    const isBeta = offer.channel === 'beta';
    $('update-title').textContent = isBeta ? 'Beta version available' : 'Update available';
    $('update-text').textContent = `Version ${offer.tag} is available. You have ${r.current}.` +
      (isBeta && r.stable ? ` The newest stable release is ${r.stable.tag}.` : '');
    $('update-warning').classList.toggle('hidden', !isBeta);
    resetUpdateModal();
    $('update-modal').classList.remove('hidden');
  } catch (e) {
    if (manual) showToast('Could not check for updates: ' + (e?.message || e), 'error');
  } finally {
    if (manual) { btn.disabled = false; btn.textContent = 'Check for updates now'; }
  }
}

let updating = false;
// After a failed install the main button opens the release page instead.
let updateFallback = false;

function resetUpdateModal() {
  updateFallback = false;
  const status = $('update-status');
  status.textContent = '';
  status.classList.add('hidden');
  status.classList.remove('error-text');
  $('btn-update-download').textContent = 'Update now';
}

function setUpdateStatus(text, isError) {
  const status = $('update-status');
  status.textContent = text;
  status.classList.toggle('error-text', !!isError);
  status.classList.remove('hidden');
}

// Download, check, install, restart: all in the core. On success the app
// quits and the new version starts, so nothing here runs after that.
async function installUpdate() {
  if (!pendingUpdate || updating) return;
  if (updateFallback || !window.__TAURI__?.core) {
    openUrl(pendingUpdate.url);
    $('update-modal').classList.add('hidden');
    return;
  }
  updating = true;
  const buttons = ['btn-update-download', 'btn-update-later', 'btn-update-skip'].map($);
  buttons.forEach(b => { b.disabled = true; });
  setUpdateStatus(`Downloading ${pendingUpdate.tag}…`);
  try {
    await invoke('install_update', { tag: pendingUpdate.tag, ...trafficArgs(loadClientSettings()) });
    setUpdateStatus('Installing. The app will restart.');
  } catch (e) {
    setUpdateStatus('The update was not installed: ' + (e?.message || e), true);
    updateFallback = true;
    $('btn-update-download').textContent = 'Open download page';
  } finally {
    updating = false;
    buttons.forEach(b => { b.disabled = false; });
  }
}

function onUpdateProgress([done, total]) {
  if (!updating || !total) return;
  const pct = Math.min(100, Math.floor(done * 100 / total));
  const mb = n => (n / 1048576).toFixed(1);
  setUpdateStatus(pct >= 100
    ? 'Checking the file and installing…'
    : `Downloading ${pendingUpdate.tag}: ${pct}% (${mb(done)} of ${mb(total)} MB)`);
}

// ── CLIENT SETTINGS ───────────────────────────────────────────────────
const DESKTOP_LAYOUT_KEY = 'ostp_desktop_layout';
const desktopLayout = $('desktop-layout');

const activity = $('focus-activity');
const trafficTotals = $('traffic-totals');
const homeLayout = $('home-screen');
const legacyLayouts = new Map([
  ['toolbar', 'dashboard'], ['right', 'workbench'], ['split', 'focus'],
]);

function applyDesktopLayout(value) {
  const requested = legacyLayouts.get(value) ?? value;
  const valid = Array.from(desktopLayout.options).some(option => option.value === requested);
  desktopLayout.value = valid ? requested : 'sidebar';
  document.body.dataset.layout = desktopLayout.value;
  // Move the existing controls and chart so every layout shares live data,
  // focusable controls and the same event handlers.
  if (desktopLayout.value === 'focus') {
    activity.append(connInfo, trafficTotals);
  } else {
    activity.after(connInfo);
    if (desktopLayout.value === 'dashboard') connInfo.append(trafficTotals);
    else homeLayout.append(trafficTotals);
  }
  syncActivityDisclosure();
}

function syncActivityDisclosure() {
  activity.classList.toggle('hidden',
    desktopLayout.value !== 'focus' || connInfo.classList.contains('hidden'));
}

applyDesktopLayout(readJson(DESKTOP_LAYOUT_KEY, 'sidebar'));
desktopLayout.addEventListener('change', () => {
  applyDesktopLayout(desktopLayout.value);
  writeJson(DESKTOP_LAYOUT_KEY, desktopLayout.value);
});
$('preview-layout').addEventListener('click', () => {
  showScreen('home');
  document.querySelector('[data-screen="home"]').focus();
});

function loadSettingsIntoForm() {
  const s = loadClientSettings();
  inTun.checked         = !!s.tun;
  inKillSwitch.checked  = !!s.killSwitch;
  inMtu.value           = s.mtu || '';
  inDns.value           = s.dns || '';
  inSocks.value         = s.socks || '';
  inExDomains.value     = s.exDomains || '';
  inExIps.value         = s.exIps || '';
  inExProcs.value       = s.exProcs || '';
  inAutoconnect.checked = !!s.autoconnect;
  inLaunchStartup.checked = !!s.launchStartup;
  inLogPrivacy.value    = logPrivacyOf(s);
  showLogPrivacyHint();
  inShowRtt.checked     = s.showRtt !== false;
  inShowSpeed.checked   = s.showSpeed !== false;
  $('in-update-check').checked = s.updateCheck !== false;
  inSendHwid.checked    = !!s.sendHwid;
  inViaTunnel.checked   = viaTunnelOn(s);
  if (inTtlDesync) inTtlDesync.checked = !!s.ttlDesync;
  updateClientVisibility();
}

// Last values actually pushed to the OS / backend, so repeated saves that did
// not change them stay free. Undefined until the first save, which is correct:
// the first one should apply.
let lastAppliedAutostart;
let lastAppliedTunnelConfig;
let hotReloadTimer;
let autostartChain = Promise.resolve();

// Number fields accept anything typed. When the user leaves a field, a value
// out of range is replaced by the nearest allowed one and a reversed pair is
// put in order, so what the form shows is what the core gets.
const NUMBER_FIELDS = [
  [() => inMtu, 576, 1500],
];

function normalizeNumberFields() {
  for (const [get, lo, hi] of NUMBER_FIELDS) {
    const el = get();
    if (el.value.trim() === '') continue;
    el.value = String(clampInt(el.value, lo, hi, lo));
  }
}

function socksProblem(v) {
  if (!v) return '';
  try { splitHostPort(v); return ''; }
  catch { return 'The local proxy address must be host:port, for example 127.0.0.1:1088'; }
}

function collectAndSaveSettings() {
  const s = {
    tun:          inTun.checked,
    killSwitch:   inKillSwitch.checked,
    mtu:          inMtu.value.trim(),
    dns:          inDns.value.trim(),
    socks:        inSocks.value.trim(),
    exDomains:    inExDomains.value.trim(),
    exIps:        inExIps.value.trim(),
    exProcs:      inExProcs.value.trim(),
    autoconnect:  inAutoconnect.checked,
    launchStartup: inLaunchStartup.checked,
    logPrivacy:   inLogPrivacy.value,
    showRtt:      inShowRtt.checked,
    showSpeed:    inShowSpeed.checked,
    updateCheck:  $('in-update-check').checked,
    sendHwid:     inSendHwid.checked,
    viaTunnel:    inViaTunnel.checked,
    ttlDesync:    inTtlDesync ? inTtlDesync.checked : false,
    // Not a field of this form: kept as it is.
    roomNick:     loadClientSettings().roomNick,
  };
  // Cheap and local: safe to run on every debounced keystroke.
  saveClientSettings(s);
  updateClientVisibility();
  updateReconnectNotice();

  // Everything below talks to the OS or restarts the tunnel. Running it per
  // keystroke is what made typing in the exclusion fields lag by seconds: the
  // 400ms debounce fires during natural pauses in typing, and each firing hit
  // the Windows registry and then tore down and rebuilt the tunnel.

  // Only touch autostart when it actually changed — this is a registry write.
  if (s.launchStartup !== lastAppliedAutostart) {
    lastAppliedAutostart = s.launchStartup;
    // One registry write at a time, in the order the user flipped the switch.
    autostartChain = autostartChain.then(() => invoke('set_autostart', { enable: s.launchStartup })).catch(err => {
      // Put the switch back: it must not claim something the system refused.
      lastAppliedAutostart = !s.launchStartup;
      inLaunchStartup.checked = !s.launchStartup;
      saveClientSettings({ ...loadClientSettings(), launchStartup: !s.launchStartup });
      showToast('Could not change start with the system: ' + (err?.message || err), 'error');
    });
  }

  // Hot-reload the tunnel only when something it actually reads has changed,
  // and on a much longer debounce: a reload is disruptive, so it should land
  // once the user has stopped editing rather than between keystrokes.
  if (appState === 'connected') {
    const tunnelRelevant = routingSnapshot(s);
    clearTimeout(hotReloadTimer);
    // A protected session has one policy snapshot. Never reload just half
    // of it or enable a new mode without replacing the TUN device.
    if (s.tun || sessionSettings?.tun || !sessionSettings) return;
    if (tunnelRelevant !== lastAppliedTunnelConfig) {
      clearTimeout(hotReloadTimer);
      hotReloadTimer = setTimeout(async () => {
        if (appState !== 'connected' || sessionProfile !== profileSignature(activeId)) return;
        const running = sessionSettings;
        if (!await persistConfig() || running !== sessionSettings) return;
        try {
          const applied = await invoke('reload_tunnel');
          if (applied && running === sessionSettings) {
            sessionSettings = s;
            lastAppliedTunnelConfig = tunnelRelevant;
            updateReconnectNotice();
          }
          showToast(applied ? 'Settings applied. TUN mode changes need a reconnect.' : 'Settings saved. Reconnect to apply them.', applied ? 'ok' : '');
        } catch (err) {
          showToast('Could not apply the settings to the running connection: ' + err, 'error');
        }
      }, 1500);
    }
  }
}

function updateClientVisibility() {
  groupKillSwitch.style.display  = inTun.checked ? 'flex' : 'none';

  const showRtt = inShowRtt.checked;
  const showSpeed = inShowSpeed.checked;
  const rttBox = $('stat-rtt-box');
  const downBox = $('stat-down-box');
  const upBox = $('stat-up-box');
  const sep1 = $('stat-sep-1');
  const sep2 = $('stat-sep-2');
  const container = $('live-stats-container');

  if (rttBox) rttBox.style.display = showRtt ? 'flex' : 'none';
  if (downBox) downBox.style.display = showSpeed ? 'flex' : 'none';
  if (upBox) upBox.style.display = showSpeed ? 'flex' : 'none';
  
  if (sep1) sep1.style.display = (showRtt && showSpeed) ? 'block' : 'none';
  if (sep2) sep2.style.display = showSpeed ? 'block' : 'none';
  if (container) container.style.display = (showRtt || showSpeed) ? 'grid' : 'none';
  $('speed-history').classList.toggle('hidden', !showSpeed);
  const strict = /Windows/i.test(navigator.userAgent) && inTun.checked && inKillSwitch.checked;
  $('routing-policy').textContent = strict
    ? 'Only IPv4 addresses and subnets bypass the VPN. Other rules are saved but paused.'
    : 'Matching traffic goes outside the VPN.';
  $('routing-policy').classList.toggle('guarded', strict);
  for (const field of [inExDomains, inExProcs]) {
    const label = field.labels[0];
    label.dataset.base ??= label.textContent;
    label.textContent = label.dataset.base + (strict ? ' (paused)' : '');
  }
  renderQueueDelay();
}

function renderQueueDelay() {
  const visible = inShowRtt.checked && queueDelay > QUEUE_SHOWN_ABOVE_MS;
  $('stat-queue-box').classList.toggle('hidden', !visible);
  if (visible) $('live-queue').textContent = fmtQueue(queueDelay);
}

const desktopLogs = [];
const desktopLogLimit = 600;
let logPaused = false;
let logFrame = null;
let displayedLogs = [];

function appendLog(level, value) {
  let message = String(value).replace(/ostp:\/\/[^\s]+/gi, '[OSTP link]')
    .replace(/https?:\/\/[^\s]+/gi, '[URL]');
  for (const profile of profiles) {
    if (profile.key) message = message.replaceAll(profile.key, '[access key]');
  }
  message = message.replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, '').slice(0, 2048);
  if (!message) return;
  desktopLogs.push({ level, message, time: new Date().toLocaleTimeString('en-GB', { hour12: false }) });
  if (desktopLogs.length > desktopLogLimit) desktopLogs.shift();
  if (logPaused || !$('logs-screen').classList.contains('active') || logFrame !== null) return;
  logFrame = requestAnimationFrame(() => { logFrame = null; renderLogs(); });
}

function renderLogs(force = false) {
  const list = $('log-list');
  if (logPaused && !force) return;
  const follow = list.scrollHeight - list.clientHeight - list.scrollTop < 28;
  const query = $('log-search').value.trim().toLowerCase();
  const errors = $('log-level').value === 'errors';
  displayedLogs = desktopLogs.filter(event =>
    (!errors || event.level !== 'info') && event.message.toLowerCase().includes(query));
  $('event-count').textContent = displayedLogs.length + ' of ' + desktopLogs.length;
  const fragment = document.createDocumentFragment();
  for (const entry of displayedLogs) {
    const row = document.createElement('div');
    row.className = 'log-row log-' + entry.level;
    for (const [tag, value] of [['time', entry.time], ['span', entry.level.toUpperCase()], ['span', entry.message]]) {
      const el = document.createElement(tag);
      el.textContent = value;
      row.append(el);
    }
    fragment.append(row);
  }
  if (!displayedLogs.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-note';
    empty.textContent = desktopLogs.length ? 'No matching events' : 'No connection events yet';
    fragment.append(empty);
  }
  list.replaceChildren(fragment);
  if (follow || force) list.scrollTop = list.scrollHeight;
}

function setupDesktopNavigation() {
  $('room-filter').oninput = filterRooms;
  $('profile-use').onclick = () => {
    showScreen('home');
    if (appState === 'disconnected') handleToggle();
    else if (appState === 'connected' && sessionProfile && sessionProfile !== profileSignature(activeId)) reconnect();
  };
  $('blocked-logs').onclick = () => showScreen('logs');
  $('route-summary').onclick = () => {
    showScreen('more');
    document.querySelector('[data-setting-tab=connection]').click();
    inTun.focus();
  };
  const searchProfiles = () => {
    showScreen('settings');
    $('profile-search').focus();
    $('profile-search').select();
  };
  $('find-profile').onclick = searchProfiles;
  document.addEventListener('keydown', event => {
    if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k' || !profiles.length) return;
    if (document.querySelector('.modal-overlay:not(.hidden), dialog[open]')) return;
    if (!homeScreen.classList.contains('active') && !settingsScreen.classList.contains('active')) return;
    event.preventDefault();
    searchProfiles();
  });
  $('quick-profile').addEventListener('change', event => {
    const profile = profiles.find(item => item.id === event.target.value);
    if (profile) selectProfile(profile);
  });
  $('manage-profiles').addEventListener('click', () => {
    showScreen('settings');
    btnAddProfile.click();
  });
  document.querySelectorAll('.nav-button').forEach(button => {
    button.title = button.textContent.trim();
    button.setAttribute('aria-label', button.title);
    button.addEventListener('click', () => showScreen(button.dataset.screen));
  });
  const tabs = [...document.querySelectorAll('[data-setting-tab]')];
  tabs.forEach(button => {
    const name = button.dataset.settingTab;
    const panel = document.querySelector('[data-setting-panel="' + name + '"]');
    button.id = 'tab-' + name;
    panel.id = 'panel-' + name;
    button.setAttribute('aria-controls', panel.id);
    panel.setAttribute('aria-labelledby', button.id);
    button.tabIndex = button.classList.contains('active') ? 0 : -1;
    button.onkeydown = event => {
      const i = tabs.indexOf(button);
      const next = { ArrowRight: (i+1)%tabs.length, ArrowLeft: (i+tabs.length-1)%tabs.length,
        Home: 0, End: tabs.length-1 }[event.key];
      if (!Number.isInteger(next)) return;
      event.preventDefault();
      tabs[next].click();
      tabs[next].focus();
    };
    button.addEventListener('click', () => {
      document.querySelectorAll('[data-setting-tab]').forEach(tab => {
        tab.tabIndex = tab === button ? 0 : -1;
        tab.classList.toggle('active', tab === button);
        tab.setAttribute('aria-selected', String(tab === button));
      });
      document.querySelectorAll('[data-setting-panel]').forEach(panel => {
        panel.classList.toggle('hidden', panel.dataset.settingPanel !== button.dataset.settingTab);
      });
    });
  });
  $('profile-inspector-edit').addEventListener('click', () => { if (activeId) openProfileEditor(activeId); });
  $('profile-inspector-share').addEventListener('click', () => { if (activeId) openShare(activeId); });
  $('log-search').addEventListener('input', () => renderLogs(true));
  $('log-level').addEventListener('change', () => renderLogs(true));
  $('log-pause').addEventListener('click', event => {
    logPaused = !logPaused;
    event.currentTarget.textContent = logPaused ? 'Resume' : 'Pause';
    event.currentTarget.setAttribute('aria-pressed', String(logPaused));
    if (!logPaused) renderLogs(true);
  });
  $('log-clear').addEventListener('click', () => { desktopLogs.length = 0; renderLogs(true); });
  $('log-copy').addEventListener('click', async () => {
    if (!displayedLogs.length) return;
    try {
      await navigator.clipboard.writeText(displayedLogs.map(e => `${e.time} [${e.level.toUpperCase()}] ${e.message}`).join('\n'));
      showToast('Visible logs copied', 'ok');
    } catch {
      showToast('Could not copy logs', 'error');
    }
  });
}

// ── INIT ──────────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', async () => {
  setupDesktopNavigation();
  loadSettingsIntoForm();

  // Render profiles
  renderProfiles();
  renderSubs();
  // Subscriptions past their interval refresh in the background, now and hourly.
  refreshDueSubscriptions();
  setInterval(refreshDueSubscriptions, 3600 * 1000);

  // Restore tunnel state if already running
  try {
    const code = await invoke('get_tunnel_status');
    if (code > 0) {
      sessionProfile = profileSignature(activeId);
      setState(stateFromCore(code));
      startPolling();
    }
  } catch { /* not in Tauri */ }

  // Wintun path
  try {
    const p = await invoke('get_wintun_install_path');
    if (p && wintunPath) wintunPath.textContent = p;
  } catch { /* ignore */ }

  // Tauri events
  if (window.__TAURI__?.event) {
    const { listen } = window.__TAURI__.event;
    listen('tunnel-error', evt => onTunnelError(String(evt.payload)));
    listen('tunnel-log', evt => {
      const message = String(evt.payload);
      const level = /\b(failed|error|refused)\b/i.test(message) ? 'error'
        : /\b(warn|timeout|retry|reconnect)\w*\b/i.test(message) ? 'warn' : 'info';
      appendLog(level, message);
    });
    listen('tray_connect', () => { if (appState === 'disconnected') handleToggle(); });
    listen('tray_disconnect', () => { if (appState !== 'disconnected') handleToggle(); });
    // Quit from the tray was refused because a server job is running.
    listen('update-progress', evt => onUpdateProgress(evt.payload || []));
    listen('exit-blocked', () => showToast('A server job is still running. Wait for it to finish, then quit again.', 'error'));
  }

  // Auto-connect on startup
  try {
    const s = loadClientSettings();
    if (s.autoconnect && appState === 'disconnected') {
      setTimeout(() => { if (appState === 'disconnected') handleToggle(); }, 800);
    }
  } catch { /* ignore */ }

  // ── Event wiring ──────────────────────────────────────────────────

  btnConnect.addEventListener('click', handleToggle);
  $('btn-reconnect').addEventListener('click', reconnect);
  $('btn-reconnect-idle').addEventListener('click', reconnect);
  btnGoSettings.addEventListener('click', () => showScreen('settings'));
  $('btn-go-servers').addEventListener('click', () => showScreen('servers'));
  $('btn-go-more').addEventListener('click', () => showScreen('more'));
  $('btn-more-back').addEventListener('click', () => showScreen('settings'));
  initServers({
    invoke, showToast, showScreen, escHtml, importLinks, connectedThrough, showShare,
    // Resolves to the subscription's profile count, 0 when it did not work.
    addSubscription: async url => {
      await addSubscription(url);
      const sub = loadSubs().find(s => s.url === url);
      return sub ? profiles.filter(p => p.sub_id === sub.id).length : 0;
    },
  });
  setupWelcome();
  btnBack.addEventListener('click', () => showScreen('home'));
  $('profile-search').addEventListener('input', e => { profileQuery = e.target.value.trim().toLowerCase(); renderProfiles(); });
  $('btn-info-close').addEventListener('click', () => $('info-modal').classList.add('hidden'));
  $('btn-go-prober').addEventListener('click', () => showScreen('prober'));
  setupRooms();
  $('btn-prober-back').addEventListener('click', () => showScreen('home'));
  $('btn-pr-matrix').addEventListener('click', runMatrix);
  $('btn-pr-ttl').addEventListener('click', runTtl);
  $('btn-pr-dpi').addEventListener('click', runDpi);
  $('pr-profile').addEventListener('change', () => { lastMatrix = null; setProberBusy(false); });

  // GUI version shown at the bottom of More settings
  const appVersionEl = $('app-version');
  if (appVersionEl) {
    const setV = v => { appVersionEl.textContent = 'OSTP GUI ' + v; };
    invoke('app_build_tag').then(tag => {
      if (tag) setV(tag);
      else if (window.__TAURI__?.app?.getVersion) window.__TAURI__.app.getVersion().then(v => setV('v' + v)).catch(() => {});
    }).catch(() => {});
  }

  // Add-profile button → dropdown
  btnAddProfile.addEventListener('click', e => {
    e.stopPropagation();
    addMenu.classList.toggle('hidden');
  });
  document.addEventListener('click', e => {
    if (!addMenu.classList.contains('hidden') && !addMenu.contains(e.target) && e.target !== btnAddProfile) {
      addMenu.classList.add('hidden');
    }
  });

  addFromLink.addEventListener('click', () => {
    addMenu.classList.add('hidden');
    linkInput.value = '';
    linkModal.classList.remove('hidden');
  });

  addFromClipboard.addEventListener('click', async () => {
    addMenu.classList.add('hidden');
    try {
      const text = await navigator.clipboard.readText();
      if (text.length > LIMITS.link) {
        showToast('The clipboard text is too long to be a link', 'error');
      } else if (text.trim().startsWith('ostp://') || isSubscriptionUrl(text)) {
        importFromLink(text.trim());
      } else {
        showToast('The clipboard has no ostp:// link or subscription URL', 'error');
      }
    } catch {
      showToast('The clipboard cannot be read here. Use "Add a link" and press Ctrl+V.', 'error');
    }
  });

  addManually.addEventListener('click', () => {
    addMenu.classList.add('hidden');
    openProfileEditor(null);
  });

  // Link modal
  btnLinkCancel.addEventListener('click', () => linkModal.classList.add('hidden'));
  btnLinkImport.addEventListener('click', () => {
    const raw = linkInput.value.trim();
    if (!raw) { linkInput.focus(); return; }
    if (importFromLink(raw)) linkModal.classList.add('hidden');
  });
  linkInput.addEventListener('keydown', e => { if (e.key === 'Enter') btnLinkImport.click(); });
  linkModal.addEventListener('click', e => { if (e.target === linkModal) linkModal.classList.add('hidden'); });

  // Profile editor modal
  btnProfileCancel.addEventListener('click', () => profileModal.classList.add('hidden'));
  btnProfileSave.addEventListener('click', saveProfileFromEditor);
  profileModal.addEventListener('keydown', e => {
    if (e.key === 'Enter' && e.target.tagName === 'INPUT' && e.target.type !== 'checkbox') btnProfileSave.click();
  });
  btnProfileDelete.addEventListener('click', deleteEditingProfile);
  btnPeekPm.addEventListener('click', () => {
    const show = pmKey.type === 'password';
    pmKey.type = show ? 'text' : 'password';
    btnPeekPm.setAttribute('aria-label', show ? 'Hide key' : 'Show key');
    btnPeekPm.title = show ? 'Hide key' : 'Show key';
  });
  profileModal.addEventListener('click', e => { if (e.target === profileModal) profileModal.classList.add('hidden'); });

  // Share modal
  btnShareClose.addEventListener('click', () => shareModal.classList.add('hidden'));
  btnShareCopy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(shareLink.value);
      showToast('Link copied', 'ok');
    } catch {
      shareLink.select();
      document.execCommand('copy');
      showToast('Link copied', 'ok');
    }
  });
  shareModal.addEventListener('click', e => { if (e.target === shareModal) shareModal.classList.add('hidden'); });

  // Updates: once per app start, and the manual button.
  $('btn-check-updates').addEventListener('click', () => checkUpdates({ manual: true }));
  $('btn-update-later').addEventListener('click', () => $('update-modal').classList.add('hidden'));
  $('btn-update-skip').addEventListener('click', () => {
    try { if (pendingUpdate) localStorage.setItem(SKIP_UPDATE_KEY, pendingUpdate.tag); } catch {}
    $('update-modal').classList.add('hidden');
  });
  $('btn-update-download').addEventListener('click', installUpdate);
  if (loadClientSettings().updateCheck !== false) setTimeout(() => checkUpdates({ manual: false }), 1500);

  // Wintun modal
  btnWintunCancel.addEventListener('click', () => wintunModal.classList.add('hidden'));
  btnWintunOpen.addEventListener('click', e => {
    e.preventDefault();
    openUrl('https://www.wintun.net');
  });
  wintunModal.addEventListener('click', e => { if (e.target === wintunModal) wintunModal.classList.add('hidden'); });

  // Client settings — wire all inputs
  inLogPrivacy.addEventListener('change', showLogPrivacyHint);
  [inTun, inKillSwitch, inAutoconnect, inLaunchStartup, inLogPrivacy, inShowRtt, inShowSpeed, inSendHwid, inViaTunnel, inTtlDesync, $('in-update-check')]
    .filter(Boolean)
    .forEach(el => el.addEventListener('change', collectAndSaveSettings));
  [inMtu, inDns, inSocks, inExDomains, inExIps, inExProcs]
    .forEach(el => {
      el.addEventListener('input', () => {
        clearTimeout(el._saveTimer);
        el._saveTimer = setTimeout(collectAndSaveSettings, 400);
      });
      el.addEventListener('change', () => {
        clearTimeout(el._saveTimer);
        normalizeNumberFields();
        collectAndSaveSettings();
      });
    });
  inSocks.addEventListener('change', () => {
    const problem = socksProblem(inSocks.value.trim());
    if (problem) showToast(problem, 'error');
  });

  setupInputLimits();
  setupAccessibility();
});

// A pasted multi-megabyte text would be copied into the page, saved and sent to
// the core. The limit is one more than the allowed length, so a value that is
// too long is seen as too long and refused, not silently cut.
function setupInputLimits() {
  const over = n => n + 1;
  const max = {
    'pm-name': over(LIMITS.name), 'pm-server': over(LIMITS.server), 'pm-key': over(LIMITS.key),
    'pm-sni': over(LIMITS.sni), 'pm-ws-path': over(LIMITS.path),
    'link-input': over(LIMITS.link), 'welcome-link': over(LIMITS.link),
    'in-dns': 253, 'in-socks': 300,
    'in-ex-domains': 60000, 'in-ex-ips': 60000, 'in-ex-procs': 60000,
  };
  for (const [id, n] of Object.entries(max)) $(id)?.setAttribute('maxlength', String(n));
}

// ── ACCESSIBILITY ─────────────────────────────────────────────────────
// Names for controls whose text is elsewhere, dialog semantics, and the
// keyboard rules for dialogs: Escape closes, Tab stays inside.
function setupAccessibility() {
  document.querySelectorAll('.toggle input').forEach(i => {
    const name = i.closest('.toggle-row')?.querySelector('.toggle-name');
    if (name) i.setAttribute('aria-label', name.textContent.trim());
  });

  // Buttons made later (cards, user lists) only have a title: reuse it as the name.
  const label = n => {
    if (n.nodeType !== 1) return;
    if (n.matches('button[title]:not([aria-label])')) n.setAttribute('aria-label', n.title);
    n.querySelectorAll('button[title]:not([aria-label])').forEach(b => b.setAttribute('aria-label', b.title));
  };
  label(document.body);
  new MutationObserver(ms => ms.forEach(r => r.addedNodes.forEach(label))).observe(document.body, { childList: true, subtree: true });

  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    const box = overlay.querySelector('.modal-content');
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-modal', 'true');
    const title = box.querySelector('.modal-title');
    if (title) { title.id = title.id || overlay.id + '-title'; box.setAttribute('aria-labelledby', title.id); }
    let opener = null;
    new MutationObserver(() => {
      if (!overlay.classList.contains('hidden')) {
        opener = document.activeElement;
        if (!overlay.contains(document.activeElement)) {
          (overlay.querySelector('input:not([readonly]):not([type="file"]), textarea, select') || overlay.querySelector('.btn'))?.focus();
        }
      } else if (opener) {
        if (document.contains(opener)) opener.focus();
        opener = null;
      }
    }).observe(overlay, { attributes: true, attributeFilter: ['class'] });
  });

  const topDialog = () => [...document.querySelectorAll('.modal-overlay:not(.hidden)')].pop();
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (!addMenu.classList.contains('hidden')) { addMenu.classList.add('hidden'); btnAddProfile.focus(); return; }
      // The button marked data-dismiss is the dialog's way out (Cancel, Close,
      // Later). It is disabled while a server job runs, which keeps Escape
      // from hiding a job in progress.
      topDialog()?.querySelector('[data-dismiss]:not(:disabled)')?.click();
    } else if (e.key === 'Tab') {
      const dlg = topDialog();
      if (!dlg) return;
      const items = [...dlg.querySelectorAll('button, input, textarea, select, a[href], summary')]
        .filter(x => !x.disabled && x.offsetParent !== null && x.type !== 'file');
      if (!items.length) return;
      const first = items[0], last = items[items.length - 1];
      if (!dlg.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
      else if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  });
}
