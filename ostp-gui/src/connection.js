export function stateFromCore(code) {
  return ['disconnected', 'connecting', 'connected', 'blocked'][code] ?? 'connecting';
}

// A gap after sleep must not appear as a minute of continuous activity.
export function trafficPaths(samples, now) {
  const scale = Math.max(1, ...samples.flatMap(s => [s.down, s.up]));
  return ['down', 'up'].map(key => samples.map((s, i) => {
    const move = !i || s.time - samples[i - 1].time > 3500;
    const x = 600 - (now - s.time) / 100;
    const y = 88 - 86 * s[key] / scale;
    return (move ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1);
  }).join(' '));
}

export function routingSnapshot(s) {
  return JSON.stringify([!!s.tun, !!s.tun && !!s.killSwitch, s.mtu || '', s.dns || '', s.socks || '',
    s.exDomains || '', s.exIps || '', s.exProcs || '', !!s.ttlDesync]);
}
