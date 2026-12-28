export function stateFromCore(code) {
  return ['disconnected', 'connecting', 'connected', 'blocked'][code] ?? 'connecting';
}

// Round up to a readable tick in the same binary units as the live counters.
export function trafficScale(samples) {
  const peak = Math.max(2, ...samples.flatMap(s => [s.down, s.up]));
  const unit = 1024 ** Math.floor(Math.log2(peak) / 10);
  const magnitude = 10 ** Math.floor(Math.log10(peak / unit));
  const step = [1, 2, 4, 5, 8, 10].find(n => n * magnitude * unit >= peak);
  const top = Math.min(1024, step * magnitude) * unit;
  return Math.ceil(top / 2) * 2;
}

// A gap after sleep must not appear as a minute of continuous activity.
export function trafficPaths(samples, now, scale = trafficScale(samples)) {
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
