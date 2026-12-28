import test from 'node:test';
import assert from 'node:assert/strict';
import { routingSnapshot, stateFromCore, trafficScale, trafficPaths } from '../src/connection.js';

test('a stopped protected session cannot look connected', () => {
  assert.deepEqual([0, 1, 2, 3].map(stateFromCore), ['disconnected', 'connecting', 'connected', 'blocked']);
  assert.notEqual(stateFromCore(99), 'connected');
});
test('visual preferences do not require a reconnect', () => {
  const s = { tun: true, killSwitch: true };
  assert.equal(routingSnapshot(s), routingSnapshot({ ...s, showRtt: true }));
  assert.notEqual(routingSnapshot(s), routingSnapshot({ ...s, exIps: '192.0.2.1' }));
  assert.notEqual(routingSnapshot(s), routingSnapshot({ ...s, killSwitch: false }));
});
test('the chart accounts for sleep and shares a scale between directions', () => {
  const paths = trafficPaths([{time:0, down:0, up:0}, {time:1000, down:10, up:5},
    {time:60000, down:0, up:0}], 60000);
  assert.deepEqual(paths, ['M0.0 88.0 L10.0 2.0 M600.0 88.0', 'M0.0 88.0 L10.0 45.0 M600.0 88.0']);
});

test('traffic scale includes the peak, even at binary unit boundaries', () => {
  for (const up of [0, 1, 5, 1023, 1024, 1025, 1024 ** 2 - 1, 5.2 * 1024 ** 3]) {
    const top = trafficScale([{ down: 0, up }]);
    assert.ok(top >= up && top > 0 && top % 2 === 0);
  }
  assert.equal(trafficScale([{ down: 1.8 * 1024, up: 42 }]), 2048);
});
