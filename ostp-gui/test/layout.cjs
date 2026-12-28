// CI only. No desktop helper, host credentials, tunnel, or external requests.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const fs = require('node:fs');
fs.mkdirSync('desktop-screens', { recursive: true });

(async () => {
  const browser = await chromium.launch({ channel: 'chrome' });
  const errors = [];
  try {
    const page = await browser.newPage({ reducedMotion: 'reduce', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' });
    page.setDefaultTimeout(5000);
    page.on('pageerror', e => { console.error(e); errors.push(e.message); });
    await page.route('**/*', route => route.request().url().startsWith('http://127.0.0.1:8071/') ? route.continue() : route.abort());
    await page.addInitScript(() => {
      const profiles = ['Helsinki', 'Amsterdam', 'Home', 'Development', 'Office', 'Travel'].map((name, i) =>
        ({ id: String(i+1), name, server: 'node-' + i + '.example:443', key: 'demo', transport: 'uot', tls: true, server_pk: 'demo' }));
      localStorage.setItem('ostp_profiles_v1', JSON.stringify(profiles));
      localStorage.setItem('ostp_active_profile', '1');
      localStorage.setItem('ostp_client_settings', JSON.stringify({tun: true, killSwitch: true, updateCheck: false}));
      let count = 0;
      window.statusCode = 2;
      window.__TAURI__ = { core: { invoke: async name => {
        if (name === 'get_tunnel_status') return window.statusCode;
        if (name === 'get_metrics') return { bytes_recv: ++count*1550000, bytes_sent: count*322000, rtt_ms: 28, queue_ms: 12345 };
        if (name === 'servers_list') return {servers: [{id: 'demo', name: 'Lab', host: 'server.example', user:'admin', port:22}]};
        return null;
      }}};
    });
    await page.goto('http://127.0.0.1:8071/');
    const shot = async name => {
      const width = page.viewportSize().width;
      await page.screenshot({path: 'desktop-screens/' + width + '-' + name + '.png'});
      const overflows = await page.locator('.screen.active, .screen.active .settings-body, .screen.active .stage').evaluateAll(els =>
        els.filter(el => el.scrollWidth > el.clientWidth + 2).map(el => el.id || el.className));
      if (overflows.length) errors.push([width, name, ...overflows]);
    };
    for (const [width, height] of [[1040,700],[760,600],[360,560]]) {
      await page.setViewportSize({width,height});
      for (const screen of ['home','settings','servers','prober','logs','more']) {
        await page.click('[data-screen="' + screen + '"]');
        await page.waitForSelector('#' + screen + '-screen.active');
        await shot(screen);
      }
      for (const tab of ['routing','general','updates','connection']) {
        await page.click('[data-setting-tab="' + tab + '"]');
        await shot(tab);
      }
    }
    await page.click('[data-screen=home]');
    await page.keyboard.press('Control+k');
    await page.waitForSelector('#profile-search:focus');
    await page.fill('#profile-search','home');
    assert.equal(await page.locator('#profile-list .profile-card').count(),1);
    await page.click('[data-screen=home]');
    await page.evaluate(() => { window.statusCode = 3; });
    await page.waitForSelector('#blocked-notice:visible');
    await shot('blocked');
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
