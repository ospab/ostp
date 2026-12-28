// CI only. No desktop helper, host credentials, tunnel, or external requests.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { width: defaultWidth, height: defaultHeight, minWidth, minHeight, maxWidth, maxHeight } = require('../src-tauri/tauri.conf.json').app.windows[0];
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
      profiles[0].sub_id = 'demo';
      localStorage.setItem('ostp_subscriptions_v1', JSON.stringify([{id:'demo', url:'https://demo.example', name:'Demo',
        serverInfo:{ rooms:{available:true} }, updatedAt:Date.now(), intervalHours:12}]));
      localStorage.setItem('ostp_profiles_v1', JSON.stringify(profiles));
      localStorage.setItem('ostp_active_profile', '1');
      localStorage.setItem('ostp_client_settings', JSON.stringify({tun: true, killSwitch: true, roomNick: "Player", updateCheck: false}));
      let count = 0;
      window.statusCode = 2;
      window.__TAURI__ = { core: { invoke: async name => {
        if (name === 'get_tunnel_status') return window.statusCode;
        if (name === 'get_metrics') return { bytes_recv: ++count*1550000, bytes_sent: count*322000, rtt_ms: 28, queue_ms: 12345 };
        if (name === 'rooms_state') return { available:true, supported:true, tun:true, user_rooms:true,
          list:['Factorio','Factory','Survival','Testing','Design'].map(name=>({name,members:3,online:2,max:16,password:true})) };
        if (name === 'servers_list') return {servers: [{id: 'demo', name: 'Lab', host: 'server.example', user:'admin', port:22}]};
        return null;
      }}};
    });
    await page.goto('http://127.0.0.1:8071/');
    const shot = async name => {
      const width = page.viewportSize().width;
      await page.screenshot({path: 'desktop-screens/' + width + '-' + name + '.png'});
      const overflows = await page.locator('.desktop-rail, .desktop-nav, .screen.active, .screen.active .settings-body, .screen.active .stage').evaluateAll(els =>
        els.filter(el => el.scrollWidth > el.clientWidth + 2).map(el => el.id || el.className));
      if (overflows.length) errors.push([width, name, ...overflows]);
    };
    for (const [width, height] of [[maxWidth,maxHeight],[defaultWidth,defaultHeight],[minWidth,minHeight]]) {
      await page.setViewportSize({width,height});
      const direction = await page.locator('.desktop-nav').evaluate(nav => getComputedStyle(nav).flexDirection);
      assert.equal(direction, 'column');
      for (const screen of ['home','settings','rooms','servers','prober','logs','more']) {
        await page.click('[data-screen="' + screen + '"]');
        await page.waitForSelector('#' + screen + '-screen.active');
        if (screen === 'rooms') await page.waitForSelector('#rooms-list .room-row');
        if (screen === 'home') {
          await page.waitForSelector('#speed-history:visible');
          const overflow = await page.locator('.connection-panel, .traffic-plot, .traffic-time').evaluateAll(nodes =>
            nodes.filter(node => node.scrollWidth > node.clientWidth + 2).map(node => node.className));
          assert.deepEqual(overflow, [], `Connection controls or chart overflow at ${width}px`);
          const action = await page.locator('#btn-connect').boundingBox();
          assert.ok(action && action.x >= 0 && action.x + action.width <= width && action.y + action.height <= height);
          const reconnect = await page.locator('#btn-reconnect-idle').boundingBox();
          if (reconnect) assert.ok(Math.abs(action.y - reconnect.y) < 6, 'Connection actions share a row');
        }
        await shot(screen);
      }
      for (const tab of ['routing','general','updates','connection']) {
        await page.click('[data-setting-tab="' + tab + '"]');
        await shot(tab);
      }
    }
    await page.setViewportSize({width: defaultWidth, height: defaultHeight});
    await page.click('[data-screen=home]');
    await page.waitForSelector('#history-down[d*=L]', {state: 'attached'});
    await shot('traffic');
    await page.keyboard.press('Control+k');
    await page.waitForSelector('#profile-search:focus');
    await page.fill('#profile-search','home');
    assert.equal(await page.locator('#settings-screen .profile-card').count(),1);
    await page.click('#profile-inspector-edit');
    await page.waitForSelector('#profile-modal:visible');
    for (const [width, height] of [[defaultWidth,defaultHeight],[minWidth,minHeight]]) {
      await page.setViewportSize({width,height});
      await shot('profile-editor');
      const save = await page.locator('#btn-profile-save').boundingBox();
      assert.ok(save && save.y + save.height <= height && save.x + save.width <= width);
    }
    await page.keyboard.press('Escape');
    await page.fill('#profile-search', '');
    await page.click('[data-screen=home]');
    for (const layout of ['sidebar', 'workbench', 'dashboard', 'focus']) {
      await page.click('[data-screen=more]');
      await page.click('[data-setting-tab=general]');
      await page.selectOption('#desktop-layout', layout);
      assert.equal(await page.locator('body').getAttribute('data-layout'), layout);
      assert.equal(await page.evaluate(() => JSON.parse(localStorage.getItem('ostp_desktop_layout'))), layout);
      await page.click('#preview-layout');
      for (const [width, height] of [[defaultWidth, defaultHeight], [minWidth, minHeight]]) {
        await page.setViewportSize({width,height});
        for (const screen of ['home','settings','rooms','logs','more','servers','prober']) {
          await page.click('[data-screen="' + screen + '"]');
          await page.waitForSelector('#' + screen + '-screen.active');
          if (screen === 'home' && layout === 'focus') {
            await page.locator('#focus-activity summary').click();
            await shot(layout + '-activity');
            await page.locator('#focus-activity summary').click();
          }
          await shot(layout + '-' + screen);
        }
      }
    }
    await page.reload();
    await page.waitForSelector('body[data-layout=focus]');
    await page.click('[data-screen=home]');
    await page.evaluate(() => { window.statusCode = 3; });
    await page.waitForSelector('#blocked-notice:visible');
    await shot('blocked');
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
