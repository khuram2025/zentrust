// How devices reach the controller, against a controller, an appliance and devices played by this file: the counts,
// the direct addresses an owner approves, and one device's connection. The rules for the addresses are tested in
// crates/zt-controller/src/direct.rs, the texts in control-path.mjs.
const assert = require('assert');

module.exports = async function connectivity(p, base, shot = async () => {}, expectError = () => {}) {
  const now = () => Math.floor(Date.now() / 1000);
  const id = (n) => '00000000-0000-4000-8000-00000000000' + n;
  const via = (gateway, o = {}) => ({ path: 'gateway', address: null, heard: now(), reported: { path: 'gateway', gateway, rtt_us: 84000, since: now() - 5400, ...o } });
  const box = {
    older: false, down: false, status: 200, asked: [],
    settings: { lan: true, private: [], public: [], router_port: false },
    withheld: null, router: { state: 'off' },
    devices: {
      [id(1)]: { path: 'lan', address: '10.0.0.21', heard: now(), reported: { path: 'lan', rtt_us: 700, since: now() - 86400 } },
      [id(2)]: { path: 'lan', address: '10.0.0.22', heard: now(), reported: null },
      [id(3)]: via('gw-example-2.example', { fallback: 'timed_out' }),
      [id(4)]: via('gw-example-2.example', { fallback: 'wrong_identity' }),
    },
    gateways: [
      { host: 'gw-example-1.example', primary: true, online: true, latency_ms: 21, ready: 18, clients: 0, busy: 0, available: 18, limit: 256, capacity_rejections: 0 },
      { host: 'gw-example-2.example', primary: false, online: true, latency_ms: 88, ready: 18, clients: 2, busy: 4, available: 14, limit: 256, capacity_rejections: 0 },
    ],
  };
  const view = () => {
    const all = Object.values(box.devices), n = (path) => all.filter((d) => d.path === path).length, s = box.settings;
    const wan = [...s.public, ...(box.router.addr ? [box.router.addr] : [])];
    const endpoints = box.withheld ? [] : [...(s.lan ? ['10.0.0.5:8443'] : []), ...s.private].map((addr) => ({ kind: 'lan', addr })).concat(wan.map((addr) => ({ kind: 'wan', addr }))).slice(0, 4);
    return { settings: s, endpoints, withheld: box.withheld ?? (endpoints.length ? null : 'off'), router_port: box.router, devices: box.devices,
      clients: { connected: all.length, lan: n('lan'), wan: n('wan'), gateway: n('gateway') } };
  };
  const reach = async (r) => {
    if (box.older) { expectError('status of 404'); return r.fulfill({ status: 404, json: {} }); }
    if (box.down) { expectError('status of 503'); return r.fulfill({ status: 503, json: { error: 'The controller is busy.' } }); }
    if (r.request().method() === 'PUT') {
      const s = r.request().postDataJSON();
      box.asked.push(s);
      const bad = s.public.find((a) => a.startsWith('10.')) ?? s.private.find((a) => !a.startsWith('10.'));
      if (bad) { expectError('status of 400'); return r.fulfill({ status: 400, json: { error: bad + ' is not a ' + (s.public.includes(bad) ? 'public' : 'private') + ' IPv4 address with a port' } }); }
      box.settings = s;
      box.router = s.router_port ? { state: 'mapped', addr: '198.51.100.9:40123' } : { state: 'off' };
    }
    return r.fulfill({ json: view() });
  };
  const appliance = (r) => r.fulfill({ json: { state: 'idle', directory: { cloud: true, connected: true, address: '10.0.0.5', id: 'example', seen: now(), status: 'Active', plan: 'Trial',
    started: now() - 86400, until: now() + 10 * 86400, networks: [], requested: 0, ready: 36, busy: 4, available: 32, limit: 512, capacity_rejections: 0, traffic: 1048576,
    clients: box.older ? 0 : 2, gateways: box.gateways } } });
  const devices = [1, 2, 3, 4, 5].map((n) => ({ id: id(n), name: 'example-' + n, user: null, os: 'windows', ip: '100.64.0.1' + n, tags: [], state: 'approved', created_at: now() - 86400,
    last_seen: now(), online: n < 5, client_version: n === 2 ? '0.0.64' : '0.0.65', quarantine: null, quarantined_by_admin: false, posture: null, posture_at: null,
    control_source: n < 3 ? { kind: 'socket', address: '10.0.0.2' + n } : { kind: n < 5 ? 'local_proxy' : 'offline' }, server_posture: [], limited_by: [], signals: [],
    advertised_routes: [], approved_routes: [], dns_name: null, access_until: null, access_ended: false, access_unlimited: true, temporary: false }));
  const one = (r) => {
    const last = new URL(r.request().url()).pathname.split('/').pop();
    return r.fulfill({ json: { inventory: null, access: { health: null, networks: null, peers: [] }, 'effective-routes': { routes: [] } }[last] ?? null });
  };
  const paths = (r) => r.fulfill({ json: { id: id(1), name: 'example', online: true, agent: '0.0.65', reported: now(), peers: [] } });
  const routes = [['**/api/v1/connectivity', reach], ['**/api/v1/appliance/maintenance', appliance], ['**/api/devices', (r) => r.fulfill({ json: devices })],
    ['**/api/devices/' + id(0).slice(0, -1) + '*/*', one], ['**/api/paths/devices/*', paths]];
  for (const [url, handler] of routes) await p.route(url, handler);

  const figure = (name) => p.locator('section[aria-label="Device connections"] .figures > *', { hasText: name }).locator('strong');
  const card = p.locator('section#direct');
  const button = (name) => card.locator(`button:text-is("${name}")`);
  const gateway = (host) => p.locator('section[aria-label="Gateway health"] .card', { hasText: host });
  const dialog = p.locator('dialog.modal[open]');
  const field = (name) => card.getByRole('textbox', { name });

  // each device once, by the path in use; a gateway without devices is said to be normal
  await p.goto(base + '/system?tab=cloud');
  await figure('Connected devices').waitFor();
  assert.deepEqual(await Promise.all(['Connected devices', 'Private network', 'Public address', 'Gateways'].map((n) => figure(n).innerText())), ['4', '2', '0', '2']);
  await gateway('gw-example-1.example').waitFor();
  assert.match(await gateway('gw-example-1.example').innerText(), /18 waiting · 0 in use[\s\S]*reporting it now\s+0$/);
  assert.match(await gateway('gw-example-2.example').innerText(), /last check-in\s+2[\s\S]*reporting it now\s+2$/);
  assert.match(await p.locator('section[aria-label="Gateway health"]').innerText(), /They are not devices\. No devices on a gateway is normal/);
  assert.equal(await p.getByText('Clients on ', { exact: false }).count(), 0, 'no count of one gateway next to the total');
  await shot('connectivity');

  // what cannot be an address stays here; the controller judges the rest, and a refusal keeps the draft
  assert.equal(await button('Save').isEnabled(), false);
  await field('Extra private addresses').fill('10.9.0.5');
  await button('Save').click();
  assert.match(await card.locator('.error').innerText(), /IPv4 address with its port/);
  assert.equal(box.asked.length, 0);
  await field('Extra private addresses').fill('203.0.113.4:8443');
  await button('Save').click();
  await card.locator('.error', { hasText: 'is not a private IPv4 address' }).waitFor();
  assert.equal(await field('Extra private addresses').inputValue(), '203.0.113.4:8443');
  await field('Extra private addresses').fill('10.9.0.5:8443');

  // a public address is approved in a question of its own
  await field('Approved public addresses').fill('198.51.100.7:8443');
  await button('Save').click();
  await dialog.waitFor();
  assert.match(await dialog.innerText(), /198\.51\.100\.7:8443[\s\S]*open to the internet/);
  await shot('connectivity-approve');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  assert.equal(box.asked.length, 1, 'nothing is saved without the answer');
  // meanwhile another owner turned the private network off and added an address: both stay
  box.settings = { ...box.settings, lan: false, private: ['10.9.0.6:8443'] };
  await button('Save').click();
  await dialog.getByRole('button', { name: 'Approve address' }).click();
  await card.locator('.ok', { hasText: 'Saved.' }).waitFor();
  assert.deepEqual(box.settings, { lan: false, private: ['10.9.0.6:8443', '10.9.0.5:8443'], public: ['198.51.100.7:8443'], router_port: false });
  assert.match(await card.locator('dl').innerText(), /Private network\s+10\.9\.0\.6:8443[\s\S]{1,20}10\.9\.0\.5:8443\s+Public address\s+198\.51\.100\.7:8443/);

  // the router is asked only after a question, and its answer is shown
  await card.getByRole('checkbox', { name: 'Ask the router' }).check();
  await button('Save').click();
  await dialog.getByRole('button', { name: 'Ask the router' }).click();
  await card.getByText('The router forwards 198.51.100.9:40123', { exact: false }).waitFor();
  await shot('connectivity-saved');

  // no address: the reason and what to do
  box.withheld = 'license_ended';
  await p.goto(base + '/system?tab=cloud&section=direct');
  await card.locator('.note.warn', { hasText: 'The license ended.' }).waitFor();
  await shot('connectivity-withheld');
  box.withheld = null;

  // a failed read says so and keeps the last numbers
  await p.goto(base + '/system?tab=cloud');
  await figure('Connected devices').waitFor();
  box.down = true;
  await p.locator('section[aria-label="Device connections"] .error', { hasText: 'may be out of date' }).waitFor({ timeout: 20000 });
  assert.equal(await figure('Connected devices').innerText(), '4');
  box.down = false;

  // the list, beside it and the device's own page say the same, apart from the paths between devices
  await p.goto(base + '/devices?peek=' + id(3));
  const peek = p.locator('aside.panel');
  await peek.getByText('Controller connection').waitFor();
  assert.match(await peek.innerText(), /Gateway gw-example-2\.example · 84 ms[\s\S]*does not answer/);
  await shot('connectivity-peek');
  await p.goto(base + '/devices?device=' + id(4) + '&tab=access');
  const page = p.locator('.device-detail');
  await page.getByRole('heading', { name: 'Controller connection' }).waitFor();
  assert.match(await page.locator('.note', { hasText: 'Why it uses a gateway' }).innerText(), /Something else answered/);
  assert.equal(await page.getByRole('heading', { name: 'Paths' }).count(), 1);
  await shot('connectivity-device');
  // moved to a direct path since its last report: the controller's view, without the old gateway
  box.devices[id(4)] = { ...box.devices[id(4)], path: 'lan', address: '10.0.0.24' };
  await p.reload();
  await page.getByText('This is what the controller sees.', { exact: false }).waitFor();
  assert.equal(await page.getByText('gw-example-2.example').count(), 0);
  await shot('connectivity-moved');
  await p.goto(base + '/devices?device=' + id(5));
  await page.getByText('Not connected').waitFor();

  // other roles read the same, change nothing, and are not sent to what only owners may read
  const auditor = async (r) => r.fulfill({ json: { ...(await (await r.fetch()).json()), role: 'auditor' } });
  let refused = 0;
  const count = (r) => { if (new URL(r.url()).pathname === '/api/v1/appliance/maintenance') refused++; };
  await p.route('**/api/me', auditor);
  p.on('request', count);
  box.devices = {};
  await p.goto(base + '/system?tab=cloud');
  await p.getByText('No device is connected now.', { exact: false }).waitFor();
  await card.getByText('Only owners change these settings.').waitFor();
  assert.equal(await card.locator('input:enabled').count() + await button('Save').count() + refused, 0);
  await shot('connectivity-auditor');
  // nothing to show yet, and no answer: an error, not a page of zeros
  box.down = true;
  await p.reload();
  await p.locator('section[aria-label="Device connections"] .error', { hasText: 'The controller is busy.' }).waitFor();
  assert.equal(await p.locator('.figures').count() + await card.count(), 0);
  box.down = false;
  p.off('request', count);
  await p.unroute('**/api/me', auditor);

  // an older controller: the one count there is, and the gateway it is from
  box.older = true;
  await p.goto(base + '/system?tab=cloud');
  await p.locator('dt', { hasText: 'Clients on gw-example-1.example only' }).waitFor();
  assert.equal(await card.count(), 0);
  await shot('connectivity-older');
  await p.goto(base + '/devices?device=' + id(1));
  await page.getByText('Control source').waitFor();
  // leave before the played devices are gone
  await p.goto(base + '/overview');
  for (const [url, handler] of routes) await p.unroute(url, handler);
};
