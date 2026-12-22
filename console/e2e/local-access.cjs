// The Local access page against an appliance played by this file: the rules a real one keeps in its firewall are
// tested by lab/acceptance/local_access_lab.py. Here: what the owner sees while a test runs, ends or locks them out.
const assert = require('assert');
const crypto = require('crypto');

module.exports = async function localAccess(p, base, shot = async () => {}, expectError = () => {}) {
  const hash = (rules) => crypto.createHash('sha256').update(JSON.stringify(rules)).digest('hex');
  const rule = (source, o = {}) => ({ source, port: '', https: false, ssh: false, ping: false, enabled: true, ...o });
  const box = { saved: [rule('192.168.50.0/24', { https: true, ssh: true }), rule('0.0.0.0/0', { ping: true })], ssh: true, test: null, last: null, seconds: 90, blocked: false, problem: null, asked: [] };
  const view = (fresh) => ({ rules: box.test?.rules ?? box.saved, ssh: box.ssh, source: '192.168.50.20', via: 'ens33', problem: box.problem, last: box.last,
    ports: [{ name: 'ens33', up: true, addresses: ['192.168.50.5/24'] }, { name: 'ens34', up: true, addresses: ['10.10.0.5/24'] }],
    revision: hash(box.test?.rules ?? box.saved), pending: !!box.test, mine: true, fresh, remaining: box.test ? Math.ceil((box.test.ends - Date.now()) / 1000) : 0 });
  const end = (result) => { box.last = { revision: hash(box.test.rules), result, time: Math.floor(Date.now() / 1000) }; if (result === 'confirmed') box.saved = box.test.rules; box.test = null; };
  let reads = 0;
  const handler = async (r) => {
    if (box.test && Date.now() > box.test.ends) end('expired');
    if (box.test && box.blocked) { expectError('net::ERR_TIMED_OUT'); return r.abort('timedout'); }
    if (r.request().method() === 'GET') return r.fulfill({ json: view(!!box.test && ++reads > 2) });
    const q = r.request().postDataJSON();
    box.asked.push(q);
    const refuse = (error) => { expectError('status of 409'); return r.fulfill({ status: 409, json: { error } }); };
    if (q.revision !== view().revision) return refuse('The rules changed since this page was loaded. Refresh and try again.');
    if (q.action === 'stage') {
      if (!q.rules.some((x) => x.enabled && x.https && x.source.startsWith('192.168.50.'))) return refuse('Keep the console open for 192.168.50.20, the address you are using now.');
      box.test = { rules: q.rules, ends: Date.now() + box.seconds * 1000 }; reads = 0;
    } else end(q.action === 'confirm' ? 'confirmed' : 'reverted');
    return r.fulfill({ json: view(false) });
  };
  await p.route('**/api/v1/appliance/local-access', handler);
  const row = (text) => p.locator('main tbody tr', { hasText: text });
  const button = (name) => p.locator(`main button:text-is("${name}")`);

  await p.goto(base + '/system?tab=access');
  await row('192.168.50.0/24').waitFor();
  assert.equal(await p.locator('main tbody tr').count(), 2);
  assert.match(await row('192.168.50.0/24').innerText(), /You/);
  assert.match(await row('Any address').innerText(), /Any\s/);
  assert.equal(await button('Test changes').count(), 0, 'nothing to test yet');
  await shot('local-access');

  // the editor refuses what cannot be a rule, and nothing reaches the appliance before the test
  await button('Add rule').click();
  const drawer = p.locator('dialog.drawer');
  const from = drawer.locator('input').first();
  const add = drawer.locator('button[type=submit]');
  for (const [text, says] of [['192.168.60.7/24', 'first address'], ['300.1.1.1', 'IPv4 address or subnet'], ['fe80::1', 'IPv4 address or subnet'], ['192.168.50.0/24', 'already a rule']]) {
    await from.fill(text);
    await add.click();
    assert.match(await drawer.locator('.error').innerText(), new RegExp(says), text);
  }
  await from.fill('10.10.0.7');
  await drawer.locator('select').selectOption('ens34');
  await shot('local-access-editor');
  await add.click();
  assert.match(await row('10.10.0.7').innerText(), /ens34/);
  assert.equal(box.asked.length, 0);

  // a refusal keeps the draft
  await row('192.168.50.0/24').getByRole('switch').click();
  await button('Test changes').click();
  await p.locator('main .error', { hasText: 'Keep the console open' }).waitFor();
  assert.equal(await p.locator('main tbody tr').count(), 3);
  await row('192.168.50.0/24').getByRole('switch').click();

  // tested, reconnected, kept
  await button('Test changes').click();
  await p.locator('main .note.warn', { hasText: 'Testing these rules' }).waitFor();
  assert.equal(await button('Keep these rules').isEnabled(), false, 'not before this browser connected again');
  assert.equal(await button('Add rule').isEnabled(), false);
  await p.locator('main .note.warn', { hasText: 'connected again' }).waitFor();
  await shot('local-access-test');
  await button('Keep these rules').click();
  await p.locator('main .note', { hasText: 'The rules are saved.' }).waitFor();
  assert.deepEqual(box.saved[2], rule('10.10.0.7/32', { port: 'ens34', https: true, ping: true }));
  assert.equal(await button('Test changes').count(), 0);

  // deleted and reverted by hand: the draft is still there to change or discard
  await row('10.10.0.7').getByRole('button', { name: /^More for/ }).click();
  await row('10.10.0.7').getByRole('button', { name: 'Delete' }).click();
  await button('Test changes').click();
  await button('Revert now').click();
  await p.locator('main .note', { hasText: 'Reverted.' }).waitFor();
  assert.equal(box.saved.length, 3);
  await button('Discard').click();
  assert.equal(await p.locator('main tbody tr').count(), 3);

  // locked out: no answer comes, the page says so, and the saved rules return
  box.blocked = true; box.seconds = 7;
  await row('10.10.0.7').getByRole('switch').click();
  await button('Test changes').click();
  await p.locator('main .note.warn', { hasText: 'gets no answer' }).waitFor({ timeout: 15000 });
  assert.equal(await button('Keep these rules').isEnabled(), false);
  await shot('local-access-locked-out');
  await p.waitForTimeout(Math.max(0, box.test.ends - Date.now()));
  end('expired'); box.blocked = false;
  await p.locator('main .note', { hasText: 'not confirmed in time' }).waitFor({ timeout: 15000 });
  assert.equal(box.saved[2].enabled, true);

  // a firewall somebody edited by hand is shown, not touched
  box.problem = 'The firewall file was edited by hand, so its rules cannot be changed here.'; box.saved = []; box.ssh = false;
  await p.reload();
  await p.locator('main .note.warn', { hasText: 'edited by hand' }).waitFor();
  assert.equal(await button('Add rule').isEnabled(), false);
  await p.unroute('**/api/v1/appliance/local-access', handler);
};
