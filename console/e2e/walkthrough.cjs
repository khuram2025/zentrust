// End-to-end walkthrough of the admin console in Chromium: sign-in and TOTP, in-place navigation of every page,
// health checks, every kind of rule, recent MFA, two-person approval, just-in-time requests, settings, passkeys
// (virtual authenticator), enrolling a device by code, quarantine.
// Run through run.sh (Linux) or run.ps1 (Windows), which start a controller against a scratch database.
// playwright-core with an installed Chrome (ZT_E2E_CHANNEL=chrome) works as well as playwright.
const { chromium } = (() => { try { return require('playwright'); } catch { return require('playwright-core'); } })();
const crypto = require('crypto');
const { spawn } = require('child_process');
function b32d(s){const a='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,v=0,out=[];for(const c of s.replace(/=+$/,'')){v=(v<<5)|a.indexOf(c);bits+=5;if(bits>=8){bits-=8;out.push((v>>bits)&255);}}return Buffer.from(out);}
function totp(secret, off=0){const step=Math.floor(Date.now()/1000/30)+off;const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(step));const h=crypto.createHmac('sha1',b32d(secret)).update(b).digest();const o=h[h.length-1]&15;const n=((h[o]&127)<<24|h[o+1]<<16|h[o+2]<<8|h[o+3])%1e6;return String(n).padStart(6,'0');}
const OUT = process.env.ZT_E2E_OUT || 'e2e-out';
require('fs').mkdirSync(OUT, { recursive: true });
const S = (n) => `${OUT}/${n}.png`;
const NODE_BIN = process.env.ZT_NODE_BIN;
const NODE_STATE = process.env.ZT_NODE_STATE;
const ADMIN_PASSWORD = process.env.ZT_ADMIN_PASSWORD;
const PIN = process.env.PIN;
const CONSOLE = process.env.ZT_E2E_CONSOLE || 'https://localhost:9443/';
const DEVICE_API = process.env.ZT_E2E_DEVICE_API || 'https://127.0.0.1:8443';
let failing; // the page to capture when a step fails
(async()=>{
  const b = await chromium.launch({ channel: process.env.ZT_E2E_CHANNEL || undefined, args: ['--ignore-certificate-errors'] });
  const ctx = await b.newContext({ ignoreHTTPSErrors: true, viewport:{width:1360,height:900}, deviceScaleFactor: 1 });
  const p = failing = await ctx.newPage();
  p.on('response', r => { if (r.status() >= 400 && r.request().isNavigationRequest()) console.log('navigation error', r.status(), new URL(r.url()).pathname); });
  const simulated = [];
  const errs=[]; p.on('console', m=>{
    if (m.type() !== 'error') return;
    if (['/api/v1/appliance/local-access', '/api/v1/connectivity'].some((path) => m.location().url === new URL(path, CONSOLE).href)) {
      const i = simulated.findIndex(reason => m.text().includes(reason));
      if (i !== -1) { simulated.splice(i, 1); return; }
    }
    errs.push(m.text());
  }); p.on('pageerror', e=>errs.push(String(e)));
  // confirmations are in the page now; a native browser dialog is a regression
  p.on('dialog', d => { errs.push('native dialog: ' + d.message()); d.dismiss(); });
  const cdp = await ctx.newCDPSession(p);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  // the main menu holds exactly eight pages; one's own pages are in the account menu at its foot
  const MENU = ['Overview', 'Networks', 'Devices', 'Users', 'Policy', 'Routing', 'Monitor', 'System'];
  const PERSONAL = ['My devices', 'Request access', 'Sign-in and passkeys'];
  const nav = (t, page = p) => page.click(`nav.rail > a.nav:has(span:text-is("${t}"))`);
  const tab = (label, page = p) => page.click(`[role=tablist] [role=tab]:has-text("${label}")`);
  const section = async (menu, label, page = p) => { await nav(menu, page); if (label) await tab(label, page); };
  const account = async (page = p) => {
    if ((await page.getAttribute('button.account-button', 'aria-expanded')) !== 'true') await page.click('button.account-button');
    await page.waitForSelector('.account-menu');
  };
  const own = async (label, page = p) => { await account(page); await page.click(`.account-menu a.nav:has(span:text-is("${label}"))`); };
  const signOut = async (page = p) => { await account(page); await page.click('.account-menu button:text-is("Sign out")'); };
  // a menu item or tab may carry a count of what waits; its name is the rest
  const menuLabels = (page = p) => page.$$eval('nav.rail > a.nav', (as) => as.map((a) => a.querySelector('span').textContent.trim()));
  const tabLabels = (name, page = p) => page.$$eval(`[role=tablist][aria-label="${name}"] > *`, (xs) => xs.map((x) => (x.getAttribute('role') === 'tab' && x.tagName === 'BUTTON' ? '' : 'NOT A TAB ') + x.textContent.replace(x.querySelector('.count')?.textContent ?? '', '').trim()));
  const selected = (name, label, page = p) => page.waitForSelector(`[role=tablist][aria-label="${name}"] [role=tab][aria-selected=true]:has-text("${label}")`);
  // Opens Policy and says whether it offers a Pending changes tab, only once the console has the counts that
  // decide it and has drawn them: never on the state before that answer.
  const policyShowsChanges = async (page = p) => {
    const answer = (path) => page.waitForResponse((r) => new URL(r.url()).pathname === path && r.request().method() === 'GET', { timeout: 15000 });
    const counts = answer('/api/pending');
    await nav('Policy', page);
    await counts;
    await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done, 50)))));
    return page.evaluate(() => [...document.querySelectorAll('[role=tab]')].some((t) => t.textContent.trim().startsWith('Pending changes')));
  };
  // no page scrolls sideways: wide tables scroll inside their own box
  const noSideScroll = async (what) => {
    const wide = await p.evaluate(() => {
      const out = [];
      if (document.documentElement.scrollWidth > innerWidth + 1) out.push('document ' + document.documentElement.scrollWidth);
      document.querySelectorAll('.page').forEach((x) => { if (x.scrollWidth > x.clientWidth + 1) out.push('page ' + x.scrollWidth + '>' + x.clientWidth); });
      return out;
    });
    if (wide.length) throw new Error('horizontal scroll on ' + what + ': ' + wide.join(', '));
  };

  await p.goto(CONSOLE);
  await p.waitForSelector('text=Sign in to the controller');
  await p.screenshot({path:S('01-login')});
  await p.fill('input[autocomplete=username]','admin');
  await p.fill('input[type=password]',ADMIN_PASSWORD);
  await p.click('button:has-text("Sign in")');
  await p.click('button:has-text("Show code")');
  await p.waitForSelector('img.qr');
  const secret = (await p.textContent('code.copy')).trim();
  await p.fill('input[autocomplete=one-time-code]', totp(secret));
  await p.click('button:has-text("Confirm")');
  await p.waitForSelector('nav.rail > a.nav:has-text("Policy")');

  await require('./local-access.cjs')(p, new URL(CONSOLE).origin, undefined, reason => simulated.push(reason));
  simulated.length = 0;
  await require('./connectivity.cjs')(p, new URL(CONSOLE).origin, undefined, reason => simulated.push(reason));
  simulated.length = 0;
  console.log('connectivity walkthrough passed');
  // This controller has no appliance around it, so no maintenance socket.
  // Verify the specific read-only refusal when visiting the actual system tab.
  const standaloneReads = [];
  p.on('response', r => {
    if (r.url() === new URL('/api/v1/appliance/local-access', CONSOLE).href &&
        r.request().method() === 'GET' && r.status() === 409) {
      simulated.push('status of 409');
      standaloneReads.push(r.json());
    }
  });
  console.log('local access walkthrough passed');
  await p.goto(new URL('/system?tab=authentication',CONSOLE).href);
  await p.getByRole('heading',{name:'Network authentication'}).waitFor();
  await p.locator('label:has-text("Adaptive") input[type=radio]').check();
  await p.getByText('Trusted · minutes',{exact:false}).first().waitFor();
  await p.screenshot({path:S('device-mfa'),fullPage:true});
  await p.getByRole('button',{name:'Discard',exact:true}).click();
  await p.goto(new URL('/request-access?verify=device',CONSOLE).href);
  await p.getByRole('heading',{name:'Verify a computer'}).waitFor();
  await p.getByPlaceholder('16 characters').fill('1234');
  if(await p.getByRole('button',{name:'Verify computer'}).isEnabled())throw new Error('short code accepted');
  console.log('device MFA navigation and validation ok');
  await p.goto(CONSOLE);
  // Check the URL, selection and history against the controller's SPA fallback.
  const expectRoute = async path => {
    await p.waitForURL(url => url.pathname === path);
    await p.waitForSelector(`a.nav[aria-current="page"][href="${path}"]`);
  };
  await expectRoute('/overview');

  // exactly the eight pages, in order; the personal pages and sign-out sit in the account menu
  const menu = await menuLabels();
  if (menu.join() !== MENU.join()) throw new Error('main menu: ' + menu.join(', '));
  await account();
  const mine = await p.$$eval('.account-menu a.nav', (as) => as.map((a) => a.textContent.trim()));
  if (mine.join() !== PERSONAL.join()) throw new Error('account menu: ' + mine.join(', '));
  await p.waitForSelector('.account-menu [aria-label="Row density"] button[aria-pressed="true"]:text-is("Compact")');
  await p.waitForSelector('.account-menu button:text-is("Sign out")');
  await p.keyboard.press('Escape');
  await p.waitForSelector('.account-menu', { state: 'detached' });
  console.log('main menu and account menu ok');
  // one live stream for the console, shown in the top bar
  await p.waitForSelector('.live-state.live:has-text("Live")', { timeout: 15000 });
  await p.screenshot({ path: S('live-indicator'), clip: { x: 0, y: 0, width: 1360, height: 60 } });
  console.log('live indicator ok');

  // the pending changes tab waits until two-person approval or a change needs it; its address still works
  await nav('Overview');
  if (await policyShowsChanges()) throw new Error('Policy shows Pending changes with nothing to approve');
  const policyTabs = await tabLabels('Policy');
  if (policyTabs.join() !== 'Global rules,Objects,Health checks,Test access') throw new Error('policy tabs: ' + policyTabs.join(', '));

  // every earlier address lands on its new home with its query string, on a full page load and on a link in the console
  const net = await p.evaluate(async () => {
    const r = await fetch('/api/networks', { method: 'POST', headers: { 'content-type': 'application/json', 'x-zentrust': '1' }, body: JSON.stringify({ name: 'Lab', description: '' }) });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  });
  if (net.status !== 200) throw new Error('create network: ' + JSON.stringify(net));
  // with two-person approval off, a new network starts open between its members
  if (net.body.members_can_reach !== true) throw new Error('a new network does not let members reach each other');
  const N = net.body.id;
  const MOVED = [
    // before Phase 2
    ['/access-rules?network=0123456789abcdef&keep=1', '/policy?network=0123456789abcdef&keep=1'],
    ['/device-health?network=0123456789abcdef', '/policy?tab=health&network=0123456789abcdef'],
    ['/audit-trail?q=lab-laptop', '/monitor?tab=activity&q=lab-laptop', 'input[aria-label="Search activity"]'],
    ['/firewall?mode=devices&src=device:a&dst=device:b', '/policy?tab=test&mode=devices&src=device%3Aa&dst=device%3Ab', '.segment button[aria-pressed="true"]:text-is("Devices")'],
    ['/simulator?device=x', '/policy?device=x'],
    ['/security-assistant?device=x', '/monitor?tab=assistant&device=x', 'input[aria-label="Question"]'],
    ['/recovery', '/devices?attention=1', 'label.check:has-text("Needs attention") input:checked'],
    ['/client-updates?keep=1', '/devices?tab=updates&keep=1', 'h2:text-is("Client updates")'],
    // Phase 2 addresses
    ['/firewall-rules?network=' + N, '/policy?network=' + N, 'form.pf-form'],
    ['/firewall-rules?tab=reach&mode=devices', '/policy?tab=test&mode=devices'],
    ['/health-checks?q=edr', '/policy?tab=health&q=edr'],
    ['/access-requests?keep=1', '/users?tab=requests&keep=1'],
    ['/pending-changes', '/policy?tab=changes'],
    ['/activity?q=lab-laptop&days=7', '/monitor?tab=activity&q=lab-laptop&days=7'],
    ['/topology?scope=all', '/monitor?tab=connections&scope=all'],
    // Phase 9: topology and paths are one view, and the appliance has one page
    ['/monitor?tab=topology&device=x', '/monitor?tab=connections&device=x'],
    ['/monitor?tab=paths&network=' + N, '/monitor?tab=connections&network=' + N, 'select[aria-label="Filter path"]'],
    ['/system?tab=status', '/system', 'main [role=tab][aria-selected=true]:text-is("Appliance")'],
    ['/system?tab=controller', '/system?section=controller'],
    ['/system?tab=interfaces', '/system?section=interfaces'],
    ['/setup-keys', '/devices?tab=keys'],
    ['/api-tokens', '/system?tab=integrations&section=tokens'],
    ['/network-lock', '/system?tab=advanced&section=lock'],
    ['/settings', '/system?tab=advanced'],
    ['/settings?tab=cloud', '/system?tab=cloud'],
    ['/settings?tab=interfaces&port=eth1', '/system?section=interfaces&port=eth1'],
    ['/settings?tab=routing&network=' + N, '/routing?network=' + N],
    // Phase 10: requests with the people who ask, one Advanced tab, tokens with the integrations
    ['/policy?tab=reach', '/policy?tab=test'],
    ['/policy?tab=requests', '/users?tab=requests'],
    ['/system?tab=general', '/system?tab=advanced'],
    ['/system?tab=tokens', '/system?tab=integrations&section=tokens'],
    ['/system?tab=lock', '/system?tab=advanced&section=lock'],
    ['/system?tab=license', '/system?tab=cloud&section=license'],
    // network tabs from before
    ['/networks?id=' + N + '&tab=ip', '/networks?id=' + N + '&tab=settings'],
    ['/networks?id=' + N + '&tab=addressing', '/networks?id=' + N + '&tab=settings'],
    ['/networks?id=' + N + '&tab=enrollment', '/networks?id=' + N + '&tab=access'],
    ['/networks?id=' + N + '&tab=activity', '/monitor?tab=activity&q=' + N],
  ];
  const landed = async (from, to, check) => {
    await p.waitForURL((url) => url.pathname + url.search === to, { timeout: 10000 })
      .catch(() => { throw new Error(from + ' went to ' + new URL(p.url()).pathname + new URL(p.url()).search + ', not ' + to); });
    if (check) await p.waitForSelector(check);
  };
  const moved = async (from, to, check) => {
    await p.goto(new URL(from, CONSOLE).href);
    await landed(from, to, check);
  };
  for (const [from, to, check] of MOVED) await moved(from, to, check);
  if (await p.inputValue('input[aria-label="Search activity"]').catch(() => '') === '') {
    await moved('/audit-trail?q=lab-laptop', '/monitor?tab=activity&q=lab-laptop', 'input[aria-label="Search activity"]');
    if (await p.inputValue('input[aria-label="Search activity"]') !== 'lab-laptop') throw new Error('activity search lost its query');
  }
  // the same addresses as links inside the console: no page load, the same destination
  await p.goto(CONSOLE);
  await expectRoute('/overview');
  await p.evaluate(() => { window.__ztSameDocument = true; });
  for (const [from, to, check] of MOVED) {
    await p.evaluate((href) => {
      const a = document.createElement('a');
      a.href = href; a.textContent = 'old link'; a.id = 'zt-old-link';
      document.querySelector('main').prepend(a);
    }, from);
    await p.click('#zt-old-link');
    await landed(from, to, check);
    if (!(await p.evaluate(() => window.__ztSameDocument === true))) throw new Error('full page load following ' + from);
  }
  console.log('old addresses redirect ok:', MOVED.length, 'addresses, by page load and by link');

  // the network page: eight tabs, each by address, kept on reload, in place when chosen
  const NET_TABS = ['Overview', 'Members', 'Access', 'Firewall', 'Health', 'Routing', 'DNS', 'Settings'];
  const NET_IDS = ['overview', 'members', 'access', 'firewall', 'health', 'routing', 'dns', 'settings'];
  await p.setViewportSize({ width: 1440, height: 900 });
  for (let i = 0; i < NET_IDS.length; i++) {
    const url = '/networks?id=' + N + (i ? '&tab=' + NET_IDS[i] : '');
    await p.goto(new URL(url, CONSOLE).href);
    await selected('Network sections', NET_TABS[i]);
    await p.reload();
    await selected('Network sections', NET_TABS[i]);
    if (new URL(p.url()).search !== new URL(url, CONSOLE).search) throw new Error('network tab address changed on reload: ' + p.url());
    await p.waitForLoadState('networkidle').catch(() => {});
    await p.screenshot({ path: S('net-' + (i + 1) + '-' + NET_IDS[i]), fullPage: true });
  }
  const netTabs = await tabLabels('Network sections');
  if (netTabs.join() !== NET_TABS.join()) throw new Error('network tabs: ' + netTabs.join(', '));
  // the overview is a summary: no member table, no rule list
  await tab('Overview');
  await selected('Network sections', 'Overview');
  if (await p.locator('main table').count()) throw new Error('network overview repeats a table');
  await p.waitForSelector('h2:text-is("Needs attention")');
  await p.waitForSelector('.members-reach:has-text("Open") a[href$="tab=firewall"]');
  // a network without devices says what comes next, step by step; members may already reach each other
  const setup = p.locator('section[aria-label="Set up this network"]');
  await setup.locator('.badge:text-is("2 of 4 done")').waitFor();
  await setup.locator('li[data-done="false"] strong:text-is("2 · Let a device in")').waitFor();
  await p.screenshot({ path: S('net-setup'), fullPage: true });
  // a setup key made here puts its device in this network
  await setup.locator('button:text-is("Create a setup key")').click();
  await selected('Network sections', 'Access');
  await p.fill('form[aria-label="New setup key"] label:has-text("Name") input', 'Lab servers');
  await p.click('form[aria-label="New setup key"] button:text-is("Create key")');
  await p.waitForSelector('code.copy');
  await p.click('button:has-text("Done")');
  await p.waitForSelector('td:has-text("Lab servers")');
  await p.goto(new URL('/devices?tab=keys', CONSOLE).href);
  await p.waitForSelector('tr:has-text("Lab servers") a:text-is("Lab")');
  await p.goto(new URL('/networks?id=' + N, CONSOLE).href);
  await selected('Network sections', 'Overview');
  console.log('guided network setup and network setup key ok');
  // Back and Forward move between tabs
  await tab('Members');
  await selected('Network sections', 'Members');
  await p.goBack();
  await selected('Network sections', 'Overview');
  await p.goForward();
  await selected('Network sections', 'Members');
  // a rule is created from the Firewall tab and the page comes back to it
  await tab('Firewall');
  await p.click('main button:has-text("+ Create rule")');
  await p.waitForSelector('form.pf-form');
  if (new URL(p.url()).pathname !== '/networks') throw new Error('rule editor left the network page');
  await p.click('form.pf-form button:has-text("Cancel"), button:has-text("All rules")');
  await selected('Network sections', 'Firewall');
  console.log('network tabs ok');

  // in-page tab bars hold only tabs
  await nav('Policy');
  await tab('Test access');
  await p.waitForURL((url) => url.searchParams.get('tab') === 'test');
  await p.waitForSelector('table.zone-grid');
  await p.click('.segment button:text-is("Devices")');
  await p.waitForURL((url) => url.searchParams.get('mode') === 'devices');
  await tab('Global rules');
  await p.waitForURL((url) => !url.searchParams.has('tab') && !url.searchParams.has('mode'));
  for (const name of ['Policy', 'Network sections']) {
    if (name === 'Network sections') await p.goto(new URL('/networks?id=' + N, CONSOLE).href);
    const bad = (await tabLabels(name)).filter((t) => t.startsWith('NOT A TAB'));
    if (bad.length) throw new Error(name + ' tab bar holds ' + bad.join(', '));
  }
  console.log('tab bars ok');

  await nav('Devices');
  await expectRoute('/devices');
  await nav('Users');
  await expectRoute('/users');
  await p.goBack();
  await expectRoute('/devices');
  await p.goForward();
  await expectRoute('/users');
  await p.reload();
  await expectRoute('/users');
  console.log('navigation and refresh ok');

  // Every main page, every tab on it, and the first console link on each, open without loading the document
  // again (a full load would drop the marker), and none scrolls sideways at 1280 px. Screenshots at 1440 px.
  await p.evaluate(() => { window.__ztSameDocument = true; });
  const sameDocument = async (what) => {
    if (!(await p.evaluate(() => window.__ztSameDocument === true))) throw new Error('full page reload after ' + what);
  };
  const rail = await p.$$eval('nav.rail > a.nav', (as) => as.map((a) => [a.getAttribute('href'), a.querySelector('span').textContent.trim()]));
  let followed = 0, tabs = 0;
  for (const [path, label] of rail) {
    await p.setViewportSize({ width: 1440, height: 900 });
    await p.click(`nav.rail > a.nav[href="${path}"]`);
    await expectRoute(path);
    await sameDocument('rail link ' + label);
    await p.waitForLoadState('networkidle').catch(() => {});
    await p.screenshot({ path: S('page-' + (MENU.indexOf(label) + 1) + '-' + label.toLowerCase()), fullPage: true });
    await p.setViewportSize({ width: 1280, height: 900 });
    await noSideScroll(label);
    if (await p.locator('main button:text-is("Refresh")').count()) throw new Error(label + ' refreshes by itself but shows a Refresh button');
    for (const t of await p.$$eval('main [role=tablist]:not([aria-label="Device sections"]) [role=tab]', (xs) => xs.map((x) => x.firstChild.textContent.trim()))) {
      await tab(t);
      await p.waitForSelector(`main [role=tab][aria-selected=true]:has-text("${t}")`);
      await sameDocument(label + ' tab ' + t);
      await p.waitForLoadState('networkidle').catch(() => {});
      await noSideScroll(label + ' · ' + t);
      tabs++;
    }
    await p.click(`nav.rail > a.nav[href="${path}"]`);
    await expectRoute(path);
    const link = await p.$$eval('main a[href^="/"]:not([download]):not([target])',
      (as) => as.map((a) => a.getAttribute('href'))
        .find((h) => !h.startsWith('/api/') && !h.includes('#') && h !== location.pathname + location.search));
    if (!link) continue;
    await p.locator(`main a[href="${link}"]`).first().click();
    await p.waitForURL((url) => url.href === new URL(link, url).href || url.pathname !== path);
    await sameDocument('link ' + link + ' on ' + label);
    await p.goBack();
    await expectRoute(path);
    await sameDocument('Back from ' + link);
    followed++;
  }
  await p.setViewportSize({ width: 1360, height: 900 });
  console.log('in-place navigation ok:', rail.length, 'main pages,', tabs, 'tabs,', followed, 'page links, no sideways scroll at 1280 px');

  // row density: compact by default, comfortable on request, kept across a reload
  const rowHeight = () => p.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--row').trim());
  if (await rowHeight() !== '34px') throw new Error('rows are not compact by default: ' + await rowHeight());
  await account();
  await p.click('.account-menu [aria-label="Row density"] button:text-is("Comfortable")');
  await p.reload();
  await p.waitForSelector('nav.rail > a.nav:has-text("Policy")');
  if (await p.evaluate(() => document.documentElement.dataset.density) !== 'comfortable' || await rowHeight() !== '42px') throw new Error('density not kept across reload');
  await account();
  await p.waitForSelector('.account-menu [aria-label="Row density"] button[aria-pressed="true"]:text-is("Comfortable")');
  await p.click('.account-menu [aria-label="Row density"] button:text-is("Compact")');
  await p.keyboard.press('Escape');
  if (await rowHeight() !== '34px') throw new Error('density did not return to compact');
  console.log('density switch ok');

  // a phone: the rail folds behind a menu button and the page does not scroll sideways
  await p.setViewportSize({ width: 390, height: 800 });
  const railRight = () => p.evaluate(() => document.querySelector('nav.rail').getBoundingClientRect().right);
  await p.waitForFunction(() => document.querySelector('nav.rail').getBoundingClientRect().right <= 0, null, { timeout: 5000 })
    .catch(async () => { throw new Error('rail on screen on a phone before opening the menu: ' + await railRight()); });
  await p.click('button.menu-toggle');
  await p.waitForFunction(() => document.querySelector('nav.rail').getBoundingClientRect().left >= 0);
  await p.click('nav.rail > a.nav:has(span:text-is("Networks"))');
  await expectRoute('/networks');
  // choosing a page closes the menu
  await p.waitForFunction(() => document.querySelector('nav.rail').getBoundingClientRect().right <= 0, null, { timeout: 5000 })
    .catch(() => { throw new Error('menu stays open after choosing a page'); });
  if (await p.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)) throw new Error('phone layout scrolls sideways');
  await p.screenshot({ path: S('phone-networks') });
  await p.setViewportSize({ width: 1360, height: 900 });
  console.log('phone layout ok');

  // health checks
  await section('Policy', 'Health checks');
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','firewall-on');
  await p.fill('label:has-text("Description") input','Host firewall must be on');
  await p.selectOption('label:has-text("What to check") select','firewall');
  await p.check('label:has-text("Required") input');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("firewall-on")');
  // The profile editor must see a newly created check without reloading the tab.
  await p.click('main button:text-is("New profile")');
  const justCreated = p.locator('form[aria-label="New profile"]');
  await justCreated.locator('label.check:has-text("firewall-on") input').check();
  await justCreated.locator('button:text-is("Cancel")').click();
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','edr-running');
  await p.selectOption('label:has-text("What to check") select','process');
  await p.fill('input[placeholder^="falcon-sensor"]','falcon-sensor, MsMpEng.exe');
  await p.check('label:has-text("windows") input');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("edr-running")');
  // newer kinds: the platforms they run on are picked for you
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','secure-boot');
  await p.selectOption('label:has-text("What to check") select','secure_boot');
  await p.waitForSelector('text=Clients older than 0.0.4');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("Secure Boot on")');
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','defender-on');
  await p.selectOption('label:has-text("What to check") select','registry');
  await p.fill('label:has-text("Key") input','HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender');
  await p.fill('label:has-text("Value name") input','DisableAntiSpyware');
  await p.fill('label:has-text("Must equal") input','0');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("DisableAntiSpyware = 0")');
  // judged by the controller: source network and an EDR's report
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','on-site');
  await p.selectOption('label:has-text("What to check") select','source_network');
  await p.fill('label:has-text("Networks") input','127.0.0.0/8, 10.0.0.0/8');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("connects from 127.0.0.0/8, 10.0.0.0/8")');
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','edr-report');
  await p.selectOption('label:has-text("What to check") select','external');
  await p.fill('label:has-text("Attribute") input','edr_healthy');
  await p.fill('label:has-text("Report no older than") input','60');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("edr_healthy reported true within 60 min")');
  await p.screenshot({path:S('02-health')});

  // rules, in the policy editor: objects are picked from a list or typed as tag:name
  const pick = async (label, value) => {
    const field = p.locator('.pf-row', { has: p.locator(`button[aria-label="Select ${label}"]`) });
    await field.locator(`button[aria-label="Select ${label}"]`).click();
    await field.locator(`input[aria-label="Search ${label}"]`).fill(value === '*' ? 'All devices' : value);
    await field.locator(`input[aria-label="Search ${label}"]`).press('Enter');
    await field.locator(`button[aria-label="Select ${label}"]`).click();
  };
  const service = async (key) => {
    const preset = p.locator(`.pf-services button[title="${key}"]`);
    if (await preset.count()) return preset.click();
    const [proto, port] = key.split(':');
    await p.click('.pf-services button:has-text("+ Custom")');
    await p.selectOption('select[aria-label="Protocol"]', proto);
    await p.fill('input[aria-label="Port or range"]', port);
    await p.press('input[aria-label="Port or range"]', 'Enter');
  };
  const newPolicy = async (name, src, dst, port) => {
    await p.click('button:has-text("+ Create rule")');
    await p.fill('#pf-name', name);
    await pick('source', src);
    await pick('destination', dst);
    if (port) await service(port);
  };
  const savePolicy = async (name) => {
    await p.click('form.pf-form button:has-text("Create rule")');
    await p.waitForSelector(`td strong:text-is("${name}")`);
  };
  await nav('Policy');
  await newPolicy('Office-hours SSH', '*', 'tag:servers', 'tcp:22');
  await p.click('summary:has-text("Schedule")');
  await p.check('label:has-text("Only during set hours") input');
  await p.fill('label:has-text("Time zone") input','Asia/Riyadh');
  // what the devices must meet: a check, and one of two others; the impact follows the draft without a button
  await p.selectOption('select[aria-label="Add source condition"]', 'posture');
  await p.selectOption('select[aria-label="Check to pass"]', 'firewall-on');
  await p.selectOption('select[aria-label="Add source condition"]', 'group');
  const anyOf = p.locator('[aria-label="Group of conditions"]');
  await anyOf.locator('select[aria-label="Add to this group"]').selectOption('os');
  await p.selectOption('select[aria-label="Add destination condition"]', 'client');
  await p.fill('input[aria-label="Oldest client version"]', 'latest');
  await p.waitForSelector('form.pf-form >> text=Enter a client version, such as 0.0.54.');
  await p.fill('input[aria-label="Oldest client version"]', '0.0.50');
  await p.waitForSelector('.preview .figures');
  await p.screenshot({path:S('03-rule-editor'), fullPage: true});
  await savePolicy('Office-hours SSH');
  await p.waitForSelector('td small:has-text("Source: passes firewall-on and (healthy or runs Windows)")');
  await p.waitForSelector('td small:has-text("Destination: client 0.0.50 or later")');
  // the conditions come back as they were saved
  await p.click('tr:has(td strong:text-is("Office-hours SSH")) button:has-text("Edit")');
  await anyOf.waitFor();
  if ((await p.inputValue('input[aria-label="Oldest client version"]')) !== '0.0.50') throw new Error('rule conditions are not kept');
  await p.click('form.pf-form button:has-text("Cancel")');
  await newPolicy('Database on request', '*', 'tag:db', 'tcp:5432');
  await p.click('summary:has-text("MFA, requests and quarantine")');
  await p.check('label:has-text("time-limited access request") input');
  await p.fill('label:has-text("Longest request") input','120');
  await savePolicy('Database on request');
  await newPolicy('Admin consoles with recent MFA', '*', 'tag:admin', 'tcp:443');
  await p.click('summary:has-text("MFA, requests and quarantine")');
  await p.check('label:has-text("Require recent MFA") input');
  await p.fill('label:has-text("MFA within (hours)") input','2');
  await savePolicy('Admin consoles with recent MFA');
  await p.waitForSelector('td:has-text("MFA within 2 h")');
  await newPolicy('Keep guests apart', 'tag:guest', 'tag:guest');
  await p.click('[aria-label="Rule action"] button:has-text("Isolate")');
  await savePolicy('Keep guests apart');
  // no "Order N" label on the list any more (display order is not evaluated)
  if (await p.locator('.policies small', { hasText: /Order \d/ }).count()) throw new Error('rule list still shows display order');
  await p.screenshot({path:S('04-rules'), fullPage: true});

  // the shared confirmation: it opens on a delete with focus on Cancel, Escape cancels, nothing is deleted
  await p.click('tr:has(td strong:text-is("Keep guests apart")) button:has-text("Delete")');
  await p.waitForSelector('dialog.modal[open] >> text=Delete rule');
  if ((await p.evaluate(() => document.activeElement?.textContent)) !== 'Cancel') throw new Error('confirmation does not start on Cancel');
  await p.keyboard.press('Escape');
  await p.waitForSelector('dialog.modal', { state: 'detached' });
  await p.waitForTimeout(500);
  await p.waitForSelector('td strong:text-is("Keep guests apart")');
  console.log('confirmation dialog ok');

  // users: a row opens the person beside the list; group membership waits for Save, a role change asks first
  await section('Users', 'Groups');
  for (const g of ['eng', 'ops']) {
    await p.fill('input[aria-label="Group name"]', g);
    await p.click('button:has-text("Add group")');
    await p.waitForSelector(`tr:has(b:text-is("${g}"))`);
  }
  await tab('Users');
  await p.click('tr:has(b:text-is("admin")) td:nth-child(2)');
  const admin = p.locator('aside.panel[aria-label="admin"]');
  await admin.locator('input[aria-label="Groups of admin"]').fill('ops,  eng');
  await admin.locator('input[aria-label="Groups of admin"]').blur();
  await admin.locator('button:has-text("Save")').waitFor();
  await admin.locator('button:has-text("Save")').click();
  await admin.locator('button:has-text("Save")').waitFor({ state: 'detached' });
  await admin.locator('select[aria-label="Role of admin"]').selectOption('auditor');
  await p.waitForSelector('dialog.modal[open] >> text=Change admin');
  await p.keyboard.press('Escape');
  await p.waitForSelector('dialog.modal', { state: 'detached' });
  // Escape answered the question; the panel under it stays
  if (await admin.locator('select[aria-label="Role of admin"]').inputValue() !== 'owner') throw new Error('role changed without confirmation');
  await p.screenshot({ path: S('04-user-panel') });
  await p.reload();
  await p.waitForSelector('input[aria-label="Groups of admin"]');
  const saved = (await p.inputValue('input[aria-label="Groups of admin"]')).split(/,\s*/).sort().join(',');
  if (saved !== 'eng,ops') throw new Error('groups not saved: ' + saved);
  // the group shows who is in it
  await p.keyboard.press('Escape');
  await admin.waitFor({ state: 'detached' });
  await tab('Groups');
  await p.click('tr:has(b:text-is("eng")) td:nth-child(2)');
  await p.waitForSelector('aside.panel[aria-label="eng"] td a:text-is("admin")');
  console.log('users save and role confirmation ok');

  // recent MFA: open after sign-in, and a fresh code renews it
  await own('Request access');
  await p.waitForSelector('h2:has-text("Access that needs recent MFA")');
  await p.waitForSelector('tr:has-text("Admin consoles with recent MFA") .badge:has-text("open")');
  await p.fill('input[aria-label="authenticator code"]', totp(secret, 1));
  await p.click('button:has-text("Verify now")');
  await p.waitForSelector('text=Verified. Your access is open again.');

  // just in time
  await p.click('tr:has-text("Database on request") button:has-text("Request")');
  await p.fill('label:has-text("For how long") input','45');
  await p.fill('textarea','INC-1234: restore the reporting database');
  await p.click('button:has-text("Send request")');
  await p.waitForSelector('text=Request sent');
  await p.screenshot({path:S('05-request-access'), fullPage: true});
  await section('Users', 'Access requests');
  await p.waitForSelector('td:has-text("INC-1234")');
  await p.screenshot({path:S('06-requests')});

  // the request waits in the menu too, until someone decides
  await p.waitForSelector('nav.rail > a.nav[href="/users"] .count:text-is("1")');

  // settings: each group on System is saved on its own; one "System" heading
  const group = (title) => p.locator(`form.settings[aria-label="${title}"]`);
  const saveGroup = async (title) => {
    await group(title).locator('button:text-is("Save")').click();
    await group(title).locator('.ok, .error').waitFor();
    const said = await group(title).locator('.ok, .error').textContent();
    if (said !== 'Saved.') throw new Error(title + ': ' + said);
  };
  await section('System', 'Integrations');
  await selected('System', 'Integrations');
  if (await p.locator('main h1').count() !== 1 || await p.textContent('main h1') !== 'System') throw new Error('System page headings: ' + await p.locator('main h1').allTextContents());
  await group('Notifications').waitFor();
  await p.check('label:has-text("Post to a webhook") input');
  await p.fill('label:has-text("Webhook address") input', 'https://127.0.0.1:9/hook/s3cret');
  await p.uncheck('label:has-text("The license ends") input');
  await saveGroup('Notifications');
  await p.waitForSelector('input[placeholder="leave blank to keep the one at 127.0.0.1:9"]');
  const told = await p.evaluate(async () => (await fetch('/api/notices/settings')).text());
  if (told.includes('s3cret') || JSON.parse(told).kinds.length !== 10) throw new Error('notification settings: ' + told);
  await p.uncheck('label:has-text("Post to a webhook") input');
  await saveGroup('Notifications');
  console.log('notifications ok');
  await group('SIEM forwarding').waitFor();
  if (!(await group('SIEM forwarding').locator('button:text-is("Save")').isDisabled())) throw new Error('Save offered with nothing to save');
  await p.check('label:has-text("Send the activity log") input');
  await p.fill('label:has-text("Collector host") input','127.0.0.1');
  await p.uncheck('label:has-text("Use TLS") input');
  await p.fill('label:has-text("Port") input','601');
  await saveGroup('SIEM forwarding');
  await tab('Sign-in');
  await p.waitForSelector('legend:text-is("Single sign-on (OpenID Connect)")');
  if (await p.locator('legend:has-text("SAML")').count() || await p.locator('legend:has-text("LDAP")').count())
    throw new Error('SAML or LDAP shown on a controller without them');
  await p.check('label:has-text("through your identity provider") input');
  await p.fill('label:has-text("Issuer URL") input','https://login.example.com/realms/corp');
  await p.fill('label:has-text("Client ID") input','zentrust-console');
  await p.fill('label:has-text("Client secret") input','s3cret-value');
  // a change left unsaved in another group is not sent along
  await group('Enrolling devices').locator('label:has-text("wait for an administrator") input').click();
  await saveGroup('Single sign-on (OpenID Connect)');
  await p.screenshot({path:S('07-settings'), fullPage: true});
  const stored = await p.evaluate(async () => (await fetch('/api/settings')).json());
  if (stored.oidc?.client_id !== 'zentrust-console' || stored.siem?.host !== '127.0.0.1') throw new Error('settings not saved by group');
  if (stored.require_device_approval) throw new Error('saving one group saved another');
  await group('Enrolling devices').locator('button:text-is("Undo")').click();
  if (await group('Enrolling devices').locator('label:has-text("wait for an administrator") input').isChecked()) throw new Error('Undo kept a change');
  console.log('settings by group ok');
  // a SAML set-up made elsewhere is never hidden: configure it through the API, then it shows
  const samlSaved = await p.evaluate(async (cert) => {
    const s = await (await fetch('/api/settings')).json();
    s.saml = { idp_entity_id: 'https://sts.example.com/adfs/services/trust', idp_sso_url: 'https://sts.example.com/adfs/ls/', idp_certificate: cert,
      sp_entity_id: location.origin + '/api/saml/metadata', acs_url: location.origin + '/api/saml/acs', username_attribute: null,
      display_name_attribute: null, groups_attribute: null, auto_create: false, trust_idp_mfa: false, label: 'Sign in with SAML' };
    const r = await fetch('/api/settings', { method: 'PUT', headers: { 'content-type': 'application/json', 'x-zentrust': '1' }, body: JSON.stringify(s) });
    return r.status;
  }, require('fs').readFileSync(require('path').join(__dirname, '../../crates/zt-controller/src/testdata/saml/idp-rsa.crt'), 'utf8'));
  if (samlSaved < 200 || samlSaved > 299) throw new Error('saving SAML settings: ' + samlSaved);
  await p.reload();
  await p.waitForSelector('legend:text-is("Single sign-on (SAML 2.0)")');
  if (await p.locator('legend:has-text("LDAP")').count()) throw new Error('LDAP shown without a configuration');
  console.log('SAML and LDAP hidden until configured ok');

  // passkey
  await own('Sign-in and passkeys');
  await p.fill('input[aria-label="passkey name"]','Test laptop');
  await p.click('button:has-text("Add a passkey")');
  await p.waitForSelector('td:has-text("Test laptop")', { timeout: 15000 }).catch(async e => { await p.screenshot({path:S('08-passkey-fail')}); throw e; });
  await p.screenshot({path:S('08-passkeys')});
  await signOut();
  await p.waitForSelector('text=Sign in with a passkey');
  await p.waitForSelector('text=Sign in with SAML');
  await p.screenshot({path:S('09-login-sso')});
  await p.click('button:has-text("Sign in with a passkey")');
  await p.waitForSelector('nav.rail > a.nav:has-text("Policy")');
  console.log('passkey sign-in ok');

  // device enrollment by code
  const node = spawn(NODE_BIN, ['--state-dir',NODE_STATE,'enrol','--controller',DEVICE_API,'--pin',PIN,'--name','lab-laptop']);
  let out = '';
  node.stdout.on('data', d => out += d); node.stderr.on('data', d => out += d);
  for (let i=0;i<50 && !/[A-Z0-9]{4}-[A-Z0-9]{4}/.test(out);i++) await new Promise(r=>setTimeout(r,200));
  const code = out.match(/[A-Z0-9]{4}-[A-Z0-9]{4}/)[0];
  await own('My devices');
  await p.fill('input[aria-label="code from the device"]', code);
  await p.click('button:has-text("Look up")');
  await p.waitForSelector('text=Yes, add it');
  await p.screenshot({path:S('10-add-device')});
  await p.click('button:has-text("Yes, add it")');
  await p.waitForSelector('.ok');
  await new Promise(r => node.on('exit', r));
  console.log('node said:', out.trim().split('\n').slice(-2).join(' | '));
  // a device of a user has to be renewed after a while, which its user does here
  const ownRow = p.locator('main tr', { hasText: 'lab-laptop' });
  await ownRow.locator('text=/^Until /').waitFor();
  await ownRow.locator('button:text-is("Renew")').click();
  await p.waitForSelector('.ok:has-text("lab-laptop keeps its access until")');
  await p.screenshot({path:S('11-my-devices')});

  const report = await p.evaluate(async () => {
    const r = await fetch('/api/device-signals', { method: 'POST', headers: { 'content-type': 'application/json', 'x-zentrust': '1' },
      body: JSON.stringify({ source: 'edr-server', devices: [{ device: 'lab-laptop', attributes: { edr_healthy: true } }] }) });
    return r.json();
  });
  if (report.updated !== 1) throw new Error('signal report: ' + JSON.stringify(report));
  // A check that only reports asks nobody for anything; one that limits the device does. This client
  // never reported the required check, so it is in quarantine: show it here without that.
  const seen = async (limited_by) => {
    await p.unroute('**/api/devices');
    await p.route('**/api/devices', async (r) => {
      const list = await (await r.fetch()).json();
      await r.fulfill({ json: list.map((d) => ({ ...d, quarantine: null, limited_by, server_posture: [{ name: 'edr-report', ok: false, detail: 'reported false' }] })) });
    });
    await p.goto(new URL('/overview', CONSOLE).href);
    await p.waitForSelector('.figures a:has-text("Alerts"):has(strong:text-is("' + limited_by.length + '"))');
    return p.locator('section[aria-label="Needs attention"] a:text-is("lab-laptop")').count();
  };
  if (await seen([])) throw new Error('a check that only reports is announced on the overview');
  await p.goto(new URL('/devices?health=failing', CONSOLE).href);
  await p.waitForSelector('main td a:text-is("lab-laptop")');
  if (await p.locator('main .badge:text-is("limited access")').count()) throw new Error('a check that only reports shows as limited access');
  if (await seen(['edr-report']) !== 1) throw new Error('a check that limits the device is not announced on the overview');
  await p.unroute('**/api/devices');
  console.log('report-only check ok');
  // A failing check in its grace period says when it starts to limit access, and is not one that does.
  const ends = Math.floor(Date.now() / 1000) + 3600;
  await p.route('**/api/devices/*/access', async (r) => {
    const all = await (await r.fetch()).json();
    all.health = all.health.map((h) => h.name === 'edr-report' ? { ...h, ok: false, enforced: true, grace_until: ends } : h);
    await r.fulfill({ json: all });
  });
  await nav('Devices');
  await p.click('main td a:text-is("lab-laptop")');
  await tab('Health');
  await p.waitForSelector('h2:has-text("Health checks")');
  await p.waitForSelector('tr:has(a:text-is("edr-report")):has-text("Limits access from ") .badge.pending:text-is("Failed")');
  await p.unroute('**/api/devices/*/access');
  console.log('grace period ok');
  if (await p.locator('.card table:has(th:text-is("Next action"))').count() !== 1) throw new Error('health tab should show one check table');
  // the client exits after enrolling, so the recheck is offered but waits for an online client
  await p.waitForSelector('button:text-is("Recheck now")[disabled]');
  await p.waitForSelector('text=An immediate recheck needs an online client');
  await p.waitForSelector('h3:has-text("Reported by other systems")');
  await p.waitForSelector('tr:has(td:text-is("edr_healthy")) td:text-is("edr-server")');
  await tab('Settings');
  await p.waitForSelector('h2:has-text("Device settings")');
  await p.click('button:text-is("Never end")');
  await p.click('dialog button:text-is("Never end")');
  await p.waitForSelector('main p:has-text("Never ends.")');
  await p.click('button:text-is("Let it end again")');
  await p.waitForSelector('button:text-is("Renew now")');
  await p.fill('input[placeholder^="reason"]','suspected malware');
  await p.click('button:has-text("Quarantine")');
  await p.waitForSelector('button:has-text("Release")');
  await p.screenshot({path:S('12-device-quarantined'), fullPage: true});
  // a quarantined device needs attention; the old remediation link for it opens its Health tab
  const deviceId = new URL(p.url()).searchParams.get('device');
  await nav('Overview');
  await p.waitForSelector('section[aria-label="Needs attention"] li:has(.badge:text-is("1 quarantined")) a:text-is("lab-laptop")');
  // the overview only counts; each number opens the list it counted
  if (await p.locator('main table').count()) throw new Error('the overview repeats the device table');
  await p.waitForSelector('section[aria-label="History"] :is(.trend svg, p:has-text("Nothing recorded yet"))');
  await p.screenshot({ path: S('12-overview'), fullPage: true });
  await p.click('.figures a:has-text("Quarantined"):has(strong:text-is("1"))');
  await p.waitForURL((url) => url.pathname === '/devices' && url.searchParams.get('health') === 'quarantined');
  await p.waitForSelector('label.check:has-text("In quarantine") input:checked');
  await p.waitForSelector('main td a:text-is("lab-laptop")');
  if (await p.locator('main tbody tr').count() !== 1) throw new Error('the quarantined filter shows other devices');
  await nav('Overview');
  await p.screenshot({path:S('12-overview-attention'), fullPage: true});
  await moved('/devices?attention=1', '/devices?attention=1', 'main td a:text-is("lab-laptop")');
  await moved('/recovery?device=' + deviceId + '&from=old', '/devices?device=' + deviceId + '&tab=health&from=old', 'button:text-is("Recheck now")');
  await tab('Settings');
  await p.click('button:has-text("Release")');
  await p.waitForSelector('button:has-text("Quarantine")');
  await p.screenshot({path:S('13-device-released'), fullPage: true});

  // ---- health profiles, network firewall, explain, flow log, paths and routes ----
  const call = (method, path, body, page = p) => page.evaluate(async ([method, path, body]) => {
    const r = await fetch('/api' + path, { method, headers: { 'content-type': 'application/json', 'x-zentrust': '1' }, body: body === null ? undefined : JSON.stringify(body) });
    return { status: r.status, body: await r.json().catch(() => null) };
  }, [method, path, body ?? null]);
  const go = (path) => p.goto(new URL(path, CONSOLE).href);
  // from here on, new devices wait for approval
  await section('System', 'Sign-in');
  await p.check('label:has-text("wait for an administrator") input');
  await saveGroup('Enrolling devices');
  // a second device, so two members of Lab can be explained
  const STATE2 = NODE_STATE + '-2';
  require('fs').mkdirSync(STATE2, { recursive: true });
  const node2 = spawn(NODE_BIN, ['--state-dir', STATE2, 'enrol', '--controller', DEVICE_API, '--pin', PIN, '--name', 'lab-desktop']);
  let out2 = '';
  node2.stdout.on('data', d => out2 += d); node2.stderr.on('data', d => out2 += d);
  for (let i = 0; i < 50 && !/[A-Z0-9]{4}-[A-Z0-9]{4}/.test(out2); i++) await new Promise(r => setTimeout(r, 200));
  await own('My devices');
  await p.fill('input[aria-label="code from the device"]', out2.match(/[A-Z0-9]{4}-[A-Z0-9]{4}/)[0]);
  await p.click('button:has-text("Look up")');
  await p.click('button:has-text("Yes, add it")');
  await p.waitForSelector('.ok');
  await new Promise(r => node2.exitCode !== null ? r() : node2.on('exit', r));
  // device approval is on, so it waits: counted in the menu, listed under Approvals, approved there
  await p.waitForSelector('nav.rail > a.nav[href="/devices"] .count');
  await section('Devices', 'Approvals');
  const waits = p.locator('main tr', { has: p.locator('a:text-is("lab-desktop")') });
  await waits.locator('button:text-is("Approve")').waitFor();
  await p.screenshot({ path: S('13-approvals'), fullPage: true });
  await waits.locator('button:text-is("Approve")').click();
  await waits.waitFor({ state: 'detached' });
  console.log('approvals ok');
  const devs = (await call('GET', '/devices')).body;
  const laptop = devs.find((d) => d.name === 'lab-laptop').id, desktop = devs.find((d) => d.name === 'lab-desktop').id;
  for (const d of [laptop, desktop]) {
    const r = await call('PUT', '/networks/' + N + '/members/' + d, {});
    if (r.status >= 300) throw new Error('add member: ' + r.status);
  }

  // health profiles: create, edit, and delete once no network requires it
  await section('Policy', 'Health checks');
  await p.click('main button:text-is("New profile")');
  const newProfile = p.locator('form[aria-label="New profile"]');
  await newProfile.locator('label:has-text("Profile name") input').fill('Baseline');
  await newProfile.locator('label.check:has-text("firewall-on") input').check();
  await newProfile.locator('button:text-is("Create profile")').click();
  await p.waitForSelector('text=Profile created.');
  const profileRow = p.locator('tr', { has: p.locator('td strong:text-is("Baseline")') });
  await profileRow.locator('.badge:text-is("Critical")').waitFor();
  await profileRow.locator('button:text-is("Edit")').click();
  const editProfile = p.locator('form[aria-label="Edit profile"]');
  await editProfile.locator('select[aria-label="Weight of firewall-on"]').selectOption('warning');
  await editProfile.locator('input[aria-label="Grace minutes of firewall-on"]').fill('30');
  await editProfile.locator('button:text-is("Save profile")').click();
  await p.waitForSelector('text=Profile saved.');
  await profileRow.locator('.badge:text-is("Warning")').waitFor();
  await profileRow.locator('text=after 30 min').waitFor();
  await p.screenshot({ path: S('20-health-profiles'), fullPage: true });
  // the network requires it; members show their health under it, from one read and no per-device calls
  const perDevice = [];
  const watchHealth = (r) => { if (/^\/api\/devices\/[^/]+\/health$/.test(new URL(r.url()).pathname)) perDevice.push(r.url()); };
  p.on('request', watchHealth);
  const noRequirement = p.waitForResponse((r) => new URL(r.url()).pathname === '/api/networks/' + N + '/health', { timeout: 15000 });
  await go('/networks?id=' + N + '&tab=health');
  await selected('Network sections', 'Health');
  if ((await (await noRequirement).json()) !== null) throw new Error('a new network has a health requirement');
  await p.waitForSelector('text=No health profile is required, so members are not judged here.');
  if (await p.locator('h2:text-is("Members now")').count()) throw new Error('members judged without a requirement');
  const requirement = p.locator('form[aria-label="Health requirement"]');
  await requirement.locator('label:has-text("Required profile") select').selectOption({ label: 'Baseline' });
  // stricter for at-risk members than for unhealthy ones is refused before it is sent
  await requirement.locator('label:has-text("When a member is at risk") select').selectOption('quarantine');
  await p.waitForSelector('text=Treat unhealthy members at least as strictly');
  if (!(await requirement.locator('button:text-is("Save requirement")').isDisabled())) throw new Error('an inverted health requirement can be saved');
  await requirement.locator('label:has-text("When a member is at risk") select').selectOption('warn');
  await requirement.locator('button:text-is("Save requirement")').click();
  await p.waitForSelector('text=Health requirement saved.');
  const memberHealth = p.locator('table:has(th:has(button:text-is("Next change"))) tr', { has: p.locator('a:text-is("lab-laptop")') });
  await memberHealth.locator('.badge').waitFor();
  await p.locator('table:has(th:has(button:text-is("Next change"))) tr', { has: p.locator('a:text-is("lab-desktop")') }).locator('.badge').waitFor();
  await p.waitForSelector('.facts-line:has-text("Judged")');
  p.off('request', watchHealth);
  if (perDevice.length) throw new Error('network health tab asked per device: ' + perDevice.length);
  // access by health: healthy members to servers, at-risk ones only to the help desk, seen before saving
  const tiers = p.locator('section[aria-label="Access by health"]');
  await tiers.locator('.note:has-text("Members can reach each other")').waitFor();
  const tier = async (least, dst, key, name) => {
    await tiers.locator('button:text-is("Add access")').click();
    const f = tiers.locator('form[aria-label="Add access by health"]');
    await f.locator('label:has-text("Who may connect") select').selectOption({ label: least });
    await f.locator('button[aria-label="Select destination"]').click();
    await f.locator('input[aria-label="Search destination"]').fill(dst);
    await f.locator('input[aria-label="Search destination"]').press('Enter');
    await f.locator('button[aria-label="Select destination"]').click();
    await f.locator(`.pf-services button[title="${key}"]`).click();
    await f.locator('label:has-text("Rule name") input').fill(name);
    await f.locator('button:text-is("Add to the view")').click();
  };
  await tier('Healthy only', 'tag:servers', 'tcp:22', 'Healthy to servers');
  await tier('Healthy or at risk', 'tag:helpdesk', 'tcp:443', 'Help desk');
  const cells = (name) => tiers.locator('tr', { has: p.locator(`strong:text-is("${name}")`) }).locator('td .badge:text-matches("^(Allowed|Blocked|With conditions)$")').allTextContents();
  await tiers.locator('tr.changed strong:text-is("Help desk")').waitFor();
  if ((await cells('Healthy to servers')).join() !== 'Allowed,Blocked,Blocked') throw new Error('healthy tier: ' + await cells('Healthy to servers'));
  if ((await cells('Help desk')).join() !== 'Allowed,Allowed,Blocked') throw new Error('help desk tier: ' + await cells('Help desk'));
  await tiers.locator('.preview .figures').waitFor();
  await p.screenshot({ path: S('21-network-health'), fullPage: true });
  await tiers.locator('button:text-is("Save 2 changes")').click();
  await tiers.locator('text=Access by health saved.').waitFor();
  // an existing row is changed in place, and undone before saving
  await tiers.locator('select[aria-label="Who may use Help desk"]').selectOption('healthy');
  await tiers.locator('tr.changed strong:text-is("Help desk")').waitFor();
  await tiers.locator('button:text-is("Undo changes")').click();
  await tiers.locator('tr.changed').waitFor({ state: 'detached' });
  if ((await tiers.locator('select[aria-label="Who may use Help desk"]').inputValue()) !== 'at_risk') throw new Error('an undone change stayed');
  await go('/devices?device=' + laptop + '&tab=health');
  await p.waitForSelector('h2:text-is("Health by network")');
  await p.waitForSelector('table:has(th:has(button:text-is("Profile"))) tr:has(a:text-is("Lab")) td:text-is("Baseline")');
  await p.waitForSelector('h2:text-is("Health history")');
  await p.screenshot({ path: S('22-device-health'), fullPage: true });
  // a profile a network requires is not deleted
  await section('Policy', 'Health checks');
  await profileRow.locator('button:text-is("Delete")').click();
  await p.click('dialog.modal button:has-text("Delete profile")');
  await p.waitForSelector('main .error');
  await profileRow.waitFor();
  // the refusal (409) is logged by the browser; it is the expected answer
  for (let i = 0; i < 20 && !errs.some((e) => e.includes('status of 409')); i++) await new Promise((r) => setTimeout(r, 100));
  const refused = errs.findIndex((e) => e.includes('status of 409'));
  if (refused < 0) throw new Error('profile in use was not refused');
  errs.splice(refused, 1);
  await go('/networks?id=' + N + '&tab=health');
  await requirement.locator('button:text-is("Remove requirement")').click();
  await p.click('dialog.modal button:has-text("Remove requirement")');
  await p.waitForSelector('text=Health requirement saved.');
  await requirement.locator('button:text-is("Remove requirement")').waitFor({ state: 'detached' });
  await section('Policy', 'Health checks');
  await profileRow.locator('button:text-is("Delete")').click();
  await p.click('dialog.modal button:has-text("Delete profile")');
  await p.waitForSelector('text=Profile deleted.');
  await p.waitForSelector('text=No health profiles yet');
  console.log('health profiles ok');

  // a network's own rule set: its default as the first rule, a Deny rule that is logged
  await go('/networks?id=' + N + '&tab=firewall');
  await selected('Network sections', 'Firewall');
  await p.waitForSelector('tr.builtin td strong:text-is("Members can reach each other")');
  // a network created while two-person approval is off starts open between its members
  await p.waitForSelector('input[aria-label="Members can reach each other"]:checked');
  await p.click('main button:has-text("+ Create rule")');
  await p.waitForSelector('form.pf-form');
  await p.fill('#pf-name', 'No file sharing');
  await p.click('[aria-label="Rule action"] button:has-text("Deny")');
  await p.check('.pf-row label.check:has-text("Log the connections") input');
  await service('tcp:445');
  await p.click('form.pf-form button:has-text("Create rule")');
  const denyRow = p.locator('tr', { has: p.locator('td strong:text-is("No file sharing")') });
  await denyRow.locator('.badge:text-is("Deny")').waitFor();
  await denyRow.locator('small:text-is("Logged")').waitFor();
  await p.waitForSelector('th:has(button:text-is("Hits"))');
  await p.waitForSelector('.caveat:has-text("reports lost")');
  await p.screenshot({ path: S('23-network-firewall'), fullPage: true });
  // the same rule set from Policy
  await nav('Policy');
  await p.selectOption('select[aria-label="Rule set"]', N);
  await p.waitForURL((url) => url.searchParams.get('set') === N);
  await denyRow.waitFor();
  await p.screenshot({ path: S('24-rule-set'), fullPage: true });
  // explain: by the network default, by the Deny rule, by no rule once the default is off
  const explain = async (port) => {
    await go('/policy?tab=test');
    const f = p.locator('form[aria-label="Explain a connection"]');
    await f.locator('select[aria-label="From device"]').selectOption(laptop);
    await f.locator('select[aria-label="To device"]').selectOption(desktop);
    await f.locator('input[aria-label="Port"]').fill(String(port));
    const answer = p.waitForResponse((r) => new URL(r.url()).pathname === '/api/firewall/explain');
    await f.locator('button:text-is("Explain")').click();
    await answer;
    const box = p.locator('[aria-label="Explanation"]');
    await box.waitFor();
    return [await box.locator('.verdict .badge').textContent(), (await box.locator('.verdict > span:not(.badge)').textContent()).trim()];
  };
  const setFirewallOn = async (required) => {
    const fw = (await call('GET', '/posture-checks')).body.find((c) => c.name === 'firewall-on');
    const r = await call('PUT', '/posture-checks/firewall-on', { network_id: fw.network_id, device_id: fw.device_id, name: fw.name,
      description: fw.description, platforms: fw.platforms, required, spec: fw.spec });
    if (r.status >= 300) throw new Error('set firewall-on required=' + required + ': ' + r.status);
  };
  // neither device reports, so both fail the required firewall check: quarantine is the unmet condition
  let why = await explain(22);
  if (why.join() !== 'Blocked,Quarantine') throw new Error('explain a quarantined source: ' + why);
  await p.waitForSelector('[aria-label="Explanation"] li:has-text("the device is quarantined")');
  await p.waitForSelector('[aria-label="Explanation"] .quarantine-note');
  if (await p.locator('[aria-label="Explanation"] ol.steps li:has(strong:text-is("Quarantine"))').count()) throw new Error('quarantine listed as a rule');
  await p.screenshot({ path: S('25-explain-condition'), fullPage: true });
  await setFirewallOn(false);
  // allowed by the network default alone: the network has no allow rule of its own
  why = await explain(22);
  if (why.join() !== 'Allowed,Members can reach each other') throw new Error('explain within the network: ' + why);
  await p.screenshot({ path: S('26-explain-allowed'), fullPage: true });
  // the Deny rule wins over the default
  why = await explain(445);
  if (why.join() !== 'Blocked,No file sharing') throw new Error('explain the deny rule: ' + why);
  await p.screenshot({ path: S('27-explain-denied'), fullPage: true });
  // turning the default off asks first; then no rule allows the pair
  await go('/networks?id=' + N + '&tab=firewall');
  await p.click('input[aria-label="Members can reach each other"]');
  await p.click('dialog.modal button:has-text("Turn off")');
  await p.waitForSelector('text=Members no longer reach each other by default.');
  await p.waitForSelector('input[aria-label="Members can reach each other"]:not(:checked)');
  why = await explain(22);
  if (why.join() !== 'Blocked,No rule allows it') throw new Error('explain with the default off: ' + why);
  // with no rule allowing the pair, a quarantined source is a notice, never a rule
  await setFirewallOn(true);
  why = await explain(22);
  if (why.join() !== 'Blocked,No rule allows it') throw new Error('explain a quarantined source with the default off: ' + why);
  await p.waitForSelector('[aria-label="Explanation"] .quarantine-note:has-text("fails required posture: firewall-on")');
  if (await p.locator('[aria-label="Explanation"] ol.steps li:has(strong:text-is("Quarantine"))').count()) throw new Error('quarantine listed as a rule');
  await p.screenshot({ path: S('25-explain-quarantine-notice'), fullPage: true });
  await setFirewallOn(false);
  // the overview and the list say it once, without a second switch
  await go('/networks?id=' + N);
  await p.waitForSelector('.members-reach:has-text("Rules only")');
  if (await p.locator('main input[aria-label="Members can reach each other"]').count()) throw new Error('a second switch on the overview');
  console.log('network firewall and explain ok');

  // what was explained is kept as a test; a draft that breaks it is stopped, published anyway, and undone
  await explain(22);
  await p.click('[aria-label="Explanation"] button:text-is("Save as test")');
  await p.fill('#test-name', 'Laptop stays out');
  await p.click('form[aria-label="Access test"] button:text-is("Save test")');
  const kept22 = p.locator('section[aria-label="Saved access tests"] tr', { has: p.locator('strong:text-is("Laptop stays out")') });
  await kept22.locator('.badge:text-is("Pass")').waitFor();
  await p.screenshot({ path: S('36-access-tests'), fullPage: true });
  await section('Policy', 'Objects');
  await p.waitForSelector('text=No objects yet');
  await p.click('main button:text-is("+ New object")');
  await p.fill('#object-name', 'Lab machines');
  await pick('members', 'lab-desktop');
  await p.click('form[aria-label="Object"] button:text-is("Create object")');
  await p.waitForSelector('td strong:text-is("Lab machines")');
  await go('/networks?id=' + N + '&tab=firewall');
  await p.click('main button:text-is("From template")');
  await p.click('.template-cards button:has-text("Servers only")');
  await pick('servers', 'Lab machines');
  await service('tcp:22');
  await p.click('main button:text-is("Add to draft")');
  const made2 = p.locator('tr', { has: p.locator('td strong:text-is("Clients to servers")') });
  await made2.locator('.badge:text-is("New")').waitFor();
  await p.screenshot({ path: S('37-rule-draft'), fullPage: true });
  await noSideScroll('the draft');
  if ((await explain(22))[0] !== 'Blocked') throw new Error('a draft applied before it was published');
  await go('/networks?id=' + N + '&tab=firewall&view=review');
  const review = p.locator('[aria-label="Review"]');
  await review.locator('.test-list li:has(strong:text-is("Laptop stays out")) .badge:text-is("Fail")').waitFor();
  await p.screenshot({ path: S('38-draft-review'), fullPage: true });
  if (await review.locator('button:text-is("Publish")').isEnabled()) throw new Error('a failing test does not stop a publish');
  await review.locator('label.check:has-text("Publish although a test fails") input').check();
  await review.locator('button:text-is("Publish")').click();
  await p.waitForSelector('[role="status"]:has-text("Draft published.")');
  await made2.waitFor();
  const opened = (await call('GET', '/access-tests')).body.find((x) => x.name === 'Laptop stays out');
  if (opened.result.status !== 'fail') throw new Error('the published rule does not apply: ' + JSON.stringify(opened));
  await p.click('[role="status"] button:text-is("Undo")');
  await p.waitForSelector('[role="status"]:has-text("Undone")');
  await made2.waitFor({ state: 'detached' });
  await denyRow.waitFor();
  why = await explain(22);
  if (why.join() !== 'Blocked,No rule allows it') throw new Error('undo did not put the rules back: ' + why);
  await go('/networks?id=' + N + '&tab=firewall&view=history');
  await p.waitForSelector('tr:has-text("Went back") .badge:text-is("applies now")');
  await p.screenshot({ path: S('39-rule-history'), fullPage: true });
  await section('Policy', 'Objects');
  await p.click('tr:has(strong:text-is("Lab machines")) button:text-is("Delete")');
  await p.click('dialog.modal button:text-is("Delete object")');
  await p.waitForSelector('text=No objects yet');
  console.log('objects, tests, drafts and undo ok');

  // flow log: no device reports connections here, so only empty results can be checked
  await go('/monitor?tab=flows');
  await p.waitForSelector('text=No connections logged yet');
  await p.waitForSelector('.caveat:has-text("No device reports connections yet")');
  await p.selectOption('select[aria-label="Filter action"]', 'deny');
  await p.selectOption('select[aria-label="Filter network"]', N);
  await p.selectOption('select[aria-label="Filter time"]', '24h');
  await p.waitForURL((url) => url.searchParams.get('action') === 'deny' && url.searchParams.get('network') === N && url.searchParams.get('since') === '24h');
  await p.waitForSelector('text=No connections match these filters');
  await p.locator('main .toolbar button:text-is("Clear filters")').click();
  await p.waitForURL((url) => !url.searchParams.has('action') && !url.searchParams.has('network'));
  await p.waitForSelector('text=No connections logged yet');
  await p.screenshot({ path: S('28-flow-log'), fullPage: true });
  // what devices report and how long it is kept is a setting, with the other settings
  await p.click('main a:text-is("System, Advanced")');
  await p.waitForURL((url) => url.pathname === '/system' && url.searchParams.get('tab') === 'advanced');
  const flowSettings = p.locator('section[aria-label="Flow reporting settings"]');
  await flowSettings.locator('label:has-text("Keep the log (days)") input').fill('14');
  await flowSettings.locator('label.check:has-text("Also log connections no rule allowed") input').click();
  await flowSettings.locator('button:text-is("Save flow settings")').click();
  await flowSettings.locator('text=Saved.').waitFor();
  const kept = (await call('GET', '/firewall/settings')).body;
  if (kept.flow_log_days !== 14 || kept.log_default_denies !== true) throw new Error('flow settings not saved: ' + JSON.stringify(kept));
  await p.screenshot({ path: S('28-flow-settings'), fullPage: true });
  console.log('flow log ok');

  // paths: the network's path policy on Settings, the pairs under Monitor, a device's own paths
  const policyRead = p.waitForResponse((r) => new URL(r.url()).pathname === '/api/networks/' + N + '/path-policy' && r.request().method() === 'GET', { timeout: 15000 });
  await go('/networks?id=' + N + '&tab=settings');
  if ((await (await policyRead).json()).policy !== 'automatic') throw new Error('path policy read');
  const pathPolicy = p.locator('form[aria-label="Path policy"]');
  await pathPolicy.locator('select[aria-label="Path policy"]').selectOption('relay_only');
  await pathPolicy.locator('button:text-is("Save path policy")').click();
  await pathPolicy.locator('text=Saved.').waitFor();
  await p.waitForFunction(() => document.querySelector('select[aria-label="Path policy"]').value === 'relay_only');
  // read back from the network's own path policy after a reload
  const policyAgain = p.waitForResponse((r) => new URL(r.url()).pathname === '/api/networks/' + N + '/path-policy' && r.request().method() === 'GET', { timeout: 15000 });
  await p.reload();
  if ((await (await policyAgain).json()).policy !== 'relay_only') throw new Error('path policy not kept');
  await p.waitForFunction(() => document.querySelector('select[aria-label="Path policy"]')?.value === 'relay_only');
  await p.screenshot({ path: S('29-network-settings'), fullPage: true });
  await go('/networks?id=' + N + '&tab=members');
  await p.waitForSelector('th:text-is("Paths")');
  await p.waitForSelector('tr:has(a:text-is("lab-desktop")) .badge:text-is("Approved")');
  await p.screenshot({ path: S('29-network-members'), fullPage: true });
  await go('/monitor?tab=connections&network=' + N);
  await p.waitForSelector('[aria-label="Path summary"]:has-text("Relay only")');
  await p.waitForSelector('[aria-label="Path summary"]:has-text("offline")');
  await p.screenshot({ path: S('30-connections'), fullPage: true });
  // one device: its connections as a map, then what both ends of a pair measured
  const talk = await call('POST', '/rules', { name: 'Lab pair', enabled: true, position: 91, src: ['device:' + laptop], dst: ['device:' + desktop], ports: ['tcp:22'],
    action: 'allow', network: null, log: false, min_health: null, schedule: null, valid_from: null, valid_until: null,
    require_posture: [], remediation: false, requestable: false, max_request_minutes: 60, mfa_max_age_minutes: null });
  if (talk.status >= 300) throw new Error('create pair rule: ' + talk.status + ' ' + JSON.stringify(talk.body));
  await go('/monitor?tab=connections');
  await p.selectOption('select[aria-label="Filter device"]', laptop);
  await p.waitForSelector('[aria-label="Connections of lab-laptop"] button:has-text("lab-desktop")');
  await p.locator('main button:text-is("Details")').click();
  await p.waitForURL((url) => url.searchParams.has('pair'));
  await p.waitForSelector('[aria-label="Connection details"] th:has(button:text-is("Last handshake"))');
  await p.waitForSelector('[aria-label="Connection details"] td:text-is("Offline") >> nth=1');
  await p.screenshot({ path: S('30-connections-device'), fullPage: true });
  // a global rule that opens everything shows in the network it reaches, with what it opens
  const wide = await call('POST', '/rules', { name: 'Short ICMP test', enabled: true, position: 92, src: ['*'], dst: ['*'], ports: ['any'],
    action: 'allow', network: null, log: false, min_health: null, schedule: null, valid_from: null, valid_until: null,
    require_posture: [], remediation: false, requestable: false, max_request_minutes: 60, mfa_max_age_minutes: null });
  if (wide.status >= 300) throw new Error('create wide rule: ' + wide.status);
  const pairView = p.url();
  await go('/networks?id=' + N + '&tab=firewall');
  const inherited = p.locator('section[aria-label="Global rules that also apply here"]');
  await inherited.locator('tr', { hasText: 'Short ICMP test' }).locator('.badge:text-is("All services")').waitFor();
  await inherited.locator('tr', { hasText: 'Lab pair' }).waitFor();
  await inherited.locator('.note:has-text("opens every service")').waitFor();
  await p.screenshot({ path: S('30-inherited-rules'), fullPage: true });
  await call('DELETE', '/rules/' + (await call('GET', '/rules')).body.find((r) => r.name === 'Short ICMP test').id);
  await inherited.locator('tr', { hasText: 'Short ICMP test' }).waitFor({ state: 'detached' });
  // a connection that works to a device that does not answer: this setup has no two live devices, so the answers are made up
  const side = (device, answered) => ({ device, progress: 'done', result: { direct: true, relay: { sent: 5, answered: 5, rtt_us: 900 }, addresses: [], ping: { sent: 5, answered, ...(answered ? { rtt_us: 800 } : {}) } } });
  await p.route('**/api/paths', async (r) => {
    const real = await r.fetch(), body = await real.json();
    for (const d of Object.values(body.devices)) d.online = true;
    await r.fulfill({ response: real, json: body });
  });
  await p.route('**/api/paths/tests', (r) => r.fulfill({ json: { id: laptop, at: 1, running: false, policy: 'automatic', verdict: 'direct', a: side(laptop, 0), b: side(desktop, 5) } }));
  await p.goto(pairView);
  await p.locator('button:text-is("Test now")').click();
  await p.waitForSelector('[aria-label="Connection test"] .note:has-text("lab-desktop does not answer ping from lab-laptop")');
  if (await p.locator('[aria-label="Connection test"] .note').count() !== 1) throw new Error('the device that answers is blamed too');
  await p.screenshot({ path: S('30-ping-test'), fullPage: true });
  await p.unroute('**/api/paths'); await p.unroute('**/api/paths/tests');
  await p.goto(pairView);
  console.log('inherited rules and ping ok');
  // both are offline: the panel says so, and there is nothing to test or to draw a history from
  await p.waitForSelector('main :text("There is no connection until both devices are online")');
  if (await p.locator('button:text-is("Test now")').isEnabled()) throw new Error('two offline devices can be tested');
  await p.waitForSelector('[aria-label="History"] :text("No samples in this time")');
  // every device in one map; choosing one shows its own connections
  await go('/monitor?tab=connections');
  await p.click('[aria-label="Show as"] button:text-is("Map")');
  await p.waitForSelector('[aria-label="Map of connections"]');
  await p.screenshot({ path: S('30-connections-map'), fullPage: true });
  await p.locator('[role="button"][aria-label^="Connections of lab-laptop"]').press('Enter');
  await p.waitForURL((url) => url.searchParams.get('device') === laptop);
  await p.waitForSelector('[aria-label="Connections of lab-laptop"] button:has-text("lab-desktop")');
  await p.click('[aria-label="Show as"] button:text-is("History")');
  await p.waitForSelector('h2:text-is("All connections")');
  await call('DELETE', '/rules/' + (await call('GET', '/rules')).body.find((r) => r.name === 'Lab pair').id);
  await go('/devices?device=' + laptop + '&tab=access');
  await p.waitForSelector('h2:text-is("Paths")');
  await p.waitForSelector('h2:text-is("Routes")');
  await p.screenshot({ path: S('31-device-access'), fullPage: true });
  console.log('paths ok');

  // a rule about to end is announced on the overview and can be given another week there
  const ending = await call('POST', '/rules', { name: 'Contractor access', enabled: true, position: 90, src: ['tag:guest'], dst: ['tag:servers'], ports: ['tcp:22'],
    action: 'allow', network: null, log: false, min_health: null, schedule: null, valid_from: null, valid_until: Math.floor(Date.now() / 1000) + 3 * 86400,
    require_posture: [], remediation: false, requestable: false, max_request_minutes: 60, mfa_max_age_minutes: null });
  if (ending.status >= 300) throw new Error('create ending rule: ' + ending.status + ' ' + JSON.stringify(ending.body));
  await go('/overview');
  const endingEntry = p.locator('section[aria-label="Needs attention"] li', { has: p.locator('a:text-is("Contractor access")') });
  await endingEntry.locator('.badge:has-text("Ends in")').waitFor();
  await p.screenshot({ path: S('31-rule-ending'), fullPage: true });
  await endingEntry.locator('button:text-is("Extend 7 days")').click();
  await p.click('dialog.modal button:has-text("Extend 7 days")');
  await endingEntry.waitFor({ state: 'detached' });
  const extended = (await call('GET', '/rules')).body.find((r) => r.name === 'Contractor access');
  if (extended.valid_until < Date.now() / 1000 + 9 * 86400) throw new Error('rule not extended: ' + extended.valid_until);
  await call('DELETE', '/rules/' + extended.id);
  console.log('ending rule ok');

  // the activity list names what it is about: no raw identifiers in its rows
  await go('/monitor?tab=activity');
  await p.waitForSelector('main tbody tr td:has-text("lab-laptop")');
  const rawIds = await p.$$eval('main tbody tr', (rows) => rows.map((r) => r.textContent).filter((t) => /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}/i.test(t)));
  if (rawIds.length) throw new Error('activity shows raw identifiers: ' + rawIds.slice(0, 3).join(' | '));
  await p.screenshot({ path: S('31-activity'), fullPage: true });
  console.log('activity names ok');

  await go('/monitor?tab=assistant');
  for (const [prompt, href] of [
    ['Check access', '/policy?tab=test'],
    ['Inspect routes', '/routing?tab=path'],
    ['Review health', '/policy?tab=health'],
    ['Recent activity', '/monitor?tab=activity'],
  ]) {
    await p.getByRole('button', {name: prompt, exact: true}).click();
    await p.waitForSelector('main [role="status"] a[href="' + href + '"]');
  }
  console.log('assistant evidence links ok');

  // a network created or deleted elsewhere shows in the list by its live event, without a reload
  await nav('Networks');
  await p.waitForSelector('main a:text-is("Lab")');
  // the list shows each network's default; the form says what a new one starts with
  await p.waitForSelector('tr:has(a:text-is("Lab")) .badge:has-text("Rules only")');
  await p.click('main button:text-is("New network")');
  await p.waitForSelector('form[aria-label="New network"] .start-note:has-text("Members will be able to reach each other on every port")');
  await p.click('form[aria-label="New network"] button:text-is("Cancel")');
  await p.evaluate(() => { window.__ztSameDocument = true; });
  const branch = await call('POST', '/networks', { name: 'Branch', description: '' });
  if (branch.status !== 200) throw new Error('create network: ' + branch.status);
  await p.waitForSelector('main a:text-is("Branch")', { timeout: 10000 });
  await p.waitForSelector('tr:has(a:text-is("Branch")) .badge:has-text("Open")');
  const gone = await call('DELETE', '/networks/' + branch.body.id);
  if (gone.status >= 300) throw new Error('delete network: ' + gone.status);
  await p.waitForSelector('main a:text-is("Branch")', { state: 'detached', timeout: 10000 });
  if (!(await p.evaluate(() => window.__ztSameDocument === true))) throw new Error('the network list reloaded the page');
  console.log('network list live ok');

  // routes: no gateway offers one in this setup, so priority and scope edits cannot be exercised here
  await nav('Routing');
  await p.waitForSelector('text=No routes yet');
  await p.screenshot({ path: S('32-routing'), fullPage: true });
  await go('/networks?id=' + N + '&tab=routing');
  await p.waitForSelector('text=No routes for this network');
  await section('Routing', 'Gateways');
  await p.waitForSelector('text=No gateways yet');
  await tab('Exit nodes');
  await p.waitForSelector('text=No exit nodes yet');
  // which way traffic goes: another device over the mesh, an address nothing covers
  await tab('Test a path');
  await p.selectOption('select[aria-label="From device"]', laptop);
  await p.fill('input[aria-label="To address"]', devs.find((d) => d.id === desktop).ip);
  await p.click('form[aria-label="Test a path"] button');
  await p.waitForSelector('[aria-label="Path"] :text("lab-desktop")');
  await p.fill('input[aria-label="To address"]', '192.0.2.10');
  await p.click('form[aria-label="Test a path"] button');
  await p.waitForSelector('[aria-label="Path"] .badge:text-is("Outside ZenTrust")');
  await p.screenshot({ path: S('32-path-test'), fullPage: true });
  // a trusted tag is added after a question, listed, and removed
  await tab('Automatic approval');
  await p.fill('input[aria-label="Tag"]', 'router');
  await p.fill('input[aria-label="Prefix"]', '10.0.0.0/8');
  await p.click('button:text-is("Trust tag")');
  await p.click('dialog.modal button:text-is("Trust this tag")');
  await p.waitForSelector('main td:has-text("Subnets inside 10.0.0.0/8")');
  await p.screenshot({ path: S('32-route-trust'), fullPage: true });
  await p.click('main tr:has-text("tag:router") button:text-is("Remove")');
  await p.click('dialog.modal button:text-is("Stop trusting")');
  await p.waitForSelector('text=Every route waits for approval');
  console.log('routes ok (empty: no gateway in this setup)');

  // the device list: sorted and with the columns someone picks, kept across a reload; a row opens beside it
  await nav('Devices');
  await p.click('th button.sort:has-text("Name")');
  await p.waitForSelector('th[aria-sort="ascending"]:has-text("Name")');
  await p.click('button[aria-label="Columns of devices"]');
  await p.check('.dropdown-list label:has-text("System") input');
  await p.keyboard.press('Escape');
  await p.reload();
  await p.waitForSelector('th[aria-sort="ascending"]:has-text("Name")');
  await p.waitForSelector('th:has-text("System")');
  const names = await p.$$eval('main tbody tr td a[href^="/devices?device="]', (as) => as.map((a) => a.textContent));
  if (names.join() !== 'lab-desktop,lab-laptop') throw new Error('devices sorted by name: ' + names);
  await p.click('tr:has(a:text-is("lab-laptop")) td:has(.dot)');
  const beside = p.locator('aside.panel[aria-label="lab-laptop"]');
  await beside.locator('a:text-is("Open device")').waitFor();
  await p.waitForURL((url) => url.searchParams.get('peek') === laptop);
  await p.screenshot({ path: S('32-device-panel') });
  await p.keyboard.press('Escape');
  await beside.waitFor({ state: 'detached' });
  console.log('list columns, sorting and side panel ok');

  // search: any device, page or setting by name, from anywhere, by keyboard alone
  const find = async (words) => {
    await p.keyboard.press('Control+k');
    await p.waitForSelector('dialog.finder[open] input:focus');
    await p.keyboard.type(words);
  };
  await find('lab-lap');
  await p.waitForSelector('dialog.finder [role=option][aria-selected=true]:has-text("lab-laptop")');
  await p.screenshot({ path: S('32-search') });
  await p.keyboard.press('Enter');
  await p.waitForURL((url) => url.searchParams.get('device') === laptop);
  await find('two-person');
  await p.waitForSelector('dialog.finder [role=option]:has-text("Two-person approval")');
  await p.click('dialog.finder [role=option]:has-text("Two-person approval")');
  await p.waitForURL((url) => url.pathname === '/system' && url.searchParams.get('section') === 'changes');
  await p.waitForFunction(() => { const r = document.querySelector('#changes')?.getBoundingClientRect(); return r && r.top >= 0 && r.top < innerHeight; });
  await find('no such thing at all');
  await p.waitForSelector('dialog.finder .empty');
  await p.keyboard.press('Escape');
  await p.waitForSelector('dialog.finder', { state: 'detached' });
  console.log('search ok');
  await go('/devices?device=' + laptop + '&tab=settings');
  await p.waitForSelector('button:has-text("Quarantine")');

  // revoke and remove sit in the row menu and ask first
  await p.click('main a:text-is("Devices")');
  const row = p.locator('tr', { has: p.locator('td a:text-is("lab-laptop")') });
  await row.waitFor();
  if (await row.locator('button:has-text("Revoke")').count()) throw new Error('revoke shown next to everyday actions');
  await row.locator('button[aria-label="More actions for lab-laptop"]').click();
  await row.locator('button:has-text("Revoke")').click();
  await p.click('dialog.modal button:has-text("Revoke")');
  await row.locator('.badge:has-text("revoked")').waitFor();
  await row.locator('button[aria-label="More actions for lab-laptop"]').click();
  await row.locator('button:has-text("Remove")').click();
  await p.click('dialog.modal button:has-text("Remove")');
  await row.waitFor({ state: 'detached' });
  console.log('device row menu ok');
  // the versions in use have their own tab on the devices page; the list keeps the bulk update
  await p.waitForSelector('button:has-text("Update selected")[disabled]');
  await tab('Updates');
  await p.waitForSelector('h2:text-is("Client updates")');
  await p.waitForSelector('h3:text-is("What devices run")');
  await p.screenshot({path:S('14-updates'), fullPage: true});
  console.log('client updates on devices ok');
  await go('/system?tab=advanced&section=lock');
  await p.waitForSelector('text=never set up');
  await p.waitForSelector('text=Download lock file');
  await p.screenshot({path:S('15-network-lock'), fullPage: true});
  await section('System', 'Integrations');
  await p.fill('input[placeholder="terraform"]','terraform');
  await p.selectOption('#tokens label:has-text("Role") select','policy_admin');
  await p.click('button:has-text("Create token")');
  try { await p.waitForSelector('code.copy:has-text("ztk_")', {timeout: 5000}); }
  catch (e) { await p.screenshot({path:S('16-api-tokens-failed'), fullPage: true}); throw e; }
  await p.click('button:has-text("Done")');
  await p.waitForSelector('td:has-text("policy_admin")');
  await p.screenshot({path:S('16-api-tokens')});

  // two-person approval: a second administrator, in a browser of their own
  const post = (page, path, body) => page.evaluate(async ([path, body]) => {
    const r = await fetch('/api' + path, { method: 'POST', headers: { 'content-type': 'application/json', 'x-zentrust': '1' }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  }, [path, body]);
  const made = await post(p, '/users', { username: 'bob', role: 'policy_admin' });
  if (made.status !== 200) throw new Error('create bob: ' + JSON.stringify(made));
  const ctx2 = await b.newContext({ ignoreHTTPSErrors: true, viewport:{width:1360,height:900}, deviceScaleFactor: 1 });
  const q = await ctx2.newPage();
  await q.goto(CONSOLE);
  await q.waitForSelector('text=Sign in to the controller');
  const bobPw = crypto.randomBytes(18).toString('base64url');
  await post(q, '/login', { username: 'bob', password: made.body.temporary_password });
  await post(q, '/me/password', { current: made.body.temporary_password, new: bobPw });
  await post(q, '/login', { username: 'bob', password: bobPw });
  const t = await post(q, '/me/totp/begin', {});
  const ok = await post(q, '/me/totp/confirm', { code: totp(t.body.secret) });
  if (ok.status !== 200) throw new Error('bob TOTP: ' + JSON.stringify(ok));
  await q.reload();
  await q.waitForSelector('nav.rail > a.nav:has-text("Policy")');
  if ((await menuLabels(q)).join() !== MENU.join()) throw new Error('policy admin menu: ' + (await menuLabels(q)).join(', '));
  if (await policyShowsChanges(q)) throw new Error('pending changes shown with nothing to approve');

  await section('System', 'Advanced');
  await p.check('label:has-text("Require two people to approve") input');
  await saveGroup('Change approval');
  await nav('Policy');
  await newPolicy('Printers for everyone', '*', 'tag:printer', 'tcp:631');
  await p.click('form.pf-form button:has-text("Create rule")');
  await p.waitForSelector('text=Sent to a second administrator for approval');
  if (await p.$('td:has-text("Printers for everyone")')) throw new Error('rule applied without approval');
  await section('Policy', 'Pending changes');
  await p.waitForSelector('tr:has-text("New firewall rule") button:has-text("Withdraw")');
  await nav('Overview', q);
  if (!(await policyShowsChanges(q))) throw new Error('pending changes hidden while a change waits');
  await tab('Pending changes', q);
  await q.click('button.link:has-text("New firewall rule")');
  await q.waitForSelector('text=(nothing: this is new)');
  await q.screenshot({path:S('17-pending-change'), fullPage: true});
  await q.click('tr:has-text("New firewall rule") button:has-text("Approve")');
  await q.waitForSelector('tr:has-text("New firewall rule") .badge:has-text("approved")');
  await nav('Policy');
  await p.waitForSelector('td:has-text("Printers for everyone")');
  await ctx2.close();
  // with two-person approval on, a network created in the console starts closed, and the form says so first
  await nav('Networks');
  await p.click('main button:text-is("New network")');
  const newNet = p.locator('form[aria-label="New network"]');
  await newNet.locator('.start-note:has-text("because two-person approval is on")').waitFor();
  await newNet.locator('label:has-text("Network name") input').fill('Guests');
  await p.waitForFunction(() => document.querySelector('form[aria-label="New network"] label input[placeholder="10.246.0.0/24"]')?.value);
  await newNet.locator('button:text-is("Create network")').click();
  await p.waitForURL((url) => url.pathname === '/networks' && url.searchParams.has('id'));
  await p.waitForSelector('.members-reach:has-text("Rules only")');
  const guests = (await call('GET', '/networks/' + new URL(p.url()).searchParams.get('id'))).body;
  if (guests.network.members_can_reach !== false) throw new Error('a network created under two-person approval is open');
  await p.waitForSelector('section[aria-label="Set up this network"] .badge:text-is("1 of 4 done")');
  await p.screenshot({ path: S('33-network-closed-under-approval'), fullPage: true });
  console.log('new network default under two-person approval ok');

  // a user without an administrative role sees what they saw before: their own three pages, nothing else
  const plain = await post(p, '/users', { username: 'carol', role: null });
  if (plain.status !== 200) throw new Error('create carol: ' + JSON.stringify(plain));
  const ctx3 = await b.newContext({ ignoreHTTPSErrors: true, viewport:{width:1360,height:900}, deviceScaleFactor: 1 });
  const u = await ctx3.newPage();
  await u.goto(CONSOLE);
  await u.waitForSelector('text=Sign in to the controller');
  const carolPw = crypto.randomBytes(18).toString('base64url');
  await post(u, '/login', { username: 'carol', password: plain.body.temporary_password });
  await post(u, '/me/password', { current: plain.body.temporary_password, new: carolPw });
  await post(u, '/login', { username: 'carol', password: carolPw });
  const ut = await post(u, '/me/totp/begin', {});
  const uok = await post(u, '/me/totp/confirm', { code: totp(ut.body.secret) });
  if (uok.status !== 200) throw new Error('carol TOTP: ' + JSON.stringify(uok.status));
  await u.goto(new URL('/policy', CONSOLE).href);
  await u.waitForURL((url) => url.pathname === '/my-devices');
  const plainMenu = await menuLabels(u);
  if (plainMenu.join() !== PERSONAL.join()) throw new Error('user without a role sees: ' + plainMenu.join(', '));
  if (await u.locator('.live-state').count()) throw new Error('live updates started for a user without a role');
  for (const path of ['/overview', '/networks', '/devices', '/users', '/policy', '/routing', '/monitor', '/system', '/settings']) {
    await u.goto(new URL(path, CONSOLE).href);
    await u.waitForURL((url) => url.pathname === '/my-devices');
  }
  await account(u);
  if (await u.locator('.account-menu a.nav').count()) throw new Error('personal pages shown twice for a user without a role');
  await u.waitForSelector('.account-menu button:text-is("Sign out")');
  await ctx3.close();
  console.log('role visibility ok');

  // directory sync, when a test LDAP server runs (lab/ldap/test-server.sh)
  if (process.env.ZT_TEST_LDAP_URL) {
    // two-person approval is on now; settings other than it save at once
    await p.evaluate(async () => {
      const s = await (await fetch('/api/settings')).json();
      s.ldap = { enabled: false, url: '', starttls: false, bind_dn: '', bind_password: '', ca_pem: null, user_base: '', group_base: '',
        display_name_attr: 'displayName', group_name_attr: 'cn', member_attr: 'member', interval_minutes: 15,
        user_filter: '(objectClass=inetOrgPerson)', username_attr: 'uid', id_attr: 'entryUUID', group_filter: '(objectClass=groupOfNames)' };
      await fetch('/api/settings', { method: 'PUT', headers: { 'content-type': 'application/json', 'x-zentrust': '1' }, body: JSON.stringify(s) });
    });
    await section('System', 'Sign-in');
    await p.waitForSelector('legend:has-text("LDAP")');
    await p.fill('label:has-text("Server URL") input', process.env.ZT_TEST_LDAP_URL);
    await p.fill('label:has-text("Bind DN") input', 'cn=zentrust-sync,ou=service,dc=corp,dc=example');
    await p.fill('label:has-text("Bind password") input', 'sync-secret');
    await p.fill('label:has-text("Users: base DN") input', 'ou=people,dc=corp,dc=example');
    await p.fill('label:has-text("Groups: base DN") input', 'ou=groups,dc=corp,dc=example');
    await p.fill('label:has-text("CA certificate of the directory") textarea', require('fs').readFileSync(process.env.ZT_TEST_LDAP_CA, 'utf8'));
    await saveGroup('Directory sync (LDAP or Active Directory)');
    await p.click('button:has-text("Preview")');
    await p.waitForSelector('text=Preview at');
    await p.screenshot({path:S('18-ldap-preview'), fullPage: true});
    await p.click('button:has-text("Sync now")');
    await p.waitForSelector('text=Applied at');
    await nav('Users');
    await p.waitForSelector('.badge:has-text("LDAP")');
    await p.screenshot({path:S('19-ldap-users'), fullPage: true});
  } else console.log('skipped: LDAP directory sync, it needs a test LDAP server (set ZT_TEST_LDAP_URL)');

  // a session check that fails without a 401 keeps the console and retries instead of showing sign-in
  await p.route('**/api/me', (r) => r.abort());
  const before = errs.length;
  await p.reload();
  await p.waitForSelector('text=Controller unreachable, retrying');
  if (await p.locator('text=Sign in to the controller').count()) throw new Error('sign-in shown for an unreachable controller');
  await p.unroute('**/api/me');
  await p.click('button:has-text("Retry now")');
  await p.waitForSelector('nav.rail > a.nav:has-text("Policy")');
  errs.splice(before);  // the aborted requests are logged as console errors
  console.log('unreachable controller notice ok');
  // the console never says live while the stream is down, and goes back to live by itself
  await p.route('**/api/events', (r) => r.abort());
  const beforeLive = errs.length;
  await p.reload();
  await p.waitForSelector('.live-state.reconnecting, .live-state.polling', { timeout: 15000 });
  if (await p.locator('.live-state.live').count()) throw new Error('live shown while the stream is down');
  await p.screenshot({ path: S('live-reconnecting'), clip: { x: 0, y: 0, width: 1360, height: 60 } });
  await p.unroute('**/api/events');
  await p.waitForSelector('.live-state.live', { timeout: 30000 });
  errs.splice(beforeLive);
  console.log('live reconnect ok');
  // A planned end (bye, lifetime) reconnects at once and stays live; a shutdown end shows reconnecting.
  // The real stream ends after 300 s, so the first stream after a reload is replaced by a short one that
  // says hello and bye; the next connection goes to the controller.
  const plannedEnd = async (reason) => {
    let opened = 0, release;
    const gate = new Promise((r) => { release = r; });
    await p.route('**/api/events', async (route) => {
      if (++opened > 1) return route.continue();
      await gate;
      await route.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' },
        body: 'event: hello\ndata: {"generation":0,"pending":{"devices":0,"members":0,"requests":0,"routes":0}}\n\nevent: bye\ndata: {"reason":"' + reason + '"}\n\n' });
    });
    const mark = errs.length;
    await p.reload();
    await p.waitForSelector('.live-state.connecting');
    await p.evaluate(() => {
      window.__liveStates = [];
      const el = document.querySelector('.live-state');
      new MutationObserver(() => window.__liveStates.push(el.className)).observe(el, { attributes: true, attributeFilter: ['class'] });
    });
    release();
    await p.waitForFunction(() => window.__liveStates.length > 0);
    for (let i = 0; i < 100 && opened < 2; i++) await new Promise((r) => setTimeout(r, 100));
    await p.waitForSelector('.live-state.live', { timeout: 30000 });
    await new Promise((r) => setTimeout(r, 500));
    const states = await p.evaluate(() => window.__liveStates);
    await p.unroute('**/api/events');
    errs.splice(mark);
    return { opened, states };
  };
  const lifetime = await plannedEnd('lifetime');
  if (lifetime.opened < 2) throw new Error('no reconnect after a planned end');
  if (lifetime.states.some((s) => /reconnecting|polling/.test(s))) throw new Error('a planned end showed as a failure: ' + lifetime.states.join(', '));
  const shutdown = await plannedEnd('shutdown');
  if (!shutdown.states.some((s) => /reconnecting/.test(s))) throw new Error('a shutdown end did not show reconnecting: ' + shutdown.states.join(', '));
  console.log('live planned end ok');

  const refusal = process.platform === 'win32' ? 'Local access needs a ZenTrust appliance'
    : 'The appliance service did not answer. Refresh to see the rules in use.';
  for (const message of await Promise.all(standaloneReads)) {
    if (message.error !== refusal) throw new Error('Unexpected non-appliance response');
  }
  // the only expected error is the 401 from /api/me before signing in
  const unexpected = errs.filter((e) => !e.includes('status of 401'));
  if (unexpected.length) throw new Error('console errors: ' + JSON.stringify(unexpected));
  console.log('walkthrough passed');
  await b.close();
})().catch(async e=>{
  console.error(e);
  if (failing) {
    await failing.screenshot({path:S('failure'), fullPage: true}).catch(() => {});
    console.error('page errors shown:', await failing.locator('.error').allTextContents().catch(() => []));
  }
  process.exit(1);
});
