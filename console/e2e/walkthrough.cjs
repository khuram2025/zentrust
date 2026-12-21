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
  const errs=[]; p.on('console', m=>{ if(m.type()==='error') errs.push(m.text()); }); p.on('pageerror', e=>errs.push(String(e)));
  // confirmations are in the page now; a native browser dialog is a regression
  p.on('dialog', d => { errs.push('native dialog: ' + d.message()); d.dismiss(); });
  const cdp = await ctx.newCDPSession(p);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const nav = (t) => p.click(`a.nav:has-text("${t}")`);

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
  await p.waitForSelector('a.nav:has-text("Health checks")');

  // Check the URL, selection and history against the controller's SPA fallback.
  const expectRoute = async path => {
    await p.waitForURL(url => url.pathname === path);
    await p.waitForSelector(`a.nav[aria-current="page"][href="${path}"]`);
  };
  await expectRoute('/overview');

  // retired pages are gone from the rail; pending changes waits until two-person approval or a change needs it
  // the pending changes check is loaded after sign-in; the item stays until it says nothing waits
  await p.waitForFunction(() => ![...document.querySelectorAll('a.nav')].some((a) => a.textContent.trim() === 'Pending changes'), null, { timeout: 10000 })
    .catch(() => { throw new Error('rail still shows Pending changes'); });
  const labels = await p.$$eval('a.nav', (as) => as.map((a) => a.textContent.trim()));
  for (const gone of ['Security assistant', 'Firewall matrix', 'Policy simulator', 'Remediation', 'Client updates', 'Access rules', 'Health policies', 'Activity logs', 'Pending changes'])
    if (labels.includes(gone)) throw new Error('rail still shows ' + gone);
  for (const kept of ['Firewall rules', 'Health checks', 'Activity', 'Devices', 'Settings', 'Appliance'])
    if (!labels.includes(kept)) throw new Error('rail lacks ' + kept);

  // every old address lands on its new home with its query string, also on a full page load
  const moved = async (from, to, check) => {
    await p.goto(new URL(from, CONSOLE).href);
    await p.waitForURL((url) => url.pathname + url.search === to, { timeout: 10000 })
      .catch(() => { throw new Error(from + ' went to ' + new URL(p.url()).pathname + new URL(p.url()).search + ', not ' + to); });
    if (check) await p.waitForSelector(check);
  };
  await moved('/access-rules?network=0123456789abcdef&keep=1', '/firewall-rules?network=0123456789abcdef&keep=1');
  await moved('/device-health?network=0123456789abcdef', '/health-checks?network=0123456789abcdef');
  await moved('/audit-trail?q=lab-laptop', '/activity?q=lab-laptop', 'input[aria-label="Search activity"]');
  if (await p.inputValue('input[aria-label="Search activity"]') !== 'lab-laptop') throw new Error('activity search lost its query');
  await moved('/firewall?mode=devices&src=device:a&dst=device:b', '/firewall-rules?tab=reach&mode=devices&src=device%3Aa&dst=device%3Ab',
    'nav[aria-label="Rule views"] button[aria-current="page"]:text-is("Reach")');
  await p.waitForSelector('.sec-segment button[aria-pressed="true"]:text-is("Devices")');
  await moved('/simulator?device=x', '/firewall-rules?device=x', 'nav[aria-label="Rule views"] button[aria-current="page"]:text-is("Rules")');
  await moved('/security-assistant?device=x', '/overview?device=x');
  await moved('/recovery', '/devices?attention=1', 'label.check:has-text("Needs attention") input:checked');
  await moved('/client-updates?keep=1', '/devices?keep=1', 'h2:text-is("Client updates")');
  await p.goto(CONSOLE);
  await expectRoute('/overview');
  console.log('old addresses redirect ok');

  // in-page tab bars hold only tabs: no links that leave the page
  await nav('Firewall rules');
  const ruleTabs = await p.$$eval('nav[aria-label="Rule views"] > *', (xs) => xs.map((x) => x.tagName + ':' + x.textContent.trim()));
  if (ruleTabs.join() !== 'BUTTON:Rules,BUTTON:Reach') throw new Error('rule tab bar: ' + ruleTabs.join());
  await p.click('nav[aria-label="Rule views"] button:text-is("Reach")');
  await p.waitForURL((url) => url.searchParams.get('tab') === 'reach');
  await p.waitForSelector('table.zone-grid');
  await p.click('.sec-segment button:text-is("Devices")');
  await p.waitForURL((url) => url.searchParams.get('mode') === 'devices');
  await p.click('nav[aria-label="Rule views"] button:text-is("Rules")');
  await p.waitForURL((url) => !url.searchParams.has('tab') && !url.searchParams.has('mode'));
  const net = await p.evaluate(async () => {
    const r = await fetch('/api/networks', { method: 'POST', headers: { 'content-type': 'application/json', 'x-zentrust': '1' }, body: JSON.stringify({ name: 'Lab', description: '' }) });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  });
  if (net.status !== 200) throw new Error('create network: ' + JSON.stringify(net));
  await nav('Networks');
  await p.click('main a:text-is("Lab")');
  await p.waitForSelector('nav[aria-label="Network sections"]');
  const netTabs = await p.$$eval('nav[aria-label="Network sections"] > *', (xs) => xs.map((x) => x.tagName));
  if (netTabs.some((t) => t !== 'BUTTON')) throw new Error('network tab bar has links: ' + netTabs.join());
  await p.waitForSelector(`a[href="/health-checks?network=${net.body.id}"]:text-is("Health checks")`);
  await p.waitForSelector(`a[href="/activity?q=${net.body.id}"]:text-is("Activity")`);
  console.log('tab bars ok');

  await nav('Devices');
  await expectRoute('/devices');
  await nav('Users and groups');
  await expectRoute('/users');
  await p.goBack();
  await expectRoute('/devices');
  await p.goForward();
  await expectRoute('/users');
  await p.reload();
  await expectRoute('/users');
  console.log('navigation and refresh ok');

  // Every rail page, and the first console link on each, opens without loading the document again.
  // A full load would drop this marker from the window.
  await p.evaluate(() => { window.__ztSameDocument = true; });
  const sameDocument = async (what) => {
    if (!(await p.evaluate(() => window.__ztSameDocument === true))) throw new Error('full page reload after ' + what);
  };
  const rail = await p.$$eval('a.nav', (as) => as.map((a) => [a.getAttribute('href'), a.textContent.trim()]));
  if (rail.length < 10) throw new Error('rail has only ' + rail.length + ' pages');
  let followed = 0;
  for (const [path, label] of rail) {
    await p.click(`a.nav[href="${path}"]`);
    await expectRoute(path);
    await sameDocument('rail link ' + label);
    await p.waitForLoadState('networkidle').catch(() => {});
    const link = await p.$$eval('main a[href^="/"]:not([download]):not([target])',
      (as) => as.map((a) => a.getAttribute('href'))
        .find((h) => !h.startsWith('/api/') && !h.includes('#') && h !== location.pathname + location.search));
    if (!link) continue;
    await p.locator(`main a[href="${link}"]`).first().click();
    await p.waitForURL((url) => url.href === new URL(link, url).href);
    await sameDocument('link ' + link + ' on ' + label);
    await p.goBack();
    await expectRoute(path);
    await sameDocument('Back from ' + link);
    followed++;
  }
  console.log('in-place navigation ok:', rail.length, 'rail pages,', followed, 'page links');

  // health checks
  await nav('Health checks');
  await p.click('button:has-text("New check")');
  await p.fill('input[placeholder="edr-running"]','firewall-on');
  await p.fill('label:has-text("Description") input','Host firewall must be on');
  await p.selectOption('label:has-text("What to check") select','firewall');
  await p.check('label:has-text("Required") input');
  await p.click('button:has-text("Add check")');
  await p.waitForSelector('td:has-text("firewall-on")');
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
  await nav('Firewall rules');
  await newPolicy('Office-hours SSH', '*', 'tag:servers', 'tcp:22');
  await p.click('summary:has-text("Schedule")');
  await p.check('label:has-text("Only during set hours") input');
  await p.fill('label:has-text("Time zone") input','Asia/Riyadh');
  await p.click('summary:has-text("Security conditions")');
  await p.check('label.check:has-text("firewall-on") input');
  await p.click('button:has-text("Preview impact")');
  await p.waitForSelector('.ops-impact');
  await p.screenshot({path:S('03-rule-editor'), fullPage: true});
  await savePolicy('Office-hours SSH');
  await newPolicy('Database on request', '*', 'tag:db', 'tcp:5432');
  await p.click('summary:has-text("Security conditions")');
  await p.check('label:has-text("time-limited access request") input');
  await p.fill('label:has-text("Longest request") input','120');
  await savePolicy('Database on request');
  await newPolicy('Admin consoles with recent MFA', '*', 'tag:admin', 'tcp:443');
  await p.click('summary:has-text("Security conditions")');
  await p.check('label:has-text("Require recent MFA") input');
  await p.fill('label:has-text("MFA within (hours)") input','2');
  await savePolicy('Admin consoles with recent MFA');
  await p.waitForSelector('td:has-text("MFA within 2 h")');
  await newPolicy('Keep guests apart', 'tag:guest', 'tag:guest');
  await p.click('[aria-label="Rule action"] button:has-text("Isolate")');
  await savePolicy('Keep guests apart');
  // no "Order N" label on the list any more (display order is not evaluated)
  if (await p.locator('.pf-policies small', { hasText: /Order \d/ }).count()) throw new Error('rule list still shows display order');
  await p.screenshot({path:S('04-rules'), fullPage: true});

  // the shared confirmation: it opens on a delete with focus on Cancel, Escape cancels, nothing is deleted
  await p.click('tr:has(td strong:text-is("Keep guests apart")) button:has-text("Delete")');
  await p.waitForSelector('dialog.confirm[open] >> text=Delete rule');
  if ((await p.evaluate(() => document.activeElement?.textContent)) !== 'Cancel') throw new Error('confirmation does not start on Cancel');
  await p.keyboard.press('Escape');
  await p.waitForSelector('dialog.confirm', { state: 'detached' });
  await p.waitForTimeout(500);
  await p.waitForSelector('td strong:text-is("Keep guests apart")');
  console.log('confirmation dialog ok');

  // users: group membership waits for Save, a role change asks first
  await nav('Users and groups');
  for (const g of ['eng', 'ops']) {
    await p.fill('input[placeholder="group name"]', g);
    await p.click('button:has-text("Add group")');
    await p.waitForSelector(`.badge:text-is("group:${g}")`);
  }
  const admin = p.locator('tr', { has: p.locator('b:text-is("admin")') });
  await admin.locator('input[aria-label="Groups of admin"]').fill('ops,  eng');
  await admin.locator('input[aria-label="Groups of admin"]').blur();
  await admin.locator('button:has-text("Save")').waitFor();
  await admin.locator('button:has-text("Save")').click();
  await admin.locator('button:has-text("Save")').waitFor({ state: 'detached' });
  await admin.locator('select[aria-label="Role of admin"]').selectOption('auditor');
  await p.waitForSelector('dialog.confirm[open] >> text=Change admin');
  await p.keyboard.press('Escape');
  await p.waitForSelector('dialog.confirm', { state: 'detached' });
  if (await admin.locator('select[aria-label="Role of admin"]').inputValue() !== 'owner') throw new Error('role changed without confirmation');
  await p.reload();
  await p.waitForSelector('input[aria-label="Groups of admin"]');
  const saved = (await p.inputValue('input[aria-label="Groups of admin"]')).split(/,\s*/).sort().join(',');
  if (saved !== 'eng,ops') throw new Error('groups not saved: ' + saved);
  console.log('users save and role confirmation ok');

  // recent MFA: open after sign-in, and a fresh code renews it
  await nav('Request access');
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
  await nav('Access requests');
  await p.waitForSelector('td:has-text("INC-1234")');
  await p.screenshot({path:S('06-requests')});

  // settings
  await nav('Settings');
  await p.waitForSelector('legend:text-is("Single sign-on (OpenID Connect)")');
  if (await p.locator('legend:has-text("SAML")').count() || await p.locator('legend:has-text("LDAP")').count())
    throw new Error('SAML or LDAP shown on a controller without them');
  await p.check('label:has-text("through your identity provider") input');
  await p.fill('label:has-text("Issuer URL") input','https://login.example.com/realms/corp');
  await p.fill('label:has-text("Client ID") input','zentrust-console');
  await p.fill('label:has-text("Client secret") input','s3cret-value');

  await p.check('label:has-text("Send the activity log") input');
  await p.fill('label:has-text("Collector host") input','127.0.0.1');
  await p.uncheck('label:has-text("Use TLS") input');
  await p.fill('label:has-text("Port") input','601');
  await p.click('button:has-text("Save settings")');
  await p.waitForSelector('.ok, .error');
  await p.screenshot({path:S('07-settings'), fullPage: true});
  console.log('settings result:', await p.textContent('.ok, .error'));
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
  await nav('Sign-in and passkeys');
  await p.fill('input[aria-label="passkey name"]','Test laptop');
  await p.click('button:has-text("Add a passkey")');
  await p.waitForSelector('td:has-text("Test laptop")', { timeout: 15000 }).catch(async e => { await p.screenshot({path:S('08-passkey-fail')}); throw e; });
  await p.screenshot({path:S('08-passkeys')});
  await p.click('button:has-text("Sign out")');
  await p.waitForSelector('text=Sign in with a passkey');
  await p.waitForSelector('text=Sign in with SAML');
  await p.screenshot({path:S('09-login-sso')});
  await p.click('button:has-text("Sign in with a passkey")');
  await p.waitForSelector('a.nav:has-text("Health checks")');
  console.log('passkey sign-in ok');

  // device enrollment by code
  const node = spawn(NODE_BIN, ['--state-dir',NODE_STATE,'enrol','--controller',DEVICE_API,'--pin',PIN,'--name','lab-laptop']);
  let out = '';
  node.stdout.on('data', d => out += d); node.stderr.on('data', d => out += d);
  for (let i=0;i<50 && !/[A-Z0-9]{4}-[A-Z0-9]{4}/.test(out);i++) await new Promise(r=>setTimeout(r,200));
  const code = out.match(/[A-Z0-9]{4}-[A-Z0-9]{4}/)[0];
  await nav('My devices');
  await p.fill('input[aria-label="code from the device"]', code);
  await p.click('button:has-text("Look up")');
  await p.waitForSelector('text=Yes, add it');
  await p.screenshot({path:S('10-add-device')});
  await p.click('button:has-text("Yes, add it")');
  await p.waitForSelector('.ok');
  await new Promise(r => node.on('exit', r));
  console.log('node said:', out.trim().split('\n').slice(-2).join(' | '));
  await p.screenshot({path:S('11-my-devices')});

  const report = await p.evaluate(async () => {
    const r = await fetch('/api/device-signals', { method: 'POST', headers: { 'content-type': 'application/json', 'x-zentrust': '1' },
      body: JSON.stringify({ source: 'edr-server', devices: [{ device: 'lab-laptop', attributes: { edr_healthy: true } }] }) });
    return r.json();
  });
  if (report.updated !== 1) throw new Error('signal report: ' + JSON.stringify(report));
  await nav('Devices');
  await p.click('main td a:text-is("lab-laptop")');
  await p.click('a[aria-current]:has-text("Overview") >> xpath=.. >> a:has-text("Health")');
  await p.waitForSelector('h2:has-text("Health checks")');
  await p.waitForSelector('tr:has(a:text-is("edr-report"))');
  if (await p.locator('.dd-box table:has(th:text-is("Next action"))').count() !== 1) throw new Error('health tab should show one check table');
  // the client exits after enrolling, so the recheck is offered but waits for an online client
  await p.waitForSelector('button:text-is("Recheck now")[disabled]');
  await p.waitForSelector('text=An immediate recheck needs an online client');
  await p.waitForSelector('h3:has-text("Reported by other systems")');
  await p.waitForSelector('tr:has(td:text-is("edr_healthy")) td:text-is("edr-server")');
  await p.click('a:has-text("Overview") >> xpath=.. >> a:has-text("Settings")');
  await p.waitForSelector('h2:has-text("Device settings")');
  await p.fill('input[placeholder^="reason"]','suspected malware');
  await p.click('button:has-text("Quarantine")');
  await p.waitForSelector('button:has-text("Release")');
  await p.screenshot({path:S('12-device-quarantined'), fullPage: true});
  // a quarantined device needs attention; the old remediation link for it opens its Health tab
  const deviceId = new URL(p.url()).searchParams.get('device');
  await moved('/devices?attention=1', '/devices?attention=1', 'main td a:text-is("lab-laptop")');
  await moved('/recovery?device=' + deviceId + '&from=old', '/devices?device=' + deviceId + '&tab=health&from=old', 'button:text-is("Recheck now")');
  await p.click('a:has-text("Overview") >> xpath=.. >> a:has-text("Settings")');
  await p.click('button:has-text("Release")');
  await p.waitForSelector('button:has-text("Quarantine")');
  await p.screenshot({path:S('13-device-released'), fullPage: true});

  // revoke and remove sit in the row menu and ask first
  await p.click('main a:text-is("Devices")');
  const row = p.locator('tr', { has: p.locator('td a:text-is("lab-laptop")') });
  await row.waitFor();
  if (await row.locator('button:has-text("Revoke")').count()) throw new Error('revoke shown next to everyday actions');
  await row.locator('button[aria-label="More actions for lab-laptop"]').click();
  await row.locator('button:has-text("Revoke")').click();
  await p.click('dialog.confirm button:has-text("Revoke")');
  await row.locator('.badge:has-text("revoked")').waitFor();
  await row.locator('button[aria-label="More actions for lab-laptop"]').click();
  await row.locator('button:has-text("Remove")').click();
  await p.click('dialog.confirm button:has-text("Remove")');
  await row.waitFor({ state: 'detached' });
  console.log('device row menu ok');
  // client updates live on the devices page
  await p.waitForSelector('h2:text-is("Client updates")');
  await p.waitForSelector('h3:text-is("What devices run")');
  await p.waitForSelector('button:has-text("Update selected")[disabled]');
  await p.screenshot({path:S('14-updates'), fullPage: true});
  console.log('client updates on devices ok');
  await nav('Network lock');
  await p.waitForSelector('text=never set up');
  await p.waitForSelector('text=Download lock file');
  await p.screenshot({path:S('15-network-lock'), fullPage: true});
  await nav('API tokens');
  await p.fill('input[placeholder^="name, e.g. terraform"]','terraform');
  await p.selectOption('label:has-text("role") select','policy_admin');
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
  const bobPw = 'second admin phrase 4471';
  await post(q, '/login', { username: 'bob', password: made.body.temporary_password });
  await post(q, '/me/password', { current: made.body.temporary_password, new: bobPw });
  await post(q, '/login', { username: 'bob', password: bobPw });
  const t = await post(q, '/me/totp/begin', {});
  const ok = await post(q, '/me/totp/confirm', { code: totp(t.body.secret) });
  if (ok.status !== 200) throw new Error('bob TOTP: ' + JSON.stringify(ok));
  // decide only after the console has asked whether anything waits
  const asked = q.waitForResponse(r => new URL(r.url()).pathname === '/api/changes' && r.status() === 200);
  await q.reload();
  await asked;
  await q.waitForSelector('a.nav:has-text("Firewall rules")');
  await q.waitForTimeout(300);
  if (await q.locator('a.nav:has-text("Pending changes")').count()) throw new Error('pending changes shown with nothing to approve');

  await nav('Settings');
  await p.check('label:has-text("Two-person approval") input');
  await p.click('button:has-text("Save settings")');
  await p.waitForSelector('text=Saved.');
  await nav('Firewall rules');
  await newPolicy('Printers for everyone', '*', 'tag:printer', 'tcp:631');
  await p.click('form.pf-form button:has-text("Create rule")');
  await p.waitForSelector('text=Sent to a second administrator for approval');
  if (await p.$('td:has-text("Printers for everyone")')) throw new Error('rule applied without approval');
  await nav('Pending changes');
  await p.waitForSelector('tr:has-text("New firewall rule") button:has-text("Withdraw")');
  await q.reload();
  await q.click('a.nav:has-text("Pending changes")');
  await q.click('button.link:has-text("New firewall rule")');
  await q.waitForSelector('text=(nothing: this is new)');
  await q.screenshot({path:S('17-pending-change'), fullPage: true});
  await q.click('tr:has-text("New firewall rule") button:has-text("Approve")');
  await q.waitForSelector('tr:has-text("New firewall rule") .badge:has-text("approved")');
  await nav('Firewall rules');
  await p.waitForSelector('td:has-text("Printers for everyone")');
  await ctx2.close();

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
    await nav('Settings');
    await p.waitForSelector('legend:has-text("LDAP")');
    await p.fill('label:has-text("Server URL") input', process.env.ZT_TEST_LDAP_URL);
    await p.fill('label:has-text("Bind DN") input', 'cn=zentrust-sync,ou=service,dc=corp,dc=example');
    await p.fill('label:has-text("Bind password") input', 'sync-secret');
    await p.fill('label:has-text("Users: base DN") input', 'ou=people,dc=corp,dc=example');
    await p.fill('label:has-text("Groups: base DN") input', 'ou=groups,dc=corp,dc=example');
    await p.fill('label:has-text("CA certificate of the directory") textarea', require('fs').readFileSync(process.env.ZT_TEST_LDAP_CA, 'utf8'));
    await p.click('button:has-text("Save settings")');
    await p.waitForSelector('text=Saved.');
    await p.click('button:has-text("Preview")');
    await p.waitForSelector('text=Preview at');
    await p.screenshot({path:S('18-ldap-preview'), fullPage: true});
    await p.click('button:has-text("Sync now")');
    await p.waitForSelector('text=Applied at');
    await nav('Users and groups');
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
  await p.waitForSelector('a.nav:has-text("Health checks")');
  errs.splice(before);  // the aborted requests are logged as console errors
  console.log('unreachable controller notice ok');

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
