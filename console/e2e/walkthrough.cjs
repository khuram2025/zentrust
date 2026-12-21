// End-to-end walkthrough of the admin console in Chromium: sign-in and TOTP, in-place navigation of every page,
// health checks, every kind of rule, recent MFA, two-person approval, just-in-time requests, settings, passkeys
// (virtual authenticator), enrolling a device by code, quarantine.
// Run through run.sh, which starts a controller against a scratch database.
const { chromium } = require('playwright');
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
(async()=>{
  const b = await chromium.launch({ args: ['--ignore-certificate-errors'] });
  const ctx = await b.newContext({ ignoreHTTPSErrors: true, viewport:{width:1360,height:900}, deviceScaleFactor: 1 });
  const p = await ctx.newPage();
  const errs=[]; p.on('console', m=>{ if(m.type()==='error') errs.push(m.text()); }); p.on('pageerror', e=>errs.push(String(e)));
  p.on('dialog', d => d.accept());
  const cdp = await ctx.newCDPSession(p);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const nav = (t) => p.click(`a.nav:has-text("${t}")`);

  await p.goto('https://localhost:9443/');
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
  await p.waitForSelector('a.nav:has-text("Health policies")');

  // Check the URL, selection and history against the controller's SPA fallback.
  const expectRoute = async path => {
    await p.waitForURL(url => url.pathname === path);
    await p.waitForSelector(`a.nav[aria-current="page"][href="${path}"]`);
  };
  await expectRoute('/overview');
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
  await nav('Health policies');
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

  // rules
  await nav('Access rules');
  await p.click('button:has-text("New rule")');
  await p.fill('input[placeholder="Engineers to databases"]','Office-hours SSH');
  await p.fill('input[placeholder="group:eng"]','*');
  await p.fill('input[placeholder^="tag:db"]','tag:servers');
  await p.fill('input[placeholder^="tcp:5432"]','tcp:22');
  await p.check('label:has-text("Only during set hours") input');
  await p.fill('label:has-text("Time zone") input','Asia/Riyadh');
  await p.check('label.check:has-text("firewall-on") input');
  await p.screenshot({path:S('03-rule-editor'), fullPage: true});
  await p.click('button:has-text("Add rule")');
  await p.waitForSelector('td:has-text("Office-hours SSH")');
  await p.click('button:has-text("New rule")');
  await p.fill('input[placeholder="Engineers to databases"]','Database on request');
  await p.fill('input[placeholder="group:eng"]','*');
  await p.fill('input[placeholder^="tag:db"]','tag:db');
  await p.fill('input[placeholder^="tcp:5432"]','tcp:5432');
  await p.check('label:has-text("Just in time") input');
  await p.fill('label:has-text("Longest request") input','120');
  await p.click('button:has-text("Add rule")');
  await p.waitForSelector('td:has-text("Database on request")');
  await p.click('button:has-text("New rule")');
  await p.fill('input[placeholder="Engineers to databases"]','Admin consoles with recent MFA');
  await p.fill('input[placeholder="group:eng"]','*');
  await p.fill('input[placeholder^="tag:db"]','tag:admin');
  await p.fill('input[placeholder^="tcp:5432"]','tcp:443');
  await p.check('label:has-text("Recent MFA") input');
  await p.fill('label:has-text("MFA within (hours)") input','2');
  await p.click('button:has-text("Add rule")');
  await p.waitForSelector('td:has-text("MFA within 2 h")');
  await p.click('button:has-text("New rule")');
  await p.fill('input[placeholder="Engineers to databases"]','Keep guests apart');
  await p.selectOption('label:has-text("Kind") select','isolate');
  await p.fill('input[placeholder="group:eng"]','tag:guest');
  await p.fill('input[placeholder^="tag:db"]','tag:guest');
  await p.click('button:has-text("Add rule")');
  await p.waitForSelector('td:has-text("Keep guests apart")');
  await p.screenshot({path:S('04-rules'), fullPage: true});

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
  await p.check('label:has-text("through your identity provider") input');
  await p.fill('label:has-text("Issuer URL") input','https://login.example.com/realms/corp');
  await p.fill('label:has-text("Client ID") input','zentrust-console');
  await p.fill('label:has-text("Client secret") input','s3cret-value');
  await p.check('label:has-text("through a SAML identity provider") input');
  await p.fill('label:has-text("Provider entity ID") input','https://sts.example.com/adfs/services/trust');
  await p.fill('label:has-text("Provider single sign-on URL") input','https://sts.example.com/adfs/ls/');
  await p.fill('label:has-text("Provider signing certificate") textarea', require('fs').readFileSync(require('path').join(__dirname, '../../crates/zt-controller/src/testdata/saml/idp-rsa.crt'), 'utf8'));
  await p.check('label:has-text("Send the audit trail") input');
  await p.fill('label:has-text("Collector host") input','127.0.0.1');
  await p.uncheck('label:has-text("Use TLS") input');
  await p.fill('label:has-text("Port") input','601');
  await p.click('button:has-text("Save settings")');
  await p.waitForSelector('.ok, .error');
  await p.screenshot({path:S('07-settings'), fullPage: true});
  console.log('settings result:', await p.textContent('.ok, .error'));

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
  await p.waitForSelector('a.nav:has-text("Health policies")');
  console.log('passkey sign-in ok');

  // device enrolment by code
  const node = spawn(NODE_BIN, ['--state-dir',NODE_STATE,'enrol','--controller','https://127.0.0.1:8443','--pin',PIN,'--name','lab-laptop']);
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
  await p.click('button.link:has-text("lab-laptop")');
  await p.waitForSelector('h3:has-text("Checked by the controller")');
  await p.waitForSelector('td:has-text("edr_healthy reported by edr-server")');
  await p.waitForSelector('h3:has-text("Reported by other systems")');
  await p.fill('input[placeholder^="reason"]','suspected malware');
  await p.click('button:has-text("Quarantine")');
  await p.waitForSelector('button:has-text("Release")');
  await p.screenshot({path:S('12-device-quarantined'), fullPage: true});
  await p.click('button:has-text("Release")');
  await p.waitForSelector('button:has-text("Quarantine")');
  await p.screenshot({path:S('13-device-released'), fullPage: true});
  await nav('Client updates');
  await p.waitForSelector('text=built without release keys');
  await p.screenshot({path:S('14-updates')});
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
  await q.goto('https://localhost:9443/');
  await q.waitForSelector('text=Sign in to the controller');
  const bobPw = 'second admin phrase 4471';
  await post(q, '/login', { username: 'bob', password: made.body.temporary_password });
  await post(q, '/me/password', { current: made.body.temporary_password, new: bobPw });
  await post(q, '/login', { username: 'bob', password: bobPw });
  const t = await post(q, '/me/totp/begin', {});
  const ok = await post(q, '/me/totp/confirm', { code: totp(t.body.secret) });
  if (ok.status !== 200) throw new Error('bob TOTP: ' + JSON.stringify(ok));
  await q.reload();
  await q.waitForSelector('a.nav:has-text("Pending changes")');

  await nav('Settings');
  await p.check('label:has-text("Two-person approval") input');
  await p.click('button:has-text("Save settings")');
  await p.waitForSelector('text=Saved.');
  await nav('Access rules');
  await p.click('button:has-text("New rule")');
  await p.fill('input[placeholder="Engineers to databases"]','Printers for everyone');
  await p.fill('input[placeholder="group:eng"]','*');
  await p.fill('input[placeholder^="tag:db"]','tag:printer');
  await p.fill('input[placeholder^="tcp:5432"]','tcp:631');
  await p.click('button:has-text("Add rule")');
  await p.waitForSelector('text=Sent to a second administrator for approval');
  if (await p.$('td:has-text("Printers for everyone")')) throw new Error('rule applied without approval');
  await nav('Pending changes');
  await p.waitForSelector('tr:has-text("New access rule") button:has-text("Withdraw")');
  await q.click('a.nav:has-text("Pending changes")');
  await q.click('button.link:has-text("New access rule")');
  await q.waitForSelector('text=(nothing: this is new)');
  await q.screenshot({path:S('17-pending-change'), fullPage: true});
  await q.click('tr:has-text("New access rule") button:has-text("Approve")');
  await q.waitForSelector('tr:has-text("New access rule") .badge:has-text("approved")');
  await nav('Access rules');
  await p.waitForSelector('td:has-text("Printers for everyone")');
  await ctx2.close();

  // directory sync, when a test LDAP server runs (lab/ldap/test-server.sh)
  if (process.env.ZT_TEST_LDAP_URL) {
    // two-person approval is on now; settings other than it save at once
    await nav('Settings');
    await p.check('label:has-text("Take users and groups from LDAP") input');
    await p.click('button.link:has-text("OpenLDAP")');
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
    await nav('Users');
    await p.waitForSelector('.badge:has-text("LDAP")');
    await p.screenshot({path:S('19-ldap-users'), fullPage: true});
  }

  // the only expected error is the 401 from /api/me before signing in
  const unexpected = errs.filter((e) => !e.includes('status of 401'));
  if (unexpected.length) throw new Error('console errors: ' + JSON.stringify(unexpected));
  console.log('walkthrough passed');
  await b.close();
})().catch(e=>{console.error(e);process.exit(1);});
