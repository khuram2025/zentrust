import ApiTokens from "./ApiTokens";
import CloudSettings from "./CloudSettings";
import NetworkLock from "./NetworkLock";
import { ReactNode, useState } from "react";
import { api, LdapConfig, OidcConfig, SamlConfig, Settings as S, SiemConfig } from "../api";
import { LdapFields, LdapSync, newLdap } from "./Ldap";
import { FlowSettings } from "./Firewall";
import Notices from "./Notices";
import { act, confirmAction, Err, InFrame, isPending, Page, PendingNote, splitList, useLoad, useSection } from "../ui";

const newSiem: SiemConfig = { host: "", port: 6514, tls: true, ca_pem: null, flows: false };

function newSaml(): SamlConfig {
  return {
    idp_entity_id: "",
    idp_sso_url: "",
    idp_certificate: "",
    sp_entity_id: `${location.origin}/api/saml/metadata`,
    acs_url: `${location.origin}/api/saml/acs`,
    username_attribute: null,
    display_name_attribute: null,
    groups_attribute: null,
    auto_create: false,
    trust_idp_mfa: false,
    label: "Sign in with SAML",
  };
}

function newOidc(): OidcConfig {
  return {
    issuer: "",
    client_id: "",
    client_secret: "",
    redirect_url: `${location.origin}/api/oidc/callback`,
    username_claim: "preferred_username",
    groups_claim: null,
    auto_create: false,
    trust_idp_mfa: false,
    ca_pem: null,
    label: "Sign in with SSO",
  };
}

/** A System tab served by the appliance services: cloud and license, updates. */
export function ApplianceTab({ tab, title }: { tab: string; title: string }) {
  return <Page title={title}><CloudSettings tab={tab} /></Page>;
}

type Loaded = { data: S; reload: () => void; canEdit: boolean };
type Fields = { s: S; set: (p: Partial<S>) => void; off: boolean };

/**
 * One group of settings with a Save of its own. Saving reads the settings again and changes only what was
 * edited here, so what someone else saved meanwhile in another group stays.
 */
function Part({ id, title, from, children }: { id: string; title: string; from: Loaded; children: (f: Fields) => ReactNode }) {
  const [draft, setDraft] = useState<Partial<S>>({});
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [pending, setPending] = useState(false);
  const [busy, setBusy] = useState(false);
  const changed = Object.keys(draft).length > 0;
  const run = act(setErr, (r) => {
    setPending(isPending(r));
    setSaved(!isPending(r));
    setDraft({});
    from.reload();
  });
  const save = async () => {
    setBusy(true);
    await run(async () => api.put("/settings", { ...(await api.get<S>("/settings")), ...draft }));
    setBusy(false);
  };
  return (
    <form id={id} className="settings" aria-label={title} onSubmit={(e) => { e.preventDefault(); if (changed && !busy) save(); }}>
      <fieldset>
        <legend>{title}</legend>
        {children({ s: { ...from.data, ...draft }, set: (p) => { setSaved(false); setPending(false); setDraft({ ...draft, ...p }); }, off: !from.canEdit })}
        <Err msg={err} />
        <PendingNote show={pending} />
        {from.canEdit && <div className="row">
          <button disabled={!changed || busy}>Save</button>
          {changed && <button type="button" className="ghost" disabled={busy} onClick={() => { setDraft({}); setErr(null); }}>Undo</button>}
          {saved && <span className="ok" role="status">Saved.</span>}
        </div>}
      </fieldset>
    </form>
  );
}

/** A tab made of settings groups: loads the settings once and scrolls to the group the address names. */
function SettingsPage({ title, description, canEdit, children }: {
  title: string; description: string; canEdit: boolean; children: (from: Loaded) => ReactNode;
}) {
  const { data, error, reload } = useLoad(() => api.get<S>("/settings"));
  useSection(data);
  return (
    <Page title={title} description={description}>
      <Err msg={error} />
      {!canEdit && <p className="muted">Only owners change these settings.</p>}
      {data && <div className="stack">{children({ data, reload, canEdit })}</div>}
    </Page>
  );
}

const hours = (v: number) => Math.round((v / 3600) * 10) / 10;

/** System, Sign-in: how people sign in to the console, and what they need to add a device. */
export function SignIn({ canEdit }: { canEdit: boolean }) {
  return <SettingsPage title="Sign-in" description="How people sign in to the console, and what they need to add a device." canEdit={canEdit}>{(from) => <>
    <Part id="console-signin" title="Console sign-in" from={from}>{({ s, set, off }) => <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={s.require_mfa_for_console} onChange={(e) => set({ require_mfa_for_console: e.target.checked })} />
          Require MFA: an authenticator code, a passkey or MFA at the identity provider
        </label>
        {!s.require_mfa_for_console && (
          <p className="muted small">
            Off: users without an authenticator sign in with their password alone, so anyone who learns a password controls what that user can.
            Users who have an authenticator still enter its code. When you turn it on, users without one set it up at their next request.
          </p>
        )}
        <label>
          Minimum password length
          <input type="number" min={8} max={128} disabled={off} value={s.min_password_length} onChange={(e) => set({ min_password_length: Number(e.target.value) })} />
        </label>
    </>}</Part>

    <Part id="enrolment" title="Enrolling devices" from={from}>{({ s, set, off }) => <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={s.require_device_approval} onChange={(e) => set({ require_device_approval: e.target.checked })} />
          Devices that users enroll wait for an administrator to approve them
        </label>
        <label className="check">
          <input type="checkbox" disabled={off} checked={s.require_mfa_for_enrolment} onChange={(e) => set({ require_mfa_for_enrolment: e.target.checked })} />
          Users need an authenticator before they can enroll devices
        </label>
        <label>
          Days until a user renews a device by signing in here; 0 for never. Devices enrolled with a setup key, such as servers, have no end.
          <input type="number" min={0} max={3650} disabled={off} value={s.device_access_days} onChange={(e) => set({ device_access_days: Number(e.target.value) })} />
        </label>
        {!off && from.data.device_access_days > 0 && <GiveAll days={from.data.device_access_days} />}
    </>}</Part>

    <Part id="console" title="Console address and sessions" from={from}>{({ s, set, off }) => <>
        <label>
          Console address as people reach it, such as https://zentrust.example.com:9443. Passkeys are tied to its host name. Leave empty to use whatever address the browser used.
          <input disabled={off} value={s.console_url} placeholder="https://zentrust.example.com:9443" onChange={(e) => set({ console_url: e.target.value })} />
        </label>
        <label>
          Console sign-out after inactivity (minutes)
          <input type="number" disabled={off} min={1} value={s.session_idle_secs / 60} onChange={(e) => set({ session_idle_secs: Math.round(Number(e.target.value) * 60) })} />
        </label>
        <label>
          Console sessions end after (hours)
          <input type="number" disabled={off} min={0.1} step={0.1} value={hours(s.session_max_secs)} onChange={(e) => set({ session_max_secs: Math.round(Number(e.target.value) * 3600) })} />
        </label>
    </>}</Part>

    <Part id="oidc" title="Single sign-on (OpenID Connect)" from={from}>{({ s, set, off }) => {
      const oidc = s.oidc;
      const setOidc = (p: Partial<OidcConfig>) => oidc && set({ oidc: { ...oidc, ...p } });
      return <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={!!oidc} onChange={(e) => set({ oidc: e.target.checked ? newOidc() : null })} />
          Let people sign in to the console through your identity provider (Entra ID, Okta, Keycloak, Google and others)
        </label>
        {oidc && (
          <>
            <label>Issuer URL <input disabled={off} value={oidc.issuer} placeholder="https://login.example.com/realms/corp" onChange={(e) => setOidc({ issuer: e.target.value })} /></label>
            <label>Client ID <input disabled={off} value={oidc.client_id} onChange={(e) => setOidc({ client_id: e.target.value })} /></label>
            <label>
              Client secret
              <input type="password" disabled={off} value={oidc.client_secret} placeholder="leave blank to keep the saved one" autoComplete="new-password" onChange={(e) => setOidc({ client_secret: e.target.value })} />
            </label>
            <label>Redirect URL to register at the provider <input disabled={off} value={oidc.redirect_url} onChange={(e) => setOidc({ redirect_url: e.target.value })} /></label>
            <label>Claim with the username <input disabled={off} value={oidc.username_claim} onChange={(e) => setOidc({ username_claim: e.target.value })} /></label>
            <label>
              Claim with group names (optional). Members are synced into ZenTrust groups with the same names.
              <input disabled={off} value={oidc.groups_claim ?? ""} placeholder="groups" onChange={(e) => setOidc({ groups_claim: e.target.value || null })} />
            </label>
            <label>Button text <input disabled={off} value={oidc.label} onChange={(e) => setOidc({ label: e.target.value })} /></label>
            <label className="check">
              <input type="checkbox" disabled={off} checked={oidc.auto_create} onChange={(e) => setOidc({ auto_create: e.target.checked })} />
              Create a ZenTrust user the first time someone signs in
            </label>
            <label className="check">
              <input type="checkbox" disabled={off} checked={oidc.trust_idp_mfa} onChange={(e) => setOidc({ trust_idp_mfa: e.target.checked })} />
              The provider already enforces MFA: do not ask for the ZenTrust authenticator code after SSO
            </label>
            <label>
              CA certificate of the provider, if it uses a private CA (PEM)
              <textarea disabled={off} value={oidc.ca_pem ?? ""} onChange={(e) => setOidc({ ca_pem: e.target.value || null })} />
            </label>
          </>
        )}
      </>;
    }}</Part>

    {/* SAML and LDAP are on hold: shown only where this controller already has them set up */}
    {from.data.saml && <Part id="saml" title="Single sign-on (SAML 2.0)" from={from}>{({ s, set, off }) => {
      const saml = s.saml;
      const setSaml = (p: Partial<SamlConfig>) => saml && set({ saml: { ...saml, ...p } });
      return <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={!!saml} onChange={(e) => set({ saml: e.target.checked ? newSaml() : null })} />
          Let people sign in to the console through a SAML identity provider (AD FS, Entra ID, Okta, Shibboleth and others)
        </label>
        {saml && (
          <>
            <p className="muted">
              At the provider, register this console with the entity ID and ACS URL below (or give it <a href="/api/saml/metadata" target="_blank" rel="noreferrer">the metadata</a> once saved),
              sign the assertion or the response with SHA-256, send a persistent NameID or an email address, and leave assertion encryption off.
            </p>
            <label>Console entity ID <input disabled={off} value={saml.sp_entity_id} onChange={(e) => setSaml({ sp_entity_id: e.target.value })} /></label>
            <label>ACS URL <input disabled={off} value={saml.acs_url} onChange={(e) => setSaml({ acs_url: e.target.value })} /></label>
            <label>Provider entity ID (issuer) <input disabled={off} value={saml.idp_entity_id} placeholder="https://sts.example.com/adfs/services/trust" onChange={(e) => setSaml({ idp_entity_id: e.target.value })} /></label>
            <label>Provider single sign-on URL <input disabled={off} value={saml.idp_sso_url} placeholder="https://sts.example.com/adfs/ls/" onChange={(e) => setSaml({ idp_sso_url: e.target.value })} /></label>
            <label>
              Provider signing certificate (PEM; paste two during a rollover)
              <textarea disabled={off} value={saml.idp_certificate} onChange={(e) => setSaml({ idp_certificate: e.target.value })} />
            </label>
            <label>
              Attribute with the username (optional; blank uses the NameID)
              <input disabled={off} value={saml.username_attribute ?? ""} placeholder="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn" onChange={(e) => setSaml({ username_attribute: e.target.value || null })} />
            </label>
            <label>
              Attribute with the display name (optional)
              <input disabled={off} value={saml.display_name_attribute ?? ""} placeholder="displayName" onChange={(e) => setSaml({ display_name_attribute: e.target.value || null })} />
            </label>
            <label>
              Attribute with group names (optional). Members are synced into ZenTrust groups with the same names.
              <input disabled={off} value={saml.groups_attribute ?? ""} placeholder="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups" onChange={(e) => setSaml({ groups_attribute: e.target.value || null })} />
            </label>
            <label>Button text <input disabled={off} value={saml.label} onChange={(e) => setSaml({ label: e.target.value })} /></label>
            <label className="check">
              <input type="checkbox" disabled={off} checked={saml.auto_create} onChange={(e) => setSaml({ auto_create: e.target.checked })} />
              Create a ZenTrust user the first time someone signs in
            </label>
            <label className="check">
              <input type="checkbox" disabled={off} checked={saml.trust_idp_mfa} onChange={(e) => setSaml({ trust_idp_mfa: e.target.checked })} />
              The provider already enforces MFA: do not ask for the ZenTrust authenticator code after SAML sign-in
            </label>
          </>
        )}
      </>;
    }}</Part>}

    {from.data.ldap && <Part id="ldap" title="Directory sync (LDAP or Active Directory)" from={from}>{({ s, set, off }) => {
      const ldap = s.ldap;
      const setLdap = (p: Partial<LdapConfig>) => ldap && set({ ldap: { ...ldap, ...p } });
      return <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={!!ldap} onChange={(e) => set({ ldap: e.target.checked ? newLdap() : null })} />
          Take users and groups from LDAP or Active Directory
        </label>
        {ldap && <LdapFields l={ldap} set={setLdap} off={off} />}
      </>;
    }}</Part>}
    <LdapSync canRun={canEdit} settings={from.data} />
  </>}</SettingsPage>;
}

/** Devices enrolled before access could end keep it until someone decides here that it does. */
function GiveAll({ days }: { days: number }) {
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const run = act(setErr);
  return <>
    <div className="row wrap">
      <button type="button" className="ghost" onClick={async () => {
        if (await confirmAction({ title: "Give the devices people enrolled earlier an end?", action: "Give them an end",
          body: `Devices of users that have no end yet have to be renewed within ${days} days. Gateways and devices set to never end are left out.` }))
          run(async () => {
            const r = await api.post<{ devices: number }>("/devices/access");
            setDone(r.devices === 0 ? "No device was without an end." : r.devices === 1 ? "One device has an end now." : r.devices + " devices have an end now.");
          });
      }}>Apply to devices enrolled earlier</button>
      {done && <span className="ok" role="status">{done}</span>}
    </div>
    <Err msg={err} />
  </>;
}

/** System, Integrations: where events go, and the tokens other systems call the controller with. */
export function Integrations({ canEdit }: { canEdit: boolean }) {
  return <SettingsPage title="Integrations" description="Send events to your own systems, and let them call the controller." canEdit={canEdit}>{(from) => <>
    <Notices canEdit={canEdit} />
    <Part id="siem" title="SIEM forwarding" from={from}>{({ s, set, off }) => {
      const siem = s.siem;
      const setSiem = (p: Partial<SiemConfig>) => siem && set({ siem: { ...siem, ...p } });
      return <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={!!siem} onChange={(e) => set({ siem: e.target.checked ? newSiem : null })} />
          Send the activity log to a syslog collector (RFC 5424), in order and without gaps
        </label>
        {siem && (
          <>
            <div className="grid2">
              <label>Collector host <input disabled={off} value={siem.host} onChange={(e) => setSiem({ host: e.target.value })} /></label>
              <label>Port <input type="number" disabled={off} value={siem.port} onChange={(e) => setSiem({ port: Number(e.target.value) })} /></label>
            </div>
            <label className="check">
              <input type="checkbox" disabled={off} checked={siem.tls} onChange={(e) => setSiem({ tls: e.target.checked })} /> Use TLS (recommended)
            </label>
            <label className="check">
              <input type="checkbox" disabled={off} checked={siem.flows} onChange={(e) => setSiem({ flows: e.target.checked })} /> Send the flow log too, from now on
            </label>
            {siem.tls && (
              <label>
                CA certificate that issued the collector's certificate (PEM)
                <textarea disabled={off} value={siem.ca_pem ?? ""} onChange={(e) => setSiem({ ca_pem: e.target.value || null })} />
              </label>
            )}
          </>
        )}
      </>;
    }}</Part>
    <section id="tokens" className="card"><InFrame frame={{ embedded: true, tab: "Integrations" }}><ApiTokens canEdit={canEdit} /></InFrame></section>
  </>}</SettingsPage>;
}

/** System, Advanced: what rarely changes and reaches every device. */
export function Advanced({ canEdit, canRule }: { canEdit: boolean; canRule: boolean }) {
  return <SettingsPage title="Advanced" description="Settings that rarely change and reach every device or administrator." canEdit={canEdit}>{(from) => <>
    <Part id="devices" title="Device timing and limits" from={from}>{({ s, set, off }) => <>
        <label>
          Network map lifetime (hours). Devices that lose the controller keep working this long, then cut all access.
          <input type="number" disabled={off} min={0.1} step={0.1} value={hours(s.map_ttl_secs)} onChange={(e) => set({ map_ttl_secs: Math.round(Number(e.target.value) * 3600) })} />
        </label>
        <label>
          Health checks run every (minutes)
          <input type="number" disabled={off} min={0.5} max={60} step={0.5} value={s.posture_interval_secs / 60} onChange={(e) => set({ posture_interval_secs: Math.round(Number(e.target.value) * 60) })} />
        </label>
        <label>
          Longest just-in-time access anyone may approve (minutes)
          <input type="number" disabled={off} min={5} max={10080} value={s.max_request_minutes} onChange={(e) => set({ max_request_minutes: Number(e.target.value) })} />
        </label>
    </>}</Part>

    <Part id="dns" title="Private DNS" from={from}>{({ s, set, off }) => <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={s.dns_enabled} onChange={(e) => set({ dns_enabled: e.target.checked })} />
          Devices resolve each other by name. Each device only learns the names of devices it may reach.
        </label>
        <label>
          Domain
          <input disabled={off || !s.dns_enabled} value={s.dns_domain} onChange={(e) => set({ dns_domain: e.target.value })} />
        </label>
    </>}</Part>

    <Part id="changes" title="Change approval" from={from}>{({ s, set, off }) => <>
        <label className="check">
          <input type="checkbox" disabled={off} checked={s.two_person_approval} onChange={(e) => set({ two_person_approval: e.target.checked })} />
          Require two people to approve firewall changes, health checks and route grants
        </label>
        <p className="muted small">
          Enabling this requires two owners or policy admins. Owners and network admins review device routes. Publishing appliance routes requires two owners. Withdrawals remain immediate. Older tag rules need review before they can grant new routes. Turning this off requires a second reviewer.
        </p>
    </>}</Part>

    <Part id="lockdown" title="Lockdown on devices" from={from}>{({ s, set, off }) => <>
        <p className="muted small">
          Devices matching these (<code>*</code>, <code>group:NAME</code>, <code>tag:NAME</code>, <code>user:ID</code> or{" "}
          <code>device:ID</code>) must lock down, whatever their users set locally. Clients that support it apply it; older clients ignore it.
        </p>
        <label>
          Block the local network while connected (LAN lockdown)
          <input disabled={off} value={s.lockdown_lan.join(", ")} placeholder="group:contractors, tag:kiosk" onChange={(e) => set({ lockdown_lan: splitList(e.target.value) })} />
        </label>
        <label>
          Block traffic outside the mesh while the tunnel is down (kill switch)
          <input disabled={off} value={s.lockdown_kill_switch.join(", ")} placeholder="*" onChange={(e) => set({ lockdown_kill_switch: splitList(e.target.value) })} />
        </label>
    </>}</Part>
    <div id="flows"><FlowSettings canEdit={canRule} /></div>
    <section id="lock" className="card"><InFrame frame={{ embedded: true, tab: "Advanced" }}><NetworkLock canEdit={canEdit} /></InFrame></section>
  </>}</SettingsPage>;
}
