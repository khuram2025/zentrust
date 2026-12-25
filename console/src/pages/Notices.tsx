import { RecordTable } from "../recordTable";
// Telling administrators what needs them without the console open: over which channels, about what, and what was sent.
import { useState } from "react";
import { api, Notice, NoticeChannel, NoticeKind, NoticeSettings, when } from "../api";
import { act, Badge, Err, splitList, useLoad } from "../ui";
import { ago } from "../words";

const KINDS: [NoticeKind, string][] = [
  ["device_blocked", "A device is quarantined or limited by a health check"],
  ["gateway_down", "A gateway is offline for two minutes, or no longer reaches a network behind it"],
  ["approval_waiting", "A device, member, route, access request or policy change waits for approval"],
  ["rule_ending", "A firewall rule ends within a week, and again a day before"],
  ["access_ending", "A device's access ends within a week, a day before, and once it has ended"],
  ["license_ending", "The license ends within two weeks, three days before, and once it has ended"],
  ["backup_failed", "The appliance's daily backup fails"],
  ["backup_missed", "The appliance has made no backup for 26 hours"],
  ["storage_low", "The appliance's storage is low, and again when it is almost full"],
  ["update_expiring", "A signed update waits and expires within a week, a day before, and once it has expired"],
  ["appliance_silent", "The appliance no longer reports how it is, so backups and storage are unknown"],
];

interface Recent {
  notices: Notice[];
  webhook: NoticeChannel | null;
  email: NoticeChannel | null;
}

/** How a channel did last, with a test. */
function Channel({ name, state, changed, test }: { name: string; state: NoticeChannel | null | undefined; changed: boolean; test: () => void }) {
  return <div className="row wrap">
    <button type="button" className="ghost" disabled={!state || changed} title={!state || changed ? "Save first" : undefined} onClick={test}>Send a test by {name}</button>
    {state?.error ? <span role="status"><Badge kind="revoked">Failing</Badge> {state.error}. It is tried again by itself.</span>
      : state?.sent_at ? <span className="muted small" role="status">Last sent {ago(state.sent_at)}</span> : null}
  </div>;
}

function Channels({ saved, reload, recent, again }: { saved: NoticeSettings; reload: () => void; recent: Recent | null; again: () => void }) {
  const [draft, setDraft] = useState<NoticeSettings | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // counts up when what was typed is dropped, so the address field starts over
  const [fresh, restart] = useState(0);
  const s = draft ?? saved, { webhook, email } = s;
  const set = (p: Partial<NoticeSettings>) => { setOk(null); setDraft({ ...s, ...p }); };
  const run = act(setErr);
  const save = () => run(async () => {
    setBusy(true);
    try {
      // what the controller only shows is not sent back
      await api.put("/notices/settings", {
        kinds: s.kinds,
        webhook: webhook && { url: webhook.url, ca_pem: webhook.ca_pem },
        email: email && { ...email, has_password: undefined },
      });
      setDraft(null); setOk("Saved."); reload(); again();
    } finally { setBusy(false); }
  });
  const test = (channel: "webhook" | "email") => run(async () => {
    setOk(null);
    try { await api.post("/notices/test", { channel }); setOk("The test was sent."); }
    finally { again(); }
  });
  const mail = (p: Partial<NonNullable<NoticeSettings["email"]>>) => email && set({ email: { ...email, ...p } });
  return (
    <form id="notices" className="settings" aria-label="Notifications" onSubmit={(e) => { e.preventDefault(); if (draft && !busy) save(); }}>
      <fieldset>
        <legend>Notifications</legend>
        <p className="muted small">The controller says what needs an administrator, once for each matter, so nobody has to keep the console open.
          Without a channel, the same is on <a href="/overview">Overview</a>, and the state of the machine is under <a href="/system?tab=appliance&section=upkeep">Appliance</a>.
          Links in the messages use the <a href="/system?tab=signin&section=console">console address</a>.</p>
        <label className="check">
          <input type="checkbox" checked={!!webhook} onChange={(e) => set({ webhook: e.target.checked ? saved.webhook ?? { url: "", ca_pem: null } : null })} />
          Post to a webhook (Slack, Mattermost or your own service)
        </label>
        {webhook && <>
          <label>Webhook address <input type="password" autoComplete="off" value={webhook.url}
            placeholder={saved.webhook ? "leave blank to keep the one at " + saved.webhook.host : "https://hooks.example.com/services/…"} onChange={(e) => set({ webhook: { ...webhook, url: e.target.value } })} /></label>
          <details><summary>Private CA</summary><label>CA certificate of the webhook, if it uses a private CA (PEM)
            <textarea value={webhook.ca_pem ?? ""} onChange={(e) => set({ webhook: { ...webhook, ca_pem: e.target.value || null } })} /></label></details>
          <Channel name="webhook" state={recent?.webhook} changed={!!draft} test={() => test("webhook")} />
        </>}
        <label className="check">
          <input type="checkbox" checked={!!email} onChange={(e) => set({ email: e.target.checked ? saved.email
            ?? { host: "", port: 587, security: "starttls", username: "", password: "", from: "", to: [], ca_pem: null } : null })} />
          Send email through your mail server
        </label>
        {email && <>
          <div className="grid2">
            <label>Mail server <input value={email.host} placeholder="smtp.example.com" onChange={(e) => mail({ host: e.target.value.trim() })} /></label>
            <label>Port <input type="number" min={1} max={65535} value={email.port} onChange={(e) => mail({ port: Number(e.target.value) })} /></label>
            <label>Protection <select value={email.security} onChange={(e) => {
              const security = e.target.value as typeof email.security;
              mail({ security, port: { tls: 465, starttls: 587, none: 25 }[security], ...(security === "none" ? { username: "", password: "" } : {}) });
            }}>
              <option value="starttls">STARTTLS</option><option value="tls">TLS</option><option value="none">None, inside the network only</option>
            </select></label>
            <label>From <input type="email" value={email.from} placeholder="zentrust@example.com" onChange={(e) => mail({ from: e.target.value.trim() })} /></label>
            {email.security !== "none" && <>
              <label>Username, if it needs a sign-in <input autoComplete="off" value={email.username} onChange={(e) => mail({ username: e.target.value })} /></label>
              <label>Password <input type="password" autoComplete="new-password" value={email.password}
                placeholder={saved.email?.has_password ? "leave blank to keep the saved one" : ""} onChange={(e) => mail({ password: e.target.value })} /></label>
            </>}
          </div>
          <label>To <Addresses key={fresh} value={email.to} set={(to) => mail({ to })} /></label>
          {email.security !== "none" && <details><summary>Private CA</summary><label>CA certificate of the mail server, if it uses a private CA (PEM)
            <textarea value={email.ca_pem ?? ""} onChange={(e) => mail({ ca_pem: e.target.value || null })} /></label></details>}
          <Channel name="email" state={recent?.email} changed={!!draft} test={() => test("email")} />
        </>}
        {(webhook || email) && <>
          <h3>Say when</h3>
          {KINDS.map(([k, text]) => <label key={k} className="check">
            <input type="checkbox" checked={s.kinds.includes(k)} onChange={(e) => set({ kinds: e.target.checked ? [...s.kinds, k] : s.kinds.filter((x) => x !== k) })} /> {text}</label>)}
        </>}
        <Err msg={err} />
        <div className="row">
          <button disabled={!draft || busy}>Save</button>
          {draft && <button type="button" className="ghost" disabled={busy} onClick={() => { setDraft(null); setErr(null); restart(fresh + 1); }}>Undo</button>}
          {ok && <span className="ok" role="status">{ok}</span>}
        </div>
      </fieldset>
    </form>
  );
}

/** Addresses separated by commas, kept as typed until they are sent. */
function Addresses({ value, set }: { value: string[]; set: (v: string[]) => void }) {
  const [text, type] = useState(value.join(", "));
  return <input value={text} placeholder="ops@example.com, night@example.com" onChange={(e) => { type(e.target.value); set(splitList(e.target.value)); }} />;
}

export default function Notices({ canEdit }: { canEdit: boolean }) {
  const recent = useLoad(() => api.get<Recent>("/notices"));
  const settings = useLoad(() => (canEdit ? api.get<NoticeSettings>("/notices/settings") : Promise.resolve(null)), [canEdit]);
  const list = recent.data?.notices ?? [];
  return <>
    <Err msg={settings.error ?? recent.error} />
    {settings.data && <Channels saved={settings.data} reload={settings.reload} recent={recent.data ?? null} again={recent.reload} />}
    <details className="card" open={!canEdit}><summary>Recent notifications · {list.length}</summary>
      {!list.length ? <p className="muted">Nothing has needed an administrator so far.</p> : <RecordTable id="notices" label="Notices">
        <thead><tr><th>Since</th><th>What</th><th>State</th></tr></thead>
        <tbody>{list.map((n) => <tr key={n.id}>
          <td className="nowrap" data-sort={n.at}>{when(n.at)}</td><td><a href={n.link}>{n.title}</a></td>
          <td>{n.ended_at ? <Badge kind="approved">Over</Badge> : <Badge kind="pending">Open</Badge>}</td></tr>)}</tbody>
      </RecordTable>}
      <p className="caveat">Recorded even when no channel is set up, and kept for 30 days.</p>
    </details>
  </>;
}
