import { RecordTable } from "../recordTable";
// Health profiles (a named set of health checks, each with a weight and a grace period), what a network
// requires of its members, and each device's health per network with its history.
import { useState } from "react";
import {
  api, Consequence, DeviceHealth, HealthChange, HealthProfile, NetworkRequirement, PostureCheck, ProfileCheck, Severity, when,
} from "../api";
import { act, Badge, confirmAction, Empty, Err, isPending, Page, PendingNote, Table, useLoad } from "../ui";
import { useLive } from "../live";
import { ago, CONSEQUENCE, HEALTH, SEVERITY } from "../words";
import { NetworkTiers } from "./Tiers";

const ORDER: Consequence[] = ["warn", "remediation", "block_network", "quarantine"];

/** The result of a save that may wait for a second administrator. */
function useOutcome() {
  const [pending, setPending] = useState(false);
  const [notice, say] = useState("");
  return {
    pending, notice,
    clear: () => { setPending(false); say(""); },
    done: (r: unknown, message: string) => { setPending(isPending(r)); say(isPending(r) ? "" : message); },
    view: <><PendingNote show={pending} />{notice && <div role="status" className="ok">{notice}</div>}</>,
  };
}

type Draft = { id: string | null; name: string; description: string; checks: ProfileCheck[] };

/** Policy, Health checks: the profiles networks can require, beside the checks they are made of. */
export function HealthProfiles({ canEdit, checks }: { canEdit: boolean; checks: { data: PostureCheck[] | null; error: string | null } }) {
  const profiles = useLoad(() => api.get<HealthProfile[]>("/health-profiles"));

  const networks = useLoad(() => api.get<{ id: string; name: string }[]>("/networks"));
  const [draft, setDraft] = useState<Draft | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const out = useOutcome();
  // profiles use checks that apply to every device; the network that requires a profile decides where
  const usable = (checks.data ?? []).filter((c) => !c.device_id && !c.network_id);
  const netName = (id: string) => networks.data?.find((n) => n.id === id)?.name ?? id;
  const run = async (f: () => Promise<unknown>, message: string) => {
    setBusy(true);
    setErr(null);
    out.clear();
    try {
      out.done(await f(), message);
      setDraft(null);
      profiles.reload();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const start = () => setDraft({ id: null, name: "", description: "", checks: [] });
  return (
    <Page title="Health profiles" description="A profile is a set of health checks that a network can require of its members."
      actions={canEdit && !draft && <button onClick={start}>New profile</button>}>
      <Err msg={profiles.error || checks.error || err} />
      {out.view}
      {draft && <ProfileForm draft={draft} usable={usable} busy={busy} cancel={() => setDraft(null)}
        submit={(d) => run(() => d.id
          ? api.put("/health-profiles/" + d.id, { name: d.name, description: d.description, checks: d.checks })
          : api.post("/health-profiles", { name: d.name, description: d.description, checks: d.checks }),
        d.id ? "Profile saved." : "Profile created.")} />}
      {profiles.data && (profiles.data.length ? (
        <RecordTable id="profiles" label="Health profiles">
          <thead><tr><th>Profile</th><th>Checks</th><th>Required by</th><th>Changed</th>{canEdit && <th />}</tr></thead>
          <tbody>{profiles.data.map((p) => (
            <tr key={p.id}>
              <td><strong>{p.name}</strong>{p.description && <div className="muted small">{p.description}</div>}</td>
              <td>{p.checks.map((c) => (
                <div key={c.check}>{c.check} <Badge kind={c.severity === "critical" ? "revoked" : "pending"}>{SEVERITY[c.severity]}</Badge>
                  {c.grace_minutes > 0 && <span className="muted small"> after {c.grace_minutes} min</span>}</div>
              ))}</td>
              <td>{p.networks.length ? p.networks.map((n) => <div key={n}><a href={"/networks?id=" + n + "&tab=health"}>{netName(n)}</a></div>) : <span className="muted">No network</span>}</td>
              <td>{when(p.updated_at)}</td>
              {canEdit && <td className="row-actions">
                <button className="ghost" disabled={busy} onClick={() => { out.clear(); setDraft({ id: p.id, name: p.name, description: p.description, checks: p.checks }); }}>Edit</button>
                <button className="ghost" disabled={busy} onClick={() => confirmAction({
                  title: "Delete profile “" + p.name + "”?",
                  body: p.networks.length ? "Networks still require it; remove it from them first." : "The profile is removed. Its checks stay.",
                  action: "Delete profile", danger: true,
                }).then((ok) => { if (ok) run(() => api.del("/health-profiles/" + p.id), "Profile deleted."); })}>Delete</button>
              </td>}
            </tr>
          ))}</tbody>
        </RecordTable>
      ) : !draft && (
        <Empty title="No health profiles yet" action={canEdit && <button onClick={start} disabled={!usable.length}>New profile</button>}>
          A profile groups health checks with a weight each: a failing critical check makes a device unhealthy, a failing
          warning check makes it at risk. Networks then require a profile and say what happens to members that fall short.
          {!usable.length && " Add a health check that applies to every device first."}
        </Empty>
      ))}
    </Page>
  );
}

function ProfileForm({ draft, usable, busy, cancel, submit }: {
  draft: Draft; usable: PostureCheck[]; busy: boolean; cancel: () => void; submit: (d: Draft) => void;
}) {
  const [d, set] = useState(draft);
  const member = (name: string) => d.checks.find((c) => c.check === name);
  const change = (name: string, patch: Partial<ProfileCheck> | null) =>
    set({ ...d, checks: patch === null ? d.checks.filter((c) => c.check !== name)
      : member(name) ? d.checks.map((c) => (c.check === name ? { ...c, ...patch } : c))
      : [...d.checks, { check: name, severity: "critical", grace_minutes: 0, ...patch }] });
  const problem = !d.name.trim() ? "Enter a profile name." : !d.checks.length ? "Choose at least one check."
    : d.checks.some((c) => c.grace_minutes < 0 || c.grace_minutes > 43200) ? "Grace periods are 0 to 43,200 minutes (30 days)." : "";
  return (
    <form className="card settings" aria-label={d.id ? "Edit profile" : "New profile"} onSubmit={(e) => { e.preventDefault(); if (!problem) submit({ ...d, name: d.name.trim(), description: d.description.trim() }); }}>
      <h2>{d.id ? "Edit profile" : "New profile"}</h2>
      <div className="grid2">
        <label>Profile name<input maxLength={64} value={d.name} placeholder="Managed laptops" onChange={(e) => set({ ...d, name: e.target.value })} /></label>
        <label>Description<input maxLength={200} value={d.description} placeholder="What a device needs to count as healthy" onChange={(e) => set({ ...d, description: e.target.value })} /></label>
      </div>
      <Table>
        <thead><tr><th>Check</th><th>Weight</th><th>Counts after (minutes)</th></tr></thead>
        <tbody>{[...new Set([...usable.map((c) => c.name), ...d.checks.map((c) => c.check)])].map((name) => {
          const m = member(name);
          return (
            <tr key={name}>
              <td><label className="check"><input type="checkbox" checked={!!m} onChange={(e) => change(name, e.target.checked ? {} : null)} /> {name}</label></td>
              <td>{m && <select aria-label={"Weight of " + name} value={m.severity} onChange={(e) => change(name, { severity: e.target.value as Severity })}>
                <option value="critical">{SEVERITY.critical}: failing makes the device unhealthy</option>
                <option value="warning">{SEVERITY.warning}: failing makes the device at risk</option>
              </select>}</td>
              <td>{m && <input type="number" min={0} max={43200} aria-label={"Grace minutes of " + name} value={m.grace_minutes}
                onChange={(e) => change(name, { grace_minutes: Math.max(0, Math.round(Number(e.target.value) || 0)) })} />}</td>
            </tr>
          );
        })}</tbody>
      </Table>
      {!usable.length && <p className="muted">No health check applies to every device yet. Profiles use those checks only.</p>}
      <div className="row">
        <button disabled={busy || !!problem}>{d.id ? "Save profile" : "Create profile"}</button>
        <button type="button" className="ghost" onClick={cancel}>Cancel</button>
        {problem && <small className="muted" aria-live="polite">{problem}</small>}
      </div>
    </form>
  );
}

/** Network, Health: the profile the network requires, what happens to members that fall short, and each member now. */
export function NetworkHealthPanel({ id, canEdit }: { id: string; canEdit: boolean }) {
  // one read: the requirement with every approved member's status under it (null when nothing is required)
  const req = useLoad(() => api.get<NetworkRequirement | null>("/networks/" + id + "/health"), [id]);
  const profiles = useLoad(() => api.get<HealthProfile[]>("/health-profiles"));
  useLive(["health_changed", "policy_changed", "device_online", "device_offline", "approval_pending"], req.reload);
  const [form, setForm] = useState<{ profile_id: string; on_at_risk: Consequence; on_unhealthy: Consequence } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const out = useOutcome();
  const current = req.data;
  const f = form ?? (current ? { profile_id: current.profile_id, on_at_risk: current.on_at_risk, on_unhealthy: current.on_unhealthy }
    : { profile_id: "", on_at_risk: "warn" as Consequence, on_unhealthy: "block_network" as Consequence });
  const changed = !!form && (!current || form.profile_id !== current.profile_id || form.on_at_risk !== current.on_at_risk || form.on_unhealthy !== current.on_unhealthy);
  const order = ORDER.indexOf(f.on_unhealthy) < ORDER.indexOf(f.on_at_risk);
  const run = act(setErr, (r) => { out.done(r, "Health requirement saved."); setForm(null); req.reload(); profiles.reload(); });
  return (
    <Page title="Health requirement" description="The health profile members of this network must meet, and what happens to those that do not.">
      <Err msg={req.error || profiles.error || err} />
      {out.view}
      {req.data !== null || canEdit ? (
        <form className="card settings" aria-label="Health requirement" onSubmit={(e) => {
          e.preventDefault();
          if (changed && f.profile_id && !order) { out.clear(); run(() => api.put("/networks/" + id + "/health", f)); }
        }}>
          <div className="grid2">
            <label>Required profile
              <select value={f.profile_id} disabled={!canEdit} onChange={(e) => setForm({ ...f, profile_id: e.target.value })}>
                <option value="">No profile required</option>
                {profiles.data?.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </label>
            <span />
            <label>When a member is at risk
              <select value={f.on_at_risk} disabled={!canEdit} onChange={(e) => setForm({ ...f, on_at_risk: e.target.value as Consequence })}>
                {ORDER.map((c) => <option key={c} value={c}>{CONSEQUENCE[c]}</option>)}
              </select>
            </label>
            <label>When a member is unhealthy
              <select value={f.on_unhealthy} disabled={!canEdit} onChange={(e) => setForm({ ...f, on_unhealthy: e.target.value as Consequence })}>
                {ORDER.map((c) => <option key={c} value={c}>{CONSEQUENCE[c]}</option>)}
              </select>
            </label>
          </div>
          <p className="muted small">A check a member does not report counts by its weight: a critical one as unhealthy, a warning one as at risk.</p>
          {order && <p className="error">Treat unhealthy members at least as strictly as members at risk.</p>}
          {canEdit && <div className="row">
            <button disabled={!changed || !f.profile_id || order}>Save requirement</button>
            {current && <button type="button" className="ghost" onClick={() => confirmAction({
              title: "Stop requiring “" + (current.profile ?? "this profile") + "”?",
              body: "Members are no longer judged by it, and what it limited applies again.", action: "Remove requirement", danger: true,
            }).then((ok) => { if (ok) { out.clear(); run(() => api.del("/networks/" + id + "/health")); } })}>Remove requirement</button>}
            {form && <button type="button" className="ghost" onClick={() => setForm(null)}>Undo changes</button>}
          </div>}
          {!profiles.data?.length && canEdit && <p className="muted">Create a profile first under <a href="/policy?tab=health">Policy, Health checks</a>.</p>}
        </form>
      ) : null}
      {!req.error && <NetworkTiers id={id} canEdit={canEdit} judged={!!current} />}
      {current && <>
        <h2 className="sub-title">Members now</h2>
        <p className="facts-line">Judged {ago(current.at)}</p>
        {current.members.length ? (
          <RecordTable id="member-health" label="Member health">
            <thead><tr><th>Member</th><th>Health</th><th>What applies</th><th>Checks that fail or do not report</th><th>Next change</th></tr></thead>
            <tbody>{current.members.map((m) => (
              <tr key={m.device}>
                <td><a href={"/devices?device=" + m.device + "&tab=health"}>{m.name}</a>{m.state !== "approved" && <span className="muted small"> · {m.state}</span>}</td>
                <td><Badge kind={HEALTH[m.status][0]}>{HEALTH[m.status][1]}</Badge></td>
                <td>{CONSEQUENCE[m.consequence]}</td>
                <td>{m.failing.map((c) => <div key={c.name} title={c.detail}>{c.name}
                  {c.in_grace && <span className="muted small"> · in grace until {when(c.grace_until)}</span>}
                  {c.outcome === "unknown" && <span className="muted small"> · not reported</span>}</div>)}</td>
                <td>{m.next_change ? when(m.next_change) : ""}</td>
              </tr>
            ))}</tbody>
          </RecordTable>
        ) : <p className="muted">No approved members yet.</p>}
      </>}
      {current === null && <p className="muted">No health profile is required, so members are not judged here. Each device's own checks are on its Health tab.</p>}
    </Page>
  );
}

/** Device detail, Health: status per network that requires a profile, and how it changed. */
export function DeviceHealthPanel({ id }: { id: string }) {
  const health = useLoad(() => api.get<DeviceHealth>("/devices/" + id + "/health"), [id]);
  const timeline = useLoad(() => api.get<HealthChange[]>("/devices/" + id + "/health/timeline?limit=50"), [id]);
  useLive(["health_changed", "policy_changed"], () => { health.reload(); timeline.reload(); });
  const name = (n: string) => health.data?.networks.find((x) => x.network_id === n)?.network ?? n;
  const h = health.data;
  return (
    <>
      <div className="line"><h2>Health by network</h2>{h?.worst && <Badge kind={HEALTH[h.worst][0]}>{HEALTH[h.worst][1]}</Badge>}</div>
      <Err msg={health.error || timeline.error} />
      {h && (h.networks.length ? (
        <RecordTable id="network-health" label="Network health">
          <thead><tr><th>Network</th><th>Profile</th><th>Health</th><th>What applies</th><th>Checks</th></tr></thead>
          <tbody>{h.networks.map((n) => (
            <tr key={n.network_id}>
              <td><a href={"/networks?id=" + n.network_id + "&tab=health"}>{n.network}</a></td>
              <td>{n.profile}</td>
              <td><Badge kind={HEALTH[n.status][0]}>{HEALTH[n.status][1]}</Badge></td>
              <td>{CONSEQUENCE[n.consequence]}</td>
              <td>{n.checks.map((c) => (
                <div key={c.name}>{c.name}: {c.outcome === "pass" ? "passes" : c.outcome === "fail" ? "fails" : c.outcome === "unknown" ? "not reported" : "does not apply"}
                  {c.in_grace && <span className="muted small"> · counts from {when(c.grace_until)}</span>}</div>
              ))}</td>
            </tr>
          ))}</tbody>
        </RecordTable>
      ) : <p className="muted">No network this device belongs to requires a health profile.</p>)}
      <h2>Health history</h2>
      {timeline.data && (timeline.data.length ? (
        <RecordTable id="health-history" label="Health history">
          <thead><tr><th>When</th><th>Network</th><th>Change</th><th>What applied</th></tr></thead>
          <tbody>{timeline.data.map((t, i) => (
            <tr key={t.at + ":" + i}>
              <td title={when(t.at)}>{ago(t.at)}</td>
              <td>{name(t.network_id)}</td>
              <td>{t.from ? HEALTH[t.from][1] : "First assessment"} → <Badge kind={HEALTH[t.to][0]}>{HEALTH[t.to][1]}</Badge></td>
              <td>{CONSEQUENCE[t.consequence]}</td>
            </tr>
          ))}</tbody>
        </RecordTable>
      ) : <p className="muted">No change in health recorded yet.</p>)}
    </>
  );
}
