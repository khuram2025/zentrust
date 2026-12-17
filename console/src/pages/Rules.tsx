import { DraftPreview } from "./Simulator";
import { useState } from "react";
import { api, Day, DAYS, minutesText, PostureCheck, Rule, RuleBody, Window, when } from "../api";
import { act, Badge, Err, isPending, Page, PendingNote, splitList, useLoad } from "../ui";

type Draft = {
  name: string;
  src: string;
  dst: string;
  ports: string;
  enabled: boolean;
  position: number;
  action: "allow" | "isolate";
  scheduled: boolean;
  tz: string;
  windows: Window[];
  from: string;
  until: string;
  posture: string[];
  remediation: boolean;
  requestable: boolean;
  maxMinutes: number;
  mfaFresh: boolean;
  mfaHours: number;
};

const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

const empty: Draft = {
  name: "",
  src: "",
  dst: "",
  ports: "",
  enabled: true,
  position: 0,
  action: "allow",
  scheduled: false,
  tz: localTz,
  windows: [{ days: ["sun", "mon", "tue", "wed", "thu"], start: "08:00", end: "17:00" }],
  from: "",
  until: "",
  posture: [],
  remediation: false,
  requestable: false,
  maxMinutes: 60,
  mfaFresh: false,
  mfaHours: 8,
};

// <input type="datetime-local"> works in the browser's own time zone
function toLocalInput(t: number | null): string {
  if (!t) return "";
  const d = new Date(t * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function fromLocalInput(s: string): number | null {
  if (!s) return null;
  const t = new Date(s).getTime();
  return Number.isNaN(t) ? null : Math.floor(t / 1000);
}

function toBody(d: Draft): RuleBody {
  return {
    name: d.name,
    enabled: d.enabled,
    position: d.position,
    src: splitList(d.src),
    dst: splitList(d.dst).map(v => /^\d+[.\d]*\/\d+$/.test(v) ? "net:" + v : v),
    ports: d.action === "isolate" ? ["any"] : splitList(d.ports),
    action: d.action,
    schedule: d.scheduled ? { tz: d.tz, windows: d.windows } : null,
    valid_from: fromLocalInput(d.from),
    valid_until: fromLocalInput(d.until),
    require_posture: d.action === "isolate" ? [] : d.posture,
    remediation: d.action === "isolate" ? false : d.remediation,
    requestable: d.action === "isolate" ? false : d.requestable,
    max_request_minutes: d.maxMinutes,
    mfa_max_age_minutes: d.action === "allow" && d.mfaFresh ? Math.round(d.mfaHours * 60) : null,
  };
}

function toDraft(r: Rule): Draft {
  return {
    name: r.name,
    src: r.src.join(", "),
    dst: r.dst.join(", "),
    ports: r.ports.join(", "),
    enabled: r.enabled,
    position: r.position,
    action: r.action,
    scheduled: !!r.schedule,
    tz: r.schedule?.tz ?? localTz,
    windows: r.schedule?.windows ?? empty.windows,
    from: toLocalInput(r.valid_from),
    until: toLocalInput(r.valid_until),
    posture: r.require_posture,
    remediation: r.remediation,
    requestable: r.requestable,
    maxMinutes: r.max_request_minutes,
    mfaFresh: r.mfa_max_age_minutes != null,
    mfaHours: r.mfa_max_age_minutes != null ? r.mfa_max_age_minutes / 60 : 8,
  };
}

const STATUS: Record<Rule["status"], [string, string]> = {
  active: ["approved", "active"],
  requestable: ["sel", "on request"],
  off_schedule: ["pending", "outside its hours"],
  not_started: ["pending", "not started"],
  ended: ["revoked", "ended"],
  disabled: ["revoked", "off"],
};

function describeSchedule(r: Rule): string {
  if (!r.schedule) return "";
  return r.schedule.windows.map((w) => `${w.days.join(" ")} ${w.start}–${w.end}`).join("; ") + ` (${r.schedule.tz})`;
}

export default function Rules({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Rule[]>("/rules"));
  const checks = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const [err, setErr] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(() => {
    const params = new URLSearchParams(location.search);
    const from = params.get("from"), to = params.get("to");
    const valid = /^(network:[0-9a-f]{16}|device:[0-9a-f-]{36})$/;
    if (canEdit && from && to && valid.test(from) && valid.test(to)) return {...empty,src:from,dst:to};
    const device = params.get("device");
    const check = params.get("check");
    const group = params.get("network");
    const route=params.get("route");
    if(canEdit&&group&&/^[a-f0-9]{16}$/.test(group)&&route&&/^[0-9.]+\/[0-9]{1,2}$/.test(route))return {...empty,src:"network:"+group,dst:"net:"+route};
    if(canEdit && group && /^[a-f0-9]{16}$/.test(group) && check && /^[a-zA-Z0-9._-]{1,64}$/.test(check)) return {...empty,src:"network:"+group,posture:[check]};
    if (canEdit && device && /^[0-9a-f-]{36}$/.test(device) && check && /^[a-zA-Z0-9._-]{1,64}$/.test(check)) {
      return {...empty, src: "device:" + device, posture: [check]};
    }
    const id = params.get("network");
    if (!canEdit || !id || !/^[0-9a-f]{16}$/.test(id)) return null;
    return {...empty, src: "network:" + id, dst: "network:" + id};
  });
  const [editing, setEditing] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const run = act(setErr, (r) => {
    setPending(isPending(r));
    setDraft(null);
    setEditing(null);
    reload();
  });

  return (
    <Page title="Access rules" actions={canEdit && !draft && <button onClick={() => { setEditing(null); setDraft(empty); }}>New rule</button>}>
      <p className="muted">
        Everything is denied unless a rule allows it. A rule lets its sources open connections to its destinations on the listed
        ports; replies flow back automatically. Sources and destinations are <code>*</code>, <code>group:NAME</code>,{" "}
        <code>network:ID</code>, <code>tag:NAME</code>, <code>user:ID</code> or <code>device:ID</code>; destinations may also be networks behind a gateway, such as{" "}
        <code>10.20.0.0/16</code>. Ports are <code>any</code>, <code>icmp</code>, <code>tcp:22</code>, <code>tcp:8000-8100</code> or{" "}
        <code>udp:53</code>. Isolation rules win over every allow rule. Changes reach devices within seconds.
      </p>
      <Err msg={error ?? err} />
      <PendingNote show={pending} />
      {canEdit && draft && (
        <RuleForm
          draft={draft}
          setDraft={setDraft}
          checks={checks.data ?? []}
          ruleId={editing}
          editing={!!editing}
          onCancel={() => { setDraft(null); setEditing(null); }}
          onSave={() => run(() => (editing ? api.put(`/rules/${editing}`, toBody(draft)) : api.post("/rules", toBody(draft))))}
        />
      )}
      <table>
        <thead><tr><th>Rule</th><th>From</th><th>To</th><th>Ports</th><th>Conditions</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((r) => (
            <tr key={r.id} className={r.status === "disabled" || r.status === "ended" ? "disabled" : ""}>
              <td>
                {r.name} {r.action === "isolate" && <Badge kind="revoked">isolate</Badge>}{" "}
                <Badge kind={STATUS[r.status][0]}>{STATUS[r.status][1]}</Badge>
              </td>
              <td>{r.src.map((s) => <Badge key={s} kind="sel">{s}</Badge>)}</td>
              <td>{r.dst.map((s) => <Badge key={s} kind="sel">{s}</Badge>)}</td>
              <td>{r.action === "isolate" ? "all traffic blocked" : r.ports.join(", ")}</td>
              <td className="small">
                {r.schedule && <div>{describeSchedule(r)}</div>}
                {r.valid_from && <div>from {when(r.valid_from)}</div>}
                {r.valid_until && <div>until {when(r.valid_until)}</div>}
                {r.require_posture.length > 0 && <div>needs {r.require_posture.join(", ")}</div>}
                {r.remediation && <div>reachable while quarantined</div>}
                {r.requestable && <div>on request, up to {r.max_request_minutes} min</div>}
                {r.mfa_max_age_minutes != null && <div>MFA within {minutesText(r.mfa_max_age_minutes)}</div>}
              </td>
              <td className="row-actions">
                {canEdit && (
                  <>
                    <button className="ghost" onClick={() => { setEditing(r.id); setDraft(toDraft(r)); }}>Edit</button>
                    <button className="danger" onClick={() => confirm(`Delete rule ${r.name}?`) && run(() => api.del(`/rules/${r.id}`))}>Delete</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && data.length === 0 && <p className="muted">No rules: no device can reach any other.</p>}
    </Page>
  );
}

function RuleForm(props: {
  draft: Draft;
  setDraft: (d: Draft) => void;
  checks: PostureCheck[];
  ruleId:string|null;
  editing: boolean;
  onSave: () => void;
  onCancel: () => void;
}) {
  const { draft: d, setDraft, checks } = props;
  const set = (p: Partial<Draft>) => setDraft({ ...d, ...p });
  const isolate = d.action === "isolate";
  const setWindow = (i: number, w: Partial<Window>) => set({ windows: d.windows.map((x, j) => (j === i ? { ...x, ...w } : x)) });
  const toggleDay = (i: number, day: Day) => {
    const w = d.windows[i];
    setWindow(i, { days: w.days.includes(day) ? w.days.filter((x) => x !== day) : [...w.days, day] });
  };
  const mfaOk = !d.mfaFresh || (d.mfaHours * 60 >= 5 && d.mfaHours <= 720);
  const ok = d.name && d.src && d.dst && (isolate || d.ports) && mfaOk;
  return (
    <form className="card rule-editor" onSubmit={(e) => { e.preventDefault(); props.onSave(); }}>
      <div className="grid2">
        <label>Name <input value={d.name} placeholder="Engineers to databases" onChange={(e) => set({ name: e.target.value })} /></label>
        <label>
          Kind
          <select value={d.action} onChange={(e) => set({ action: e.target.value as Draft["action"] })}>
            <option value="allow">Allow traffic</option>
            <option value="isolate">Isolate: block all traffic between these</option>
          </select>
        </label>
        <label>From <input value={d.src} placeholder="group:eng" onChange={(e) => set({ src: e.target.value })} /></label>
        <label>To <input value={d.dst} placeholder="tag:db, 10.20.0.0/16" onChange={(e) => set({ dst: e.target.value })} /></label>
        {!isolate && <label>Ports <input value={d.ports} placeholder="tcp:5432, icmp" onChange={(e) => set({ ports: e.target.value })} /></label>}
        <label>Order <input type="number" value={d.position} onChange={(e) => set({ position: Number(e.target.value) })} /></label>
      </div>

      <fieldset>
        <legend>When</legend>
        <div className="grid2">
          <label>Starts <input type="datetime-local" value={d.from} onChange={(e) => set({ from: e.target.value })} /></label>
          <label>Ends <input type="datetime-local" value={d.until} onChange={(e) => set({ until: e.target.value })} /></label>
        </div>
        <label className="check">
          <input type="checkbox" checked={d.scheduled} onChange={(e) => set({ scheduled: e.target.checked })} /> Only during set hours
        </label>
        {d.scheduled && (
          <div className="schedule">
            <label>Time zone <input value={d.tz} placeholder="Asia/Riyadh" onChange={(e) => set({ tz: e.target.value })} /></label>
            {d.windows.map((w, i) => (
              <div className="window" key={i}>
                {DAYS.map((day) => (
                  <label key={day} className="check day">
                    <input type="checkbox" checked={w.days.includes(day)} onChange={() => toggleDay(i, day)} /> {day}
                  </label>
                ))}
                <input type="time" aria-label="opens" value={w.start} onChange={(e) => setWindow(i, { start: e.target.value })} />
                <span>to</span>
                <input aria-label="closes" value={w.end} placeholder="17:00 or 24:00" onChange={(e) => setWindow(i, { end: e.target.value })} />
                {d.windows.length > 1 && (
                  <button type="button" className="ghost" onClick={() => set({ windows: d.windows.filter((_, j) => j !== i) })}>Remove</button>
                )}
              </div>
            ))}
            <button type="button" className="ghost" onClick={() => set({ windows: [...d.windows, { days: ["sat"], start: "09:00", end: "13:00" }] })}>
              Add hours
            </button>
          </div>
        )}
      </fieldset>

      {!isolate && (
        <fieldset>
          <legend>Conditions</legend>
          {checks.length > 0 && (
            <div className="row wrap">
              <span className="muted">Source device must pass:</span>
              {checks.filter(c => (!c.device_id && !c.network_id) || (c.device_id && d.src.trim() === "device:" + c.device_id) || (c.network_id && d.src.trim() === "network:" + c.network_id) || d.posture.includes(c.name)).map((c) => (
                <label key={c.name} className="check">
                  <input
                    type="checkbox"
                    checked={d.posture.includes(c.name)}
                    onChange={(e) => set({ posture: e.target.checked ? [...d.posture, c.name] : d.posture.filter((x) => x !== c.name) })}
                  />{" "}
                  {c.name}{c.network_id && " (network " + c.network_id + ")"}{c.device_id && " (device " + c.device_id.slice(0,8) + " only)"}
                </label>
              ))}
            </div>
          )}
          <label className="check">
            <input type="checkbox" checked={d.mfaFresh} onChange={(e) => set({ mfaFresh: e.target.checked })} /> Recent MFA: the
            user must have signed in with MFA within a set time (devices without a user never match)
          </label>
          {d.mfaFresh && (
            <label>
              MFA within (hours)
              <input
                type="number"
                min={0.25}
                max={720}
                step={0.25}
                value={d.mfaHours}
                onChange={(e) => set({ mfaHours: Number(e.target.value) })}
              />
            </label>
          )}
          <label className="check">
            <input type="checkbox" checked={d.remediation} onChange={(e) => set({ remediation: e.target.checked })} /> Keep this open for
            quarantined devices (for patch and antivirus servers)
          </label>
          <label className="check">
            <input type="checkbox" checked={d.requestable} onChange={(e) => set({ requestable: e.target.checked })} /> Just in time: users
            in "From" ask for it, an administrator approves it, and it closes by itself
          </label>
          {d.requestable && (
            <label>
              Longest request (minutes)
              <input type="number" min={5} value={d.maxMinutes} onChange={(e) => set({ maxMinutes: Number(e.target.value) })} />
            </label>
          )}
        </fieldset>
      )}

      <div className="row">
        <label className="check"><input type="checkbox" checked={d.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> enabled</label>
        <button disabled={!ok}>{props.editing ? "Save rule" : "Add rule"}</button>
        <button type="button" className="ghost" onClick={props.onCancel}>Cancel</button>
      </div>
      <DraftPreview scenario={{kind:"rule",rule:toBody(d),id:props.ruleId}} disabled={!ok}/>
    </form>
  );
}
