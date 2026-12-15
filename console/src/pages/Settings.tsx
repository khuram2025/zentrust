import { useEffect, useState } from "react";
import { api } from "../api";
import { act, Err, Page, useLoad } from "../ui";

interface S {
  require_device_approval: boolean;
  require_mfa_for_enrolment: boolean;
  map_ttl_secs: number;
  session_idle_secs: number;
  session_max_secs: number;
}

export default function Settings({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<S>("/settings"));
  const [s, setS] = useState<S | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  useEffect(() => setS(data), [data]);
  const run = act(setErr, () => {
    setSaved(true);
    reload();
  });
  if (!s) return <Page title="Settings"><Err msg={error} /></Page>;
  const hours = (v: number) => Math.round((v / 3600) * 10) / 10;
  return (
    <Page title="Settings">
      <Err msg={error ?? err} />
      {saved && <div className="ok">Saved.</div>}
      <form className="settings" onSubmit={(e) => { e.preventDefault(); run(() => api.put("/settings", s)); }}>
        <label className="check">
          <input type="checkbox" disabled={!canEdit} checked={s.require_device_approval} onChange={(e) => setS({ ...s, require_device_approval: e.target.checked })} />
          Devices that users enrol wait for an administrator to approve them
        </label>
        <label className="check">
          <input type="checkbox" disabled={!canEdit} checked={s.require_mfa_for_enrolment} onChange={(e) => setS({ ...s, require_mfa_for_enrolment: e.target.checked })} />
          Users need an authenticator before they can enrol devices
        </label>
        <label>
          Network map lifetime (hours). Devices that lose the controller keep working this long, then cut all access.
          <input type="number" disabled={!canEdit} min={0.1} step={0.1} value={hours(s.map_ttl_secs)} onChange={(e) => setS({ ...s, map_ttl_secs: Math.round(Number(e.target.value) * 3600) })} />
        </label>
        <label>
          Console sign-out after inactivity (minutes)
          <input type="number" disabled={!canEdit} min={1} value={s.session_idle_secs / 60} onChange={(e) => setS({ ...s, session_idle_secs: Math.round(Number(e.target.value) * 60) })} />
        </label>
        <label>
          Console sessions end after (hours)
          <input type="number" disabled={!canEdit} min={0.1} step={0.1} value={hours(s.session_max_secs)} onChange={(e) => setS({ ...s, session_max_secs: Math.round(Number(e.target.value) * 3600) })} />
        </label>
        {canEdit && <button>Save settings</button>}
        {!canEdit && <p className="muted">Only owners change settings.</p>}
      </form>
    </Page>
  );
}
