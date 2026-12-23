import { useState } from "react";
import { api, Device, when } from "../api";
import { Err, Page, useLoad } from "../ui";
import { Answer, lookup } from "./evidence";
import { useLocation } from "../nav";

type Result = { intent: string; local: boolean };
export default function Assistant() {
  const { params } = useLocation();
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const [selection, select] = useState(params.get("device") || "");
  const device = devices.data?.some(d => d.id === selection) ? selection : "";
  const [question, type] = useState("");
  const [result, show] = useState<(Answer & Result) | null>(null);
  const [busy, wait] = useState(false);
  const [error, fail] = useState<string | null>(null);
  async function ask(text: string) {
    if (!text.trim() || busy) return;
    wait(true); fail(null); show(null); type(text);
    try {
      const r = await api.post<Result>("/security/ask", { question: text });
      show({ ...r, ...await lookup(r.intent, device, api, when) });
    } catch (e) { fail((e as Error).message); }
    finally { wait(false); }
  }
  return <Page title="Assistant" description="Read-only guidance from current controller records. Select a device explicitly.">
    <div className="card">
      <h2>Security assistant</h2>
      <p>Local classification is optional. Guided lookup works without a model. Keep secrets out of questions.</p>
      <form onSubmit={e => { e.preventDefault(); void ask(question); }}>
        <div className="row wrap">
          <select aria-label="Assistant device" disabled={busy || !devices.data} value={device}
            onChange={e => { select(e.target.value); show(null); }}>
            <option value="">All devices</option>
            {devices.data?.map(d => <option key={d.id} value={d.id}>{d.name} · {d.ip}</option>)}
          </select>
          <input style={{flex:1,minWidth:"12rem"}} value={question} maxLength={700} aria-label="Question"
            disabled={busy} placeholder="Why is access blocked?" onChange={e => { type(e.target.value); show(null); }} />
          <button className="primary" disabled={busy || !question.trim() || !devices.data}>{busy ? "Checking…" : "Ask"}</button>
        </div>
      </form>
      <div className="row wrap">{["Check access","Show inventory","Inspect routes","Review health","Recent activity"].map(q =>
        <button className="link" key={q} disabled={busy || !devices.data} onClick={() => void ask(q)}>{q}</button>)}</div>
      <Err msg={devices.error || error} />
    </div>
    {result && <div className="card" role="status">
      <span className="muted">{result.local ? "Local model available" : "Guided lookup"}</span>
      <h2>{result.heading}</h2><p>{result.detail}</p>
      <div className="row wrap">{result.links.map(([label, href]) => <a key={href} href={href}>{label}</a>)}</div>
    </div>}
  </Page>;
}
