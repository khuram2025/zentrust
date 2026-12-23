import { RecordTable } from "../recordTable";
// Saved access tests: who must, and who must not, reach what. They are checked before a draft is published.
import { useState } from "react";
import { AccessTest, api } from "../api";
import { act, confirmAction, Empty, Err, useLoad } from "../ui";
import { useLive } from "../live";
import { ObjectField, Objects } from "./PolicyObjects";
import { testBadge, testText } from "./RuleSets";

export type TestDraft = Omit<AccessTest, "id" | "result"> & { id?: string };
export const emptyTest: TestDraft = { name: "", src: "", dst: "", proto: "tcp", port: 443, expect: "allowed" };

const isAddress = (dst: string) => /^net:/.test(dst);
const service = (t: { proto: string; port: number | null }) => (t.proto === "icmp" ? "ICMP" : t.proto.toUpperCase() + " " + t.port);

/** `draft`: a test being written, also when it starts from an explained connection. */
export function AccessTests({ canEdit, objects, draft, setDraft }: {
  canEdit: boolean; objects: Objects; draft: TestDraft | null; setDraft: (d: TestDraft | null) => void;
}) {
  const tests = useLoad(() => api.get<AccessTest[]>("/access-tests"));
  const [err, setErr] = useState<string | null>(null);
  useLive(["policy_changed", "network_changed", "health_changed", "device_online", "device_offline"], tests.reload);
  const run = act(setErr, () => { setDraft(null); tests.reload(); });
  const rows = tests.data ?? [];
  const failing = rows.filter((t) => t.result.status === "fail").length;
  return (
    <section className="card" aria-label="Saved access tests">
      <div className="line">
        <h2>Saved access tests</h2>
        <div className="row">
          <button type="button" className="ghost" onClick={tests.reload}>Run again</button>
          {canEdit && !draft && <button type="button" onClick={() => { setErr(null); setDraft(emptyTest); }}>+ New test</button>}
        </div>
      </div>
      <Err msg={tests.error || err} />
      {draft && canEdit && <TestForm key={draft.id ?? "new"} initial={draft} objects={objects} cancel={() => { setErr(null); setDraft(null); }}
        submit={(d) => {
          const { id, ...body } = { ...d, name: d.name.trim() };
          run(() => (id ? api.put("/access-tests/" + id, body) : api.post("/access-tests", body)));
        }} />}
      {tests.data && (rows.length ? <>
        <p className="muted">{failing ? failing + " of " + rows.length + (failing === 1 ? " fails" : " fail") + " with the rules that apply now." : "None fails with the rules that apply now."} Every review of a draft runs them, and a failing test stops a publish until someone accepts it.</p>
        <RecordTable id="access-tests" label="Access tests">
          <thead><tr><th>Test</th><th>From</th><th>To</th><th>Service</th><th>Expected</th><th>Result</th>{canEdit && <th>Manage</th>}</tr></thead>
          <tbody>{rows.map((t) => (
            <tr key={t.id}>
              <td><strong>{t.name}</strong></td>
              <td>{objects.describe(t.src)}</td>
              <td>{objects.describe(t.dst).replace(/\/32$/, "")}</td>
              <td>{service(t)}</td>
              <td>{t.expect === "allowed" ? "Allowed" : "Blocked"}</td>
              <td>{testBadge(t.result.status)}<small>{testText(t.result)}</small></td>
              {canEdit && <td><div className="pf-manage">
                <button className="link" onClick={() => { const { result: _r, ...d } = t; setErr(null); setDraft(d); }}>Edit</button>
                <button className="link" onClick={() => confirmAction({ title: "Delete the test “" + t.name + "”?", body: "It is no longer checked before a publish. Access does not change.", action: "Delete test", danger: true })
                  .then((ok) => { if (ok) run(() => api.del("/access-tests/" + t.id)); })}>Delete</button>
              </div></td>}
            </tr>
          ))}</tbody>
        </RecordTable>
      </> : !draft && <Empty title="No tests yet" action={canEdit && <button onClick={() => setDraft(emptyTest)}>New test</button>}>
        Write down what must keep working, such as “staff reach the file server”, and what must stay closed, such as
        “guests cannot reach printers”. Before a draft is published, every test runs against it.
      </Empty>)}
    </section>
  );
}

function TestForm({ initial, objects, cancel, submit }: { initial: TestDraft; objects: Objects; cancel: () => void; submit: (d: TestDraft) => void }) {
  const [d, change] = useState(initial);
  const [byAddress, address] = useState(isAddress(initial.dst));
  const set = (p: Partial<TestDraft>) => change({ ...d, ...p });
  const ip = d.dst.replace(/^net:/, "").replace(/\/32$/, "");
  const problem = !d.name.trim() ? "Enter a name." : !d.src ? "Choose the source." : !d.dst ? "Choose the destination."
    : byAddress && !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) ? "Enter one IPv4 address."
    : d.proto !== "icmp" && !(d.port && d.port >= 1 && d.port <= 65535) ? "Enter a port." : "";
  // one end each: the newest choice replaces the one before
  const one = (key: "src" | "dst") => (v: string[]) => set({ [key]: v[v.length - 1] ?? "" });
  return (
    <form className="pf test-form" aria-label="Access test" onSubmit={(e) => { e.preventDefault(); if (!problem) submit(d); }}>
      <div className="pf-row"><label htmlFor="test-name">Name</label>
        <input id="test-name" maxLength={64} value={d.name} placeholder="e.g. Staff reach the file server" onChange={(e) => set({ name: e.target.value })} /></div>
      <div className="pf-row"><span>From</span><ObjectField label="Test source" values={d.src ? [d.src] : []} change={one("src")} objects={objects} /></div>
      <div className="pf-row"><span>To</span><div>
        <div className="segment" role="group" aria-label="Test destination kind">
          <button type="button" aria-pressed={!byAddress} onClick={() => { if (byAddress) { address(false); set({ dst: "" }); } }}>Devices</button>
          <button type="button" aria-pressed={byAddress} onClick={() => { if (!byAddress) { address(true); set({ dst: "" }); } }}>An address</button>
        </div>
        {byAddress ? <input aria-label="Test address" placeholder="10.20.0.5" value={ip} onChange={(e) => set({ dst: e.target.value.trim() && "net:" + e.target.value.trim() + "/32" })} />
          : <ObjectField label="Test destination" values={d.dst ? [d.dst] : []} change={one("dst")} objects={objects} />}
      </div></div>
      <div className="pf-row"><span>Service</span><div className="pf-find">
        <select aria-label="Test protocol" value={d.proto} onChange={(e) => set({ proto: e.target.value, port: e.target.value === "icmp" ? null : d.port ?? 443 })}>
          <option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option>
        </select>
        {d.proto !== "icmp" && <input aria-label="Test port" type="number" min={1} max={65535} value={d.port ?? ""} onChange={(e) => set({ port: Number(e.target.value) || null })} />}
      </div></div>
      <div className="pf-row"><span>Expected</span><div className="segment" role="group" aria-label="Expected result">
        {(["allowed", "blocked"] as const).map((x) => <button key={x} type="button" aria-pressed={d.expect === x} onClick={() => set({ expect: x })}>{x === "allowed" ? "Allowed" : "Blocked"}</button>)}
      </div></div>
      <div className="pf-row"><span /><div>
        {problem && <small aria-live="polite">{problem}</small>}
        <div className="row"><button disabled={!!problem}>Save test</button><button type="button" className="ghost" onClick={cancel}>Cancel</button></div>
      </div></div>
    </form>
  );
}
