import { RecordTable } from "../recordTable";
// Policy, Objects: named lists of devices, addresses and services that rules use, so a change is made once.
import { useState } from "react";
import { api, PolicyObject } from "../api";
import { confirmAction, Empty, Err, isPending, Page, PendingNote, Search, Toolbar } from "../ui";
import { useLive } from "../live";
import { DraftPreview } from "./DraftPreview";
import { Chips, ObjectField, Objects, serviceName, Services, useObjects } from "./PolicyObjects";
import { useParams } from "./security";

type Kind = PolicyObject["kind"];
const KIND: Record<Kind, [string, string]> = {
  devices: ["Devices", "Devices, users, groups, tags or networks. For the source or destination of a rule."],
  addresses: ["Addresses", "Subnets behind your gateways. For the destination of a rule."],
  services: ["Services", "Ports, such as everything your print servers need."],
};
type Draft = { id: string; name: string; kind: Kind; members: string[]; description: string };
const body = ({ id: _id, ...o }: Draft) => ({ ...o, name: o.name.trim(), description: o.description.trim() });

export default function PolicyObjects({ canEdit }: { canEdit: boolean }) {
  const objects = useObjects();
  const { params, change } = useParams();
  const q = params.get("objectSearch") ?? "", query = (objectSearch: string) => change({ objectSearch }, true);
  const [err, setErr] = useState<string | null>(null);
  const [notice, say] = useState("");
  const [pending, wait] = useState(false);
  const [busy, work] = useState(false);
  useLive(["policy_changed", "network_changed"], objects.refresh);
  const edit = canEdit ? params.get("object") : null;
  const open = (object: string) => { setErr(null); say(""); wait(false); change({ object }); };
  const selected = objects.lists.find((o) => o.id === edit);
  async function run(f: () => Promise<unknown>, message: string) {
    work(true);
    setErr(null);
    say("");
    try {
      const r = await f();
      if (edit) change({ object: "" }, true);
      wait(isPending(r));
      if (!isPending(r)) say(message);
      objects.refresh();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      work(false);
    }
  }
  const members = (o: PolicyObject) => (o.kind === "services" ? <span>{o.members.map(serviceName).join(", ")}</span> : <Chips values={o.members} objects={objects} />);
  const shown = objects.lists.filter((o) => [o.name, o.description, KIND[o.kind][0], ...o.members, ...o.members.map(objects.describe)].join(" ").toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <Page title={edit ? (edit === "new" ? "New object" : "Edit object") : "Objects"}
      actions={edit ? <button className="ghost" disabled={busy} onClick={() => open("")}>All objects</button>
        : canEdit && <button onClick={() => open("new")}>+ New object</button>}>
      <div className="pf">
        <Err msg={objects.errors} />
        <PendingNote show={pending} />
        {notice && <div role="status" className="ok">{notice}</div>}
        {edit ? (edit === "new" || selected ? (
          <ObjectForm key={edit} objects={objects} busy={busy} error={err} used={selected?.used_by.length ?? 0}
            initial={selected ?? { id: "", name: "", kind: "devices", members: [], description: "" }}
            cancel={() => open("")}
            submit={(d) => run(() => (d.id ? api.put("/policy-objects/" + d.id, body(d)) : api.post("/policy-objects", body(d))), d.id ? "Object changed, and with it the rules that use it." : "Object created. Choose it in any rule.")} />
        ) : <p className="empty">{objects.busy ? "Loading…" : "This object no longer exists."}</p>) : <>
          <Err msg={err} />
          {!objects.lists.length ? (objects.busy ? <p className="empty">Loading…</p> :
            <Empty title="No objects yet" action={canEdit && <button onClick={() => open("new")}>New object</button>}>
              An object is a named list, such as “Finance servers”, “Head office subnets” or “Printing ports”. Use it in
              any rule; when the list changes, every rule that uses it follows.
            </Empty>
          ) : <>
            <Toolbar><Search value={q} onChange={query} label="Search objects" /></Toolbar>
            <RecordTable id="objects" label="Policy objects" external filters={["objectSearch"]} className="policies" empty="">
              <thead><tr><th>Object</th><th>Kind</th><th>Members</th><th>Used by</th>{canEdit && <th>Manage</th>}</tr></thead>
              <tbody>{shown.map((o) => (
                <tr key={o.id}>
                  <td><strong>{o.name}</strong>{o.description && <small>{o.description}</small>}</td>
                  <td>{KIND[o.kind][0]}</td>
                  <td data-sort={o.members.join(", ")}>{members(o)}</td>
                  <td>{o.used_by.length ? o.used_by.map((r) => (
                    <div key={r.id}><a href={(canEdit ? "/policy?edit=" + r.id : "/policy") + (r.network ? (canEdit ? "&" : "?") + "set=" + r.network : "")}>{r.name}</a></div>
                  )) : <span className="muted">No rule</span>}</td>
                  {canEdit && <td><div className="pf-manage">
                    <button className="link" disabled={busy} onClick={() => open(o.id)}>Edit</button>
                    <button className="link" disabled={busy || !!o.used_by.length} title={o.used_by.length ? "Rules still use it" : undefined}
                      onClick={() => confirmAction({ title: "Delete “" + o.name + "”?", body: "No rule uses it, so access does not change.", action: "Delete object", danger: true })
                        .then((ok) => { if (ok) run(() => api.del("/policy-objects/" + o.id), "Object deleted."); })}>Delete</button>
                  </div></td>}
                </tr>
              ))}</tbody>
            </RecordTable>
            {!shown.length && <p className="empty">No matching objects.</p>}
          </>}
        </>}
      </div>
    </Page>
  );
}

function ObjectForm({ initial, objects, used, busy, error, cancel, submit }: {
  initial: Draft; objects: Objects; used: number; busy: boolean; error: string | null; cancel: () => void; submit: (d: Draft) => void;
}) {
  const [d, set] = useState<Draft>(initial);
  const most = d.kind === "services" ? 64 : 128;
  const problem = !d.name.trim() ? "Enter a name." : !d.members.length ? "Add at least one member." : d.members.length > most ? "Use at most " + most + " members." : "";
  const field = { values: d.members, change: (members: string[]) => set({ ...d, members }), objects };
  return (
    <form className="card flush object-form" aria-label="Object" onSubmit={(e) => { e.preventDefault(); if (!problem && !busy) submit(d); }}>
      <div className="pf-row"><label htmlFor="object-name">Name</label>
        <input id="object-name" maxLength={64} value={d.name} placeholder="e.g. Finance servers" onChange={(e) => set({ ...d, name: e.target.value })} /></div>
      <div className="pf-row"><span>Kind</span><div>
        <div className="segment" role="group" aria-label="Object kind">
          {(Object.keys(KIND) as Kind[]).map((k) => (
            <button key={k} type="button" aria-pressed={d.kind === k} disabled={!!d.id && d.kind !== k} onClick={() => k !== d.kind && set({ ...d, kind: k, members: [] })}>{KIND[k][0]}</button>
          ))}
        </div>
        <small>{KIND[d.kind][1]}</small>
      </div></div>
      <div className="pf-row"><span>Members</span>
        {d.kind === "services" ? <Services plain {...field} /> : <ObjectField plain label="Members" routed={d.kind === "addresses"} {...field} />}</div>
      <div className="pf-row"><label htmlFor="object-note">Description</label>
        <input id="object-note" maxLength={200} value={d.description} placeholder="Optional" onChange={(e) => set({ ...d, description: e.target.value })} /></div>
      {!!used && <div className="object-preview"><DraftPreview live title={"If you save this: " + used + (used === 1 ? " rule follows" : " rules follow")}
        scenario={{ kind: "object", id: d.id, object: body(d) }} disabled={!!problem || busy} /></div>}
      <div className="pf-save">
        <Err msg={error} />
        {problem && <small aria-live="polite">{problem}</small>}
        <div className="row">
          <button type="button" className="ghost" disabled={busy} onClick={cancel}>Cancel</button>
          <button disabled={!!problem || busy}>{busy ? "Saving…" : d.id ? "Save changes" : "Create object"}</button>
        </div>
      </div>
    </form>
  );
}
