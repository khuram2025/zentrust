import { useState } from "react";
import { api, SetupKey, when } from "../api";
import { DataTable } from "../table";
import { act, Badge, confirmAction, Empty, Err, Page, Secret, splitList, useLoad } from "../ui";

const dead = (k: SetupKey) => k.revoked || k.expires_at < Date.now() / 1000 || (!k.reusable && k.uses > 0);
const state = (k: SetupKey) => (k.revoked ? "Revoked" : k.expires_at < Date.now() / 1000 ? "Expired" : dead(k) ? "Used" : "Usable");

/**
 * Keys that enroll servers and other unattended devices. With `network`, the keys of that network alone, and a new
 * one puts its devices in it. `canNetwork`: may name a network, which takes the right to change its members.
 */
export default function SetupKeys({ canEdit, canNetwork, network }: { canEdit: boolean; canNetwork: boolean; network?: string }) {
  const { data, error, reload } = useLoad(() => api.get<SetupKey[]>("/setup-keys"));
  const nets = useLoad(() => api.get<{ id: string; name: string }[]>("/networks"));
  const [err, setErr] = useState<string | null>(null);
  const [made, setMade] = useState<string | null>(null);
  const blank = { name: "", tags: "", reusable: false, temporary: false, hours: 24, network: network ?? "" };
  const [nk, setNk] = useState(blank);
  const run = act(setErr, reload);
  const netName = (id: string | null) => (id ? nets.data?.find((n) => n.id === id)?.name ?? id : "");
  const rows = (data ?? []).filter((k) => !network || k.network_id === network);
  const create = canEdit && (!network || canNetwork);
  return (
    <Page title="Setup keys" description="Keys that enroll servers and other unattended devices without a person signing in.">
      <p className="muted">A server or another unattended device enrolls with a setup key and carries the key's tags, which rules use to grant access.
        {network ? " A device that uses one of these keys joins this network at once." : " A key made for a network also puts the device in it."}</p>
      <Err msg={error ?? err} />
      {made && <Secret label="The new setup key." value={made} onDone={() => setMade(null)} />}
      {create && (
        <form className="inline-form" aria-label="New setup key" onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            const r = await api.post<{ key: string }>("/setup-keys", {
              name: nk.name, tags: splitList(nk.tags), reusable: nk.reusable, temporary: nk.temporary, expires_in_hours: nk.hours, network_id: nk.network || null,
            });
            setMade(r.key);
            setNk(blank);
          });
        }}>
          <label>Name<input placeholder="Database servers" value={nk.name} onChange={(e) => setNk({ ...nk, name: e.target.value })} /></label>
          <label>Tags<input placeholder="db, prod" value={nk.tags} onChange={(e) => setNk({ ...nk, tags: e.target.value })} /></label>
          {!network && canNetwork && <label>Network<select value={nk.network} onChange={(e) => setNk({ ...nk, network: e.target.value })}>
            <option value="">None</option>
            {nets.data?.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
          </select></label>}
          <label>Valid for (hours)<input type="number" min={1} max={2160} value={nk.hours} onChange={(e) => setNk({ ...nk, hours: Number(e.target.value) })} /></label>
          <label className="check"><input type="checkbox" checked={nk.reusable} onChange={(e) => setNk({ ...nk, reusable: e.target.checked })} /> Reusable</label>
          <label className="check" title="For containers and test machines"><input type="checkbox" checked={nk.temporary} onChange={(e) => setNk({ ...nk, temporary: e.target.checked })} /> Remove its devices after an hour offline</label>
          <button disabled={!nk.name}>Create key</button>
        </form>
      )}
      {data && <DataTable id={network ? "network-keys" : "setup-keys"} label="Setup keys" rows={rows} rowKey={(k) => k.id} rowClass={(k) => (dead(k) ? "disabled" : undefined)}
        search={rows.length > 5 ? { label: "Search setup keys", text: (k) => [k.name, ...k.tags, netName(k.network_id)].join(" ") } : undefined}
        columns={[
          { id: "name", label: "Name", fixed: true, sort: (k) => k.name, cell: (k) => <>{k.name} {k.reusable && <Badge kind="tag">reusable</Badge>} {k.temporary && <Badge kind="tag">temporary devices</Badge>}</> },
          { id: "tags", label: "Tags", cell: (k) => k.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>) },
          ...(network ? [] : [{ id: "network", label: "Joins network", sort: (k: SetupKey) => netName(k.network_id), cell: (k: SetupKey) => k.network_id && <a href={"/networks?id=" + k.network_id + "&tab=access"}>{netName(k.network_id)}</a> }]),
          { id: "state", label: "State", sort: state, cell: (k) => <Badge kind={dead(k) ? "revoked" : "approved"}>{state(k)}</Badge> },
          { id: "uses", label: "Uses", num: true, sort: (k) => k.uses, cell: (k) => k.uses },
          { id: "expires", label: "Expires", sort: (k) => k.expires_at, cell: (k) => when(k.expires_at) },
        ]}
        actions={(k) => canEdit && !dead(k) && <button className="danger" onClick={() => confirmAction({ title: `Revoke ${k.name}?`, body: "No further device can enroll with this key. Devices that already did keep working.", action: "Revoke key", danger: true })
          .then(async (ok) => ok && run(() => api.del(`/setup-keys/${k.id}`)))}>Revoke</button>}
        empty={<Empty title="No setup keys yet">{create ? "Create one above, then use it when you enroll the server." : "An administrator who may manage keys creates them here."}</Empty>} />}
    </Page>
  );
}
