import { useState } from "react";
import { api, SetupKey, when } from "../api";
import { act, Badge, Err, Page, Secret, splitList, useLoad, Empty, Table } from "../ui";

export default function SetupKeys({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<SetupKey[]>("/setup-keys"));
  const [err, setErr] = useState<string | null>(null);
  const [made, setMade] = useState<string | null>(null);
  const [nk, setNk] = useState({ name: "", tags: "", reusable: false, hours: 24 });
  const run = act(setErr, reload);
  const now = Date.now() / 1000;

  return (
    <Page title="Setup keys">
      <p className="muted">Servers and other unattended devices enroll with a setup key. They carry the key's tags, which rules use to grant access.</p>
      <Err msg={error ?? err} />
      {made && <Secret label="The new setup key." value={made} onDone={() => setMade(null)} />}
      {canEdit && (
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              const r = await api.post<{ key: string }>("/setup-keys", {
                name: nk.name,
                tags: splitList(nk.tags),
                reusable: nk.reusable,
                expires_in_hours: nk.hours,
              });
              setMade(r.key);
              setNk({ name: "", tags: "", reusable: false, hours: 24 });
            });
          }}
        >
          <input placeholder="name" value={nk.name} onChange={(e) => setNk({ ...nk, name: e.target.value })} />
          <input placeholder="tags, e.g. db, prod" value={nk.tags} onChange={(e) => setNk({ ...nk, tags: e.target.value })} />
          <label className="check"><input type="checkbox" checked={nk.reusable} onChange={(e) => setNk({ ...nk, reusable: e.target.checked })} /> reusable</label>
          <label>valid for <input type="number" min={1} max={2160} value={nk.hours} onChange={(e) => setNk({ ...nk, hours: Number(e.target.value) })} /> hours</label>
          <button disabled={!nk.name}>Create key</button>
        </form>
      )}
      {!!data?.length && <Table>
        <thead><tr><th>Name</th><th>Tags</th><th>Uses</th><th>Expires</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((k) => {
            const dead = k.revoked || k.expires_at < now || (!k.reusable && k.uses > 0);
            return (
              <tr key={k.id} className={dead ? "disabled" : ""}>
                <td>{k.name} {k.reusable && <Badge kind="tag">reusable</Badge>} {k.revoked && <Badge kind="revoked">revoked</Badge>}</td>
                <td>{k.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>)}</td>
                <td>{k.uses}</td>
                <td>{when(k.expires_at)}</td>
                <td className="row-actions">
                  {canEdit && !dead && <button className="danger" onClick={() => run(() => api.del(`/setup-keys/${k.id}`))}>Revoke</button>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </Table>}
      {data && !data.length && <Empty title="No setup keys yet">A setup key enrolls a server or another unattended device without a person signing in. Its tags decide what the device may reach. Create one above.</Empty>}
    </Page>
  );
}
