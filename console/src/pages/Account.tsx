import { useState } from "react";
import { api, Me, Passkey, passkeyRegister, when } from "../api";
import { act, Err, Page, useLoad } from "../ui";

export default function Account({ me }: { me: Me }) {
  const { data, error, reload } = useLoad(() => api.get<Passkey[]>("/me/passkeys"));
  const [name, setName] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, () => {
    setName("");
    reload();
  });
  const supported = !!window.PublicKeyCredential;
  return (
    <Page title="Sign-in and passkeys">
      <p className="muted">
        Signed in as <strong>{me.username}</strong>. A passkey signs you in with your fingerprint, face or device PIN, and counts as both
        factors. It cannot be phished because it only works on this console's address.
      </p>
      <Err msg={error ?? err} />
      {supported ? (
        <form className="row" onSubmit={(e) => { e.preventDefault(); run(() => passkeyRegister(name.trim())); }}>
          <input aria-label="passkey name" placeholder="name, e.g. Work laptop" value={name} onChange={(e) => setName(e.target.value)} />
          <button disabled={!name.trim()}>Add a passkey</button>
        </form>
      ) : (
        <p className="muted">This browser does not support passkeys.</p>
      )}
      <table>
        <thead><tr><th>Passkey</th><th>Added</th><th>Last used</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((p) => (
            <tr key={p.id}>
              <td>{p.name}</td>
              <td>{when(p.created_at)}</td>
              <td>{when(p.last_used)}</td>
              <td className="row-actions">
                <button className="danger" onClick={() => confirm(`Remove passkey ${p.name}?`) && run(() => api.del(`/me/passkeys/${p.id}`))}>Remove</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && data.length === 0 && <p className="muted">No passkeys yet.</p>}
    </Page>
  );
}
