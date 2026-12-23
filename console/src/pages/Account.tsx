import { VerifyDevice } from "./Authentication";
import { RecordTable } from "../recordTable";
import { useState } from "react";
import { api, Me, Passkey, passkeyRegister, when } from "../api";
import { act, confirmAction, Err, Page, useLoad } from "../ui";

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
      <RecordTable id="passkeys" label="Passkeys">
        <thead><tr><th>Passkey</th><th>Added</th><th>Last used</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((p) => (
            <tr key={p.id}>
              <td>{p.name}</td>
              <td>{when(p.created_at)}</td>
              <td>{when(p.last_used)}</td>
              <td className="row-actions">
                <button className="danger" onClick={() => confirmAction({ title: `Remove passkey ${p.name}?`, body: "This passkey can no longer be used to sign in to your account.", action: "Remove passkey", danger: true })
                  .then(async (ok) => ok && run(() => api.del(`/me/passkeys/${p.id}`)))}>Remove</button>
              </td>
            </tr>
          ))}
        </tbody>
      </RecordTable>
      {data && data.length === 0 && <p className="muted">No passkeys yet.</p>}
      {me.totp_enabled && <VerifyDevice recovery />}
      {!me.totp_enabled && <AddAuthenticator required={me.mfa_required} />}
    </Page>
  );
}

interface TotpStart {
  secret: string;
  uri: string;
  qr_svg: string;
}

/** Lets a user who has no authenticator add one (when the console does not
 * require MFA, nobody is made to). */
function AddAuthenticator({ required }: { required: boolean }) {
  const [start, setStart] = useState<TotpStart | null>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const begin = act(setErr, () => {});
  const qr = start ? `data:image/svg+xml;base64,${btoa(start.qr_svg)}` : null;
  return (
    <div className="card">
      <h3>Authenticator app</h3>
      <p className="muted small">
        {required ? "Add an authenticator app as a second factor." : "MFA is not required on this console, but you can add an authenticator app. Once added, you enter its code at every sign-in."}
      </p>
      {!start && <button onClick={() => begin(async () => setStart(await api.post<TotpStart>("/me/totp/begin")))}>Set up an authenticator</button>}
      {start && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            begin(async () => {
              await api.post("/me/totp/confirm", { code });
              location.reload();
            });
          }}
        >
          {qr && <img className="qr" src={qr} alt="QR code for your authenticator app" />}
          <p className="muted small">Or enter this key by hand: <code className="copy">{start.secret}</code></p>
          <label>
            Code from the app
            <input inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
          </label>
          <button disabled={code.length !== 6}>Confirm</button>
        </form>
      )}
      <Err msg={err} />
    </div>
  );
}
