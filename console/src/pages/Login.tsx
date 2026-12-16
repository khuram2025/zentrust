import { FormEvent, useEffect, useState } from "react";
import { api, Me, passkeySignIn } from "../api";
import { Mark } from "../icons";
import { Err } from "../ui";

export default function Login({ onSignedIn }: { onSignedIn: (m: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ enabled: boolean; label?: string } | null>(null);
  const [saml, setSaml] = useState<{ enabled: boolean; label?: string } | null>(null);

  useEffect(() => {
    api.get<{ enabled: boolean; label?: string }>("/oidc/info").then(setSso).catch(() => setSso(null));
    api.get<{ enabled: boolean; label?: string }>("/saml/info").then(setSaml).catch(() => setSaml(null));
    // the identity provider sends people back here with ?sso_error=... when sign-in fails
    const q = new URLSearchParams(location.search);
    const e = q.get("sso_error");
    if (e) {
      setError(`Single sign-on failed: ${e}`);
      history.replaceState(null, "", location.pathname);
    }
  }, []);

  const withPasskey = async () => {
    setBusy(true);
    setError(null);
    try {
      await passkeySignIn();
      onSignedIn(await api.get<Me>("/me"));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      onSignedIn(await api.post<Me>("/login", { username, password, totp: totp || null }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="center">
      <form className="card login" onSubmit={submit}>
        <h1 className="brand"><Mark size={30} />ZenTrust</h1>
        <p className="muted">Sign in to the controller.</p>
        <label>
          Username
          <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          Password
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label>
          Authenticator code
          <input inputMode="numeric" autoComplete="one-time-code" placeholder="leave blank on first sign-in" value={totp} onChange={(e) => setTotp(e.target.value)} />
        </label>
        <Err msg={error} />
        <button disabled={busy || !username || !password}>Sign in</button>
        <div className="or"><span>or</span></div>
        {sso?.enabled && (
          <a className="button secondary" href="/api/oidc/login">{sso.label || "Sign in with SSO"}</a>
        )}
        {saml?.enabled && (
          <a className="button secondary" href="/api/saml/login">{saml.label || "Sign in with SAML"}</a>
        )}
        {"credentials" in navigator && window.PublicKeyCredential && (
          <button type="button" className="secondary" disabled={busy} onClick={withPasskey}>Sign in with a passkey</button>
        )}
      </form>
    </div>
  );
}
