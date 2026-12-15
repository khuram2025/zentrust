import { FormEvent, useState } from "react";
import { api, Me } from "../api";
import { Err } from "../ui";

export default function Login({ onSignedIn }: { onSignedIn: (m: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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
        <h1>ZenTrust</h1>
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
      </form>
    </div>
  );
}
