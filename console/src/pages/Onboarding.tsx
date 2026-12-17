import { FormEvent, useState } from "react";
import { api, Me } from "../api";
import { Err } from "../ui";

interface TotpStart {
  secret: string;
  uri: string;
  qr_svg: string;
}

export default function Onboarding({ me, onDone }: { me: Me; onDone: (m: Me) => void }) {
  const [error, setError] = useState<string | null>(null);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [start, setStart] = useState<TotpStart | null>(null);
  const [code, setCode] = useState("");

  const changePassword = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api.post("/me/password", { current, new: next });
      onDone(await api.get<Me>("/me"));
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const begin = async () => {
    try {
      setStart(await api.post<TotpStart>("/me/totp/begin"));
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    try {
      onDone(await api.post<Me>("/me/totp/confirm", { code }));
    } catch (err) {
      setError((err as Error).message);
    }
  };

  if (me.password_reset && (me.mfa_ok || !me.totp_enabled)) {
    return (
      <div className="center">
        <form className="card login" onSubmit={changePassword}>
          <h1>Choose a password</h1>
          <p className="muted">Your administrator gave you a temporary password. Pick your own: at least {me.min_password_length} characters, not containing your username.</p>
          <label>
            Temporary password
            <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
          </label>
          <label>
            New password
            <input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
          </label>
          <Err msg={error} />
          <button disabled={!current || next.length < me.min_password_length}>Save password</button>
        </form>
      </div>
    );
  }

  const verify = async (e: FormEvent) => {
    e.preventDefault();
    try {
      onDone(await api.post<Me>("/me/totp/verify", { code }));
    } catch (err) {
      setError((err as Error).message);
    }
  };

  if (me.totp_enabled && !me.mfa_ok) {
    return (
      <div className="center">
        <form className="card login" onSubmit={verify}>
          <h1>Authenticator code</h1>
          <p className="muted">Enter the six digits from your authenticator app to finish signing in.</p>
          <label>
            Code
            <input autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
          <Err msg={error} />
          <button disabled={code.length !== 6}>Continue</button>
        </form>
      </div>
    );
  }

  const qr = start ? `data:image/svg+xml;base64,${btoa(start.qr_svg)}` : null;
  return (
    <div className="center">
      <div className="card login">
        <h1>Set up your authenticator</h1>
        <p className="muted">ZenTrust needs a second factor. Scan the code with an authenticator app, then enter the six digits it shows.</p>
        {!start && <button onClick={begin}>Show code</button>}
        {start && (
          <form onSubmit={confirm}>
            {qr && <img className="qr" src={qr} alt="QR code for your authenticator app" />}
            <p className="muted">Or enter this key by hand:</p>
            <code className="copy">{start.secret}</code>
            <label>
              Code from the app
              <input autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
            </label>
            <button disabled={code.length !== 6}>Confirm</button>
          </form>
        )}
        <Err msg={error} />
      </div>
    </div>
  );
}
