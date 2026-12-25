import { VerifyDevice } from "./Authentication";
import { RecordTable } from "../recordTable";
import { useState } from "react";
import { AccessRequest, api, Me, MfaRules, minutesText, Requestable, requestState, when } from "../api";
import { act, Badge, Err, Page, useLoad } from "../ui";

export default function MyAccess() {
  const options = useLoad(() => api.get<Requestable[]>("/me/requestable"));
  const mine = useLoad(() => api.get<AccessRequest[]>("/me/requests"));
  const [err, setErr] = useState<string | null>(null);
  const [rule, setRule] = useState<Requestable | null>(null);
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const [sent, setSent] = useState(false);
  const run = act(setErr, () => {
    mine.reload();
  });

  const ask = (r: Requestable) => {
    setRule(r);
    setMinutes(Math.min(60, r.max_minutes));
    setReason("");
    setSent(false);
  };

  return (
    <Page title="Request access">
      <VerifyDevice />
      <RecentMfa />
      <p className="muted">
        Some access opens only when you ask for it. Pick what you need, say why and for how long, and an administrator approves it. It
        closes by itself when the time is up.
      </p>
      <Err msg={options.error ?? mine.error ?? err} />
      {sent && <div className="ok">Request sent. You will see it below once it is decided.</div>}
      {rule && (
        <form
          className="card rule-editor"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              await api.post("/me/requests", { rule_id: rule.id, minutes, reason });
              setRule(null);
              setSent(true);
            });
          }}
        >
          <h3>{rule.name}</h3>
          <p className="muted small">{rule.dst.join(", ")} on {rule.ports.join(", ")}</p>
          <label>
            For how long (minutes, at most {rule.max_minutes})
            <input type="number" min={5} max={rule.max_minutes} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} />
          </label>
          <label>
            Why you need it
            <textarea value={reason} maxLength={500} placeholder="Ticket INC-1234: restore the reporting database" onChange={(e) => setReason(e.target.value)} />
          </label>
          <div className="row">
            <button disabled={!reason.trim() || minutes < 5 || minutes > rule.max_minutes}>Send request</button>
            <button type="button" className="ghost" onClick={() => setRule(null)}>Cancel</button>
          </div>
        </form>
      )}
      <h2>Available on request</h2>
      <RecordTable id="available-access" label="Available access">
        <thead><tr><th>Access</th><th>To</th><th>Longest</th><th /></tr></thead>
        <tbody>
          {(options.data ?? []).map((r) => (
            <tr key={r.id}>
              <td>{r.name}{r.status === "off_schedule" && <div className="muted small">outside its hours right now</div>}</td>
              <td>{r.dst.join(", ")} <span className="muted small">{r.ports.join(", ")}</span></td>
              <td>{r.max_minutes} min</td>
              <td className="row-actions"><button onClick={() => ask(r)}>Request</button></td>
            </tr>
          ))}
        </tbody>
      </RecordTable>
      {options.data && options.data.length === 0 && <p className="muted">Nothing you can request.</p>}
      <h2>Your requests</h2>
      <RecordTable id="my-requests" label="My requests">
        <thead><tr><th>Access</th><th>Asked</th><th>State</th><th /></tr></thead>
        <tbody>
          {(mine.data ?? []).map((r) => {
            const s = requestState(r);
            return (
              <tr key={r.id}>
                <td>{r.rule_name}<div className="muted small">{r.reason}</div></td>
                <td data-sort={r.created_at}>{when(r.created_at)} for {r.minutes} min</td>
                <td>
                  <Badge kind={s === "approved" ? "approved" : s === "pending" ? "pending" : "revoked"}>{s}</Badge>
                  {s === "approved" && r.expires_at && <div className="muted small">until {when(r.expires_at)}</div>}
                </td>
                <td className="row-actions">
                  {(s === "pending" || s === "approved") && (
                    <button className="ghost" onClick={() => run(() => api.post(`/me/requests/${r.id}/cancel`))}>
                      {s === "pending" ? "Withdraw" : "Done, close it"}
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </RecordTable>
    </Page>
  );
}

/** Access that needs recent MFA, and a way to verify again. */
function RecentMfa() {
  const mfa = useLoad(() => api.get<MfaRules>("/me/mfa-rules"));
  const me = useLoad(() => api.get<Me>("/me"));
  const [code, setCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const run = act(setErr, () => {
    setCode("");
    setDone(true);
    mfa.reload();
  });
  const rules = mfa.data?.rules ?? [];
  if (rules.length === 0) return null;
  const closed = rules.some((r) => r.open_until == null);
  return (
    <div className="card">
      <h2>Access that needs recent MFA</h2>
      <p className="muted small">
        {mfa.data?.mfa_at ? <>You last verified {when(mfa.data.mfa_at)}.</> : <>You have not verified yet.</>} Verify again to reopen access
        that has lapsed; it reaches your devices within seconds.
      </p>
      <Err msg={mfa.error ?? err} />
      {done && !err && <div className="ok">Verified. Your access is open again.</div>}
      <RecordTable id="mfa-access" label="Access needing MFA">
        <thead><tr><th>Access</th><th>To</th><th>Needs MFA within</th><th>State</th></tr></thead>
        <tbody>
          {rules.map((r) => (
            <tr key={r.id}>
              <td>{r.name}{r.requestable && <div className="muted small">also needs an approved request</div>}</td>
              <td>{r.dst.join(", ")} <span className="muted small">{r.ports.join(", ")}</span></td>
              <td>{minutesText(r.mfa_max_age_minutes)}</td>
              <td>
                {r.open_until != null ? (
                  <><Badge kind="approved">open</Badge><div className="muted small">until {when(r.open_until)}</div></>
                ) : (
                  <Badge kind="revoked">verify again</Badge>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </RecordTable>
      {me.data?.totp_enabled ? (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            setDone(false);
            run(() => api.post("/me/totp/verify", { code }));
          }}
        >
          <input
            aria-label="authenticator code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="123456"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
          />
          <button disabled={code.length !== 6}>{closed ? "Verify and reopen" : "Verify now"}</button>
        </form>
      ) : (
        <p className="muted small">Sign out and sign in again with your passkey or single sign-on to verify.</p>
      )}
    </div>
  );
}
