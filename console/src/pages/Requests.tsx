import { useState } from "react";
import { AccessRequest, api, Me, requestState, when } from "../api";
import { act, Badge, confirmAction, Err, Page, useLoad, Empty, Table } from "../ui";

const KIND: Record<string, string> = {
  pending: "pending",
  approved: "approved",
  ended: "revoked",
  denied: "revoked",
  cancelled: "revoked",
  revoked: "revoked",
};

export default function Requests({ me, canDecide }: { me: Me; canDecide: boolean }) {
  const [state, setState] = useState("");
  const { data, error, reload } = useLoad(() => api.get<AccessRequest[]>(`/requests${state ? `?state=${state}` : ""}`), [state]);
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, reload);
  return (
    <Page
      title="Access requests"
      actions={
        <select value={state} onChange={(e) => setState(e.target.value)} aria-label="show">
          <option value="">All</option>
          <option value="pending">Waiting</option>
          <option value="approved">Approved</option>
          <option value="denied">Denied</option>
        </select>
      }
    >
      <p className="muted">
        Users ask for access that a rule marks as just in time. Approved access opens at once and closes by itself when its time runs
        out, even on devices that lose the controller. Nobody approves their own request.
      </p>
      <Err msg={error ?? err} />
      {!!data?.length && <Table>
        <thead><tr><th>Who</th><th>Rule</th><th>Reason</th><th>For</th><th>State</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((r) => {
            const s = requestState(r);
            return (
              <tr key={r.id}>
                <td>{r.username}<div className="muted small">{when(r.created_at)}</div></td>
                <td>{r.rule_name}</td>
                <td className="reason">{r.reason}</td>
                <td>{r.minutes} min</td>
                <td>
                  <Badge kind={KIND[s] ?? "sel"}>{s}</Badge>
                  {r.decided_by && <div className="muted small">by {r.decided_by}</div>}
                  {s === "approved" && r.expires_at && <div className="muted small">until {when(r.expires_at)}</div>}
                </td>
                <td className="row-actions">
                  {canDecide && s === "pending" && r.user_id !== me.id && (
                    <>
                      <button onClick={() => run(() => api.post(`/requests/${r.id}/approve`))}>Approve</button>
                      <button className="danger" onClick={() => run(() => api.post(`/requests/${r.id}/deny`))}>Deny</button>
                    </>
                  )}
                  {canDecide && s === "approved" && (
                    <button className="danger" onClick={() => confirmAction({ title: "End this access now?", body: "The access granted by this request ends immediately.", action: "End access", danger: true })
                      .then(async (ok) => ok && run(() => api.post(`/requests/${r.id}/revoke`)))}>End now</button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </Table>}
      {data && data.length === 0 && <Empty title={state ? "No requests in this state" : "No access requests yet"}>When a firewall rule allows access on request, users ask for it under Request access, and their requests wait here for a decision.</Empty>}
    </Page>
  );
}
