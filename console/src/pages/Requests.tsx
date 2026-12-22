import { useState } from "react";
import { AccessRequest, api, Me, requestState, when } from "../api";
import { useLive } from "../live";
import { usePending } from "../pending";
import { DataTable } from "../table";
import { act, Badge, confirmAction, Err, Page, useLoad, Empty } from "../ui";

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
  const pending = usePending();
  const run = act(setErr, () => { reload(); pending.reload(); });
  useLive(["approval_pending"], reload);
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
      {data && <DataTable id="requests" label="Access requests" rows={data} rowKey={(r) => r.id}
        search={data.length > 5 ? { label: "Search requests", text: (r) => [r.username, r.rule_name, r.reason].join(" ") } : undefined}
        columns={[
          { id: "who", label: "Who", fixed: true, sort: (r) => r.username, cell: (r) => r.username },
          { id: "rule", label: "Rule", sort: (r) => r.rule_name, cell: (r) => r.rule_name },
          { id: "reason", label: "Reason", cell: (r) => <div className="reason">{r.reason}</div> },
          { id: "minutes", label: "For", num: true, sort: (r) => r.minutes, cell: (r) => r.minutes + " min" },
          { id: "asked", label: "Asked", sort: (r) => r.created_at, cell: (r) => when(r.created_at) },
          { id: "state", label: "State", sort: requestState, cell: (r) => {
            const s = requestState(r);
            return <>
              <Badge kind={KIND[s] ?? "sel"}>{s}</Badge>
              {r.decided_by && <span className="muted small">by {r.decided_by}</span>}
              {s === "approved" && r.expires_at && <div className="muted small">until {when(r.expires_at)}</div>}
            </>;
          } },
        ]}
        actions={(r) => {
          const s = requestState(r);
          return canDecide && <>
            {s === "pending" && r.user_id !== me.id && <>
              <button onClick={() => run(() => api.post(`/requests/${r.id}/approve`))}>Approve</button>
              <button className="danger" onClick={() => run(() => api.post(`/requests/${r.id}/deny`))}>Deny</button>
            </>}
            {s === "approved" && <button className="danger" onClick={() => confirmAction({ title: "End this access now?", body: "The access granted by this request ends immediately.", action: "End access", danger: true })
              .then(async (ok) => ok && run(() => api.post(`/requests/${r.id}/revoke`)))}>End now</button>}
          </>;
        }}
        empty={<Empty title={state ? "No requests in this state" : "No access requests yet"}>When a firewall rule allows access on request, users ask for it under Request access, and their requests wait here for a decision.</Empty>} />}
    </Page>
  );
}
