import { Fragment, useState } from "react";
import { api, ChangeRequest, Me, when } from "../api";
import { usePending } from "../pending";
import { act, Badge, Err, Page, useLoad, Empty, Table } from "../ui";

const OPS: Record<string, string> = {
  rule_create: "New firewall rule",
  rule_update: "Change firewall rule",
  rule_delete: "Delete firewall rule",
  check_create: "New health check",
  check_update: "Change health check",
  check_delete: "Delete health check",
  approval_off: "Turn off two-person approval",
};

const STATE_KIND: Record<ChangeRequest["state"], string> = {
  pending: "pending",
  approved: "approved",
  rejected: "revoked",
  cancelled: "revoked",
  failed: "revoked",
  expired: "revoked",
};

/** What the change proposes, without its bookkeeping fields. */
function proposed(c: ChangeRequest): unknown {
  const { op: _op, id: _id, ...rest } = c.change;
  if ("rule" in rest) return rest.rule;
  if ("check" in rest) return rest.check;
  return Object.keys(rest).length ? rest : null;
}

function name(c: ChangeRequest): string {
  const p = proposed(c) as { name?: string } | null;
  const b = c.before as { name?: string } | null;
  return p?.name ?? b?.name ?? (c.change.name as string | undefined) ?? "";
}

export default function Changes({ me, canDecide }: { me: Me; canDecide: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<ChangeRequest[]>("/changes"));
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const waiting = usePending();
  const run = act(setErr, () => {
    setNote("");
    reload();
    waiting.reload();
  });
  const rows = data ?? [];
  return (
    <Page title="Pending changes">
      <p className="muted">
        With two-person approval on (System, Advanced), changes to firewall rules and health checks wait here until a second owner or policy admin
        approves them. Nobody approves their own change. A change to something that has changed since it was asked for cannot be
        approved, so what you approve is what you see.
      </p>
      <Err msg={error ?? err} />
      {!!rows.length && <Table>
        <thead><tr><th>Change</th><th>Asked by</th><th>State</th><th /></tr></thead>
        <tbody>
          {rows.map((c) => (
            <Fragment key={c.id}>
              <tr>
                <td>
                  <button className="link" onClick={() => setOpen(open === c.id ? null : c.id)}>{OPS[c.change.op] ?? c.change.op}</button>{" "}
                  <span className="muted">{name(c)}</span>
                </td>
                <td>
                  {c.requested_by}
                  {c.requested_via && <span className="muted small"> (token {c.requested_via})</span>}
                  <div className="muted small">{when(c.created_at)}</div>
                </td>
                <td>
                  <Badge kind={STATE_KIND[c.state]}>{c.state}</Badge>
                  {c.decided_by && <div className="muted small">by {c.decided_by} {c.decided_at ? when(c.decided_at) : ""}</div>}
                  {c.note && <div className="muted small">{c.note}</div>}
                  {c.state === "pending" && <div className="muted small">lapses {when(c.expires_at)}</div>}
                </td>
                <td className="row-actions">
                  {c.state === "pending" && canDecide && c.requested_by !== me.username && (
                    <>
                      <button onClick={() => run(() => api.post(`/changes/${c.id}/approve`, { note }))}>Approve</button>
                      <button className="danger" onClick={() => run(() => api.post(`/changes/${c.id}/reject`, { note }))}>Reject</button>
                    </>
                  )}
                  {c.state === "pending" && c.requested_by === me.username && (
                    <button className="ghost" onClick={() => run(() => api.post(`/changes/${c.id}/cancel`))}>Withdraw</button>
                  )}
                </td>
              </tr>
              {open === c.id && (
                <tr>
                  <td colSpan={4}>
                    <div className="grid2">
                      <div>
                        <div className="muted small">Now</div>
                        <pre className="small">{c.before ? JSON.stringify(c.before, null, 2) : "(nothing: this is new)"}</pre>
                      </div>
                      <div>
                        <div className="muted small">After the change</div>
                        <pre className="small">{c.change.op.endsWith("_delete") ? "(deleted)" : JSON.stringify(proposed(c), null, 2)}</pre>
                      </div>
                    </div>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </Table>}
      {canDecide && rows.some((c) => c.state === "pending") && (
        <label>
          Note with your decision (optional)
          <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
        </label>
      )}
      {data && rows.length === 0 && <Empty title="Nothing waits for approval">With two-person approval on, each change to a firewall rule or health check waits here for a second administrator.</Empty>}
    </Page>
  );
}
