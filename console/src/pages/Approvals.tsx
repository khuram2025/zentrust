// Devices, Approvals: everything that waits for an administrator before a device gets anywhere: new devices,
// routes gateways offer, and enrolled devices asking to join a network.
import { ReactNode, useState } from "react";
import { api, Device, RouteApproval, Settings, when } from "../api";
import { useLive } from "../live";
import { usePending } from "../pending";
import { DataTable } from "../table";
import { act, Badge, confirmAction, Empty, Err, isPending, Page, PendingNote, useLoad } from "../ui";
import { ago } from "../words";

type Net = { id: string; name: string; waiting: number };
type Join = { network: string; name: string; device: string; since: number };
type Row = {
  id: string; kind: "Device" | "Route" | "Join request"; name: string; about: ReactNode; text: string; since: number | null;
  blocked?: string | null; approve?: () => Promise<unknown>; decline?: { ask: Parameters<typeof confirmAction>[0]; run: () => Promise<unknown> };
};

/** The join requests of every network that has one. */
async function joins(): Promise<Join[]> {
  const nets = (await api.get<Net[]>("/networks")).filter((n) => n.waiting > 0);
  const lists = await Promise.all(nets.map((n) => api.get<{ members: { device_id: string; requested_at: number; approved: boolean }[] }>("/networks/" + n.id)
    .then((d) => d.members.filter((m) => !m.approved).map((m) => ({ network: n.id, name: n.name, device: m.device_id, since: m.requested_at })))));
  return lists.flat();
}

export default function Approvals({ canDevices, canRoutes, canMembers }: { canDevices: boolean; canRoutes: boolean; canMembers: boolean }) {
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const routes = useLoad(() => api.get<{ items: RouteApproval[] }>("/route-approvals"));
  const members = useLoad(joins);
  const settings = useLoad(() => api.get<Settings>("/settings"));
  const pending = usePending();
  const [err, setErr] = useState<string | null>(null);
  const [second, setSecond] = useState(false);
  const [busy, setBusy] = useState("");
  const reload = () => { devices.reload(); routes.reload(); members.reload(); pending.reload(); };
  useLive(["approval_pending", "network_changed", "policy_changed"], reload);
  const run = act(setErr, (r) => { setSecond(isPending(r)); reload(); });
  const go = async (r: Row, f: () => Promise<unknown>) => { setBusy(r.id); await run(f); setBusy(""); };

  const device = (id: string) => devices.data?.find((d) => d.id === id);
  const link = (id: string, tab = "") => <a href={"/devices?device=" + id + tab}>{device(id)?.name ?? id}</a>;
  const rows: Row[] = [
    ...(devices.data ?? []).filter((d) => d.state === "pending").map((d): Row => ({
      id: "device:" + d.id, kind: "Device", name: d.name, since: d.created_at, text: [d.os, d.user, d.ip].join(" "),
      about: <>{link(d.id)}<div className="muted small">{d.os}{d.user && " · " + d.user}{" · " + d.ip}</div></>,
      ...(canDevices ? { approve: () => api.post("/devices/" + d.id + "/approve"), decline: {
        ask: { title: "Decline " + d.name + "?", body: "The device is revoked and gets no access. It can be removed from the list later.", action: "Decline device", danger: true },
        run: () => api.post("/devices/" + d.id + "/revoke"),
      } } : {}),
    })),
    ...(members.data ?? []).map((m): Row => ({
      id: "join:" + m.network + m.device, kind: "Join request", name: device(m.device)?.name ?? m.device, since: m.since, text: m.name,
      about: <>{link(m.device)} <span className="muted">asks to join</span> <a href={"/networks?id=" + m.network + "&tab=members"}>{m.name}</a></>,
      blocked: device(m.device)?.state === "pending" ? "Approve the device first" : null,
      ...(canMembers ? { approve: () => api.put("/networks/" + m.network + "/members/" + m.device, {}), decline: {
        ask: { title: "Decline the request?", body: (device(m.device)?.name ?? m.device) + " does not join " + m.name + ". It can ask again.", action: "Decline request", danger: true },
        run: () => api.del("/networks/" + m.network + "/members/" + m.device),
      } } : {}),
    })),
    ...(routes.data?.items ?? []).map((r): Row => ({
      id: "route:" + r.gateway + r.destination, kind: "Route", name: r.destination, since: null, text: [r.gateway_name, r.network_name].join(" "),
      about: <><a href={"/routing?q=" + encodeURIComponent(r.destination)}>{r.kind === "exit" ? "Internet exit" : r.destination}</a> <span className="muted">through</span> {link(r.gateway, "&tab=access")}
        <div className="muted small">{r.network_name ? r.network_name + " only" : "All networks"}{!r.gateway_online && " · gateway offline"}{r.two_person && " · requires a second reviewer"}</div>
        {r.overlaps.map((o) => <div key={o} className="muted small">{o}</div>)}</>,
      blocked: r.blocked,
      ...(canRoutes ? { approve: () => api.post("/route-approvals/approve", { gateway: r.gateway, prefix: r.destination }), decline: {
        ask: { title: "Decline " + r.destination + " from " + r.gateway_name + "?", body: "The route stays in the list as declined. The gateway keeps offering it; approving it later is still possible.", action: "Decline route", danger: true },
        run: () => api.post("/route-approvals/reject", { gateway: r.gateway, prefix: r.destination }),
      } } : {}),
    })),
  ];
  const loaded = devices.data && routes.data && members.data;
  return (
    <Page title="Approvals" description="New devices, routes that gateways offer, and devices asking to join a network.">
      <Err msg={err ?? devices.error ?? routes.error ?? members.error} />
      <PendingNote show={second} />
      {settings.data && !settings.data.require_device_approval && <p className="note warn" role="note">
        Devices that users enroll are approved without asking. <a href="/system?tab=signin&section=enrolment">Turn on device approval</a> to have them wait here.</p>}
      {loaded && <DataTable id="approvals" label="Approvals" rows={rows} rowKey={(r) => r.id}
        columns={[
          { id: "what", label: "What waits", cell: (r) => <>{r.about}{r.blocked && <div className="bad small">{r.blocked}</div>}</>, sort: (r) => r.name, fixed: true },
          { id: "kind", label: "Kind", cell: (r) => <Badge kind="sel">{r.kind}</Badge>, sort: (r) => r.kind },
          { id: "since", label: "Waiting since", cell: (r) => (r.since ? <span title={when(r.since)}>{ago(r.since)}</span> : ""), sort: (r) => r.since },
        ]}
        search={rows.length > 5 ? { label: "Search approvals", text: (r) => r.kind + " " + r.name + " " + r.text } : undefined}
        actions={(r) => <>
          {r.approve && <button disabled={!!r.blocked || busy === r.id} onClick={() => go(r, r.approve!)}>Approve</button>}
          {r.decline && <button className="ghost" disabled={busy === r.id} onClick={async () => { if (await confirmAction(r.decline!.ask)) go(r, r.decline!.run); }}>Decline</button>}
        </>}
        empty={<Empty title="Nothing waits for approval">A new device, a subnet a gateway offers, or a device asking to join a network shows here with a button to approve or decline it.</Empty>} />}
    </Page>
  );
}
