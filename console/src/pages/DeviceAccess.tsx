// How long a device keeps its access: shown wherever devices are, renewed here or by the device's user.
import { useState } from "react";
import { api, Device, when } from "../api";
import { until } from "../attention";
import { act, Badge, confirmAction, Err } from "../ui";

const WEEK = 7 * 86400;

/** Whether the device's access ends within a week. */
export const accessEndsSoon = (d: Device, now = Date.now() / 1000) =>
  d.state === "approved" && !d.access_ended && !!d.access_until && d.access_until - now <= WEEK;

/** When the access ends, in words. */
export const accessText = (d: Device) =>
  d.access_ended ? "Ended " + when(d.access_until) : d.access_until ? "Until " + when(d.access_until) : d.access_unlimited ? "Never ends" : "No end";

/** A badge for a device whose access has ended or is about to; nothing for any other. */
export function AccessBadge({ d }: { d: Device }) {
  if (d.access_ended) return <span title={"Ended " + when(d.access_until) + ". It reaches nothing until it is renewed."}><Badge kind="revoked">access ended</Badge></span>;
  if (accessEndsSoon(d)) return <span title={when(d.access_until)}><Badge kind="pending">access ends {until(d.access_until!)}</Badge></span>;
  return null;
}

/** The part of a device's settings about how long it keeps its access. */
export function AccessEnd({ d, canEdit, onChange }: { d: Device; canEdit: boolean; onChange: () => void }) {
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, onChange);
  const set = (unlimited: boolean) => run(() => api.put("/devices/" + d.id + "/access", { unlimited }));
  return <>
    <h3>Access</h3>
    <Err msg={err} />
    <p>{accessText(d)}. {d.access_ended ? "The device stays enrolled and reaches nothing until it is renewed."
      : d.access_until ? (d.user ?? "Its user") + " can renew it under My devices." : d.user ? "" : "Devices without a user, such as servers, have no end."}</p>
    {canEdit && d.state !== "revoked" && <div className="row wrap">
      {(d.access_until || d.access_unlimited) && <button onClick={() => set(false)}>{d.access_unlimited ? "Let it end again" : "Renew now"}</button>}
      {!d.access_unlimited && <button className="ghost" onClick={async () => {
        if (await confirmAction({ title: "Keep the access of " + d.name + " without an end?", body: "Nobody has to renew this device again. Use it for machines nobody signs in from.", action: "Never end" })) set(true);
      }}>Never end</button>}
      <span className="muted small">The time a renewal gives is set under <a href="/system?tab=signin&section=enrolment">Enrolling devices</a>.</span>
    </div>}
    {d.temporary && <p className="muted">Temporary: it is removed once it has been offline for an hour.</p>}
  </>;
}
