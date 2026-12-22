// Why a pair of devices is on the relay and what to change, and a test of its connection from both ends.
import { useEffect, useState } from "react";
import { api, PathTest, Paths } from "../api";
import { act, Badge, Err, Table } from "../ui";
import { RELAY_FIX, RELAY_REASON, rtt } from "../words";
import { Pair } from "./PathMap";

type Why = { device: string; reason: string };

/** What to change so that this pair connects directly. */
export function Advice({ pair, data, why }: { pair: Pair; data: Paths; why?: Why[] }) {
  const name = (id: string) => data.devices[id]?.name ?? id;
  const away = [pair.a, pair.b].filter((id) => !data.devices[id]?.online).map(name);
  const found = why ?? ([[pair.a, pair.a_side], [pair.b, pair.b_side]] as const).flatMap(([device, s]) => (s && !s.direct && s.relay_reason ? [{ device, reason: s.relay_reason }] : []));
  if (pair.state === "direct" && !found.length) return null;
  if (away.length) return <p className="caveat">{away.join(" and ")} {away.length > 1 ? "are" : "is"} offline. There is no connection until both devices are online.</p>;
  const strict = data.networks.filter((n) => pair.networks.includes(n.id) && n.policy === "relay_only");
  // the same reason at both ends is one thing to change
  const groups = [...new Set(found.map((f) => f.reason))].filter((r) => r !== "peer_offline").map((reason) => ({ reason, at: found.filter((f) => f.reason === reason).map((f) => name(f.device)) }));
  if (!groups.length) return pair.state === "unknown" ? <p className="caveat">Neither device reports its paths. A current client does.</p> : null;
  return (
    <section className="path-why" aria-label="What to change">
      <h3>Why it is relayed, and what to change</h3>
      <ul>{groups.map(({ reason, at }) => (
        <li key={reason}>
          <strong>{at.join(" and ")}: {RELAY_REASON[reason] ?? reason}.</strong>{" "}
          {RELAY_FIX[reason] ?? RELAY_FIX.unknown}
          {reason === "policy_relay_only" && strict.map((n) => <span key={n.id}> <a href={"/networks?id=" + n.id + "&tab=settings"}>Settings of {n.name}</a></span>)}
        </li>
      ))}</ul>
      <p className="caveat">A relayed connection is encrypted between the two devices in the same way. It is only slower.</p>
    </section>
  );
}

const VERDICT: Record<string, [badge: string, text: string, more: string]> = {
  direct: ["approved", "Direct", "Traffic goes straight between the two devices."],
  relay: ["pending", "Through the relay", "The devices reach each other, but not directly."],
  no_path: ["revoked", "No answer", "Neither device answered the other, directly or through the relay. Check that the client runs on both and restart it."],
  unclear: ["", "Not enough to say", "One device did not take part, so only part of the connection was tested."],
};
const PROGRESS: Record<string, string> = {
  running: "Testing…", offline: "Offline, so it took no part.", unsupported: "Its client is too old for this test. Update it.", no_answer: "Did not send a result.",
};
const KIND: Record<string, string> = { local: "On the local network", public: "At its public address", learned: "At an address seen before", unknown: "At another address" };

/** Starts the test and shows what each end found. */
export function ConnectionTest({ pair, data, canTest }: { pair: Pair; data: Paths; canTest: boolean }) {
  const [t, setTest] = useState<PathTest | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, () => {});
  useEffect(() => { setTest(null); setErr(null); }, [pair.a, pair.b]);
  useEffect(() => {
    if (!t?.running) return;
    const timer = setTimeout(() => api.get<PathTest>("/paths/tests/" + t.id).then(setTest, (e: Error) => { setErr(e.message); setTest(null); }), 1000);
    return () => clearTimeout(timer);
  }, [t]);
  const name = (id: string) => data.devices[id]?.name ?? id;
  const tally = (p: { sent: number; answered: number; rtt_us?: number }) => (p.sent ? p.answered + " of " + p.sent + " answered" + (p.answered ? ", " + rtt(p.rtt_us) : "") : "Not tried");
  const v = t?.verdict ? VERDICT[t.verdict] : null;
  const online = [pair.a, pair.b].some((id) => data.devices[id]?.online);
  const why = t && !t.running ? [t.a, t.b].flatMap((s) => (s.result && !s.result.direct && s.result.relay_reason ? [{ device: s.device, reason: s.result.relay_reason }] : [])) : [];
  // what the panel says already is not said twice
  const shown = new Set([[pair.a, pair.a_side], [pair.b, pair.b_side]].map(([d, s]) => d + ":" + (s as typeof pair.a_side)?.relay_reason));
  const news = why.some((w) => !shown.has(w.device + ":" + w.reason));
  const sides = t ? [t.a, t.b] : [];
  // the connection works and the rules allow ping, but the device's own system stays silent
  const silent = v && (t!.verdict === "direct" || t!.verdict === "relay")
    ? sides.flatMap((s, i) => (s.result?.ping?.sent && !s.result.ping.answered ? [{ from: name(s.device), to: name(sides[1 - i].device) }] : [])) : [];
  const kinds = [...new Set(sides.flatMap((s) => s.result?.addresses.map((a) => a.kind) ?? []))];
  if (!canTest && !t) return null;
  return (
    <section className="path-test" aria-label="Connection test">
      <div className="line">
        <div><h3>Test this connection</h3><small className="muted">Both devices try to reach each other for five seconds, directly, through the relay and by ping. Nothing is changed.</small></div>
        {canTest && <button disabled={!online || !!t?.running} onClick={() => run(async () => setTest(await api.post<PathTest>("/paths/tests", { a: pair.a, b: pair.b })))}>{t?.running ? "Testing…" : t ? "Test again" : "Test now"}</button>}
      </div>
      <Err msg={err} />
      {v && <div className="verdict" role="status"><Badge kind={v[0]}>{v[1]}</Badge><span>{v[2]}</span></div>}
      {t && !t.running && <Table>
        <thead><tr><th>Tried</th>{sides.map((s) => <th key={s.device}>From {name(s.device)}</th>)}</tr></thead>
        <tbody>
          <tr><td>Through the relay</td>{sides.map((s, i) => <td key={s.device}>{s.result ? tally(s.result.relay) + (s.result.relay.sent && !s.result.relay.answered && sides[1 - i].progress === "unsupported" ? " (its older client does not answer)" : "") : PROGRESS[s.progress] ?? s.progress}</td>)}</tr>
          {kinds.map((k) => <tr key={k}><td>{KIND[k] ?? KIND.unknown}</td>{sides.map((s) => {
            const tried = s.result?.addresses.filter((a) => a.kind === k) ?? [];
            return <td key={s.device}>{tried.length ? tried.map((a, i) => <div key={i}>{tally(a.probes)}</div>) : s.result ? "Not tried" : "—"}</td>;
          })}</tr>)}
          {!kinds.length && <tr><td>Directly</td>{sides.map((s) => <td key={s.device}>{s.result ? "Not tried" : "—"}</td>)}</tr>}
          {sides.some((s) => s.result?.ping) && <tr><td>Ping, answered by the other device itself</td>{sides.map((s) => {
            const ping = s.result?.ping;
            return <td key={s.device}>{!s.result ? "—" : !ping ? "Its client is too old to try" : ping.sent ? tally(ping) : "No rule allows it"}</td>;
          })}</tr>}
        </tbody>
      </Table>}
      {silent.map((x) => <p key={x.to} className="note warn"><strong>{x.to} does not answer ping from {x.from}.</strong> The connection works and the rules allow ping, so the cause is on {x.to} itself, usually its own firewall. Windows does not answer ping unless its firewall is told to.</p>)}
      {news && <Advice pair={pair} data={data} why={why} />}
    </section>
  );
}
