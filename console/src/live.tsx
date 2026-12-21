// One shared stream of live updates from the controller (/api/events) for every page that shows live state.
// Events carry only ids and counts: a page refetches what it shows. While the stream is down, pages fall
// back to polling, and the console says so instead of calling stale data live.
import { useEffect, useRef, useState } from "react";

export type LiveState = "off" | "connecting" | "live" | "reconnecting" | "polling";
export type LiveEvent =
  | "device_online" | "device_offline" | "path_changed" | "policy_changed" | "health_changed"
  | "approval_pending" | "snapshot_invalidated";

type Listener = { kinds: LiveEvent[]; fire: (kind: LiveEvent, data: unknown) => void };

const listeners = new Set<Listener>();
const watchers = new Set<(s: LiveState) => void>();
let state: LiveState = "off";
let source: EventSource | null = null;
let retry: number | undefined;
let failures = 0;
let enabled = false;

/** After this many failed attempts in a row the console says it polls; it keeps trying in the background. */
const GIVE_UP = 3;

function set(next: LiveState) {
  if (state === next) return;
  state = next;
  watchers.forEach((w) => w(next));
}

function emit(kind: LiveEvent, data: unknown) {
  listeners.forEach((l) => l.kinds.includes(kind) && l.fire(kind, data));
}

function connect() {
  window.clearTimeout(retry);
  retry = undefined;
  if (!enabled || source || typeof EventSource === "undefined") {
    if (typeof EventSource === "undefined") set("polling");
    return;
  }
  set(failures ? (failures >= GIVE_UP ? "polling" : "reconnecting") : "connecting");
  const es = new EventSource("/api/events", { withCredentials: true });
  source = es;
  es.addEventListener("hello", () => {
    // anything may have changed while the stream was down: every page refetches once
    if (failures) listeners.forEach((l) => l.fire("snapshot_invalidated", null));
    failures = 0;
    set("live");
  });
  for (const kind of ["device_online", "device_offline", "path_changed", "policy_changed", "health_changed",
    "approval_pending", "snapshot_invalidated"] as LiveEvent[])
    es.addEventListener(kind, (e) => {
      let data: unknown = null;
      try { data = JSON.parse((e as MessageEvent).data); } catch { /* ids only; a page refetches anyway */ }
      emit(kind, data);
    });
  // too far behind: refetch everything
  es.addEventListener("resync", () => listeners.forEach((l) => l.fire("snapshot_invalidated", null)));
  es.onerror = () => {
    // The stream ends every few minutes by design and on any failure; reconnect ourselves with a growing
    // delay, so a refused stream (signed out, too many streams) does not retry in a tight loop.
    es.close();
    if (source === es) source = null;
    if (!enabled) return;
    failures++;
    set(failures >= GIVE_UP ? "polling" : "reconnecting");
    const delay = Math.min(30, 2 ** Math.min(failures - 1, 5)) * 1000;
    retry = window.setTimeout(connect, delay);
  };
}

/** Starts the stream for a signed-in administrator. */
export function startLive() {
  enabled = true;
  failures = 0;
  connect();
}

/** Ends the stream, at sign-out. */
export function stopLive() {
  enabled = false;
  window.clearTimeout(retry);
  retry = undefined;
  source?.close();
  source = null;
  failures = 0;
  set("off");
}

/** The stream's state, for the indicator. */
export function useLiveState(): LiveState {
  const [s, setS] = useState(state);
  useEffect(() => {
    watchers.add(setS);
    setS(state);
    return () => { watchers.delete(setS); };
  }, []);
  return s;
}

/**
 * Calls `refresh` when one of `kinds` arrives (at most once per `settle` ms), and every `poll` ms while the
 * stream is not live. `refresh` may change between renders; the latest one runs.
 */
export function useLive(kinds: LiveEvent[], refresh: () => void, poll = 15000, settle = 400) {
  const latest = useRef(refresh);
  latest.current = refresh;
  const live = useLiveState() === "live";
  const key = kinds.join();
  useEffect(() => {
    let timer: number | undefined;
    const l: Listener = {
      kinds: [...kinds, "snapshot_invalidated"],
      fire: () => {
        if (timer !== undefined) return;
        timer = window.setTimeout(() => { timer = undefined; latest.current(); }, settle);
      },
    };
    listeners.add(l);
    return () => { listeners.delete(l); window.clearTimeout(timer); };
  }, [key, settle]);
  useEffect(() => {
    if (live || !poll) return;
    const t = window.setInterval(() => { if (!document.hidden) latest.current(); }, poll);
    return () => window.clearInterval(t);
  }, [live, poll]);
  return live;
}

const TEXT: Record<LiveState, [string, string]> = {
  off: ["", ""],
  connecting: ["Connecting", "Connecting to live updates."],
  live: ["Live", "Pages update as the controller reports changes."],
  reconnecting: ["Reconnecting", "Live updates paused; reconnecting. What you see may be out of date."],
  polling: ["Not live", "Live updates are unavailable; pages refresh on a timer and may be a few seconds behind."],
};

/** The small live or reconnecting state in the top bar. */
export function LiveIndicator() {
  const s = useLiveState();
  if (s === "off") return null;
  return (
    <span className={"live-state " + s} role="status" aria-live="polite" title={TEXT[s][1]}>
      <i aria-hidden="true" />{TEXT[s][0]}
    </span>
  );
}
