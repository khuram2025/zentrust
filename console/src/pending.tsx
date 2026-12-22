// What waits for an administrator, counted once for the menu and the tabs.
import { createContext, ReactNode, useContext, useEffect } from "react";
import { api } from "./api";
import { useLive } from "./live";
import { useLocation } from "./nav";
import { useLoad } from "./ui";

/** `changes` is null while two-person approval is off and no change waits. */
export type Pending = { devices: number; members: number; requests: number; routes: number; changes: number | null };
type Shared = { counts: Pending | null; reload: () => void };
const Context = createContext<Shared>({ counts: null, reload: () => {} });
export const usePending = () => useContext(Context);

/** New devices, routes and join requests: what the Approvals tab lists. */
export const approvals = (p: Pending | null) => (p ? p.devices + p.members + p.routes : 0);

/** Keeps the counts for everything inside it; `on` for a session that may read them. */
export function PendingCounts({ on, children }: { on: boolean; children: ReactNode }) {
  const { pathname } = useLocation();
  const { data, reload } = useLoad<Pending | null>(() => (on ? api.get<Pending>("/pending") : Promise.resolve(null)), [on, pathname]);
  useLive(["approval_pending"], reload);
  // changes for a second administrator have no event of their own
  useEffect(() => {
    if (!on) return;
    const t = window.setInterval(() => { if (!document.hidden) reload(); }, 30000);
    return () => window.clearInterval(t);
  }, [on, reload]);
  return <Context.Provider value={{ counts: data, reload }}>{children}</Context.Provider>;
}

/** A count of things to act on; nothing for none. */
export const Count = ({ n }: { n: number }) => (n > 0 ? <small className="count" aria-label={n + " waiting"}>{n > 99 ? "99+" : n}</small> : null);
