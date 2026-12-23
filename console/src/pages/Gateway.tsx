// The appliance's own gateway: its Ethernet ports and the routes it publishes, as one saved configuration.
import { useEffect, useState } from "react";
import { api, ApiError, Device } from "../api";
import { confirmAction, Err, isPending } from "../ui";
import Interfaces from "./Interfaces";

export type Port = { name: string; mac: string; address: string; mode?: "dhcp" | "static"; enabled?: boolean };
export type Route = { interface: string; prefix: string; via: string; network?: string; mode?: "nat" | "routed" };
export type Config = { ports: Port[]; routes: Route[]; drafts?: Route[] };
export type Link = { name: string; mac: string; addresses: string[]; up: boolean; enabled: boolean; mtu: number; role: string; mode: "dhcp" | "static" | "none"; primary: boolean; gateway: string };
export type Snapshot = {
  overlay?: string; config: Config; revision: string; time: number; interfaces: Link[];
  table: (Route & { scope: string; source: string; metric: number })[];
  truncated: boolean; device?: string; standalone: boolean; state: string;
};
export type Maintenance = {
  state: string; message?: string; gateway?: Snapshot;
  managed?: { trial?: { until: number }; static?: { dns: string } }; directory?: { address: string };
};
export type Network = { id: string; name: string; pool?: string };
const endpoint = "/v1/appliance/maintenance";
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

/**
 * The appliance gateway's live state and the changes an owner can make to it. `enabled` is off for everyone
 * else: only owners may read it. The state refreshes by itself.
 */
export function useGateway(enabled: boolean, savedText = "Saved.") {
  const [data, set] = useState<Maintenance>();
  const [devices, setDevices] = useState<Device[]>([]);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [error, fail] = useState("");
  const [note, notify] = useState("");
  const [saving, setSaving] = useState(false);
  const [tick, again] = useState(0);
  const g = data?.gateway;
  const pending = data?.state === "busy";
  const stale = !g || Math.abs(Date.now() / 1000 - g.time) > 45;
  const locked = saving || pending || !!error || stale || !g?.standalone || !g.interfaces.some((n) => n.primary);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    let timer: number;
    async function read() {
      try {
        const [m, d, n] = await Promise.all([api.get<Maintenance>(endpoint), api.get<Device[]>("/devices"), api.get<Network[]>("/networks")]);
        if (!live) return;
        set(m); setDevices(d); setNetworks(n); fail("");
        timer = window.setTimeout(read, m.state === "busy" ? 1200 : 6000);
      } catch {
        if (!live) return;
        fail("The appliance's interfaces cannot be read. Check your owner session and the appliance connection.");
        timer = window.setTimeout(read, 10000);
      }
    }
    read();
    return () => { live = false; clearTimeout(timer); };
  }, [enabled, tick]);
  const reload = () => again((n) => n + 1);

  /** Saves a whole configuration and waits until the appliance has taken it. True once it has. */
  async function save(config: Config, summary: string, draftOnly = false): Promise<boolean> {
    const comparable = (c: Config) => JSON.stringify(c, ["ports", "routes", "drafts", "name", "mac", "address", "mode", "enabled", "interface", "prefix", "via", "network"]);
    if (g && comparable(g.config) === comparable(config)) { notify("No changes to save."); return false; }
    if (!g || locked || (!draftOnly && !(await confirmAction({ title: summary, body: "The gateway will restart. Active routed connections may briefly pause. Management stays separate.", action: "Apply" })))) return false;
    setSaving(true); fail(""); notify("");
    try {
      const result = await api.post(endpoint, { action: "configure-gateway", release: g.revision, routing: config });
      if (isPending(result)) {
        notify("Waiting for another owner in Policy → Pending changes. The live gateway has not changed.");
        return false;
      }
      for (let i = 0; i < 42; i++) {
        await pause(1100);
        const m = await api.get<Maintenance>(endpoint);
        if (m.state === "failed") { notify(m.message || "Change rejected."); return false; }
        if (m.state === "ready" && i > 3 && m.gateway?.revision === g.revision) { notify(m.message || "Settings unchanged."); return false; }
        if (m.state === "ready" && m.gateway && m.gateway.revision !== g.revision) { set(m); notify(savedText); return true; }
      }
      notify("Still waiting for the appliance. Wait for the saved configuration to show before making another change.");
    } catch (e) {
      notify(e instanceof ApiError ? e.message : "Could not confirm this change. Check the saved configuration before trying again.");
    } finally {
      setSaving(false); reload();
    }
    return false;
  }

  /** Runs one management address action and waits for the appliance to come back. */
  async function manage(action: string, profile?: object): Promise<boolean> {
    if (saving || pending || (action === "static-trial" && locked)) return false;
    setSaving(true); fail(""); notify("");
    try {
      await api.post(endpoint, { action, profile });
      notify("Waiting for the management connection…");
      for (let i = 0; i < 32; i++) {
        await pause(1300);
        try {
          const m = await api.get<Maintenance>(endpoint);
          if (m.state === "busy") continue;
          set(m); notify(m.message || "Check management access.");
          return m.state === "ready";
        } catch { continue; }
      }
      notify("Reconnect to check management access. Unconfirmed changes expire after 90 seconds.");
      return true;
    } catch {
      notify("Unable to apply settings. Check the address and your owner session.");
      return false;
    } finally {
      setSaving(false); reload();
    }
  }
  return { data, g, devices, networks, device: devices.find((d) => d.id === g?.device), error, note, notify, busy: saving || pending, stale, locked, save, manage };
}
export type GatewayState = ReturnType<typeof useGateway>;

/** Ports a new route can leave through: enabled, connected, with an address, and not the management port. */
export const routePorts = (g?: Snapshot) => g?.interfaces.filter((n) => !n.primary && n.enabled && n.up && n.addresses.length && (
  (n.role === "Gateway" && g.config.ports.some((p) => p.name === n.name && p.mac === n.mac && p.enabled !== false)) ||
  (n.role === "Available" && n.mode === "dhcp" && !g.config.ports.some((p) => p.name === n.name))
)) ?? [];

/** The Interfaces part of the Appliance page. Nothing shows on a controller without appliance services. */
export function InterfacesPanel() {
  const gw = useGateway(true, "Interface saved. Link status refreshes automatically.");
  if (!gw.g || !gw.data) return <Err msg={gw.error || null} />;
  return <>
    <Err msg={gw.error || null} />
    <Interfaces data={gw.data} gateway={gw.g} locked={gw.locked} busy={gw.busy} save={gw.save} manage={gw.manage}
      message={gw.stale ? "The interface list is out of date. Changes are paused until the next scan." : gw.note} />
  </>;
}
