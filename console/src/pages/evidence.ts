import type { AuditEntry, Device } from "../api";

export type InventorySummary = { collected_at: number; software: { version: string }[] };

export function inventorySummary(report: InventorySummary | null, now = Date.now() / 1000) {
  if (!report) return { label: "No report", fresh: false };
  const age = now - report.collected_at;
  if (!report.collected_at || !Number.isFinite(age) || age < -300)
    return { label: "Time unknown", fresh: false };
  if (age >= 7200) return { label: "Stale report", fresh: false };
  const n = report.software.length;
  return { label: n ? n + " reported" : "No entries reported", fresh: true };
}

export type Answer = { heading: string; detail: string; links: [string, string][] };

// The classifier chooses a topic. Only the operator selects a device.
// Scope, links and evidence come from the console and a read client.
export async function lookup(
  intent: string, device: string, api: { get<T>(url: string): Promise<T> }, when: (at: number) => string,
): Promise<Answer> {
  if (intent === "E") {
    const [latest] = await api.get<AuditEntry[]>("/audit?limit=1");
    return { heading: "Controller history", detail: latest
      ? "Latest event #" + latest.seq + " · " + latest.action + " · " + when(latest.at)
      : "No events returned.", links: [["Activity", "/monitor?tab=activity"]] };
  }
  if (intent === "F") return { heading: "Review a proposed change",
    detail: "Test access against current rules and review pending changes separately. No simulation has run.",
    links: [["Test access", "/policy?tab=test"], ["Pending changes", "/policy?tab=changes"]] };
  if (!["A","B","C","D"].includes(intent)) return {
    heading: "Choose a topic", detail: "Try a question about access, inventory, routes, health or recent activity.",
    links: [["Policy", "/policy"], ["Routing", "/routing"], ["Activity", "/monitor?tab=activity"]] };
  const rows = await api.get<Device[]>("/devices");
  const d = rows.find(row => row.id === device);
  if (device && !d) throw new Error("This device is no longer listed. Refresh and select another device.");
  const path = "/devices?device=" + encodeURIComponent(device) + "&tab=";
  const scope = d ? d.name + " · " + (d.online ? "Online" : "Offline") : rows.length + " devices";
  if (intent === "B") {
    if (!d) return { heading: "Windows inventory", detail: "Select a Windows device and ask again to inspect its last report.",
      links: [["Devices", "/devices"]] };
    if (!/windows/i.test(d.os)) return { heading: scope, detail: "Application inventory is available on Windows only.",
      links: [["Device health", path + "health"]] };
    const inv = await api.get<InventorySummary | null>("/devices/" + encodeURIComponent(device) + "/inventory");
    return { heading: scope, detail: inventorySummary(inv).label +
      (inv ? " · Received " + when(inv.collected_at) + " · " + inv.software.filter(a => !a.version).length + " unknown versions" : "") +
      ". Inventory alone cannot establish compliance.",
      links: [["Software", path + "software"], ["Health", path + "health"]] };
  }
  if (intent === "C") return { heading: scope, detail: d
    ? d.advertised_routes.length + " advertised routes · " + d.approved_routes.length + " approved. Test a path to verify reachability."
    : "Review active gateways and check the path to the destination.",
    links: [["Routes", "/routing"], ["Test a path", "/routing?tab=path"], ["Connections", "/monitor?tab=connections" + (d ? "&device=" + encodeURIComponent(d.id) : "")]] };
  if (intent === "D") return { heading: scope, detail: d
    ? (d.posture_at ? "Last client report " + when(d.posture_at) : "No client report") + ". Review each assigned check for current status."
    : rows.filter(r => !r.posture_at).length + " devices have no client health report.",
    links: [[d ? "Device health" : "Devices", d ? path + "health" : "/devices"], ["Health checks", "/policy?tab=health"]] };
  return { heading: scope, detail: d
    ? "State · " + d.state + ". " + (d.access_ended ? "Access expired." : d.quarantine || d.limited_by.join(", ") || "Test the specific source and destination to determine access.")
    : rows.filter(r => r.quarantine).length + " quarantined. Test the specific source and destination to determine access.",
    links: [[d ? "Network access" : "Global rules", d ? path + "access" : "/policy"], ["Test access", "/policy?tab=test"]] };
}
